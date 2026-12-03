//! Strict, bounded HTTP/1.1 client for the local antispam sidecars.
//!
//! The classifier and LLM sidecars live on a private, `internal: true` compose
//! network and speak cleartext HTTP on a fixed host and port. This client
//! intentionally implements only what those sidecars need: one `POST` per
//! connection with `Connection: close`, no redirects, no proxy, no TLS, and no
//! DNS resolution beyond the endpoint's own host. Every accepted byte is
//! bounded and every wait is clamped to the caller's deadline.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::SidecarEndpoint;

/// Largest request body accepted from a caller (1 MiB).
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Largest response body a caller may configure (4 MiB).
const MAX_RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
/// Cap for the status line and the header block, terminator included.
const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Body bytes drained before a non-2xx status is reported.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;
/// Cap for one chunk-size line, extension parameters included.
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
/// Per-read scratch size.
const READ_CHUNK_BYTES: usize = 4 * 1024;
/// Default TCP connect budget; always intersected with the caller deadline.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// One bounded HTTP response. Debug exposes the status and body length only:
/// the body can contain model output or echoed prompt text.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Why one sidecar request failed.
///
/// The variants carry no request body, no response body, no header text and no
/// bearer token, so they are safe to render in a log or an audit record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    InvalidEndpoint,
    Connect,
    Timeout,
    Io,
    Status(u16),
    Protocol,
    TooLarge,
    Tls,
}

impl fmt::Display for ClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEndpoint => formatter.write_str("invalid sidecar endpoint"),
            Self::Connect => formatter.write_str("sidecar connection failed"),
            Self::Timeout => formatter.write_str("sidecar request timed out"),
            Self::Io => formatter.write_str("sidecar i/o failed"),
            Self::Status(code) => write!(formatter, "sidecar returned status {code}"),
            Self::Protocol => formatter.write_str("malformed sidecar response"),
            Self::TooLarge => formatter.write_str("sidecar message exceeded its size limit"),
            Self::Tls => formatter.write_str("sidecar TLS handshake failed"),
        }
    }
}

impl std::error::Error for ClientError {}

/// One reusable client for a single sidecar endpoint.
#[derive(Clone)]
pub struct HttpClient {
    endpoint: SidecarEndpoint,
    max_response_bytes: usize,
    connect_timeout: Duration,
    tls: Option<TlsConnector>,
}

impl HttpClient {
    /// Build a client for one endpoint.
    ///
    /// `max_response_bytes` must be in `1..=4 MiB`; every other validation is
    /// already guaranteed by [`SidecarEndpoint`].
    pub fn new(endpoint: SidecarEndpoint, max_response_bytes: usize) -> Result<Self, ClientError> {
        if max_response_bytes == 0
            || max_response_bytes > MAX_RESPONSE_LIMIT
            || !header_safe(endpoint.host().as_bytes())
            || endpoint.path().is_empty()
            || !endpoint.path().starts_with('/')
            || !header_safe(endpoint.path().as_bytes())
            || endpoint
                .bearer()
                .is_some_and(|token| !header_safe(token.as_bytes()))
        {
            return Err(ClientError::InvalidEndpoint);
        }
        let tls = endpoint.tls().map(super::SidecarTls::connector);
        Ok(Self {
            endpoint,
            max_response_bytes,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            tls,
        })
    }

    /// Send one JSON body and read one bounded response.
    ///
    /// The complete operation is bounded by `deadline`; the connect attempt is
    /// additionally bounded by the client's connect timeout.
    pub async fn post_json(
        &self,
        body: &[u8],
        deadline: Instant,
    ) -> Result<HttpResponse, ClientError> {
        if body.len() > MAX_REQUEST_BYTES {
            return Err(ClientError::TooLarge);
        }
        if Instant::now() >= deadline {
            return Err(ClientError::Timeout);
        }

        let request = self.encode_request(body);
        let mut stream = self.connect(deadline).await?;
        if stream.tcp().set_nodelay(true).is_err() {
            return Err(ClientError::Io);
        }
        match &mut stream {
            Connected::Plain(tcp) => self.exchange(tcp, &request, deadline).await,
            Connected::Tls(tls) => self.exchange(tls.as_mut(), &request, deadline).await,
        }
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        request: &[u8],
        deadline: Instant,
    ) -> Result<HttpResponse, ClientError> {
        match timeout_at(deadline, stream.write_all(request)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => return Err(ClientError::Io),
            Err(_) => return Err(ClientError::Timeout),
        }

        let mut connection = Connection::new(stream, deadline);
        let head = connection.read_head().await?;
        let response_head = parse_head(&head)?;

        if !(200..=299).contains(&response_head.status) {
            connection.drain(MAX_ERROR_BODY_BYTES).await;
            return Err(ClientError::Status(response_head.status));
        }

        let body = match response_head.framing {
            Framing::Chunked => connection.read_chunked(self.max_response_bytes).await?,
            Framing::Length(length) => {
                if length > self.max_response_bytes {
                    return Err(ClientError::TooLarge);
                }
                connection.read_body(length).await?
            }
            Framing::Eof => connection.read_to_eof(self.max_response_bytes).await?,
        };
        Ok(HttpResponse {
            status: response_head.status,
            body,
        })
    }

    async fn connect(&self, deadline: Instant) -> Result<Connected, ClientError> {
        let connect_deadline = match Instant::now().checked_add(self.connect_timeout) {
            Some(limit) => deadline.min(limit),
            None => deadline,
        };
        // `Url::host_str` keeps IPv6 brackets, which `ToSocketAddrs` rejects.
        let host = self.endpoint.host();
        let host = host
            .strip_prefix('[')
            .and_then(|value| value.strip_suffix(']'))
            .unwrap_or(host);
        let target = (host, self.endpoint.port());
        let tcp = match timeout_at(connect_deadline, TcpStream::connect(target)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(_)) => return Err(ClientError::Connect),
            Err(_) => return Err(ClientError::Timeout),
        };
        let Some(connector) = self.tls.as_ref() else {
            return Ok(Connected::Plain(tcp));
        };
        let name = server_name(self.endpoint.host())?;
        match timeout_at(deadline, connector.connect(name, tcp)).await {
            Ok(Ok(stream)) => Ok(Connected::Tls(Box::new(stream))),
            Ok(Err(_)) => Err(ClientError::Tls),
            Err(_) => Err(ClientError::Timeout),
        }
    }

    fn encode_request(&self, body: &[u8]) -> Vec<u8> {
        let token_len = self.endpoint.bearer().map_or(0, |token| token.len());
        let capacity = body
            .len()
            .saturating_add(self.endpoint.path().len())
            .saturating_add(self.endpoint.host().len())
            .saturating_add(token_len)
            .saturating_add(160);
        let mut request = Vec::with_capacity(capacity);
        request.extend_from_slice(b"POST ");
        request.extend_from_slice(self.endpoint.path().as_bytes());
        request.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        request.extend_from_slice(self.endpoint.host().as_bytes());
        request.push(b':');
        request.extend_from_slice(self.endpoint.port().to_string().as_bytes());
        request.extend_from_slice(
            b"\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: ",
        );
        request.extend_from_slice(body.len().to_string().as_bytes());
        request.extend_from_slice(b"\r\nConnection: close\r\n");
        if let Some(token) = self.endpoint.bearer() {
            request.extend_from_slice(b"Authorization: Bearer ");
            request.extend_from_slice(token.as_bytes());
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(b"\r\n");
        request.extend_from_slice(body);
        request
    }
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HttpClient")
            .field("endpoint", &self.endpoint)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("connect_timeout", &self.connect_timeout)
            .field("tls", &self.tls.is_some())
            .finish()
    }
}

/// One established transport, cleartext or TLS.
enum Connected {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Connected {
    fn tcp(&mut self) -> &mut TcpStream {
        match self {
            Self::Plain(stream) => stream,
            Self::Tls(stream) => stream.get_mut().0,
        }
    }
}

fn server_name(host: &str) -> Result<ServerName<'static>, ClientError> {
    let bare = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(bare.to_owned()).map_err(|_| ClientError::InvalidEndpoint)
}

/// How the response body is delimited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Chunked,
    Length(usize),
    Eof,
}

struct ResponseHead {
    status: u16,
    framing: Framing,
}

/// Buffered, deadline-bounded reads from one accepted connection.
struct Connection<'a, S: AsyncRead + Unpin> {
    stream: &'a mut S,
    deadline: Instant,
    buffer: Vec<u8>,
    eof: bool,
}

impl<'a, S: AsyncRead + Unpin> Connection<'a, S> {
    fn new(stream: &'a mut S, deadline: Instant) -> Self {
        Self {
            stream,
            deadline,
            buffer: Vec::new(),
            eof: false,
        }
    }

    async fn fill(&mut self) -> Result<(), ClientError> {
        if self.eof {
            return Err(ClientError::Protocol);
        }
        let mut scratch = [0u8; READ_CHUNK_BYTES];
        let deadline = self.deadline;
        let read = match timeout_at(deadline, self.stream.read(&mut scratch)).await {
            Ok(Ok(read)) => read,
            Ok(Err(_)) => return Err(ClientError::Io),
            Err(_) => return Err(ClientError::Timeout),
        };
        if read == 0 {
            self.eof = true;
            return Ok(());
        }
        let chunk = scratch.get(..read).ok_or(ClientError::Protocol)?;
        self.buffer.extend_from_slice(chunk);
        Ok(())
    }

    async fn read_head(&mut self) -> Result<Vec<u8>, ClientError> {
        loop {
            if let Some(index) = find_subslice(&self.buffer, b"\r\n\r\n") {
                let end = index.checked_add(4).ok_or(ClientError::Protocol)?;
                if end > MAX_HEADER_BYTES {
                    return Err(ClientError::Protocol);
                }
                let head = self
                    .buffer
                    .get(..end)
                    .ok_or(ClientError::Protocol)?
                    .to_vec();
                self.buffer.drain(..end);
                return Ok(head);
            }
            if self.buffer.len() >= MAX_HEADER_BYTES || self.eof {
                return Err(ClientError::Protocol);
            }
            self.fill().await?;
        }
    }

    async fn read_line(&mut self, limit: usize) -> Result<Vec<u8>, ClientError> {
        loop {
            if let Some(index) = find_subslice(&self.buffer, b"\r\n") {
                if index > limit {
                    return Err(ClientError::Protocol);
                }
                let line = self
                    .buffer
                    .get(..index)
                    .ok_or(ClientError::Protocol)?
                    .to_vec();
                let end = index.checked_add(2).ok_or(ClientError::Protocol)?;
                self.buffer.drain(..end);
                return Ok(line);
            }
            if self.buffer.len() > limit || self.eof {
                return Err(ClientError::Protocol);
            }
            self.fill().await?;
        }
    }

    async fn read_body(&mut self, length: usize) -> Result<Vec<u8>, ClientError> {
        let mut body = Vec::with_capacity(length);
        self.read_into(length, &mut body).await?;
        Ok(body)
    }

    async fn read_into(&mut self, length: usize, output: &mut Vec<u8>) -> Result<(), ClientError> {
        let mut remaining = length;
        while remaining > 0 {
            if self.buffer.is_empty() {
                if self.eof {
                    return Err(ClientError::Protocol);
                }
                self.fill().await?;
                if self.eof && self.buffer.is_empty() {
                    return Err(ClientError::Protocol);
                }
                continue;
            }
            let take = remaining.min(self.buffer.len());
            let chunk = self.buffer.get(..take).ok_or(ClientError::Protocol)?;
            output.extend_from_slice(chunk);
            self.buffer.drain(..take);
            remaining = remaining.saturating_sub(take);
        }
        Ok(())
    }

    async fn read_to_eof(&mut self, cap: usize) -> Result<Vec<u8>, ClientError> {
        let mut body = Vec::new();
        loop {
            if !self.buffer.is_empty() {
                let total = body.len().saturating_add(self.buffer.len());
                if total > cap {
                    return Err(ClientError::TooLarge);
                }
                body.extend_from_slice(&self.buffer);
                self.buffer.clear();
            }
            if self.eof {
                return Ok(body);
            }
            self.fill().await?;
        }
    }

    async fn read_chunked(&mut self, cap: usize) -> Result<Vec<u8>, ClientError> {
        let mut body = Vec::new();
        loop {
            let line = self.read_line(MAX_CHUNK_LINE_BYTES).await?;
            let size = parse_chunk_size(&line)?;
            if size == 0 {
                self.discard_trailers().await?;
                return Ok(body);
            }
            if body.len().saturating_add(size) > cap {
                return Err(ClientError::TooLarge);
            }
            self.read_into(size, &mut body).await?;
            let terminator = self.read_body(2).await?;
            if terminator.as_slice() != b"\r\n".as_slice() {
                return Err(ClientError::Protocol);
            }
        }
    }

    async fn discard_trailers(&mut self) -> Result<(), ClientError> {
        let mut used = 0usize;
        loop {
            let remaining = MAX_HEADER_BYTES.saturating_sub(used);
            let line = self.read_line(remaining).await?;
            used = used
                .checked_add(line.len())
                .and_then(|value| value.checked_add(2))
                .ok_or(ClientError::Protocol)?;
            if used > MAX_HEADER_BYTES {
                return Err(ClientError::Protocol);
            }
            if line.is_empty() {
                return Ok(());
            }
            parse_header_line(&line)?;
        }
    }

    /// Discard at most `limit` body bytes after a non-success status.
    async fn drain(&mut self, limit: usize) {
        let mut remaining = limit;
        loop {
            if !self.buffer.is_empty() {
                let take = remaining.min(self.buffer.len());
                self.buffer.drain(..take);
                remaining = remaining.saturating_sub(take);
            }
            if remaining == 0 || self.eof {
                return;
            }
            if self.fill().await.is_err() {
                return;
            }
        }
    }
}

fn parse_head(head: &[u8]) -> Result<ResponseHead, ClientError> {
    if !head.ends_with(b"\r\n\r\n") {
        return Err(ClientError::Protocol);
    }
    // Drop the final CRLF so every remaining line ends with CRLF.
    let block = head
        .get(..head.len().saturating_sub(2))
        .ok_or(ClientError::Protocol)?;
    let mut lines = block.split(|&byte| byte == b'\n');

    let status_line = lines.next().ok_or(ClientError::Protocol)?;
    let status_line = status_line
        .strip_suffix(b"\r")
        .ok_or(ClientError::Protocol)?;
    let status = parse_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut transfer_present = false;
    let mut transfer_tokens: Vec<&[u8]> = Vec::new();
    let mut content_encoding_rejected = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let line = line.strip_suffix(b"\r").ok_or(ClientError::Protocol)?;
        let (name, value) = parse_header_line(line)?;
        if name.eq_ignore_ascii_case(b"content-length") {
            for token in split_list(value) {
                let length = parse_decimal(token)?;
                match content_length {
                    Some(existing) if existing != length => {
                        return Err(ClientError::Protocol);
                    }
                    Some(_) => {}
                    None => content_length = Some(length),
                }
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            transfer_present = true;
            for token in split_list(value) {
                if token.is_empty() {
                    return Err(ClientError::Protocol);
                }
                transfer_tokens.push(token);
            }
        } else if name.eq_ignore_ascii_case(b"content-encoding") {
            for token in split_list(value) {
                if !token.eq_ignore_ascii_case(b"identity") {
                    content_encoding_rejected = true;
                }
            }
        }
    }

    if content_encoding_rejected {
        return Err(ClientError::Protocol);
    }

    let framing = if transfer_present {
        let chunked = matches!(
            transfer_tokens.as_slice(),
            [token] if token.eq_ignore_ascii_case(b"chunked")
        );
        if !chunked {
            return Err(ClientError::Protocol);
        }
        // A message with both framings is ambiguous; refuse it rather than
        // guess which one the sidecar meant.
        if content_length.is_some() {
            return Err(ClientError::Protocol);
        }
        Framing::Chunked
    } else if let Some(length) = content_length {
        Framing::Length(length)
    } else {
        Framing::Eof
    };

    Ok(ResponseHead { status, framing })
}

fn parse_status_line(line: &[u8]) -> Result<u16, ClientError> {
    let rest = line.strip_prefix(b"HTTP/1.").ok_or(ClientError::Protocol)?;
    let (minor, rest) = rest.split_first().ok_or(ClientError::Protocol)?;
    if *minor != b'0' && *minor != b'1' {
        return Err(ClientError::Protocol);
    }
    let rest = rest.strip_prefix(b" ").ok_or(ClientError::Protocol)?;
    if rest.len() < 3 {
        return Err(ClientError::Protocol);
    }
    let (digits, rest) = rest.split_at(3);
    let mut status: u16 = 0;
    for digit in digits {
        if !digit.is_ascii_digit() {
            return Err(ClientError::Protocol);
        }
        status = status
            .checked_mul(10)
            .and_then(|value| value.checked_add(u16::from(*digit - b'0')))
            .ok_or(ClientError::Protocol)?;
    }
    if rest.first().is_some_and(|separator| *separator != b' ') {
        return Err(ClientError::Protocol);
    }
    Ok(status)
}

fn parse_header_line(line: &[u8]) -> Result<(&[u8], &[u8]), ClientError> {
    match line.first() {
        None => return Err(ClientError::Protocol),
        Some(&b' ') | Some(&b'\t') => return Err(ClientError::Protocol),
        Some(_) => {}
    }
    let colon = line
        .iter()
        .position(|&byte| byte == b':')
        .ok_or(ClientError::Protocol)?;
    let name = line.get(..colon).ok_or(ClientError::Protocol)?;
    if name.is_empty() || !name.iter().all(|&byte| is_token_byte(byte)) {
        return Err(ClientError::Protocol);
    }
    let value = line
        .get(colon.saturating_add(1)..)
        .ok_or(ClientError::Protocol)?;
    let value = trim_ows(value);
    if !value
        .iter()
        .all(|&byte| byte == b'\t' || (0x20..=0x7e).contains(&byte) || byte >= 0x80)
    {
        return Err(ClientError::Protocol);
    }
    Ok((name, value))
}

fn parse_chunk_size(line: &[u8]) -> Result<usize, ClientError> {
    let size_part = match line.iter().position(|&byte| byte == b';') {
        Some(index) => line.get(..index).ok_or(ClientError::Protocol)?,
        None => line,
    };
    let digits = trim_ows(size_part);
    if digits.is_empty() {
        return Err(ClientError::Protocol);
    }
    let mut size: usize = 0;
    for &byte in digits {
        let digit = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return Err(ClientError::Protocol),
        };
        size = size
            .checked_mul(16)
            .and_then(|value| value.checked_add(usize::from(digit)))
            .ok_or(ClientError::Protocol)?;
    }
    Ok(size)
}

pub(crate) fn parse_decimal(bytes: &[u8]) -> Result<usize, ClientError> {
    if bytes.is_empty() {
        return Err(ClientError::Protocol);
    }
    let mut value: usize = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return Err(ClientError::Protocol);
        }
        value = value
            .checked_mul(10)
            .and_then(|current| current.checked_add(usize::from(byte - b'0')))
            .ok_or(ClientError::Protocol)?;
    }
    Ok(value)
}

fn split_list(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|&byte| byte == b',').map(trim_ows)
}

pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = bytes {
        if *first == b' ' || *first == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    while let [rest @ .., last] = bytes {
        if *last == b' ' || *last == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

pub(crate) fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn header_safe(bytes: &[u8]) -> bool {
    !bytes.iter().any(|&byte| matches!(byte, b'\r' | b'\n' | 0))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;
    use tokio::time::sleep;

    use crate::antispam::SidecarEndpoint;

    use super::*;

    fn endpoint_for(address: SocketAddr) -> SidecarEndpoint {
        SidecarEndpoint::parse(&format!("http://127.0.0.1:{}/v1/systemone", address.port()))
            .unwrap()
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn content_length_response(body: &[u8]) -> Vec<u8> {
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(body);
        response
    }

    fn request_complete(buffer: &[u8]) -> Option<usize> {
        let head_end = find_subslice(buffer, b"\r\n\r\n")?;
        let head = buffer.get(..head_end)?;
        let mut content_length = 0usize;
        for line in head.split(|&byte| byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let Some(colon) = line.iter().position(|&byte| byte == b':') else {
                continue;
            };
            let (name, value) = line.split_at(colon);
            if name.eq_ignore_ascii_case(b"content-length") {
                let value = std::str::from_utf8(value.get(1..)?).ok()?.trim();
                content_length = value.parse().ok()?;
            }
        }
        let total = head_end.checked_add(4)?.checked_add(content_length)?;
        (buffer.len() >= total).then_some(total)
    }

    async fn spawn_server(response: Vec<u8>) -> (SidecarEndpoint, JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = endpoint_for(listener.local_addr().unwrap());
        let handle = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut scratch = [0u8; 1024];
            loop {
                if request_complete(&request).is_some() {
                    break;
                }
                match socket.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => request.extend_from_slice(&scratch[..read]),
                }
            }
            let _ = socket.write_all(&response).await;
            let _ = socket.flush().await;
            let _ = socket.shutdown().await;
            request
        });
        (endpoint, handle)
    }

    #[tokio::test]
    async fn reads_content_length_response() {
        let (endpoint, server) = spawn_server(content_length_response(br#"{"spam":0.1}"#)).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let response = client.post_json(b"{}", deadline()).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.as_slice(), br#"{"spam":0.1}"#.as_slice());
        let request = server.await.unwrap();
        assert!(request.starts_with(b"POST /v1/systemone HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn decodes_chunked_response_with_extensions_and_trailers() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
5;name=value\r\nhello\r\n\
6\r\n world\r\n\
0;last=1\r\nX-Trace: abc\r\nX-More: def\r\n\r\n"
            .to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let response = client.post_json(b"{}", deadline()).await.unwrap();
        assert_eq!(response.status, 200);
        assert_eq!(response.body.as_slice(), b"hello world".as_slice());
    }

    #[tokio::test]
    async fn reports_non_success_status() {
        let response =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nboom".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Status(500)));
    }

    #[tokio::test]
    async fn oversized_content_length_is_rejected() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n".to_vec();
        let (endpoint, server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 32).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::TooLarge));
        let _ = server.await;
    }

    #[tokio::test]
    async fn oversized_chunked_body_is_rejected() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
8\r\n12345678\r\n8\r\n12345678\r\n0\r\n\r\n"
            .to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 10).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::TooLarge));
    }

    #[tokio::test]
    async fn malformed_status_line_is_rejected() {
        let response = b"HTTP/1.1 2x0 Nope\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Protocol));
    }

    #[tokio::test]
    async fn conflicting_content_lengths_are_rejected() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Protocol));
    }

    #[tokio::test]
    async fn slow_response_times_out() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = endpoint_for(listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (_socket, _) = listener.accept().await.unwrap();
            sleep(Duration::from_secs(2)).await;
        });
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client
            .post_json(b"{}", Instant::now() + Duration::from_millis(150))
            .await;
        assert_eq!(result, Err(ClientError::Timeout));
        server.abort();
    }

    #[tokio::test]
    async fn refused_connection_is_reported() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let endpoint = endpoint_for(listener.local_addr().unwrap());
        drop(listener);
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Connect));
    }

    #[tokio::test]
    async fn sends_bearer_token_and_json_headers() {
        let (endpoint, server) = spawn_server(content_length_response(b"{}")).await;
        let endpoint = endpoint.with_bearer("local-token-123").unwrap();
        let client = HttpClient::new(endpoint, 4096).unwrap();
        client.post_json(b"{}", deadline()).await.unwrap();
        let request = server.await.unwrap();
        let text = String::from_utf8(request).unwrap();
        assert!(text.contains("Authorization: Bearer local-token-123\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Accept: application/json\r\n"));
        assert!(text.contains("Connection: close\r\n"));
        assert!(text.contains("Host: 127.0.0.1:"));
    }

    #[tokio::test]
    async fn sends_utf8_json_body() {
        let body = "{\"subject\":\"Grüße aus 東京 🌍\"}".as_bytes();
        let (endpoint, server) = spawn_server(content_length_response(b"{}")).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let response = client.post_json(body, deadline()).await.unwrap();
        assert_eq!(response.status, 200);
        let request = server.await.unwrap();
        assert!(request.ends_with(body));
        let text = String::from_utf8(request).unwrap();
        let content_length = format!("Content-Length: {}\r\n", body.len());
        assert!(text.contains(content_length.as_str()));
        assert!(text.ends_with(std::str::from_utf8(body).unwrap()));
    }

    #[tokio::test]
    async fn reads_eof_delimited_body() {
        let response = b"HTTP/1.1 200 OK\r\n\r\n{\"eof\":true}".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let response = client.post_json(b"{}", deadline()).await.unwrap();
        assert_eq!(response.body.as_slice(), b"{\"eof\":true}".as_slice());
    }

    #[tokio::test]
    async fn accepts_http_1_0_response() {
        let response = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let response = client.post_json(b"{}", deadline()).await.unwrap();
        assert_eq!(response.body.as_slice(), b"ok".as_slice());
    }

    #[tokio::test]
    async fn unsupported_transfer_encoding_is_rejected() {
        let response = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Protocol));
    }

    #[tokio::test]
    async fn unsupported_content_encoding_is_rejected() {
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (endpoint, _server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Protocol));
    }

    #[tokio::test]
    async fn oversized_headers_are_rejected() {
        let mut response = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
        response.extend(std::iter::repeat_n(b'a', MAX_HEADER_BYTES + 1024));
        response.extend_from_slice(b"\r\n\r\n");
        let (endpoint, server) = spawn_server(response).await;
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", deadline()).await;
        assert_eq!(result, Err(ClientError::Protocol));
        let _ = server.await;
    }

    #[tokio::test]
    async fn invalid_response_limits_are_rejected() {
        let endpoint = SidecarEndpoint::parse("http://127.0.0.1:9/v1/systemone").unwrap();
        assert_eq!(
            HttpClient::new(endpoint.clone(), 0).unwrap_err(),
            ClientError::InvalidEndpoint
        );
        assert_eq!(
            HttpClient::new(endpoint, MAX_RESPONSE_LIMIT + 1).unwrap_err(),
            ClientError::InvalidEndpoint
        );
    }

    #[tokio::test]
    async fn oversized_request_body_is_rejected() {
        let endpoint = SidecarEndpoint::parse("http://127.0.0.1:9/v1/systemone").unwrap();
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let body = vec![b'x'; MAX_REQUEST_BYTES + 1];
        let result = client.post_json(&body, deadline()).await;
        assert_eq!(result, Err(ClientError::TooLarge));
    }

    #[tokio::test]
    async fn expired_deadline_times_out_without_connecting() {
        let endpoint = SidecarEndpoint::parse("http://127.0.0.1:9/v1/systemone").unwrap();
        let client = HttpClient::new(endpoint, 4096).unwrap();
        let result = client.post_json(b"{}", Instant::now()).await;
        assert_eq!(result, Err(ClientError::Timeout));
    }
}
