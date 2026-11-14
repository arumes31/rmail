//! DNS-01 providers and TXT propagation checks.
//!
//! Every provider implements [`DnsProvider`]: `present` creates the
//! `_acme-challenge` TXT value and returns an opaque cleanup handle, `cleanup`
//! removes exactly that value. Errors never contain API tokens.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{Method, Request, header};
use http_body_util::{BodyExt, Limited};
use instant_acme::BodyWrapper;
use rmail_config::acme::DnsProviderConfig;
use serde_json::{Value, json};

use super::HttpsClient;
use crate::dns::DnsResolver;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

const API_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_API_BODY: usize = 1024 * 1024;
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);
const SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

pub trait DnsProvider: Send + Sync {
    fn present<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<String, String>>;
    fn cleanup<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
        handle: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// Build the configured provider. `base_url` overrides the public API
/// endpoint (tests point it at a local mock server).
pub fn provider(
    config: &DnsProviderConfig,
    client: HttpsClient,
    base_url: Option<&str>,
) -> Result<Box<dyn DnsProvider>, String> {
    let secret = |secret: &rmail_config::acme::Secret| {
        secret
            .resolve()
            .map_err(|_| format!("{} credential is unavailable or invalid", config.name()))
    };
    let api = |default: &str, header: &'static str, value: String| Api {
        client: client.clone(),
        base: base_url.unwrap_or(default).trim_end_matches('/').to_owned(),
        auth: (header, value),
    };
    Ok(match config {
        DnsProviderConfig::Cloudflare { api_token } => Box::new(Cloudflare(api(
            "https://api.cloudflare.com/client/v4",
            "authorization",
            format!("Bearer {}", secret(api_token)?),
        ))),
        DnsProviderConfig::Hetzner { api_token } => Box::new(Hetzner(api(
            "https://api.hetzner.cloud/v1",
            "authorization",
            format!("Bearer {}", secret(api_token)?),
        ))),
        DnsProviderConfig::DigitalOcean { token } => Box::new(DigitalOcean(api(
            "https://api.digitalocean.com/v2",
            "authorization",
            format!("Bearer {}", secret(token)?),
        ))),
        DnsProviderConfig::Desec { token } => Box::new(Desec(api(
            "https://desec.io/api/v1",
            "authorization",
            format!("Token {}", secret(token)?),
        ))),
        DnsProviderConfig::Exec { path } => Box::new(ExecHook::new(path.clone(), EXEC_TIMEOUT)),
    })
}

/// Poll the resolver until the TXT set for `fqdn` contains `value`.
pub async fn wait_for_txt(
    resolver: &dyn DnsResolver,
    fqdn: &str,
    value: &str,
    timeout: Duration,
    poll: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(records) = resolver.txt(fqdn).await
            && records.iter().any(|record| record == value)
        {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("TXT record for {fqdn} did not propagate in time"));
        }
        tokio::time::sleep(poll.min(deadline - now)).await;
    }
}

struct Api {
    client: HttpsClient,
    base: String,
    auth: (&'static str, String),
}

impl Api {
    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value), String> {
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("{}{}", self.base, path))
            .header(self.auth.0, &self.auth.1)
            .header(header::ACCEPT, "application/json")
            .header(
                header::USER_AGENT,
                concat!("rmail/", env!("CARGO_PKG_VERSION")),
            );
        let body = match body {
            Some(value) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                BodyWrapper::from(serde_json::to_vec(&value).map_err(|_| "invalid request body")?)
            }
            None => BodyWrapper::<Bytes>::default(),
        };
        let request = builder
            .body(body)
            .map_err(|_| "invalid DNS provider request".to_owned())?;
        let response = tokio::time::timeout(API_TIMEOUT, self.client.request(request))
            .await
            .map_err(|_| "DNS provider API timed out".to_owned())?
            .map_err(|_| "DNS provider API is unreachable".to_owned())?;
        let status = response.status().as_u16();
        let bytes = tokio::time::timeout(
            API_TIMEOUT,
            Limited::new(response.into_body(), MAX_API_BODY).collect(),
        )
        .await
        .map_err(|_| "DNS provider API timed out".to_owned())?
        .map_err(|_| "DNS provider response is unreadable or too large".to_owned())?
        .to_bytes();
        Ok((
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        ))
    }

    async fn expect(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        what: &str,
    ) -> Result<Value, String> {
        let (status, value) = self.call(method, path, body).await?;
        if (200..300).contains(&status) {
            Ok(value)
        } else {
            Err(format!("DNS provider {what} failed with HTTP {status}"))
        }
    }

    /// Walk up the name until `probe` reports a zone the token can manage.
    async fn find_zone<F, Fut>(&self, fqdn: &str, probe: F) -> Result<String, String>
    where
        F: Fn(String) -> Fut,
        Fut: Future<Output = Result<Option<String>, String>>,
    {
        for candidate in zone_candidates(fqdn) {
            if let Some(zone) = probe(candidate).await? {
                return Ok(zone);
            }
        }
        Err(format!("no DNS zone found for {fqdn}"))
    }
}

/// `_acme-challenge.a.example.com` -> `a.example.com`, `example.com`.
pub fn zone_candidates(fqdn: &str) -> Vec<String> {
    let name = fqdn.trim_end_matches('.');
    let name = name.strip_prefix("_acme-challenge.").unwrap_or(name);
    let labels: Vec<&str> = name.split('.').collect();
    (0..labels.len().saturating_sub(1))
        .map(|start| labels[start..].join("."))
        .collect()
}

/// Owner name relative to `zone`; `@` for the apex.
pub fn relative_name(fqdn: &str, zone: &str) -> String {
    let fqdn = fqdn.trim_end_matches('.');
    fqdn.strip_suffix(zone)
        .and_then(|rest| rest.strip_suffix('.'))
        .filter(|rest| !rest.is_empty())
        .map_or_else(|| "@".to_owned(), str::to_owned)
}

fn split_handle(handle: &str) -> Result<(&str, &str), String> {
    handle
        .split_once('/')
        .ok_or_else(|| "invalid DNS cleanup handle".to_owned())
}

struct Cloudflare(Api);

impl DnsProvider for Cloudflare {
    fn present<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let api = &self.0;
            let zone = api
                .find_zone(fqdn, |candidate| async move {
                    let found = api
                        .expect(
                            Method::GET,
                            &format!("/zones?name={candidate}"),
                            None,
                            "zone lookup",
                        )
                        .await?;
                    Ok(found["result"][0]["id"].as_str().map(str::to_owned))
                })
                .await?;
            let created = api
                .expect(
                    Method::POST,
                    &format!("/zones/{zone}/dns_records"),
                    Some(json!({"type": "TXT", "name": fqdn, "content": value, "ttl": 120})),
                    "record create",
                )
                .await?;
            let id = created["result"]["id"]
                .as_str()
                .ok_or("DNS provider returned no record id")?;
            Ok(format!("{zone}/{id}"))
        })
    }

    fn cleanup<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        handle: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let (zone, id) = split_handle(handle)?;
            self.0
                .expect(
                    Method::DELETE,
                    &format!("/zones/{zone}/dns_records/{id}"),
                    None,
                    "record delete",
                )
                .await
                .map(drop)
        })
    }
}

/// Hetzner Console DNS (Cloud API `api.hetzner.cloud/v1`, RRset actions).
struct Hetzner(Api);

impl Hetzner {
    async fn records(
        &self,
        zone: &str,
        fqdn: &str,
        value: &str,
        action: &str,
        ttl: bool,
    ) -> Result<(), String> {
        let name = relative_name(fqdn, zone);
        let mut body = json!({"records": [{"value": format!("\"{value}\"")}]});
        if ttl {
            body["ttl"] = json!(60);
        }
        self.0
            .expect(
                Method::POST,
                &format!("/zones/{zone}/rrsets/{name}/TXT/actions/{action}"),
                Some(body),
                "record update",
            )
            .await
            .map(drop)
    }
}

impl DnsProvider for Hetzner {
    fn present<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let api = &self.0;
            let zone = api
                .find_zone(fqdn, |candidate| async move {
                    let (status, _) = api
                        .call(Method::GET, &format!("/zones/{candidate}"), None)
                        .await?;
                    match status {
                        200 => Ok(Some(candidate)),
                        404 => Ok(None),
                        other => Err(format!("DNS provider zone lookup failed with HTTP {other}")),
                    }
                })
                .await?;
            self.records(&zone, fqdn, value, "add_records", true)
                .await?;
            Ok(zone)
        })
    }

    fn cleanup<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
        zone: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(self.records(zone, fqdn, value, "remove_records", false))
    }
}

struct DigitalOcean(Api);

impl DnsProvider for DigitalOcean {
    fn present<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let api = &self.0;
            let zone = api
                .find_zone(fqdn, |candidate| async move {
                    let (status, _) = api
                        .call(Method::GET, &format!("/domains/{candidate}"), None)
                        .await?;
                    match status {
                        200 => Ok(Some(candidate)),
                        404 => Ok(None),
                        other => Err(format!("DNS provider zone lookup failed with HTTP {other}")),
                    }
                })
                .await?;
            let created = api
                .expect(
                    Method::POST,
                    &format!("/domains/{zone}/records"),
                    Some(json!({"type": "TXT", "name": relative_name(fqdn, &zone), "data": value, "ttl": 30})),
                    "record create",
                )
                .await?;
            let id = created["domain_record"]["id"]
                .as_u64()
                .ok_or("DNS provider returned no record id")?;
            Ok(format!("{zone}/{id}"))
        })
    }

    fn cleanup<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        handle: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let (zone, id) = split_handle(handle)?;
            self.0
                .expect(
                    Method::DELETE,
                    &format!("/domains/{zone}/records/{id}"),
                    None,
                    "record delete",
                )
                .await
                .map(drop)
        })
    }
}

/// deSEC keeps one RRset per name, so values are merged and removed individually.
struct Desec(Api);

impl Desec {
    async fn current(&self, zone: &str, subname: &str) -> Result<Vec<String>, String> {
        let (status, value) = self
            .0
            .call(
                Method::GET,
                &format!("/domains/{zone}/rrsets/{subname}/TXT/"),
                None,
            )
            .await?;
        match status {
            200 => Ok(value["records"]
                .as_array()
                .map(|records| {
                    records
                        .iter()
                        .filter_map(|r| r.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()),
            404 => Ok(Vec::new()),
            other => Err(format!(
                "DNS provider record lookup failed with HTTP {other}"
            )),
        }
    }

    async fn write(&self, zone: &str, subname: &str, records: Vec<String>) -> Result<(), String> {
        self.0
            .expect(
                Method::PATCH,
                &format!("/domains/{zone}/rrsets/"),
                Some(json!([{"subname": subname, "type": "TXT", "ttl": 3600, "records": records}])),
                "record update",
            )
            .await
            .map(drop)
    }
}

impl DnsProvider for Desec {
    fn present<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            let found = self
                .0
                .expect(
                    Method::GET,
                    &format!("/domains/?owns_qname={fqdn}"),
                    None,
                    "zone lookup",
                )
                .await?;
            let zone = found[0]["name"]
                .as_str()
                .ok_or_else(|| format!("no DNS zone found for {fqdn}"))?
                .to_owned();
            let subname = relative_name(fqdn, &zone);
            let mut records = self.current(&zone, &subname).await?;
            let quoted = format!("\"{value}\"");
            if !records.contains(&quoted) {
                records.push(quoted);
            }
            self.write(&zone, &subname, records).await?;
            Ok(zone)
        })
    }

    fn cleanup<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
        zone: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let subname = relative_name(fqdn, zone);
            let quoted = format!("\"{value}\"");
            let records: Vec<String> = self
                .current(zone, &subname)
                .await?
                .into_iter()
                .filter(|record| record != &quoted)
                .collect();
            // An empty record list deletes the RRset.
            self.write(zone, &subname, records).await
        })
    }
}

/// Runs `<path> present|cleanup <fqdn> <value>` without a shell, with an
/// empty environment apart from a fixed `PATH`, and kills it on timeout.
pub struct ExecHook {
    path: PathBuf,
    timeout: Duration,
}

impl ExecHook {
    pub fn new(path: PathBuf, timeout: Duration) -> Self {
        Self { path, timeout }
    }

    async fn run(&self, action: &str, fqdn: &str, value: &str) -> Result<(), String> {
        let mut child = tokio::process::Command::new(&self.path)
            .args([action, fqdn, value])
            .env_clear()
            .env("PATH", SAFE_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| "DNS exec hook cannot be started".to_owned())?;
        match tokio::time::timeout(self.timeout, child.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(Ok(status)) => Err(format!(
                "DNS exec hook {action} exited with {}",
                status
                    .code()
                    .map_or_else(|| "a signal".to_owned(), |code| code.to_string())
            )),
            Ok(Err(_)) => Err("DNS exec hook failed".to_owned()),
            Err(_) => {
                let _ = child.kill().await;
                Err(format!("DNS exec hook {action} timed out"))
            }
        }
    }
}

impl DnsProvider for ExecHook {
    fn present<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<String, String>> {
        Box::pin(async move {
            self.run("present", fqdn, value)
                .await
                .map(|()| String::new())
        })
    }

    fn cleanup<'a>(
        &'a self,
        fqdn: &'a str,
        value: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(self.run("cleanup", fqdn, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{MemoryResolver, Record, RecordType};
    use axum::Router;
    use axum::extract::State;
    use axum::http::Uri;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use rmail_config::acme::Secret;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug)]
    struct Seen {
        method: String,
        uri: String,
        auth: String,
        body: Value,
    }

    type Responder = Arc<dyn Fn(&str, &str) -> (u16, Value) + Send + Sync>;

    #[derive(Clone)]
    struct Mock {
        seen: Arc<Mutex<Vec<Seen>>>,
        respond: Responder,
    }

    async fn handler(
        State(mock): State<Mock>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> axum::response::Response {
        let uri = uri.to_string();
        mock.seen.lock().unwrap().push(Seen {
            method: method.to_string(),
            uri: uri.clone(),
            auth: headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
            body: serde_json::from_slice(&body).unwrap_or(Value::Null),
        });
        let (status, value) = (mock.respond)(method.as_str(), &uri);
        (StatusCode::from_u16(status).unwrap(), axum::Json(value)).into_response()
    }

    async fn mock(respond: Responder) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new().fallback(handler).with_state(Mock {
            seen: seen.clone(),
            respond,
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (format!("http://{address}"), seen)
    }

    fn client() -> HttpsClient {
        super::super::https_client(None).unwrap()
    }

    fn seen(log: &Arc<Mutex<Vec<Seen>>>) -> Vec<Seen> {
        log.lock().unwrap().clone()
    }

    const FQDN: &str = "_acme-challenge.mail.example.com";

    #[test]
    fn acme_dns_zone_walk_and_relative_names() {
        assert_eq!(zone_candidates(FQDN), ["mail.example.com", "example.com"]);
        assert_eq!(relative_name(FQDN, "example.com"), "_acme-challenge.mail");
        assert_eq!(relative_name("example.com", "example.com"), "@");
    }

    #[tokio::test]
    async fn acme_dns_cloudflare_request_shape() {
        let (base, log) = mock(Arc::new(|method, uri| match (method, uri) {
            ("GET", "/zones?name=mail.example.com") => {
                (200, json!({"success": true, "result": []}))
            }
            ("GET", "/zones?name=example.com") => {
                (200, json!({"success": true, "result": [{"id": "z1"}]}))
            }
            ("POST", "/zones/z1/dns_records") => {
                (200, json!({"success": true, "result": {"id": "r9"}}))
            }
            ("DELETE", "/zones/z1/dns_records/r9") => (200, json!({"success": true})),
            _ => (404, json!({})),
        }))
        .await;
        let config = DnsProviderConfig::Cloudflare {
            api_token: Secret::Value("cf-token".into()),
        };
        let provider = provider(&config, client(), Some(&base)).unwrap();
        let handle = provider.present(FQDN, "txt-value").await.unwrap();
        assert_eq!(handle, "z1/r9");
        provider.cleanup(FQDN, "txt-value", &handle).await.unwrap();
        let seen = seen(&log);
        assert_eq!(seen.len(), 4);
        assert!(seen.iter().all(|s| s.auth == "Bearer cf-token"));
        assert_eq!(
            seen[2].body,
            json!({"type": "TXT", "name": FQDN, "content": "txt-value", "ttl": 120})
        );
        assert_eq!(
            (seen[3].method.as_str(), seen[3].uri.as_str()),
            ("DELETE", "/zones/z1/dns_records/r9")
        );
    }

    #[tokio::test]
    async fn acme_dns_hetzner_request_shape() {
        let (base, log) = mock(Arc::new(|method, uri| match (method, uri) {
            ("GET", "/zones/example.com") => (200, json!({"zone": {"name": "example.com"}})),
            ("POST", _) => (201, json!({"action": {"id": 1}})),
            _ => (404, json!({})),
        }))
        .await;
        let config = DnsProviderConfig::Hetzner {
            api_token: Secret::Value("hz-token".into()),
        };
        let provider = provider(&config, client(), Some(&base)).unwrap();
        let handle = provider.present(FQDN, "v1").await.unwrap();
        assert_eq!(handle, "example.com");
        provider.cleanup(FQDN, "v1", &handle).await.unwrap();
        let seen = seen(&log);
        assert!(seen.iter().all(|s| s.auth == "Bearer hz-token"));
        assert_eq!(seen[0].uri, "/zones/mail.example.com");
        assert_eq!(
            seen[2].uri,
            "/zones/example.com/rrsets/_acme-challenge.mail/TXT/actions/add_records"
        );
        assert_eq!(
            seen[2].body,
            json!({"ttl": 60, "records": [{"value": "\"v1\""}]})
        );
        assert_eq!(
            seen[3].uri,
            "/zones/example.com/rrsets/_acme-challenge.mail/TXT/actions/remove_records"
        );
        assert_eq!(seen[3].body, json!({"records": [{"value": "\"v1\""}]}));
    }

    #[tokio::test]
    async fn acme_dns_digitalocean_request_shape() {
        let (base, log) = mock(Arc::new(|method, uri| match (method, uri) {
            ("GET", "/domains/example.com") => (200, json!({"domain": {"name": "example.com"}})),
            ("POST", "/domains/example.com/records") => (201, json!({"domain_record": {"id": 42}})),
            ("DELETE", "/domains/example.com/records/42") => (204, Value::Null),
            _ => (404, json!({})),
        }))
        .await;
        let config = DnsProviderConfig::DigitalOcean {
            token: Secret::Value("do-token".into()),
        };
        let provider = provider(&config, client(), Some(&base)).unwrap();
        let handle = provider.present(FQDN, "v2").await.unwrap();
        assert_eq!(handle, "example.com/42");
        provider.cleanup(FQDN, "v2", &handle).await.unwrap();
        let seen = seen(&log);
        assert!(seen.iter().all(|s| s.auth == "Bearer do-token"));
        assert_eq!(
            seen[2].body,
            json!({"type": "TXT", "name": "_acme-challenge.mail", "data": "v2", "ttl": 30})
        );
        assert_eq!(seen[3].method, "DELETE");
    }

    #[tokio::test]
    async fn acme_dns_desec_request_shape() {
        let (base, log) = mock(Arc::new(|method, uri| match (method, uri) {
            ("GET", "/domains/?owns_qname=_acme-challenge.mail.example.com") => {
                (200, json!([{"name": "example.com"}]))
            }
            ("GET", "/domains/example.com/rrsets/_acme-challenge.mail/TXT/") => {
                (200, json!({"records": ["\"old\""]}))
            }
            ("PATCH", "/domains/example.com/rrsets/") => (200, json!([])),
            _ => (404, json!({})),
        }))
        .await;
        let config = DnsProviderConfig::Desec {
            token: Secret::Value("ds-token".into()),
        };
        let provider = provider(&config, client(), Some(&base)).unwrap();
        let handle = provider.present(FQDN, "v3").await.unwrap();
        provider.cleanup(FQDN, "v3", &handle).await.unwrap();
        let seen = seen(&log);
        assert!(seen.iter().all(|s| s.auth == "Token ds-token"));
        assert_eq!(seen[2].body[0]["records"], json!(["\"old\"", "\"v3\""]));
        assert_eq!(seen[2].body[0]["subname"], "_acme-challenge.mail");
        // Cleanup keeps foreign values and removes only ours.
        assert_eq!(seen[4].body[0]["records"], json!(["\"old\""]));
    }

    #[tokio::test]
    async fn acme_dns_provider_errors_hide_the_token() {
        let (base, _) = mock(Arc::new(|_, _| (403, json!({"error": "denied"})))).await;
        let config = DnsProviderConfig::Cloudflare {
            api_token: Secret::Value("secret-token".into()),
        };
        let error = provider(&config, client(), Some(&base))
            .unwrap()
            .present(FQDN, "v")
            .await
            .unwrap_err();
        assert!(
            error.contains("403") && !error.contains("secret-token"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn acme_dns_propagation_waits_for_the_value() {
        let mut resolver = MemoryResolver::new();
        assert!(
            wait_for_txt(
                &resolver,
                FQDN,
                "v",
                Duration::from_millis(50),
                Duration::from_millis(10)
            )
            .await
            .is_err()
        );
        resolver
            .insert(
                FQDN,
                RecordType::Txt,
                vec![Record::Txt("other".into()), Record::Txt("v".into())],
            )
            .unwrap();
        wait_for_txt(
            &resolver,
            FQDN,
            "v",
            Duration::from_secs(1),
            Duration::from_millis(10),
        )
        .await
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn acme_dns_exec_hook_args_and_timeout() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let log = directory.path().join("calls");
        let script = directory.path().join("hook.sh");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$1 $2 $3 ${{HOME:-nohome}}\" >> {}\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let hook = ExecHook::new(script, Duration::from_secs(10));
        let handle = hook.present(FQDN, "v4").await.unwrap();
        hook.cleanup(FQDN, "v4", &handle).await.unwrap();
        assert_eq!(
            std::fs::read_to_string(&log).unwrap(),
            format!("present {FQDN} v4 nohome\ncleanup {FQDN} v4 nohome\n")
        );

        let slow = directory.path().join("slow.sh");
        std::fs::write(&slow, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&slow, std::fs::Permissions::from_mode(0o700)).unwrap();
        let started = Instant::now();
        let error = ExecHook::new(slow, Duration::from_millis(300))
            .present(FQDN, "v")
            .await
            .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(10));

        let failing = directory.path().join("fail.sh");
        std::fs::write(&failing, "#!/bin/sh\nexit 3\n").unwrap();
        std::fs::set_permissions(&failing, std::fs::Permissions::from_mode(0o700)).unwrap();
        let error = ExecHook::new(failing, Duration::from_secs(5))
            .present(FQDN, "v")
            .await
            .unwrap_err();
        assert!(error.contains('3'), "{error}");
    }
}
