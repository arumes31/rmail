//! Bounded bounce (DSN) rendering with operator templates.
//!
//! Produces an RFC 3464 `multipart/report` message from a validated context.
//! This module only renders bytes: it does not queue, send or decide that a
//! delivery failed. Every interpolated value is checked for CR/LF and control
//! characters, so no field can inject a header or MIME boundary.
//!
//! Templates use `{recipient}`, `{sender}`, `{reporting_mta}`, `{remote_mta}`,
//! `{status}`, `{diagnostic}`, `{action}` and `{date}`. Unknown placeholders are
//! rejected instead of being left in the message.

use std::fmt;

pub const MAX_TEMPLATE_BYTES: usize = 4096;
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;
pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_FIELD_BYTES: usize = 998;

const BOUNDARY: &str = "=_rmail_dsn_boundary";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BounceTemplate {
    pub subject: String,
    pub body: String,
}

impl Default for BounceTemplate {
    fn default() -> Self {
        Self {
            subject: "Undelivered Mail Returned to Sender".into(),
            body: concat!(
                "This is the mail system at {reporting_mta}.\n\n",
                "Your message could not be delivered to {recipient}.\n",
                "Status: {status}\n",
                "Diagnostic: {diagnostic}\n"
            )
            .into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BounceLimits {
    pub max_message_bytes: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
}

impl Default for BounceLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: MAX_MESSAGE_BYTES,
            max_headers: MAX_HEADERS,
            max_header_bytes: MAX_HEADER_BYTES,
        }
    }
}

impl BounceLimits {
    pub fn validate(self) -> Result<(), BounceError> {
        if !(1024..=4 * MAX_MESSAGE_BYTES).contains(&self.max_message_bytes)
            || !(1..=1024).contains(&self.max_headers)
            || !(64..=1024 * 1024).contains(&self.max_header_bytes)
        {
            return Err(BounceError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceAction {
    Failed,
    Delayed,
}

impl BounceAction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Delayed => "delayed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BounceContext<'a> {
    /// The failed recipient reported in `Final-Recipient`/`X-Failed-Recipients`.
    pub recipient: &'a str,
    /// Where the report itself is sent (normally the original envelope sender).
    pub return_to: &'a str,
    pub sender: Option<&'a str>,
    pub reporting_mta: &'a str,
    pub remote_mta: Option<&'a str>,
    /// RFC 5322 date used for `Date`/`Arrival-Date`.
    pub date: &'a str,
    /// Enhanced status code such as `5.1.1`.
    pub status: &'a str,
    pub diagnostic: &'a str,
    pub action: BounceAction,
    /// Original message headers only (never the body).
    pub original_headers: &'a [(String, String)],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceError {
    InvalidLimits,
    InvalidTemplate,
    InvalidContext,
    TooManyHeaders,
    HeaderTooLarge,
    MessageTooLarge,
}

impl fmt::Display for BounceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimits => "invalid bounce limits",
            Self::InvalidTemplate => "invalid bounce template",
            Self::InvalidContext => "invalid bounce context",
            Self::TooManyHeaders => "too many original headers for a bounce",
            Self::HeaderTooLarge => "original headers exceed the bounce limit",
            Self::MessageTooLarge => "bounce message exceeds the limit",
        })
    }
}

impl std::error::Error for BounceError {}

/// Render one complete DSN message.
pub fn render(
    context: &BounceContext<'_>,
    template: &BounceTemplate,
    limits: BounceLimits,
) -> Result<Vec<u8>, BounceError> {
    limits.validate()?;
    validate_context(context, limits)?;
    if template.subject.len() > MAX_TEMPLATE_BYTES || template.body.len() > MAX_TEMPLATE_BYTES {
        return Err(BounceError::InvalidTemplate);
    }
    let subject = expand(&template.subject, context)?;
    let mut body = expand(&template.body, context)?;
    // Remote reply text lands in the body; it must not end the MIME part early
    // (or fail the bounce, which used to stop the whole queue cycle).
    while body.contains(BOUNDARY) {
        body = body.replace(BOUNDARY, "");
    }
    let subject = single_line(&subject)?;
    if subject.is_empty() {
        return Err(BounceError::InvalidTemplate);
    }
    let mut out = Vec::with_capacity(body.len() + 2048);
    push(
        &mut out,
        &format!("From: MAILER-DAEMON@{}\r\n", context.reporting_mta),
    )?;
    push(&mut out, &format!("To: <{}>\r\n", context.return_to))?;
    push(&mut out, &format!("Subject: {subject}\r\n"))?;
    push(&mut out, &format!("Date: {}\r\n", context.date))?;
    push(&mut out, "MIME-Version: 1.0\r\n")?;
    push(&mut out, "Auto-Submitted: auto-replied\r\n")?;
    if context.action == BounceAction::Failed {
        push(
            &mut out,
            &format!("X-Failed-Recipients: {}\r\n", context.recipient),
        )?;
    }
    push(
        &mut out,
        &format!(
            "Content-Type: multipart/report; report-type=delivery-status;\r\n boundary=\"{BOUNDARY}\"\r\n\r\n"
        ),
    )?;
    push(&mut out, &format!("--{BOUNDARY}\r\n"))?;
    push(&mut out, "Content-Type: text/plain; charset=us-ascii\r\n")?;
    push(&mut out, "Content-Transfer-Encoding: 7bit\r\n\r\n")?;
    for line in body.lines() {
        push(&mut out, line)?;
        push(&mut out, "\r\n")?;
    }
    push(&mut out, &format!("\r\n--{BOUNDARY}\r\n"))?;
    push(&mut out, "Content-Type: message/delivery-status\r\n\r\n")?;
    push(
        &mut out,
        &format!("Reporting-MTA: dns; {}\r\n", context.reporting_mta),
    )?;
    push(&mut out, &format!("Arrival-Date: {}\r\n\r\n", context.date))?;
    push(
        &mut out,
        &format!("Final-Recipient: rfc822; {}\r\n", context.recipient),
    )?;
    push(
        &mut out,
        &format!("Action: {}\r\n", context.action.as_str()),
    )?;
    push(&mut out, &format!("Status: {}\r\n", context.status))?;
    if let Some(remote) = context.remote_mta {
        push(&mut out, &format!("Remote-MTA: dns; {remote}\r\n"))?;
    }
    push(
        &mut out,
        &format!("Diagnostic-Code: smtp; {}\r\n", context.diagnostic),
    )?;
    if !context.original_headers.is_empty() {
        push(&mut out, &format!("\r\n--{BOUNDARY}\r\n"))?;
        push(&mut out, "Content-Type: text/rfc822-headers\r\n\r\n")?;
        for (name, value) in context.original_headers {
            push(&mut out, &format!("{name}: {value}\r\n"))?;
        }
    }
    push(&mut out, &format!("\r\n--{BOUNDARY}--\r\n"))?;
    if out.len() > limits.max_message_bytes {
        return Err(BounceError::MessageTooLarge);
    }
    Ok(out)
}

fn validate_context(context: &BounceContext<'_>, limits: BounceLimits) -> Result<(), BounceError> {
    validate_address(context.recipient)?;
    validate_address(context.return_to)?;
    if let Some(sender) = context.sender {
        validate_address(sender)?;
    }
    validate_hostname(context.reporting_mta)?;
    if let Some(remote) = context.remote_mta {
        validate_hostname(remote)?;
    }
    validate_single_line(context.date)?;
    validate_single_line(context.diagnostic)?;
    if context.diagnostic.len() > MAX_FIELD_BYTES {
        return Err(BounceError::InvalidContext);
    }
    let mut parts = context.status.split('.');
    if parts.clone().count() != 3
        || !parts.all(|part| {
            !part.is_empty() && part.len() <= 3 && part.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return Err(BounceError::InvalidContext);
    }
    if context.original_headers.len() > limits.max_headers {
        return Err(BounceError::TooManyHeaders);
    }
    let mut total = 0usize;
    for (name, value) in context.original_headers {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| (33..=126).contains(&byte) && byte != b':')
            || value.len() > MAX_FIELD_BYTES
        {
            return Err(BounceError::InvalidContext);
        }
        validate_single_line(value)?;
        total = total
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(4);
    }
    if total > limits.max_header_bytes {
        return Err(BounceError::HeaderTooLarge);
    }
    Ok(())
}

fn validate_address(value: &str) -> Result<(), BounceError> {
    if value.is_empty()
        || value.len() > 320
        || !value.contains('@')
        || value.chars().any(|c| matches!(c, '<' | '>' | ' ' | '\t'))
        || value.chars().any(char::is_control)
    {
        return Err(BounceError::InvalidContext);
    }
    Ok(())
}

fn validate_hostname(value: &str) -> Result<(), BounceError> {
    if value.is_empty()
        || value.len() > 253
        || value.starts_with('.')
        || value.ends_with('.')
        || !value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(BounceError::InvalidContext);
    }
    Ok(())
}

fn validate_single_line(value: &str) -> Result<(), BounceError> {
    if value.chars().any(|character| character.is_control()) {
        return Err(BounceError::InvalidContext);
    }
    Ok(())
}

fn single_line(value: &str) -> Result<String, BounceError> {
    if value.chars().any(|character| character.is_control()) {
        return Err(BounceError::InvalidTemplate);
    }
    Ok(value.to_owned())
}

fn expand(template: &str, context: &BounceContext<'_>) -> Result<String, BounceError> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            return Err(BounceError::InvalidTemplate);
        };
        let name = &after[..end];
        let value = match name {
            "recipient" => context.recipient,
            "sender" => context.sender.unwrap_or(""),
            "reporting_mta" => context.reporting_mta,
            "remote_mta" => context.remote_mta.unwrap_or(""),
            "status" => context.status,
            "diagnostic" => context.diagnostic,
            "action" => context.action.as_str(),
            "date" => context.date,
            _ => return Err(BounceError::InvalidTemplate),
        };
        out.push_str(value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn push(out: &mut Vec<u8>, value: &str) -> Result<(), BounceError> {
    if out.len().saturating_add(value.len()) > MAX_MESSAGE_BYTES * 4 {
        return Err(BounceError::MessageTooLarge);
    }
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context<'a>(headers: &'a [(String, String)]) -> BounceContext<'a> {
        BounceContext {
            recipient: "user@example.test",
            return_to: "sender@example.org",
            sender: Some("sender@example.org"),
            reporting_mta: "mail.example.test",
            remote_mta: Some("mx.remote.test"),
            date: "Tue, 10 Nov 2026 10:00:00 +0000",
            status: "5.1.1",
            diagnostic: "550 5.1.1 unknown user",
            action: BounceAction::Failed,
            original_headers: headers,
        }
    }

    fn text(bytes: Vec<u8>) -> String {
        String::from_utf8(bytes).expect("UTF-8 bounce")
    }

    #[test]
    fn renders_multipart_report_with_status_and_original_headers() {
        let headers = vec![
            ("Subject".to_owned(), "original".to_owned()),
            ("Message-ID".to_owned(), "<id@example.org>".to_owned()),
        ];
        let rendered = text(
            render(
                &context(&headers),
                &BounceTemplate::default(),
                BounceLimits::default(),
            )
            .unwrap(),
        );
        assert!(rendered.starts_with("From: MAILER-DAEMON@mail.example.test\r\n"));
        assert!(rendered.contains("To: <sender@example.org>\r\n"));
        assert!(rendered.contains("Subject: Undelivered Mail Returned to Sender\r\n"));
        assert!(rendered.contains("Content-Type: multipart/report; report-type=delivery-status;"));
        assert!(rendered.contains("Final-Recipient: rfc822; user@example.test\r\n"));
        assert!(rendered.contains("Action: failed\r\n"));
        assert!(rendered.contains("Status: 5.1.1\r\n"));
        assert!(rendered.contains("Remote-MTA: dns; mx.remote.test\r\n"));
        assert!(rendered.contains("Diagnostic-Code: smtp; 550 5.1.1 unknown user\r\n"));
        assert!(
            rendered.contains("Content-Type: text/rfc822-headers\r\n\r\nSubject: original\r\n")
        );
        assert!(rendered.contains("--=_rmail_dsn_boundary--\r\n"));
        assert!(rendered.ends_with("--\r\n"));
    }

    #[test]
    fn a_boundary_in_the_diagnostic_is_cleaned_not_fatal() {
        let mut hostile = context(&[]);
        hostile.diagnostic = "550 --=_rmail_dsn_boundary-- gotcha";
        let rendered = render(
            &hostile,
            &BounceTemplate::default(),
            BounceLimits::default(),
        )
        .expect("renders");
        let text = String::from_utf8(rendered).unwrap();
        // Only the real delimiters remain at line starts.
        assert_eq!(text.matches("\r\n--=_rmail_dsn_boundary").count(), 3);
    }

    #[test]
    fn header_and_field_injection_is_rejected() {
        let headers = vec![("Subject".to_owned(), "safe\r\nBcc: evil".to_owned())];
        assert_eq!(
            render(
                &context(&headers),
                &BounceTemplate::default(),
                BounceLimits::default()
            ),
            Err(BounceError::InvalidContext)
        );
        let mut bad = context(&[]);
        bad.diagnostic = "550\r\nBcc: evil";
        assert_eq!(
            render(&bad, &BounceTemplate::default(), BounceLimits::default()),
            Err(BounceError::InvalidContext)
        );
        let mut bad = context(&[]);
        bad.recipient = "user@example.test\r\nBcc: evil";
        assert_eq!(
            render(&bad, &BounceTemplate::default(), BounceLimits::default()),
            Err(BounceError::InvalidContext)
        );
        let mut bad = context(&[]);
        bad.return_to = "sender@example.org\r\nBcc: evil";
        assert_eq!(
            render(&bad, &BounceTemplate::default(), BounceLimits::default()),
            Err(BounceError::InvalidContext)
        );
        let mut bad = context(&[]);
        bad.status = "5.1";
        assert_eq!(
            render(&bad, &BounceTemplate::default(), BounceLimits::default()),
            Err(BounceError::InvalidContext)
        );
    }

    #[test]
    fn templates_expand_known_placeholders_and_reject_unknown_ones() {
        let template = BounceTemplate {
            subject: "Bounce for {recipient}".into(),
            body: "{reporting_mta}: {status} {diagnostic} ({action})".into(),
        };
        let rendered = text(render(&context(&[]), &template, BounceLimits::default()).unwrap());
        assert!(rendered.contains("Subject: Bounce for user@example.test\r\n"));
        assert!(rendered.contains("mail.example.test: 5.1.1 550 5.1.1 unknown user (failed)"));

        let template = BounceTemplate {
            subject: "Bounce {bogus}".into(),
            body: "x".into(),
        };
        assert_eq!(
            render(&context(&[]), &template, BounceLimits::default()),
            Err(BounceError::InvalidTemplate)
        );
        let template = BounceTemplate {
            subject: "line\r\nbreak".into(),
            body: "x".into(),
        };
        assert_eq!(
            render(&context(&[]), &template, BounceLimits::default()),
            Err(BounceError::InvalidTemplate)
        );
    }

    #[test]
    fn delayed_bounces_omit_the_failed_recipient_header() {
        let mut delayed = context(&[]);
        delayed.action = BounceAction::Delayed;
        delayed.status = "4.4.1";
        let rendered = text(
            render(
                &delayed,
                &BounceTemplate::default(),
                BounceLimits::default(),
            )
            .unwrap(),
        );
        assert!(rendered.contains("Action: delayed\r\n"));
        assert!(!rendered.contains("X-Failed-Recipients"));
    }

    #[test]
    fn bounds_and_invalid_inputs_fail_closed() {
        let headers: Vec<(String, String)> = (0..=MAX_HEADERS)
            .map(|index| (format!("X-{index}"), "v".to_owned()))
            .collect();
        assert_eq!(
            render(
                &context(&headers),
                &BounceTemplate::default(),
                BounceLimits::default()
            ),
            Err(BounceError::TooManyHeaders)
        );

        let headers = vec![("X-Big".to_owned(), "v".repeat(MAX_FIELD_BYTES + 1))];
        assert_eq!(
            render(
                &context(&headers),
                &BounceTemplate::default(),
                BounceLimits::default()
            ),
            Err(BounceError::InvalidContext)
        );

        let mut bad = context(&[]);
        bad.reporting_mta = "-bad.test";
        assert_eq!(
            render(&bad, &BounceTemplate::default(), BounceLimits::default()),
            Err(BounceError::InvalidContext)
        );
        assert_eq!(
            BounceLimits {
                max_message_bytes: 1,
                ..BounceLimits::default()
            }
            .validate(),
            Err(BounceError::InvalidLimits)
        );
        let template = BounceTemplate {
            subject: "x".into(),
            body: "y".repeat(MAX_TEMPLATE_BYTES + 1),
        };
        assert_eq!(
            render(&context(&[]), &template, BounceLimits::default()),
            Err(BounceError::InvalidTemplate)
        );
        let diagnostic = "d".repeat(MAX_FIELD_BYTES + 1);
        let mut big = context(&[]);
        big.diagnostic = &diagnostic;
        assert_eq!(
            render(&big, &BounceTemplate::default(), BounceLimits::default()),
            Err(BounceError::InvalidContext)
        );
    }
}
