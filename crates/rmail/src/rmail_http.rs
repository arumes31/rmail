//! Read-only HTTP surface for monitoring and client discovery.
//!
//! The endpoints expose only aggregate state: no mailbox, domain, message or
//! credential data is ever rendered.

use crate::dav::xml_escape;
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    response::Response,
    routing::get,
};
use rmail_config::MonitoringConfig;
use serde_json::{Map, Value, json};
use sqlx::PgPool;
use std::{
    fs,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{net::TcpStream, time::timeout};

const MAX_DISCOVERY_BODY_BYTES: usize = 64 * 1024;
const MAX_INSTANCE_ID_BYTES: usize = 64;
const MONITORING_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
struct AppState {
    pool: PgPool,
    settings: Arc<HttpSettings>,
    /// `/readyz`'s last schema check: when, and whether it was current. The
    /// lock is held across the check, so only one runs at a time.
    ready_at: Arc<tokio::sync::Mutex<Option<(Instant, bool)>>>,
}

/// `/readyz` is public and unthrottled: an answer is reused this long (a
/// failure briefly), so a flood of probes does not queue on the small
/// database pool, also while the database is down.
const READY_CACHE: Duration = Duration::from_secs(3);
const NOT_READY_CACHE: Duration = Duration::from_secs(1);

/// Runtime settings for the HTTP surface. `Default` is safe for local tests:
/// monitoring is disabled and every optional protocol is absent.
#[derive(Clone)]
pub struct HttpSettings {
    pub version: String,
    pub hostname: String,
    pub monitoring: MonitoringConfig,
    pub storage_path: PathBuf,
    pub certificate_file: Option<PathBuf>,
    pub submission_enabled: bool,
    pub smtps_enabled: bool,
    pub submission_bind: Option<SocketAddr>,
    pub smtps_bind: Option<SocketAddr>,
    pub smtp_bind: Option<SocketAddr>,
    pub imap_bind: Option<SocketAddr>,
    pub imaps_bind: Option<SocketAddr>,
    pub sieve_bind: Option<SocketAddr>,
    pub smtp_enabled: bool,
    pub disable_clamav: bool,
    pub disable_rspamd: bool,
    pub imap_enabled: bool,
    pub sieve_enabled: bool,
    pub dav_enabled: bool,
    pub activesync_enabled: bool,
    pub started_at: Instant,
    /// Served at `/.well-known/mta-sts.txt` ([`crate::mta_sts::own_policy`]).
    pub mta_sts_policy: String,
    /// Degraded reasons for `/readyz` and the monitoring report.
    pub health: crate::ops_health::Health,
    /// The outbound queue the monitoring report counts.
    pub queue: Option<crate::queue_spool::QueueSpool>,
}

impl Default for HttpSettings {
    fn default() -> Self {
        Self {
            version: format!("rmail {}", crate::VERSION),
            hostname: "localhost".into(),
            monitoring: MonitoringConfig::disabled(),
            storage_path: PathBuf::from("/data"),
            certificate_file: None,
            submission_enabled: false,
            smtps_enabled: false,
            submission_bind: None,
            smtps_bind: None,
            smtp_bind: None,
            imap_bind: None,
            imaps_bind: None,
            sieve_bind: None,
            smtp_enabled: false,
            disable_clamav: false,
            disable_rspamd: false,
            imap_enabled: false,
            sieve_enabled: false,
            dav_enabled: false,
            activesync_enabled: false,
            started_at: Instant::now(),
            mta_sts_policy: crate::mta_sts::own_policy("testing", "localhost"),
            health: Default::default(),
            queue: None,
        }
    }
}

impl HttpSettings {
    /// IMAP endpoints for client setup as (port, implicit TLS), TLS first.
    pub(crate) fn imap_endpoints(&self) -> Vec<(u16, bool)> {
        let mut imap = discovery_endpoints(self.imaps_bind, self.imap_bind);
        if imap.is_empty() && self.imap_enabled {
            imap.push((993, true));
        }
        imap
    }

    /// SMTP submission endpoints as (port, implicit TLS), TLS (465) first.
    pub(crate) fn submission_endpoints(&self) -> Vec<(u16, bool)> {
        let mut smtp = discovery_endpoints(self.smtps_bind, self.submission_bind);
        if smtp.is_empty() && (self.smtps_enabled || self.submission_enabled) {
            if self.smtps_enabled {
                smtp.push((465, true));
            }
            if self.submission_enabled {
                smtp.push((587, false));
            }
        }
        smtp
    }
}

/// Build the complete development HTTP router. `status_router` delegates here
/// with monitoring disabled so its historical contract stays unchanged.
pub fn http_router(pool: PgPool, settings: HttpSettings) -> Router {
    let web = crate::web_ui::router();
    let state = AppState {
        pool,
        settings: Arc::new(settings),
        ready_at: Arc::default(),
    };
    Router::new()
        .route("/livez", get(liveness))
        .route("/readyz", get(readiness))
        .route("/version", get(version))
        .route("/VERSION", get(version))
        .route("/api/v1/monitoring/health", get(monitoring_health))
        .route("/api/v1/monitoring/metrics", get(monitoring_metrics))
        .route(
            "/autodiscover/autodiscover.xml",
            get(autodiscover).post(autodiscover),
        )
        .route(
            "/Autodiscover/Autodiscover.xml",
            get(autodiscover).post(autodiscover),
        )
        .route("/mail/config-v1.1.xml", get(autoconfig))
        .route(
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            get(autoconfig),
        )
        .route("/.well-known/caldav", get(caldav))
        .route("/.well-known/carddav", get(carddav))
        .route("/.well-known/mta-sts.txt", get(mta_sts_policy))
        .merge(web)
        .with_state(state)
}

/// The same policy for every hosted domain (`mta-sts.<domain>` or a proxy
/// forwarding the path): it names only the MX host.
async fn mta_sts_policy(State(state): State<AppState>) -> Response {
    text_response(StatusCode::OK, &state.settings.mta_sts_policy)
}

async fn liveness() -> Response {
    json_response(
        StatusCode::OK,
        json!({"status": "alive", "production_ready": false}),
    )
}

/// Degraded still answers 200 (the container stays healthy). Which part is
/// degraded (fixed codes) tells an outsider when scanning is down, so the
/// reasons need the monitoring token, like `/version`.
async fn readiness(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let ready = {
        // Concurrent probes wait here for one check (at most 2 s) and reuse it.
        let mut last = state.ready_at.lock().await;
        match *last {
            Some((at, ready))
                if at.elapsed() < if ready { READY_CACHE } else { NOT_READY_CACHE } =>
            {
                ready
            }
            _ => {
                let ready = runtime_schema_version(&state.pool).await
                    == Ok(crate::migration::RUNTIME_SCHEMA_CONTRACT_VERSION);
                *last = Some((Instant::now(), ready));
                ready
            }
        }
    };
    if !ready {
        // SQL/driver errors may include connection details. Never return them.
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"database": "unavailable", "production_ready": false}),
        );
    }
    let reasons = state.settings.health.reasons_async().await;
    let mut body = json!({
        "database": "ready",
        "production_ready": false,
        "status": if reasons.is_empty() { "ok" } else { "degraded" },
    });
    if monitoring_denied(&state.settings.monitoring, &headers).is_none() {
        body["degraded_reasons"] = json!(reasons);
    }
    json_response(StatusCode::OK, body)
}

/// The exact build is fingerprinting data, so it needs the monitoring token.
async fn version(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(denied) = monitoring_denied(&state.settings.monitoring, &headers) {
        return denied;
    }
    text_response(StatusCode::OK, &format!("{}\n", state.settings.version))
}

/// Add browser hardening headers to every response of `router` (apply it to
/// the final router). `tls` adds HSTS, which is only meaningful over HTTPS;
/// `/api/` and `/dav` responses are never cached. Existing headers win, except
/// that sensitive responses always get `Cache-Control: no-store`.
pub fn with_security_headers(router: Router, tls: bool) -> Router {
    router.layer(axum::middleware::from_fn(
        move |request: Request, next: axum::middleware::Next| async move {
            let path = request.uri().path();
            let sensitive = (path.starts_with("/api/") && path != "/api/v1/branding")
                || path == "/dav"
                || path.starts_with("/dav/");
            let mut response = next.run(request).await;
            security_headers(response.headers_mut(), tls, sensitive);
            response
        },
    ))
}

fn security_headers(headers: &mut HeaderMap, tls: bool, sensitive: bool) {
    let defaults = [
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        // Passkey sign-in needs the publickey-credentials features (left at their default).
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
        // Pages, the message view and the service worker set their own policy;
        // anything else (API JSON, attachments, DAV) runs nothing if a browser
        // ever renders it as a document.
        (
            "content-security-policy",
            "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
        ),
    ];
    for (name, value) in defaults {
        headers
            .entry(HeaderName::from_static(name))
            .or_insert(HeaderValue::from_static(value));
    }
    if tls {
        headers
            .entry(header::STRICT_TRANSPORT_SECURITY)
            .or_insert(HeaderValue::from_static("max-age=31536000"));
    }
    if sensitive {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

async fn monitoring_health(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(denied) = monitoring_denied(&state.settings.monitoring, &headers) {
        return denied;
    }
    json_response(StatusCode::OK, collect_report(&state).await)
}

async fn monitoring_metrics(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(denied) = monitoring_denied(&state.settings.monitoring, &headers) {
        return denied;
    }
    let report = collect_report(&state).await;
    let mut response = Response::new(Body::from(prometheus(&report)));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    harden(response)
}

async fn autodiscover(State(state): State<AppState>, request: Request) -> Response {
    let body = if request.method() == Method::POST {
        match to_bytes(request.into_body(), MAX_DISCOVERY_BODY_BYTES).await {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(_) => return text_response(StatusCode::PAYLOAD_TOO_LARGE, "request too large"),
        }
    } else {
        String::new()
    };
    let schema = xml_tag(&body, "AcceptableResponseSchema")
        .unwrap_or("http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006");
    let email = xml_tag(&body, "EMailAddress").unwrap_or("%EMAILADDRESS%");

    if schema.to_ascii_lowercase().contains("/mobilesync/") {
        if !state.settings.activesync_enabled {
            return text_response(
                StatusCode::NOT_FOUND,
                "ActiveSync is not available on this rmail instance",
            );
        }
        let xml = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="{schema}">
    <Culture>en:us</Culture>
    <User>
      <DisplayName>{email}</DisplayName>
      <EMailAddress>{email}</EMailAddress>
    </User>
    <Action>
      <Settings>
        <Server>
          <Type>MobileSync</Type>
          <Url>https://{host}/Microsoft-Server-ActiveSync</Url>
          <Name>https://{host}/Microsoft-Server-ActiveSync</Name>
        </Server>
      </Settings>
    </Action>
  </Response>
</Autodiscover>
"#,
            schema = xml_escape(schema),
            email = xml_escape(email),
            host = xml_escape(&state.settings.hostname)
        );
        return xml_response(xml);
    }

    let mut protocols = String::new();
    let imap = state.settings.imap_endpoints();
    for (port, secure) in imap {
        protocols.push_str(&protocol_xml(
            "IMAP",
            &state.settings.hostname,
            port,
            if secure { "ssl" } else { "tls" },
            email,
        ));
    }
    let smtp = state.settings.submission_endpoints();
    for (port, secure) in smtp {
        protocols.push_str(&protocol_xml(
            "SMTP",
            &state.settings.hostname,
            port,
            if secure { "ssl" } else { "tls" },
            email,
        ));
    }
    if protocols.is_empty() {
        return text_response(
            StatusCode::NOT_FOUND,
            "No SMTP submission listener is configured",
        );
    }
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006">
  <Response xmlns="{schema}">
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
{protocols}    </Account>
  </Response>
</Autodiscover>
"#,
        schema = xml_escape(schema),
    );
    xml_response(xml)
}

async fn autoconfig(State(state): State<AppState>, request: Request) -> Response {
    let email = request
        .uri()
        .query()
        .and_then(|query| {
            // Thunderbird and most Android clients send `emailaddress`.
            url::form_urlencoded::parse(query.as_bytes())
                .find(|(name, _)| name == "email" || name == "emailaddress")
                .map(|(_, value)| value.into_owned())
        })
        .filter(|email| !email.is_empty())
        .unwrap_or_else(|| "%EMAILADDRESS%".into());
    let domain = email
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .filter(|domain| !domain.is_empty())
        .unwrap_or(&state.settings.hostname);

    let mut incoming = String::new();
    let imap = state.settings.imap_endpoints();
    for (port, secure) in imap {
        incoming.push_str(&incoming_server_xml(
            "imap",
            &state.settings.hostname,
            port,
            if secure { "SSL" } else { "STARTTLS" },
            &email,
        ));
    }
    let mut outgoing = String::new();
    let smtp = state.settings.submission_endpoints();
    for (port, secure) in smtp {
        outgoing.push_str(&outgoing_server_xml(
            &state.settings.hostname,
            port,
            if secure { "SSL" } else { "STARTTLS" },
            &email,
        ));
    }
    if outgoing.is_empty() {
        return text_response(
            StatusCode::NOT_FOUND,
            "No SMTP submission listener is configured",
        );
    }
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<clientConfig version="1.1">
  <emailProvider id="{host}">
    <domain>{domain}</domain>
    <displayName>{host} Mail</displayName>
    <displayShortName>{host}</displayShortName>
{incoming}{outgoing}  </emailProvider>
</clientConfig>
"#,
        host = xml_escape(&state.settings.hostname),
        domain = xml_escape(domain),
    );
    let mut response = Response::new(Body::from(xml));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    harden(response)
}

async fn caldav() -> Response {
    permanent_redirect("/dav/")
}

async fn carddav() -> Response {
    permanent_redirect("/dav/")
}

fn permanent_redirect(location: &'static str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::MOVED_PERMANENTLY;
    response
        .headers_mut()
        .insert(header::LOCATION, HeaderValue::from_static(location));
    harden(response)
}

fn monitoring_denied(settings: &MonitoringConfig, headers: &HeaderMap) -> Option<Response> {
    if !settings.enabled || settings.token.is_empty() {
        return Some(text_response(StatusCode::NOT_FOUND, "Not Found"));
    }
    let Some(token) = crate::util::bearer_token(headers) else {
        let mut response = text_response(StatusCode::UNAUTHORIZED, "Unauthorized");
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"rmail monitoring\""),
        );
        return Some(response);
    };
    if !crate::admin_auth::constant_time_eq(token.as_bytes(), settings.token.as_bytes()) {
        let mut response = text_response(StatusCode::UNAUTHORIZED, "Unauthorized");
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"rmail monitoring\""),
        );
        return Some(response);
    }
    None
}

async fn runtime_schema_version(pool: &PgPool) -> Result<i64, ()> {
    timeout(
        MONITORING_QUERY_TIMEOUT,
        sqlx::query_scalar::<_, i64>("SELECT version FROM rmail.runtime_schema").fetch_one(pool),
    )
    .await
    .map_err(|_| ())?
    .map_err(|_| ())
}

async fn collect_report(state: &AppState) -> Value {
    let schema = runtime_schema_version(&state.pool).await;
    let (database_status, database_message) = match schema {
        Ok(version) if version == crate::migration::RUNTIME_SCHEMA_CONTRACT_VERSION => ("ok", None),
        Ok(_) => ("critical", Some("schema version mismatch")),
        Err(()) => ("critical", Some("database unavailable")),
    };

    let mut services = Map::new();
    services.insert("http".into(), service_json("ok", None));
    services.insert(
        "database".into(),
        service_json(database_status, database_message),
    );
    services.insert(
        "smtp".into(),
        probe_service(state.settings.smtp_bind, state.settings.smtp_enabled).await,
    );
    services.insert(
        "submission".into(),
        probe_service(
            state.settings.submission_bind,
            state.settings.submission_enabled,
        )
        .await,
    );
    services.insert(
        "smtps".into(),
        probe_service(state.settings.smtps_bind, state.settings.smtps_enabled).await,
    );
    let imap_target = state.settings.imaps_bind.or(state.settings.imap_bind);
    services.insert(
        "imap".into(),
        probe_service(imap_target, state.settings.imap_enabled).await,
    );
    services.insert(
        "sieve".into(),
        probe_service(state.settings.sieve_bind, state.settings.sieve_enabled).await,
    );
    services.extend(local_services(&state.settings));

    let overall_status = overall_service_status(&services);
    let summary = service_summary(&services);
    let queue = queue_report(state.settings.queue.clone()).await;
    let storage_path = state.settings.storage_path.clone();
    let certificate_file = state.settings.certificate_file.clone();
    let (storage, certificate, instance_id) = tokio::task::spawn_blocking(move || {
        (
            storage_report(&storage_path),
            certificate_report(certificate_file.as_deref()),
            instance_id(&storage_path),
        )
    })
    .await
    .unwrap_or((Value::Null, Value::Null, None));
    let inventory = inventory_report(&state.pool).await;
    let version = state.settings.version.clone();
    // Separate from `status` (which stays ok/warning/critical for existing
    // consumers): serving, but an operator must act.
    let reasons = state.settings.health.reasons_async().await;

    json!({
        "schema": 1,
        "timestamp": rfc3339(SystemTime::now()),
        "status": overall_status,
        "degraded": !reasons.is_empty(),
        "degraded_reasons": reasons,
        "instance": {
            "id": instance_id,
            "version": version,
            "uptime_seconds": state.settings.started_at.elapsed().as_secs(),
        },
        "services": Value::Object(services),
        "queue": queue,
        "storage": storage,
        "certificate": certificate,
        "inventory": inventory,
        "counters": Value::Null,
        "summary": summary,
    })
}

/// Services this process serves itself or already watches (the alert loop
/// probes the scanners).
fn local_services(settings: &HttpSettings) -> Map<String, Value> {
    let mut services = Map::new();
    services.insert(
        "dav".into(),
        if settings.dav_enabled {
            service_json("ok", None)
        } else {
            service_json("warning", Some("listener disabled"))
        },
    );
    services.insert("webmail".into(), service_json("ok", None));
    let down = settings.health.sidecars_down();
    let probed = settings.health.sidecars_probed();
    for (name, disabled) in [
        ("clamav", settings.disable_clamav),
        ("rspamd", settings.disable_rspamd),
    ] {
        if !disabled {
            services.insert(
                name.into(),
                match probed {
                    None => service_json("warning", Some("not checked yet")),
                    Some(true) if !down.contains(&name) => service_json("ok", None),
                    // Down, or the probe itself timed out.
                    Some(_) => service_json("critical", Some("not answering")),
                },
            );
        }
    }
    services
}

async fn queue_report(spool: Option<crate::queue_spool::QueueSpool>) -> Value {
    let section = match spool {
        Some(spool) => tokio::task::spawn_blocking(move || {
            crate::monitoring_snapshot::queue_section(
                &spool,
                crate::queue_spool::QueuePolicy::default(),
                crate::util::unix_now(),
                crate::monitoring_snapshot::SnapshotLimits::default(),
            )
            .ok()
        })
        .await
        .ok()
        .flatten(),
        None => None,
    };
    match section {
        Some(queue) if queue.truncated => json!({
            "messages": queue.active,
            "oldest_age_seconds": queue.oldest_age_seconds,
            "status": "warning",
            "message": "more messages are queued than were counted",
        }),
        Some(queue) => json!({
            "messages": queue.active,
            "oldest_age_seconds": queue.oldest_age_seconds,
            "status": "ok",
        }),
        None => json!({
            "messages": Value::Null,
            "oldest_age_seconds": Value::Null,
            "status": "warning",
            "message": "queue unavailable",
        }),
    }
}

async fn probe_service(bind: Option<SocketAddr>, advertised: bool) -> Value {
    let Some(bind) = bind else {
        return if advertised {
            service_json(
                "warning",
                Some("listener configured without a probe address"),
            )
        } else {
            service_json("warning", Some("listener disabled"))
        };
    };
    if bind.port() == 0 {
        return service_json("warning", Some("ephemeral port is not probeable"));
    }
    let target = if bind.ip().is_unspecified() {
        if bind.is_ipv4() {
            SocketAddr::from((Ipv4Addr::LOCALHOST, bind.port()))
        } else {
            SocketAddr::from((Ipv6Addr::LOCALHOST, bind.port()))
        }
    } else {
        bind
    };
    match timeout(Duration::from_secs(1), TcpStream::connect(target)).await {
        Ok(Ok(_)) => service_json("ok", None),
        Ok(Err(_)) => service_json("critical", Some("connection failed")),
        Err(_) => service_json("critical", Some("connection timed out")),
    }
}

fn service_json(status: &str, message: Option<&str>) -> Value {
    match message {
        Some(message) => json!({"status": status, "message": message}),
        None => json!({"status": status}),
    }
}

fn overall_service_status(services: &Map<String, Value>) -> &'static str {
    let mut worst = 0u8;
    for service in services.values() {
        let rank = match service.get("status").and_then(Value::as_str) {
            Some("critical") => 2,
            Some("warning") => 1,
            _ => 0,
        };
        worst = worst.max(rank);
    }
    match worst {
        2 => "critical",
        1 => "warning",
        _ => "ok",
    }
}

fn service_summary(services: &Map<String, Value>) -> Value {
    let mut ok = 0u64;
    let mut warning = 0u64;
    let mut critical = 0u64;
    for service in services.values() {
        match service.get("status").and_then(Value::as_str) {
            Some("ok") => ok += 1,
            Some("warning") => warning += 1,
            _ => critical += 1,
        }
    }
    json!({"ok": ok, "warning": warning, "critical": critical})
}

async fn inventory_report(pool: &PgPool) -> Value {
    let query = sqlx::query_as::<_, (i64, i64)>(
        "SELECT (SELECT count(*) FROM rmail.identity_domains), \
                (SELECT count(*) FROM rmail.identity_users)",
    )
    .fetch_one(pool);
    match timeout(MONITORING_QUERY_TIMEOUT, query).await {
        Ok(Ok((domains, mailboxes))) => json!({
            "domains": domains,
            "mailboxes": mailboxes,
        }),
        _ => Value::Null,
    }
}

fn instance_id(storage_path: &Path) -> Option<String> {
    let path = storage_path.join("instance-id");
    if let Ok(value) = fs::read_to_string(&path) {
        let value = value.trim();
        if valid_instance_id(value) {
            return Some(value.to_owned());
        }
    }
    // Docker images run on Linux. The kernel UUID is read-only input and
    // avoids adding a random-number dependency; failure is nonfatal.
    #[cfg(target_os = "linux")]
    {
        if let Ok(value) = fs::read_to_string("/proc/sys/kernel/random/uuid") {
            let value = value.trim();
            if valid_instance_id(value)
                && crate::util::write_atomic(&path, format!("{value}\n").as_bytes(), 0o600).is_ok()
            {
                return Some(value.to_owned());
            }
        }
    }
    None
}

fn valid_instance_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_INSTANCE_ID_BYTES
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

// No `unsafe` statvfs: the shared safe probe reads the data filesystem. If the
// path is unavailable, keep the legacy schema and leave storage unknown rather
// than fabricating numbers.
pub(crate) fn storage_report(path: &Path) -> Value {
    match crate::ops_checks::free_space(path) {
        Ok(free) => {
            let total = free.total_bytes;
            let used = total.saturating_sub(free.available_bytes);
            let used_percent = if total == 0 {
                0.0
            } else {
                (used as f64) * 100.0 / (total as f64)
            };
            json!({
                "total_bytes": total,
                "used_bytes": used,
                "free_bytes": free.available_bytes,
                "used_percent": used_percent,
            })
        }
        Err(_) => Value::Null,
    }
}

pub(crate) fn certificate_report(path: Option<&Path>) -> Value {
    let Some(path) = path else {
        return Value::Null;
    };
    let Ok(not_after) = rmail_tls::certificate_not_after(path) else {
        return Value::Null;
    };
    let now = SystemTime::now();
    let expires_in_seconds = match not_after.duration_since(now) {
        Ok(remaining) => remaining.as_secs() as i64,
        Err(expired) => -(expired.duration().as_secs() as i64),
    };
    json!({
        "not_after": rfc3339(not_after),
        "expires_in_seconds": expires_in_seconds,
        "status": if expires_in_seconds <= 3 * 24 * 3600 {
            "critical"
        } else if expires_in_seconds <= 14 * 24 * 3600 {
            "warning"
        } else {
            "ok"
        },
    })
}

fn prometheus(report: &Value) -> String {
    let status = report
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("critical");
    let health_status = match status {
        "ok" => 0,
        "warning" => 1,
        _ => 2,
    };
    let mut out = String::new();
    gauge(
        &mut out,
        "rmail_up",
        "Whether rmail is healthy (0 when overall status is critical).",
        Some(if status == "critical" { 0.0 } else { 1.0 }),
    );
    gauge(
        &mut out,
        "rmail_health_status",
        "Overall status as a number: 0 = ok, 1 = warning, 2 = critical.",
        Some(health_status as f64),
    );
    gauge(
        &mut out,
        "rmail_degraded",
        "Whether rmail serves but needs an operator (expired certificate, sidecar down, backup overdue).",
        report
            .get("degraded")
            .and_then(Value::as_bool)
            .map(f64::from),
    );
    gauge(
        &mut out,
        "rmail_uptime_seconds",
        "Rmail process uptime.",
        report
            .get("instance")
            .and_then(|instance| instance.get("uptime_seconds"))
            .and_then(Value::as_u64)
            .map(|value| value as f64),
    );
    if let Some(services) = report.get("services").and_then(Value::as_object) {
        out.push_str("# HELP rmail_service_up Whether a service is healthy.\n");
        out.push_str("# TYPE rmail_service_up gauge\n");
        for (name, service) in services {
            let up = if service.get("status").and_then(Value::as_str) == Some("ok") {
                1
            } else {
                0
            };
            out.push_str(&format!(
                "rmail_service_up{{service=\"{}\"}} {}\n",
                label(name),
                up
            ));
        }
        out.push('\n');
    }
    if let Some(storage) = report.get("storage").filter(|value| !value.is_null()) {
        for (name, help) in [
            ("rmail_storage_total_bytes", "Mail storage filesystem size."),
            ("rmail_storage_used_bytes", "Mail storage used bytes."),
            ("rmail_storage_free_bytes", "Mail storage free bytes."),
        ] {
            gauge(
                &mut out,
                name,
                help,
                storage
                    .get(name.trim_start_matches("rmail_storage_"))
                    .and_then(Value::as_u64)
                    .map(|value| value as f64),
            );
        }
        gauge(
            &mut out,
            "rmail_storage_used_percent",
            "Mail storage usage in percent.",
            storage.get("used_percent").and_then(Value::as_f64),
        );
    }
    if let Some(certificate) = report.get("certificate").filter(|value| !value.is_null())
        && let Some(not_after) = certificate.get("not_after").and_then(Value::as_str)
        && let Ok(seconds) = parse_rfc3339(not_after)
    {
        gauge(
            &mut out,
            "rmail_certificate_expiry_timestamp_seconds",
            "TLS certificate expiration Unix timestamp.",
            Some(seconds as f64),
        );
    }
    if let Some(inventory) = report.get("inventory").filter(|value| !value.is_null()) {
        gauge(
            &mut out,
            "rmail_domains_total",
            "Number of configured domains.",
            inventory
                .get("domains")
                .and_then(Value::as_u64)
                .map(|v| v as f64),
        );
        gauge(
            &mut out,
            "rmail_mailboxes_total",
            "Number of mailboxes.",
            inventory
                .get("mailboxes")
                .and_then(Value::as_u64)
                .map(|v| v as f64),
        );
    }
    let version = report
        .get("instance")
        .and_then(|instance| instance.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    out.push_str("# HELP rmail_build_info Rmail build information.\n");
    out.push_str("# TYPE rmail_build_info gauge\n");
    out.push_str(&format!(
        "rmail_build_info{{version=\"{}\"}} 1\n",
        label(version)
    ));
    out
}

fn gauge(out: &mut String, name: &str, help: &str, value: Option<f64>) {
    let Some(value) = value else {
        return;
    };
    out.push_str(&format!("# HELP {name} {help}\n"));
    out.push_str(&format!("# TYPE {name} gauge\n"));
    if value.fract() == 0.0 {
        out.push_str(&format!("{name} {}\n\n", value as i64));
    } else {
        out.push_str(&format!("{name} {}\n\n", value));
    }
}

fn label(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | ':' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Advertised endpoints from the actual listeners. A secure bind wins its own
/// entry; a plaintext bind is advertised with STARTTLS. When neither is set,
/// the caller falls back to the historical defaults for enabled protocols.
fn discovery_endpoints(tls: Option<SocketAddr>, plain: Option<SocketAddr>) -> Vec<(u16, bool)> {
    let mut endpoints = Vec::new();
    if let Some(bind) = tls {
        endpoints.push((bind.port(), true));
    }
    if let Some(bind) = plain {
        endpoints.push((bind.port(), false));
    }
    endpoints
}

fn protocol_xml(protocol: &str, host: &str, port: u16, encryption: &str, email: &str) -> String {
    let host = xml_escape(host);
    let email = xml_escape(email);
    let encryption_xml = match encryption {
        "ssl" => "            <SSL>on</SSL>\n".to_owned(),
        "tls" => "            <Encryption>tls</Encryption>\n".to_owned(),
        _ => String::new(),
    };
    format!(
        r#"      <Protocol>
        <Type>{protocol}</Type>
        <Server>{host}</Server>
        <Port>{port}</Port>
        <DomainRequired>on</DomainRequired>
        <LoginName>{email}</LoginName>
        <SPA>off</SPA>
{encryption_xml}        <AuthRequired>on</AuthRequired>
      </Protocol>
"#
    )
}

fn incoming_server_xml(kind: &str, host: &str, port: u16, socket: &str, username: &str) -> String {
    format!(
        r#"    <incomingServer type="{kind}">
      <hostname>{host}</hostname>
      <port>{port}</port>
      <socketType>{socket}</socketType>
      <authentication>password-cleartext</authentication>
      <username>{username}</username>
    </incomingServer>
"#,
        host = xml_escape(host),
        username = xml_escape(username)
    )
}

fn outgoing_server_xml(host: &str, port: u16, socket: &str, username: &str) -> String {
    format!(
        r#"    <outgoingServer type="smtp">
      <hostname>{host}</hostname>
      <port>{port}</port>
      <socketType>{socket}</socketType>
      <authentication>password-cleartext</authentication>
      <username>{username}</username>
    </outgoingServer>
"#,
        host = xml_escape(host),
        username = xml_escape(username)
    )
}

fn xml_tag<'a>(body: &'a str, tag: &str) -> Option<&'a str> {
    let start = body.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = body[start..].find(&format!("</{tag}>"))? + start;
    Some(body[start..end].trim())
}

fn json_response(status: StatusCode, value: Value) -> Response {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    harden(response)
}

fn xml_response(body: String) -> Response {
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    harden(response)
}

fn text_response(status: StatusCode, body: &str) -> Response {
    let mut response = Response::new(Body::from(body.to_owned()));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    harden(response)
}

fn harden(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    response
}

pub(crate) fn rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    rfc3339_seconds(seconds)
}

fn rfc3339_seconds(seconds: u64) -> String {
    let days = seconds / 86_400;
    let remainder = seconds % 86_400;
    let (year, month, day) = crate::util::civil_from_days(days as i64);
    let hour = remainder / 3_600;
    let minute = (remainder % 3_600) / 60;
    let second = remainder % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

pub(crate) fn parse_rfc3339(value: &str) -> Result<u64, ()> {
    let value = value.strip_suffix('Z').ok_or(())?;
    let (date, time) = value.split_once('T').ok_or(())?;
    let mut date = date.split('-');
    let year: i64 = date.next().ok_or(())?.parse().map_err(|_| ())?;
    let month: u32 = date.next().ok_or(())?.parse().map_err(|_| ())?;
    let day: u32 = date.next().ok_or(())?.parse().map_err(|_| ())?;
    let mut time = time.split(':');
    let hour: u64 = time.next().ok_or(())?.parse().map_err(|_| ())?;
    let minute: u64 = time.next().ok_or(())?.parse().map_err(|_| ())?;
    let second: u64 = time.next().ok_or(())?.parse().map_err(|_| ())?;
    let days = crate::util::days_from_civil(year, month.into(), day.into());
    Ok(days as u64 * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tower::ServiceExt as _;

    async fn headers_for(tls: bool, uri: &str) -> HeaderMap {
        let router = Router::new()
            .route("/", get(|| async { "page" }))
            .route("/api/v1/x", get(|| async { "api" }))
            .route("/dav/{*path}", get(|| async { "dav" }))
            .route(
                "/own",
                get(|| async { ([("content-security-policy", "default-src 'self'")], "own") }),
            );
        let response = with_security_headers(router, tls)
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        response.headers().clone()
    }

    #[tokio::test]
    async fn serves_the_mta_sts_policy_without_authentication() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://rmail@127.0.0.1:1/rmail")
            .unwrap();
        let settings = HttpSettings {
            mta_sts_policy: crate::mta_sts::own_policy("enforce", "mail.example.com"),
            ..HttpSettings::default()
        };
        let response = http_router(pool, settings)
            .oneshot(
                Request::builder()
                    .uri("/.well-known/mta-sts.txt")
                    .header(header::HOST, "mta-sts.example.org")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/plain")
        );
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            &body[..],
            b"version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmax_age: 604800\r\n"
        );
    }

    #[tokio::test]
    async fn readiness_names_its_reasons_only_with_the_monitoring_token() {
        let health = crate::ops_health::Health::new(None, None);
        health.set_sidecars_down(vec!["clamav"]);
        let state = AppState {
            // Unreachable: the answer comes from the fresh ready state.
            pool: sqlx::postgres::PgPoolOptions::new()
                .connect_lazy("postgres://rmail@127.0.0.1:1/rmail")
                .unwrap(),
            settings: Arc::new(HttpSettings {
                monitoring: MonitoringConfig {
                    enabled: true,
                    token: "0123456789abcdef0123456789abcdef".into(),
                },
                health,
                ..HttpSettings::default()
            }),
            ready_at: Arc::new(tokio::sync::Mutex::new(Some((Instant::now(), true)))),
        };
        let ask = |token: Option<&'static str>| {
            let state = state.clone();
            async move {
                let mut headers = HeaderMap::new();
                if let Some(token) = token {
                    headers.insert(header::AUTHORIZATION, token.parse().unwrap());
                }
                let response = readiness(State(state), headers).await;
                assert_eq!(response.status(), StatusCode::OK);
                let body = to_bytes(response.into_body(), 4096).await.unwrap();
                serde_json::from_slice::<Value>(&body).unwrap()
            }
        };
        for token in [None, Some("Bearer wrong")] {
            let body = ask(token).await;
            assert_eq!(body["status"], "degraded");
            assert!(body.get("degraded_reasons").is_none(), "{body}");
        }
        let body = ask(Some("Bearer 0123456789abcdef0123456789abcdef")).await;
        assert_eq!(body["degraded_reasons"], json!(["clamav_down"]));

        // A failed check is reused briefly too, not repeated per probe.
        let failed_at = Instant::now();
        *state.ready_at.lock().await = Some((failed_at, false));
        let response = readiness(State(state.clone()), HeaderMap::new()).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(*state.ready_at.lock().await, Some((failed_at, false)));
    }

    #[test]
    fn served_and_answering_services_report_ok() {
        let settings = HttpSettings {
            dav_enabled: true,
            ..HttpSettings::default()
        };
        // No probe yet: unknown, not ok.
        assert_eq!(local_services(&settings)["clamav"]["status"], "warning");
        settings.health.set_sidecars_down(Vec::new());
        let services = local_services(&settings);
        for name in ["dav", "webmail", "clamav", "rspamd"] {
            assert_eq!(services[name]["status"], "ok", "{name}");
        }
        assert_eq!(overall_service_status(&services), "ok");
        settings.health.set_sidecars_down(vec!["clamav"]);
        let services = local_services(&settings);
        assert_eq!(services["clamav"]["status"], "critical");
        assert_eq!(services["rspamd"]["status"], "ok");
        settings.health.sidecar_probe_timed_out();
        assert_eq!(local_services(&settings)["rspamd"]["status"], "critical");
    }

    #[tokio::test]
    async fn the_queue_report_counts_the_spool() {
        let directory = tempfile::tempdir().unwrap();
        let spool = crate::queue_spool::QueueSpool::create(directory.path()).unwrap();
        let report = queue_report(Some(spool)).await;
        assert_eq!(report["status"], "ok");
        assert_eq!(report["messages"], 0);
    }

    #[tokio::test]
    async fn security_headers_cover_every_response() {
        let page = headers_for(false, "/").await;
        assert_eq!(page["x-content-type-options"], "nosniff");
        assert_eq!(page["referrer-policy"], "no-referrer");
        assert!(
            page["permissions-policy"]
                .to_str()
                .unwrap()
                .contains("camera=()")
        );
        assert!(page.get(header::STRICT_TRANSPORT_SECURITY).is_none());
        assert!(page.get(header::CACHE_CONTROL).is_none());
        let policy = page["content-security-policy"].to_str().unwrap();
        assert!(policy.starts_with("default-src 'none'") && policy.ends_with("sandbox"));

        let page = headers_for(true, "/").await;
        assert_eq!(page[header::STRICT_TRANSPORT_SECURITY], "max-age=31536000");
        // A handler's own policy wins over the default.
        let own = headers_for(false, "/own").await;
        assert_eq!(own["content-security-policy"], "default-src 'self'");

        for uri in ["/api/v1/x", "/dav/user/calendar/"] {
            let sensitive = headers_for(true, uri).await;
            assert_eq!(sensitive[header::CACHE_CONTROL], "no-store", "{uri}");
            assert_eq!(sensitive["x-content-type-options"], "nosniff", "{uri}");
        }
    }
}
