//! Bounded ManageSieve (RFC 5804) wire subset with an in-memory script store.
//!
//! This module implements command framing, quoted strings, client literals,
//! script-name and script-size limits, authentication and the script
//! management commands. It deliberately does not implement:
//!
//! * TCP listeners, TLS or STARTTLS (no transport is created here);
//! * a Sieve grammar validator (wire in [`ScriptValidator`] for that);
//! * persistent script storage (the store lives in this process);
//! * SASL mechanisms other than PLAIN.
//!
//! Responses are untagged, as required by RFC 5804. `OK`, `NO` and `BYE`
//! carry optional response codes. Connection policy, timeouts and the real
//! authentication backend stay with the caller.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::fmt;
use zeroize::Zeroizing;

/// Maximum command line, excluding the terminating CRLF.
pub const DEFAULT_MAX_LINE_BYTES: usize = 8_192;
/// Maximum UTF-8 byte length of a script name.
pub const DEFAULT_MAX_SCRIPT_NAME_BYTES: usize = 512;
/// Maximum stored size of one script, in octets.
pub const DEFAULT_MAX_SCRIPT_BYTES: usize = 65_536;
/// Maximum number of scripts per session.
pub const DEFAULT_MAX_SCRIPTS: usize = 64;
/// Maximum aggregate stored script bytes per session.
pub const DEFAULT_MAX_TOTAL_SCRIPT_BYTES: usize = 1_048_576;

/// RFC 5804 limits quoted strings to 1024 octets between the quotes.
const MAX_QUOTED_BYTES: usize = 1_024;
/// Bound the number of parsed arguments on one command line.
const MAX_ARGUMENTS: usize = 8;
/// Failed authentication attempts allowed before the session is closed.
const MAX_AUTH_FAILURES: u8 = 3;
/// Human-readable response text is deliberately bounded.
const MAX_MESSAGE_BYTES: usize = 512;

/// Explicit local resource policy, separate from the protocol grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Command octets, excluding CRLF.
    pub max_line_bytes: usize,
    /// UTF-8 bytes in a script name.
    pub max_script_name_bytes: usize,
    /// Octets in one stored script and in one client literal.
    pub max_script_bytes: usize,
    /// Number of stored scripts.
    pub max_scripts: usize,
    /// Sum of all stored script octets.
    pub max_total_script_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_script_name_bytes: DEFAULT_MAX_SCRIPT_NAME_BYTES,
            max_script_bytes: DEFAULT_MAX_SCRIPT_BYTES,
            max_scripts: DEFAULT_MAX_SCRIPTS,
            max_total_script_bytes: DEFAULT_MAX_TOTAL_SCRIPT_BYTES,
        }
    }
}

impl Limits {
    /// Reject zero or implausibly large policy values before allocating.
    pub fn validate(self) -> Result<(), ConfigError> {
        if !(16..=65_536).contains(&self.max_line_bytes)
            || !(1..=4_096).contains(&self.max_script_name_bytes)
            || !(1..=8_388_608).contains(&self.max_script_bytes)
            || !(1..=65_536).contains(&self.max_scripts)
            || !(1..=67_108_864).contains(&self.max_total_script_bytes)
        {
            return Err(ConfigError::InvalidLimits);
        }
        Ok(())
    }
}

/// Construction-time policy failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigError {
    InvalidLimits,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ManageSieve configuration: {self:?}")
    }
}

impl std::error::Error for ConfigError {}

/// Why a store operation was refused. No script content is retained here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    InvalidName,
    EmptyScript,
    Nonexistent,
    Active,
    AlreadyExists,
    QuotaMaxScripts,
    QuotaMaxSize,
}

/// Per-session, in-memory script set. Script content is opaque octets.
#[derive(Debug, Clone)]
pub struct ScriptStore {
    limits: Limits,
    scripts: Vec<StoredScript>,
    active: Option<String>,
    total_bytes: usize,
}

#[derive(Debug, Clone)]
struct StoredScript {
    name: String,
    content: Vec<u8>,
}

impl ScriptStore {
    fn new(limits: Limits) -> Self {
        Self {
            limits,
            scripts: Vec::new(),
            active: None,
            total_bytes: 0,
        }
    }

    /// Scripts sorted by name, with the active flag indicating the one active
    /// script (at most one entry can be active).
    pub fn list(&self) -> Vec<(&str, bool)> {
        let active = self.active.as_deref();
        let mut scripts: Vec<&StoredScript> = self.scripts.iter().collect();
        scripts.sort_by(|left, right| left.name.cmp(&right.name));
        scripts
            .into_iter()
            .map(|script| (script.name.as_str(), active == Some(script.name.as_str())))
            .collect()
    }

    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.find(name)
            .map(|index| self.scripts[index].content.as_slice())
    }

    pub fn active(&self) -> Option<&str> {
        self.active.as_deref()
    }

    pub fn is_empty(&self) -> bool {
        self.scripts.is_empty()
    }

    fn find(&self, name: &str) -> Option<usize> {
        self.scripts.iter().position(|script| script.name == name)
    }

    fn put(&mut self, name: &str, content: &[u8]) -> Result<(), StoreError> {
        validate_script_name(name, self.limits)?;
        if content.is_empty() {
            return Err(StoreError::EmptyScript);
        }
        if content.len() > self.limits.max_script_bytes {
            return Err(StoreError::QuotaMaxSize);
        }
        let existing = self.find(name);
        if existing.is_none() && self.scripts.len() >= self.limits.max_scripts {
            return Err(StoreError::QuotaMaxScripts);
        }
        let old_len = existing
            .map(|index| self.scripts[index].content.len())
            .unwrap_or(0);
        let new_total = self.total_bytes - old_len + content.len();
        if new_total > self.limits.max_total_script_bytes {
            return Err(StoreError::QuotaMaxSize);
        }
        match existing {
            Some(index) => self.scripts[index].content = content.to_vec(),
            None => self.scripts.push(StoredScript {
                name: name.to_owned(),
                content: content.to_vec(),
            }),
        }
        self.total_bytes = new_total;
        Ok(())
    }

    fn delete(&mut self, name: &str) -> Result<(), StoreError> {
        let index = self.find(name).ok_or(StoreError::Nonexistent)?;
        if self.active.as_deref() == Some(name) {
            return Err(StoreError::Active);
        }
        let removed = self.scripts.remove(index);
        self.total_bytes -= removed.content.len();
        Ok(())
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), StoreError> {
        validate_script_name(new, self.limits)?;
        let index = self.find(old).ok_or(StoreError::Nonexistent)?;
        if old == new {
            return Ok(());
        }
        if self.find(new).is_some() {
            return Err(StoreError::AlreadyExists);
        }
        self.scripts[index].name = new.to_owned();
        if self.active.as_deref() == Some(old) {
            self.active = Some(new.to_owned());
        }
        Ok(())
    }

    fn set_active(&mut self, name: Option<&str>) -> Result<(), StoreError> {
        match name {
            None => {
                self.active = None;
                Ok(())
            }
            Some(name) => {
                validate_script_name(name, self.limits)?;
                if self.find(name).is_none() {
                    return Err(StoreError::Nonexistent);
                }
                self.active = Some(name.to_owned());
                Ok(())
            }
        }
    }
}

fn validate_script_name(name: &str, limits: Limits) -> Result<(), StoreError> {
    if name.is_empty()
        || name.len() > limits.max_script_name_bytes
        || !name.chars().all(is_safe_char)
    {
        return Err(StoreError::InvalidName);
    }
    Ok(())
}

/// Password verification seam. Return the canonical authorization identity
/// on success; return `None` for any credential failure.
///
/// The implementation must not expose credentials through errors or logs.
/// This module performs no password hashing or rate limiting of its own.
pub trait Authenticator {
    fn authenticate(&self, authcid: &str, password: &[u8]) -> Option<String>;
}

impl<F> Authenticator for F
where
    F: Fn(&str, &[u8]) -> Option<String>,
{
    fn authenticate(&self, authcid: &str, password: &[u8]) -> Option<String> {
        self(authcid, password)
    }
}

/// Production login: the SQL passdb (same check as IMAP). The session
/// API is synchronous, so the lookup blocks on the multi-threaded server
/// runtime. The identity is the canonical mailbox address.
pub struct PassdbSieveAuth {
    passdb: crate::login_passdb::PassdbAuth,
    runtime: tokio::runtime::Handle,
    guard: LoginGuard,
}

impl PassdbSieveAuth {
    pub fn new(passdb: crate::login_passdb::PassdbAuth, runtime: tokio::runtime::Handle) -> Self {
        Self {
            passdb,
            runtime,
            guard: LoginGuard::default(),
        }
    }

    /// Count logins like IMAP (per-IP blocking) and SMTP AUTH (the
    /// shared per-client/per-account throttle).
    pub fn with_guard(mut self, guard: LoginGuard) -> Self {
        self.guard = guard;
        self
    }
}

/// Throttling and audit context of one ManageSieve connection.
#[derive(Clone, Default)]
pub struct LoginGuard {
    pub peer: Option<std::net::IpAddr>,
    pub auditor: Option<std::sync::Arc<crate::login_audit::LoginAuditor>>,
    pub throttle: Option<std::sync::Arc<crate::failure_throttle::FailureThrottle>>,
    /// Set once STARTTLS completed (recorded in the audit line).
    pub secure: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Success,
    Failure,
    Unavailable,
}

impl LoginGuard {
    /// Run `check` under the throttle and record the outcome. A throttled
    /// attempt fails without reaching `check`.
    fn run(
        &self,
        authcid: &str,
        check: impl FnOnce() -> (Verdict, Option<String>),
    ) -> Option<String> {
        let keys = crate::failure_throttle::LoginKeys::new(self.peer, authcid);
        let throttled = self.throttle.as_ref().is_some_and(|throttle| {
            let now = crate::failure_throttle::now_ms();
            match tokio::runtime::Handle::try_current() {
                // The serving runtime is multi-threaded (as for `check`).
                Ok(runtime) if throttle.is_shared() => tokio::task::block_in_place(|| {
                    runtime.block_on(throttle.reserve_login_shared(&keys, now))
                }),
                _ => throttle.reserve_login(&keys, now),
            }
            .is_err()
        });
        let (verdict, identity) = if throttled {
            (Verdict::Failure, None)
        } else {
            check()
        };
        if !throttled && let Some(throttle) = &self.throttle {
            match verdict {
                Verdict::Success => throttle.succeed_login(&keys),
                Verdict::Unavailable => throttle.release_login(&keys),
                Verdict::Failure => throttle.fail_login(&keys),
            }
        }
        if let (Some(auditor), Some(peer)) = (&self.auditor, self.peer) {
            let outcome = match verdict {
                Verdict::Success => crate::login_audit::LoginOutcome::Success,
                Verdict::Failure => crate::login_audit::LoginOutcome::Failure,
                Verdict::Unavailable => crate::login_audit::LoginOutcome::Unavailable,
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let line = auditor.record(
                crate::login_audit::LoginService::Sieve,
                outcome,
                authcid,
                peer,
                self.secure.load(std::sync::atomic::Ordering::Relaxed),
                now,
            );
            eprintln!("{line}");
        }
        identity
    }
}

impl Authenticator for PassdbSieveAuth {
    fn authenticate(&self, authcid: &str, password: &[u8]) -> Option<String> {
        self.guard.run(authcid, || {
            // TLS policy is enforced by the session before it calls this.
            let check = tokio::task::block_in_place(|| {
                self.runtime
                    .block_on(self.passdb.authenticate(authcid, password, true))
            });
            match check {
                Ok(crate::login_passdb::LoginCheck::Verified {
                    username,
                    domain: Some(domain),
                }) => (Verdict::Success, Some(format!("{username}@{domain}"))),
                Ok(_) | Err(crate::login_passdb::PassdbError::InvalidInput) => {
                    (Verdict::Failure, None)
                }
                Err(_) => (Verdict::Unavailable, None),
            }
        })
    }
}

/// Without a passdb nobody can sign in (a listener without SQL logins).
#[derive(Debug, Default)]
pub struct NoLogins;

impl Authenticator for NoLogins {
    fn authenticate(&self, _authcid: &str, _password: &[u8]) -> Option<String> {
        None
    }
}

/// Either production login source.
pub enum SieveAuth {
    Passdb(PassdbSieveAuth),
    None(NoLogins),
}

impl Authenticator for SieveAuth {
    fn authenticate(&self, authcid: &str, password: &[u8]) -> Option<String> {
        match self {
            Self::Passdb(auth) => auth.authenticate(authcid, password),
            Self::None(auth) => auth.authenticate(authcid, password),
        }
    }
}

/// Full Sieve validation: the script must parse and use only what delivery
/// can execute, so a stored script never fails at delivery time.
#[derive(Debug, Clone, Copy, Default)]
pub struct SieveSyntaxValidator;

impl ScriptValidator for SieveSyntaxValidator {
    fn validate(&self, script: &[u8]) -> Result<(), String> {
        let parsed = crate::sieve::Validator::new(crate::sieve::Limits::default())
            .map_err(|_| "validator unavailable".to_owned())?
            .validate(script)
            .map_err(|error| format!("{error}"))?;
        crate::sieve_exec::check_supported(&parsed)
            .map_err(|_| "uses a Sieve extension this server cannot run".to_owned())
    }
}

/// Small in-memory credential table for tests and local examples. It is not
/// a password database: values are stored verbatim and compared directly.
#[derive(Debug, Default)]
pub struct InMemoryAuthenticator {
    users: Vec<(String, String)>,
}

impl InMemoryAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_user(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.users.push((user.into(), password.into()));
        self
    }
}

impl Authenticator for InMemoryAuthenticator {
    fn authenticate(&self, authcid: &str, password: &[u8]) -> Option<String> {
        self.users
            .iter()
            .find(|(user, expected)| {
                user == authcid
                    && crate::admin_auth::constant_time_eq(expected.as_bytes(), password)
            })
            .map(|_| authcid.to_owned())
    }
}

/// Sieve validity check seam. A real deployment should supply an RFC 5228
/// parser/compiler here. The default validator only checks byte-level shape,
/// not Sieve grammar.
pub trait ScriptValidator {
    fn validate(&self, script: &[u8]) -> Result<(), String>;
}

/// Conservative byte-level validator: non-empty, valid UTF-8, no NUL octet.
/// This is intentionally not advertised as Sieve syntax validation.
#[derive(Debug, Clone, Copy, Default)]
pub struct Utf8ScriptValidator;

impl ScriptValidator for Utf8ScriptValidator {
    fn validate(&self, script: &[u8]) -> Result<(), String> {
        if script.is_empty() {
            return Err("line 1: empty script".to_owned());
        }
        if script.contains(&0) {
            return Err("line 1: NUL octet in script".to_owned());
        }
        std::str::from_utf8(script)
            .map(|_| ())
            .map_err(|_| "line 1: script is not valid UTF-8".to_owned())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    Text(String),
    Literal(usize),
}

#[derive(Debug)]
struct ParsedCommand {
    name: String,
    args: Vec<Arg>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseError {
    Empty,
    InvalidCommandName,
    InvalidQuote,
    InvalidEscape,
    QuotedTooLong,
    InvalidAtom,
    LiteralNotLast,
    InvalidLiteral,
    LiteralTooLarge,
    TooManyArguments,
}

/// `(active, inactive)` scripts loaded from a [`ScriptBackend`].
pub type LoadedScripts = (Option<(String, Vec<u8>)>, Vec<(String, Vec<u8>)>);

/// Persistence hook for ManageSieve so stored scripts load immediately on
/// `AUTHENTICATE` (before pipelined commands) and mutations persist before `OK`.
pub trait ScriptBackend: Send {
    /// Load `(active_name, active_content)` and inactive `(name, content)` pairs.
    fn load(&mut self, identity: &str) -> Result<LoadedScripts, &'static str>;

    /// Persist the updated script store snapshot; `Err(_)` reverts the change and returns `NO`.
    fn save(
        &mut self,
        identity: &str,
        active: Option<(&str, &[u8])>,
        inactive: &[(String, Vec<u8>)],
    ) -> Result<(), &'static str>;
}

#[derive(Default)]
struct BackendSlot(Option<Box<dyn ScriptBackend>>);

impl fmt::Debug for BackendSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_some() {
            "Some(<ScriptBackend>)"
        } else {
            "None"
        })
    }
}

/// Bounded ManageSieve session. The caller owns the transport and passes
/// received octets to [`Session::feed`], writing the returned octets back.
#[derive(Debug)]
pub struct Session<A, V> {
    limits: Limits,
    store: ScriptStore,
    authenticator: A,
    validator: V,
    backend: BackendSlot,
    identity: Option<String>,
    auth_failures: u8,
    awaiting_auth_response: bool,
    line: Vec<u8>,
    line_cr: bool,
    literal: Option<LiteralInput>,
    closed: bool,
    secure: bool,
    require_tls: bool,
    starttls_available: bool,
    starttls_pending: bool,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
}

#[derive(Debug)]
struct LiteralInput {
    command: ParsedCommand,
    content: Vec<u8>,
    remaining: usize,
    tail: LiteralTail,
    discard: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiteralTail {
    Data,
    Cr,
    Lf,
}

impl<A, V> Session<A, V>
where
    A: Authenticator,
    V: ScriptValidator,
{
    /// Validate policy and construct an unauthenticated session.
    pub fn new(limits: Limits, authenticator: A, validator: V) -> Result<Self, ConfigError> {
        limits.validate()?;
        Ok(Self {
            limits,
            store: ScriptStore::new(limits),
            authenticator,
            validator,
            backend: BackendSlot::default(),
            identity: None,
            auth_failures: 0,
            awaiting_auth_response: false,
            line: Vec::with_capacity(limits.max_line_bytes.min(1_024)),
            line_cr: false,
            literal: None,
            closed: false,
            secure: false,
            require_tls: false,
            starttls_available: false,
            starttls_pending: false,
            stats: None,
        })
    }

    /// Attach a persistent script backend (loaded on AUTH, written before OK).
    pub fn with_backend(mut self, backend: impl ScriptBackend + 'static) -> Self {
        self.backend = BackendSlot(Some(Box::new(backend)));
        self
    }

    fn load_from_backend(&mut self) {
        let Some(identity) = self.identity.clone() else {
            return;
        };
        let Some(backend) = self.backend.0.as_mut() else {
            return;
        };
        let Ok((active, inactive)) = backend.load(&identity) else {
            eprintln!("managesieve: stored scripts of a user are unreadable");
            return;
        };
        self.store = ScriptStore::new(self.limits);
        for (name, content) in inactive {
            let _ = self.store.put(&name, &content);
        }
        if let Some((name, content)) = active
            && self.store.put(&name, &content).is_ok()
        {
            let _ = self.store.set_active(Some(&name));
        }
    }

    fn persist_store(&mut self, previous: ScriptStore, out: &mut Vec<u8>) -> bool {
        let Some(identity) = self.identity.clone() else {
            return true;
        };
        let Some(backend) = self.backend.0.as_mut() else {
            return true;
        };
        let active = self
            .store
            .active()
            .and_then(|name| self.store.get(name).map(|body| (name, body)));
        let inactive: Vec<(String, Vec<u8>)> = self
            .store
            .list()
            .into_iter()
            .filter(|(_, is_active)| !is_active)
            .filter_map(|(name, _)| {
                self.store
                    .get(name)
                    .map(|body| (name.to_owned(), body.to_vec()))
            })
            .collect();
        if backend.save(&identity, active, &inactive).is_err() {
            self.store = previous;
            write_status(out, "NO", Some("TRYLATER"), "Could not save script.");
            return false;
        }
        true
    }

    /// Attach the shared service statistics.
    pub fn with_stats(mut self, stats: std::sync::Arc<crate::dovecot_stats::DovecotStats>) -> Self {
        self.stats = Some(stats);
        self
    }

    fn record_auth(&self, outcome: crate::dovecot_stats::AuthOutcome) {
        if let Some(stats) = &self.stats {
            stats.record_login(crate::dovecot_stats::Service::Sieve, outcome);
        }
    }

    /// Apply the connection's transport policy. With `require_tls`,
    /// AUTHENTICATE is refused outside TLS and SASL is not advertised.
    pub fn with_tls_policy(mut self, secure: bool, require_tls: bool) -> Self {
        self.secure = secure;
        self.require_tls = require_tls;
        self
    }

    /// Advertise STARTTLS on a plaintext connection.
    pub fn with_starttls(mut self, available: bool) -> Self {
        self.starttls_available = available;
        self
    }

    pub fn take_starttls(&mut self) -> bool {
        std::mem::take(&mut self.starttls_pending)
    }

    /// Mark the upgraded transport secure and return the fresh capability
    /// response required after STARTTLS.
    pub fn tls_established(&mut self) -> Vec<u8> {
        self.secure = true;
        self.starttls_available = false;
        self.starttls_pending = false;
        self.awaiting_auth_response = false;
        let mut out = Vec::new();
        write_capabilities(&mut out, self.identity.as_deref(), true, false);
        write_status(&mut out, "OK", None, "TLS negotiation successful.");
        out
    }

    fn cleartext_auth_refused(&self) -> bool {
        self.require_tls && !self.secure
    }

    /// Capability lines and the initial `OK`, to be sent immediately after
    /// the transport is established.
    pub fn initial_response(&self) -> Vec<u8> {
        let mut out = Vec::new();
        write_capabilities(
            &mut out,
            self.identity.as_deref(),
            !self.cleartext_auth_refused(),
            self.starttls_available && !self.secure,
        );
        write_status(&mut out, "OK", None, "");
        out
    }

    /// Consume received octets and return octets to send. The parser keeps
    /// at most one command line and one bounded script literal in memory.
    pub fn feed(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for &byte in input {
            if self.closed || self.starttls_pending {
                break;
            }
            if self.literal.is_some() {
                self.consume_literal_byte(byte, &mut out);
            } else {
                self.consume_command_byte(byte, &mut out);
            }
        }
        out
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn identity(&self) -> Option<&str> {
        self.identity.as_deref()
    }

    /// Put `content` in as the active script `name` (the user's stored
    /// script, loaded after login).
    pub fn seed_active(&mut self, name: &str, content: &[u8]) {
        if self.store.put(name, content).is_ok() {
            let _ = self.store.set_active(Some(name));
        }
    }

    /// Put in one of the user's stored inactive scripts (after login).
    pub fn seed_script(&mut self, name: &str, content: &[u8]) {
        let _ = self.store.put(name, content);
    }

    pub fn store(&self) -> &ScriptStore {
        &self.store
    }

    fn consume_command_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        if self.line_cr {
            self.line_cr = false;
            if byte != b'\n' {
                self.fatal(out, "Bare CR in command line.");
                return;
            }
            let line = std::mem::take(&mut self.line);
            self.handle_line(&line, out);
            return;
        }
        match byte {
            b'\r' => self.line_cr = true,
            b'\n' => self.fatal(out, "Bare LF in command line."),
            _ => {
                if self.line.len() >= self.limits.max_line_bytes {
                    self.fatal(out, "Command line too long.");
                    return;
                }
                self.line.push(byte);
            }
        }
    }

    fn consume_literal_byte(&mut self, byte: u8, out: &mut Vec<u8>) {
        let Some(mut literal) = self.literal.take() else {
            return;
        };
        if literal.remaining > 0 {
            if !literal.discard {
                literal.content.push(byte);
            }
            literal.remaining -= 1;
            if literal.remaining == 0 {
                literal.tail = LiteralTail::Cr;
            }
            self.literal = Some(literal);
            return;
        }
        match literal.tail {
            LiteralTail::Data | LiteralTail::Cr => {
                if byte != b'\r' {
                    self.fatal(out, "Literal is not followed by CRLF.");
                    return;
                }
                literal.tail = LiteralTail::Lf;
                self.literal = Some(literal);
            }
            LiteralTail::Lf => {
                if byte != b'\n' {
                    self.fatal(out, "Literal is not followed by CRLF.");
                    return;
                }
                literal.tail = LiteralTail::Data;
                self.finish_literal(literal, out);
            }
        }
    }

    fn handle_line(&mut self, line: &[u8], out: &mut Vec<u8>) {
        if self.awaiting_auth_response {
            self.handle_auth_response(line, out);
            return;
        }
        let text = match std::str::from_utf8(line) {
            Ok(text) => text,
            Err(_) => {
                write_status(out, "NO", None, "Command line is not valid UTF-8.");
                return;
            }
        };
        let command = match parse_command(text) {
            Ok(command) => command,
            Err(_) => {
                match scan_client_literal(text) {
                    ClientLiteral::Valid(size) => {
                        write_status(out, "NO", None, "Invalid command syntax.");
                        self.start_literal(empty_command(), size, true);
                    }
                    ClientLiteral::Malformed => {
                        self.fatal(out, "Invalid client literal.");
                    }
                    ClientLiteral::None => {
                        write_status(out, "NO", None, "Invalid command syntax.");
                    }
                }
                return;
            }
        };
        if matches!(command.args.last(), Some(Arg::Literal(_))) {
            self.begin_literal(command, out);
            return;
        }
        self.execute(command, None, out);
    }

    fn begin_literal(&mut self, command: ParsedCommand, out: &mut Vec<u8>) {
        let size = match command.args.last() {
            Some(Arg::Literal(size)) => *size,
            _ => return,
        };
        let valid_shape = match command.name.as_str() {
            "PUTSCRIPT" => command.args.len() == 2,
            "CHECKSCRIPT" => command.args.len() == 1,
            _ => false,
        };
        if !valid_shape {
            write_status(out, "NO", None, "Invalid command syntax.");
            self.start_literal(command, size, true);
            return;
        }
        if size > self.limits.max_script_bytes {
            write_status(
                out,
                "NO",
                Some("QUOTA/MAXSIZE"),
                "Script exceeds the size limit.",
            );
            self.start_literal(command, size, true);
            return;
        }
        self.start_literal(command, size, false);
    }

    fn start_literal(&mut self, command: ParsedCommand, size: usize, discard: bool) {
        let content = if discard {
            Vec::new()
        } else {
            Vec::with_capacity(size.min(self.limits.max_script_bytes))
        };
        self.literal = Some(LiteralInput {
            command,
            content,
            remaining: size,
            tail: if size == 0 {
                LiteralTail::Cr
            } else {
                LiteralTail::Data
            },
            discard,
        });
    }

    fn finish_literal(&mut self, literal: LiteralInput, out: &mut Vec<u8>) {
        if literal.discard {
            return;
        }
        self.execute(literal.command, Some(literal.content), out);
    }

    fn execute(&mut self, command: ParsedCommand, literal: Option<Vec<u8>>, out: &mut Vec<u8>) {
        match command.name.as_str() {
            "CAPABILITY" => {
                if !command.args.is_empty() {
                    self.invalid_arguments(out);
                    return;
                }
                write_capabilities(
                    out,
                    self.identity.as_deref(),
                    !self.cleartext_auth_refused(),
                    self.starttls_available && !self.secure,
                );
                write_status(out, "OK", None, "");
            }
            "NOOP" => match command.args.as_slice() {
                [] => write_status(out, "OK", None, "NOOP completed."),
                [Arg::Text(tag)] => {
                    out.extend_from_slice(b"OK (TAG ");
                    push_quoted(out, tag);
                    out.extend_from_slice(b") \"NOOP completed.\"\r\n");
                }
                _ => self.invalid_arguments(out),
            },
            "LOGOUT" => {
                if !command.args.is_empty() {
                    self.invalid_arguments(out);
                    return;
                }
                write_status(out, "OK", None, "Logout completed.");
                self.closed = true;
                self.line.clear();
                self.literal = None;
            }
            "AUTHENTICATE" => self.authenticate_command(command.args, out),
            "STARTTLS" => self.starttls_command(command.args, out),
            _ => {
                if self.identity.is_none() {
                    write_status(out, "NO", None, "Authentication required.");
                    return;
                }
                self.authenticated_command(command, literal, out);
            }
        }
    }

    fn authenticated_command(
        &mut self,
        command: ParsedCommand,
        literal: Option<Vec<u8>>,
        out: &mut Vec<u8>,
    ) {
        match command.name.as_str() {
            "LISTSCRIPTS" => {
                if !command.args.is_empty() {
                    self.invalid_arguments(out);
                    return;
                }
                for (name, active) in self.store.list() {
                    push_quoted(out, name);
                    if active {
                        out.extend_from_slice(b" ACTIVE");
                    }
                    out.extend_from_slice(b"\r\n");
                }
                write_status(out, "OK", None, "");
            }
            "GETSCRIPT" => {
                let [Arg::Text(name)] = command.args.as_slice() else {
                    self.invalid_arguments(out);
                    return;
                };
                let Some(content) = self.store.get(name) else {
                    write_status(
                        out,
                        "NO",
                        Some("NONEXISTENT"),
                        "There is no script by that name.",
                    );
                    return;
                };
                out.extend_from_slice(format!("{{{}}}\r\n", content.len()).as_bytes());
                out.extend_from_slice(content);
                out.extend_from_slice(b"\r\n");
                write_status(out, "OK", None, "");
            }
            "PUTSCRIPT" => {
                let (name, content) = match (command.args.as_slice(), literal) {
                    ([Arg::Text(name), Arg::Literal(_)], Some(content)) => (name, content),
                    ([Arg::Text(name), Arg::Text(content)], None) => {
                        (name, content.as_bytes().to_vec())
                    }
                    _ => {
                        self.invalid_arguments(out);
                        return;
                    }
                };
                if let Err(message) = self.validator.validate(&content) {
                    self.validation_failure(out, &message);
                    return;
                }
                let previous = self.store.clone();
                match self.store.put(name, &content) {
                    Ok(()) => {
                        if self.persist_store(previous, out) {
                            write_status(out, "OK", None, "Script stored.");
                        }
                    }
                    Err(error) => self.store_failure(out, error),
                }
            }
            "SETACTIVE" => {
                let [Arg::Text(name)] = command.args.as_slice() else {
                    self.invalid_arguments(out);
                    return;
                };
                let active = if name.is_empty() {
                    None
                } else {
                    Some(name.as_str())
                };
                let previous = self.store.clone();
                match self.store.set_active(active) {
                    Ok(()) => {
                        if self.persist_store(previous, out) {
                            write_status(out, "OK", None, "Active script updated.");
                        }
                    }
                    Err(error) => self.store_failure(out, error),
                }
            }
            "DELETESCRIPT" => {
                let [Arg::Text(name)] = command.args.as_slice() else {
                    self.invalid_arguments(out);
                    return;
                };
                let previous = self.store.clone();
                match self.store.delete(name) {
                    Ok(()) => {
                        if self.persist_store(previous, out) {
                            write_status(out, "OK", None, "Script deleted.");
                        }
                    }
                    Err(error) => self.store_failure(out, error),
                }
            }
            "RENAMESCRIPT" => {
                let [Arg::Text(old), Arg::Text(new)] = command.args.as_slice() else {
                    self.invalid_arguments(out);
                    return;
                };
                let previous = self.store.clone();
                match self.store.rename(old, new) {
                    Ok(()) => {
                        if self.persist_store(previous, out) {
                            write_status(out, "OK", None, "Script renamed.");
                        }
                    }
                    Err(error) => self.store_failure(out, error),
                }
            }
            "CHECKSCRIPT" => {
                let content = match (command.args.as_slice(), literal) {
                    ([Arg::Literal(_)], Some(content)) => content,
                    ([Arg::Text(content)], None) => content.as_bytes().to_vec(),
                    _ => {
                        self.invalid_arguments(out);
                        return;
                    }
                };
                match self.validator.validate(&content) {
                    Ok(()) => write_status(out, "OK", None, "Script is valid."),
                    Err(message) => self.validation_failure(out, &message),
                }
            }
            _ => write_status(out, "NO", None, "Unknown command."),
        }
    }

    fn starttls_command(&mut self, args: Vec<Arg>, out: &mut Vec<u8>) {
        if !args.is_empty() {
            self.invalid_arguments(out);
            return;
        }
        if self.secure {
            write_status(out, "NO", None, "TLS is already active.");
            return;
        }
        if self.identity.is_some() {
            write_status(
                out,
                "NO",
                None,
                "STARTTLS is not permitted after authentication.",
            );
            return;
        }
        if !self.starttls_available {
            write_status(out, "NO", None, "STARTTLS is not available.");
            return;
        }
        self.starttls_pending = true;
        self.line.clear();
        write_status(out, "OK", None, "Begin TLS negotiation now.");
    }

    fn authenticate_command(&mut self, args: Vec<Arg>, out: &mut Vec<u8>) {
        if self.cleartext_auth_refused() {
            write_status(out, "NO", Some("ENCRYPT-NEEDED"), "TLS required.");
            return;
        }
        if self.identity.is_some() {
            write_status(out, "NO", None, "Reauthentication is not supported.");
            return;
        }
        match args.as_slice() {
            [Arg::Text(mechanism)] if mechanism.eq_ignore_ascii_case("PLAIN") => {
                self.awaiting_auth_response = true;
                out.extend_from_slice(b"\"\"\r\n");
            }
            [Arg::Text(mechanism), Arg::Text(response)]
                if mechanism.eq_ignore_ascii_case("PLAIN") =>
            {
                self.authenticate_base64(response, out);
            }
            [Arg::Text(_), Arg::Literal(_)] => {
                self.fatal(out, "Literal authentication responses are not supported.");
            }
            [Arg::Text(_)] | [Arg::Text(_), Arg::Text(_)] => {
                write_status(out, "NO", None, "Unsupported SASL mechanism.");
            }
            _ => self.invalid_arguments(out),
        }
    }

    fn handle_auth_response(&mut self, line: &[u8], out: &mut Vec<u8>) {
        self.awaiting_auth_response = false;
        let text = match std::str::from_utf8(line) {
            Ok(text) => text,
            Err(_) => {
                write_status(out, "NO", None, "Invalid authentication response.");
                return;
            }
        };
        match parse_arguments(text).as_deref() {
            Ok([Arg::Text(response)]) => self.authenticate_base64(response, out),
            Ok([Arg::Literal(_)]) => {
                self.fatal(out, "Literal authentication responses are not supported.");
            }
            _ => write_status(out, "NO", None, "Invalid authentication response."),
        }
    }

    fn authenticate_base64(&mut self, response: &str, out: &mut Vec<u8>) {
        if response == "*" {
            write_status(out, "NO", None, "Authentication cancelled.");
            return;
        }
        let decoded = match STANDARD.decode(response.as_bytes()) {
            Ok(decoded) => Zeroizing::new(decoded),
            Err(_) => {
                self.authentication_failed(out);
                return;
            }
        };
        let mut fields = decoded.splitn(3, |byte| *byte == 0);
        let (Some(authzid), Some(authcid), Some(password)) =
            (fields.next(), fields.next(), fields.next())
        else {
            self.authentication_failed(out);
            return;
        };
        if authcid.is_empty() || password.contains(&0) {
            self.authentication_failed(out);
            return;
        }
        let Ok(authcid) = std::str::from_utf8(authcid) else {
            self.authentication_failed(out);
            return;
        };
        if !authcid.chars().all(is_safe_char) {
            self.authentication_failed(out);
            return;
        }
        if !authzid.is_empty() {
            match std::str::from_utf8(authzid) {
                Ok(authzid) if authzid == authcid => {}
                _ => {
                    self.record_auth(crate::dovecot_stats::AuthOutcome::Failure);
                    write_status(out, "NO", None, "Proxy authentication is not supported.");
                    return;
                }
            }
        }
        match self.authenticator.authenticate(authcid, password) {
            Some(identity)
                if !identity.is_empty()
                    && identity.len() <= MAX_QUOTED_BYTES
                    && identity.chars().all(is_safe_char) =>
            {
                self.record_auth(crate::dovecot_stats::AuthOutcome::Success);
                self.identity = Some(identity);
                self.auth_failures = 0;
                self.load_from_backend();
                write_capabilities(out, self.identity.as_deref(), true, false);
                write_status(out, "OK", None, "Authentication successful.");
            }
            _ => self.authentication_failed(out),
        }
    }

    fn authentication_failed(&mut self, out: &mut Vec<u8>) {
        self.record_auth(crate::dovecot_stats::AuthOutcome::Failure);
        self.auth_failures = self.auth_failures.saturating_add(1);
        if self.auth_failures >= MAX_AUTH_FAILURES {
            self.fatal(out, "Too many failed authentication attempts.");
        } else {
            write_status(out, "NO", None, "Authentication failed.");
        }
    }

    fn validation_failure(&mut self, out: &mut Vec<u8>, message: &str) {
        let message = sanitize_message(message);
        write_status(out, "NO", None, &message);
    }

    fn store_failure(&mut self, out: &mut Vec<u8>, error: StoreError) {
        match error {
            StoreError::InvalidName => {
                write_status(out, "NO", None, "Invalid script name.");
            }
            StoreError::EmptyScript => {
                write_status(out, "NO", None, "Script must not be empty.");
            }
            StoreError::Nonexistent => {
                write_status(
                    out,
                    "NO",
                    Some("NONEXISTENT"),
                    "There is no script by that name.",
                );
            }
            StoreError::Active => {
                write_status(
                    out,
                    "NO",
                    Some("ACTIVE"),
                    "You may not delete an active script.",
                );
            }
            StoreError::AlreadyExists => {
                write_status(
                    out,
                    "NO",
                    Some("ALREADYEXISTS"),
                    "A script with that name already exists.",
                );
            }
            StoreError::QuotaMaxScripts => {
                write_status(
                    out,
                    "NO",
                    Some("QUOTA/MAXSCRIPTS"),
                    "Script count exceeds the quota.",
                );
            }
            StoreError::QuotaMaxSize => {
                write_status(
                    out,
                    "NO",
                    Some("QUOTA/MAXSIZE"),
                    "Script size exceeds the quota.",
                );
            }
        }
    }

    fn invalid_arguments(&mut self, out: &mut Vec<u8>) {
        write_status(out, "NO", None, "Invalid arguments.");
    }

    fn fatal(&mut self, out: &mut Vec<u8>, message: &str) {
        if self.closed {
            return;
        }
        write_status(out, "BYE", None, message);
        self.closed = true;
        self.line.clear();
        self.literal = None;
        self.awaiting_auth_response = false;
    }
}

enum ClientLiteral {
    None,
    Valid(usize),
    Malformed,
}

/// Recover the declared literal length from a line that failed command parsing,
/// so the caller can consume the literal instead of treating it as commands.
fn scan_client_literal(text: &str) -> ClientLiteral {
    let bytes = text.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut saw_marker = false;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        index += 1;
        if in_quotes {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_quotes = false;
            }
            continue;
        }
        match byte {
            b'"' => in_quotes = true,
            b'{' => {
                saw_marker = true;
                let start = index;
                let Some(relative_close) = text[start..].find('}') else {
                    continue;
                };
                let close = start + relative_close;
                let inner = &text[start..close];
                if let Some(number) = inner.strip_suffix('+') {
                    let canonical = !number.is_empty()
                        && number.bytes().all(|byte| byte.is_ascii_digit())
                        && (number.len() == 1 || !number.starts_with('0'));
                    if canonical
                        && let Ok(value) = number.parse::<u64>()
                        && value <= u32::MAX as u64
                        && let Ok(value) = usize::try_from(value)
                    {
                        return ClientLiteral::Valid(value);
                    }
                }
                index = close + 1;
            }
            _ => {}
        }
    }
    if saw_marker {
        ClientLiteral::Malformed
    } else {
        ClientLiteral::None
    }
}

fn empty_command() -> ParsedCommand {
    ParsedCommand {
        name: String::new(),
        args: Vec::new(),
    }
}

fn parse_command(text: &str) -> Result<ParsedCommand, ParseError> {
    if text.is_empty() {
        return Err(ParseError::Empty);
    }
    let name_end = text.find(' ').unwrap_or(text.len());
    let name = &text[..name_end];
    if name.is_empty() || name.len() > 32 || !name.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(ParseError::InvalidCommandName);
    }
    let args = parse_arguments(&text[name_end..])?;
    Ok(ParsedCommand {
        name: name.to_ascii_uppercase(),
        args,
    })
}

fn parse_arguments(input: &str) -> Result<Vec<Arg>, ParseError> {
    let mut input = input;
    let mut args = Vec::new();
    loop {
        input = input.trim_start_matches(' ');
        if input.is_empty() {
            return Ok(args);
        }
        if args.len() >= MAX_ARGUMENTS {
            return Err(ParseError::TooManyArguments);
        }
        let first = input.chars().next().ok_or(ParseError::Empty)?;
        match first {
            '"' => {
                let mut value = String::new();
                let mut escaped = false;
                let mut consumed = 0;
                let mut closed = false;
                for (offset, character) in input[1..].char_indices() {
                    consumed = 1 + offset + character.len_utf8();
                    if escaped {
                        match character {
                            '"' => value.push('"'),
                            '\\' => value.push('\\'),
                            _ => return Err(ParseError::InvalidEscape),
                        }
                        escaped = false;
                    } else if character == '\\' {
                        escaped = true;
                    } else if character == '"' {
                        closed = true;
                        break;
                    } else {
                        if !is_safe_char(character) {
                            return Err(ParseError::InvalidQuote);
                        }
                        value.push(character);
                    }
                }
                if !closed || escaped {
                    return Err(ParseError::InvalidQuote);
                }
                if value.len() > MAX_QUOTED_BYTES {
                    return Err(ParseError::QuotedTooLong);
                }
                input = &input[consumed..];
                args.push(Arg::Text(value));
            }
            '{' => {
                let close = input.find('}').ok_or(ParseError::InvalidLiteral)?;
                let inner = &input[1..close];
                let number = inner.strip_suffix('+').ok_or(ParseError::InvalidLiteral)?;
                if number.is_empty()
                    || !number.bytes().all(|byte| byte.is_ascii_digit())
                    || (number.len() > 1 && number.starts_with('0'))
                {
                    return Err(ParseError::InvalidLiteral);
                }
                let value: u64 = number.parse().map_err(|_| ParseError::InvalidLiteral)?;
                if value > u32::MAX as u64 {
                    return Err(ParseError::LiteralTooLarge);
                }
                let value = usize::try_from(value).map_err(|_| ParseError::LiteralTooLarge)?;
                if !input[close + 1..].trim_matches(' ').is_empty() {
                    return Err(ParseError::LiteralNotLast);
                }
                args.push(Arg::Literal(value));
                return Ok(args);
            }
            _ => {
                let end = input.find(' ').unwrap_or(input.len());
                let atom = &input[..end];
                if atom.is_empty()
                    || atom.chars().any(|character| {
                        !is_safe_char(character)
                            || matches!(character, '"' | '{' | '}' | '(' | ')' | '\\')
                    })
                {
                    return Err(ParseError::InvalidAtom);
                }
                args.push(Arg::Text(atom.to_owned()));
                input = &input[end..];
            }
        }
    }
}

fn is_safe_char(character: char) -> bool {
    !character.is_control() && !matches!(character, '\u{2028}' | '\u{2029}')
}

fn sanitize_message(message: &str) -> String {
    let mut out = String::new();
    for character in message.chars() {
        let replacement = if character.is_control() {
            ' '
        } else {
            character
        };
        if out.len() + replacement.len_utf8() > MAX_MESSAGE_BYTES {
            break;
        }
        out.push(replacement);
    }
    out
}

fn push_quoted(out: &mut Vec<u8>, value: &str) {
    out.push(b'"');
    for byte in value.bytes() {
        if matches!(byte, b'"' | b'\\') {
            out.push(b'\\');
        }
        out.push(byte);
    }
    out.push(b'"');
}

fn write_status(out: &mut Vec<u8>, status: &str, code: Option<&str>, text: &str) {
    out.extend_from_slice(status.as_bytes());
    if let Some(code) = code {
        out.extend_from_slice(b" (");
        out.extend_from_slice(code.as_bytes());
        out.push(b')');
    }
    if !text.is_empty() {
        out.push(b' ');
        push_quoted(out, &sanitize_message(text));
    }
    out.extend_from_slice(b"\r\n");
}

fn write_capabilities(out: &mut Vec<u8>, identity: Option<&str>, sasl: bool, starttls: bool) {
    out.extend_from_slice(b"\"IMPLEMENTATION\" \"rmail-managesieve 0.1\"\r\n");
    out.extend_from_slice(b"\"VERSION\" \"1.0\"\r\n");
    if starttls {
        out.extend_from_slice(b"\"STARTTLS\"\r\n");
    }
    if sasl {
        out.extend_from_slice(b"\"SASL\" \"PLAIN\"\r\n");
    }
    out.extend_from_slice(b"\"SIEVE\" \"\"\r\n");
    if let Some(identity) = identity {
        out.extend_from_slice(b"\"OWNER\" ");
        push_quoted(out, identity);
        out.extend_from_slice(b"\r\n");
    }
}

fn session_permits() -> std::sync::Arc<tokio::sync::Semaphore> {
    static SESSIONS: std::sync::OnceLock<std::sync::Arc<tokio::sync::Semaphore>> =
        std::sync::OnceLock::new();
    SESSIONS
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(128)))
        .clone()
}

/// Serve ManageSieve connections on the provided TCP listener until `stop` fires.
/// Accept ManageSieve connections. Logins go through `passdb`; the active
/// script of each user is the one in `library` (shared with delivery).
#[allow(clippy::too_many_arguments)]
pub async fn serve(
    listener: tokio::net::TcpListener,
    tls: tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>,
    stop: tokio::sync::watch::Receiver<bool>,
    require_tls: bool,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    passdb: Option<crate::login_passdb::PassdbAuth>,
    library: Option<std::sync::Arc<crate::sieve_store::SieveLibrary>>,
    auditor: Option<std::sync::Arc<crate::login_audit::LoginAuditor>>,
    throttle: Option<std::sync::Arc<crate::failure_throttle::FailureThrottle>>,
) -> Result<(), &'static str> {
    // shortcut: logged-in sessions keep their per-IP slot (sessions end after 300 s).
    let busy = Some(&b"BYE \"Too many connections from your address\"\r\n"[..]);
    crate::imap::serve_sessions(
        listener,
        stop,
        session_permits(),
        auditor.as_deref(),
        "managesieve",
        busy,
        |stream, peer, slot| {
            let tls = tls.clone();
            let stats = stats.clone();
            let passdb = passdb.clone();
            let library = library.clone();
            let guard = LoginGuard {
                peer: Some(peer.ip()),
                auditor: auditor.clone(),
                throttle: throttle.clone(),
                secure: Default::default(),
            };
            async move {
                let _slot = slot;
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
                let _ = tokio::time::timeout_at(
                    deadline,
                    handle_sieve_session(
                        stream,
                        tls,
                        require_tls,
                        stats,
                        passdb,
                        library,
                        guard,
                        deadline,
                    ),
                )
                .await;
            }
        },
    )
    .await;
    Ok(())
}

enum SieveLoopEnd {
    Closed,
    StartTls,
}

#[allow(clippy::too_many_arguments)]
async fn handle_sieve_session(
    stream: tokio::net::TcpStream,
    tls: tokio::sync::watch::Receiver<std::sync::Arc<rustls::ServerConfig>>,
    require_tls: bool,
    stats: Option<std::sync::Arc<crate::dovecot_stats::DovecotStats>>,
    passdb: Option<crate::login_passdb::PassdbAuth>,
    library: Option<std::sync::Arc<crate::sieve_store::SieveLibrary>>,
    guard: LoginGuard,
    deadline: tokio::time::Instant,
) -> Result<(), &'static str> {
    let _stats_guard = stats.as_ref().map(|stats| {
        crate::dovecot_stats::ConnectionGuard::open(
            stats.clone(),
            crate::dovecot_stats::Service::Sieve,
        )
    });
    let secure = guard.secure.clone();
    let authenticator = match passdb {
        Some(passdb) => SieveAuth::Passdb(
            PassdbSieveAuth::new(passdb, tokio::runtime::Handle::current()).with_guard(guard),
        ),
        None => SieveAuth::None(NoLogins),
    };
    let session = Session::new(Limits::default(), authenticator, SieveSyntaxValidator)
        .map_err(|_| "sieve session creation failed")?
        .with_tls_policy(false, require_tls)
        .with_starttls(true);
    let session = match library {
        Some(library) => session.with_backend(LibrarySync::new(library)),
        None => session,
    };
    let session = match stats {
        Some(stats) => session.with_stats(stats),
        None => session,
    };

    let mut stream = stream;
    let mut session = Some(session);
    let outcome = run_sieve_session(&mut stream, &mut session, deadline, true).await?;
    let SieveLoopEnd::StartTls = outcome else {
        return Ok(());
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(tls.borrow().clone());
    let tls_stream = acceptor
        .accept(stream)
        .await
        .map_err(|_| "sieve starttls handshake failed")?;
    secure.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(session) = session.as_mut() {
        let _ = session.tls_established();
    }
    // RFC 5804 requires fresh capabilities after the handshake.
    run_sieve_session(tls_stream, &mut session, deadline, true).await?;
    Ok(())
}

/// Keeps the session's scripts and the user's stored ones equal: the active
/// script in the delivery library, its name and the inactive scripts in the
/// ManageSieve state, persisted before `OK` and loaded immediately on AUTH.
struct LibrarySync {
    library: std::sync::Arc<crate::sieve_store::SieveLibrary>,
    unreadable_state: bool,
    synced: Option<Vec<u8>>,
    synced_state: crate::sieve_store::ManageSieveState,
}

impl LibrarySync {
    fn new(library: std::sync::Arc<crate::sieve_store::SieveLibrary>) -> Self {
        Self {
            library,
            unreadable_state: false,
            synced: None,
            synced_state: crate::sieve_store::ManageSieveState::default(),
        }
    }
}

impl ScriptBackend for LibrarySync {
    fn load(&mut self, identity: &str) -> Result<LoadedScripts, &'static str> {
        let state = match self.library.read_state(identity) {
            Ok(state) => state,
            Err(_) => {
                self.unreadable_state = true;
                crate::sieve_store::ManageSieveState::default()
            }
        };
        let inactive: Vec<(String, Vec<u8>)> = state
            .inactive
            .iter()
            .map(|(name, text)| (name.clone(), text.as_bytes().to_vec()))
            .collect();
        let active = match self.library.read(identity) {
            Ok(Some(text)) => {
                let name = state.active_name.as_deref().unwrap_or("rmail").to_owned();
                self.synced = Some(text.as_bytes().to_vec());
                Some((name, text.into_bytes()))
            }
            _ => {
                self.synced = None;
                None
            }
        };
        self.synced_state = crate::sieve_store::ManageSieveState {
            active_name: active.as_ref().map(|(n, _)| n.clone()),
            inactive: state.inactive,
        };
        Ok((active, inactive))
    }

    fn save(
        &mut self,
        identity: &str,
        active: Option<(&str, &[u8])>,
        inactive: &[(String, Vec<u8>)],
    ) -> Result<(), &'static str> {
        let active_bytes = active.map(|(_, content)| content.to_vec());
        if active_bytes != self.synced {
            let saved = match &active_bytes {
                Some(content) => self
                    .library
                    .write(identity, &String::from_utf8_lossy(content)),
                None => self.library.remove(identity),
            };
            if saved.is_err() {
                eprintln!("managesieve: could not store the active script");
                return Err("could not store active script");
            }
            self.synced = active_bytes;
        }
        let state = crate::sieve_store::ManageSieveState {
            active_name: active.map(|(name, _)| name.to_owned()),
            inactive: inactive
                .iter()
                .map(|(name, body)| (name.clone(), String::from_utf8_lossy(body).into_owned()))
                .collect(),
        };
        if state != self.synced_state {
            if self.unreadable_state {
                eprintln!("managesieve: refusing to overwrite unreadable script state");
                return Err("inactive script state is unreadable");
            }
            if self.library.write_state(identity, &state).is_err() {
                eprintln!("managesieve: could not store the inactive scripts");
                return Err("could not store inactive scripts");
            }
            self.synced_state = state;
        }
        Ok(())
    }
}

async fn run_sieve_session<
    T,
    A: Authenticator + Send + 'static,
    V: ScriptValidator + Send + 'static,
>(
    mut stream: T,
    session_slot: &mut Option<Session<A, V>>,
    deadline: tokio::time::Instant,
    greet: bool,
) -> Result<SieveLoopEnd, &'static str>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if greet && let Some(session) = session_slot.as_ref() {
        let init = session.initial_response();
        stream
            .write_all(&init)
            .await
            .map_err(|_| "sieve write init failed")?;
        stream
            .flush()
            .await
            .map_err(|_| "sieve flush init failed")?;
    }

    let mut buf = [0u8; 4096];
    while session_slot.as_ref().is_some_and(|s| !s.is_closed()) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let read_result = tokio::time::timeout(
            std::time::Duration::from_secs(60).min(remaining),
            stream.read(&mut buf),
        )
        .await;

        let Ok(Ok(n)) = read_result else {
            break;
        };
        if n == 0 {
            break;
        }

        let chunk = buf[..n].to_vec();
        let Some(mut session) = session_slot.take() else {
            break;
        };
        let (returned, out) = tokio::task::spawn_blocking(move || {
            let out = session.feed(&chunk);
            (session, out)
        })
        .await
        .map_err(|_| "sieve session worker failed")?;
        *session_slot = Some(returned);
        if !out.is_empty() {
            stream
                .write_all(&out)
                .await
                .map_err(|_| "sieve write failed")?;
            stream.flush().await.map_err(|_| "sieve flush failed")?;
        }
        if session_slot.as_mut().is_some_and(Session::take_starttls) {
            return Ok(SieveLoopEnd::StartTls);
        }
    }
    Ok(SieveLoopEnd::Closed)
}

#[cfg(test)]
mod library_sync_tests {
    use super::*;

    fn signed_in() -> Session<InMemoryAuthenticator, Utf8ScriptValidator> {
        let mut session = Session::new(
            Limits::default(),
            InMemoryAuthenticator::new().add_user("alice@example.test", "secret"),
            Utf8ScriptValidator,
        )
        .unwrap()
        .with_tls_policy(true, true);
        let plain = base64::engine::general_purpose::STANDARD
            .encode("alice@example.test\0alice@example.test\0secret");
        let reply = session.feed(format!("AUTHENTICATE \"PLAIN\" \"{plain}\"\r\n").as_bytes());
        assert!(String::from_utf8_lossy(&reply).contains("OK"));
        session
    }

    fn put(
        session: &mut Session<InMemoryAuthenticator, Utf8ScriptValidator>,
        name: &str,
        body: &str,
    ) {
        let wire = format!("PUTSCRIPT \"{name}\" {{{}+}}\r\n{body}\r\n", body.len());
        let reply = String::from_utf8_lossy(&session.feed(wire.as_bytes())).into_owned();
        assert!(reply.starts_with("OK"), "{reply}");
    }

    #[test]
    fn inactive_scripts_and_the_active_name_survive_the_session() {
        let root = tempfile::tempdir().unwrap();
        let library = crate::sieve_store::SieveLibrary::shared(root.path()).unwrap();

        let mut first = signed_in().with_backend(LibrarySync::new(library.clone()));
        let plain = base64::engine::general_purpose::STANDARD
            .encode("alice@example.test\0alice@example.test\0secret");
        // Verify pipelined AUTHENTICATE + LISTSCRIPTS works in a single feed.
        let mut pipelined = Session::new(
            Limits::default(),
            InMemoryAuthenticator::new().add_user("alice@example.test", "secret"),
            Utf8ScriptValidator,
        )
        .unwrap()
        .with_tls_policy(true, true)
        .with_backend(LibrarySync::new(library.clone()));
        put(&mut first, "draft", "discard;\n");
        put(&mut first, "main", "keep;\n");
        let reply = String::from_utf8_lossy(&first.feed(b"SETACTIVE \"main\"\r\n")).into_owned();
        assert!(reply.starts_with("OK"), "{reply}");
        drop(first);

        let reply = String::from_utf8_lossy(
            &pipelined
                .feed(format!("AUTHENTICATE \"PLAIN\" \"{plain}\"\r\nLISTSCRIPTS\r\n").as_bytes()),
        )
        .into_owned();
        assert!(reply.contains("\"draft\""), "{reply}");
        assert!(reply.contains("\"main\" ACTIVE"), "{reply}");
        assert_eq!(
            pipelined.store().list(),
            vec![("draft", false), ("main", true)]
        );
        assert_eq!(
            pipelined.store().get("draft"),
            Some(b"discard;\n".as_slice())
        );
        assert_eq!(
            library.read("alice@example.test").unwrap().as_deref(),
            Some("keep;\n")
        );
    }

    #[test]
    fn backend_save_failure_returns_no_and_reverts_memory() {
        struct FailingBackend;
        impl ScriptBackend for FailingBackend {
            fn load(&mut self, _: &str) -> Result<LoadedScripts, &'static str> {
                Ok((None, Vec::new()))
            }
            fn save(
                &mut self,
                _: &str,
                _: Option<(&str, &[u8])>,
                _: &[(String, Vec<u8>)],
            ) -> Result<(), &'static str> {
                Err("save failed")
            }
        }
        let mut session = signed_in().with_backend(FailingBackend);
        let wire = b"PUTSCRIPT \"s\" {5+}\r\nkeep;\r\n";
        let reply = String::from_utf8_lossy(&session.feed(wire)).into_owned();
        assert!(reply.starts_with("NO"), "{reply}");
        assert!(session.store().is_empty());
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn logins_are_throttled_before_the_password_check_and_audited() {
        let throttle = Arc::new(
            crate::failure_throttle::FailureThrottle::new(2, std::time::Duration::from_secs(60))
                .unwrap(),
        );
        let auditor = Arc::new(crate::login_audit::LoginAuditor::default());
        let guard = LoginGuard {
            peer: Some("198.51.100.7".parse().unwrap()),
            auditor: Some(auditor.clone()),
            throttle: Some(throttle),
            secure: Default::default(),
        };
        let calls = std::cell::Cell::new(0);
        let wrong = || {
            calls.set(calls.get() + 1);
            (Verdict::Failure, None)
        };
        assert_eq!(guard.run("ann", wrong), None);
        assert_eq!(guard.run("ann", wrong), None);
        // Third attempt: refused without reaching the passdb, even if right.
        let right = || {
            calls.set(calls.get() + 1);
            (Verdict::Success, Some("ann@example.test".to_owned()))
        };
        assert_eq!(guard.run("ann", right), None);
        assert_eq!(calls.get(), 2);
        assert_eq!(auditor.counters().sieve_failure, 3);
        // An unavailable backend is not held against the client.
        let other = LoginGuard {
            peer: Some("192.0.2.8".parse().unwrap()),
            ..guard.clone()
        };
        for _ in 0..3 {
            assert_eq!(guard_unavailable(&other), None);
        }
        assert_eq!(
            other.run("bob", || (
                Verdict::Success,
                Some("bob@example.test".into())
            )),
            Some("bob@example.test".into())
        );
    }

    fn guard_unavailable(guard: &LoginGuard) -> Option<String> {
        guard.run("bob", || (Verdict::Unavailable, None))
    }
}
