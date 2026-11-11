//! the legacy server SMTP routing configuration module.
//!
//! Provides typed, reversible parsing, validation, lookup, and export of the legacy server
//! SMTP routing definitions.
//!
//! # Format
//! One route per line; empty lines are ignored.
//! Syntax: `[domainSelector]:relayHost[;port][|username|password]`
//!
//! - An empty `domainSelector` indicates the default route.
//! - If no empty `domainSelector` is explicitly defined, the first route serves as the default.
//! - Port defaults to 25 and is omitted during export.
//! - Authentication is present when a username is specified.
//! - Domain selector and relay host must not contain `:` or `;`.
//! - Username must not contain `|`.
//! - Passwords are treated as opaque bounded strings and may contain `|`.
//! - Disabled routes are retained in memory but omitted upon export.
//! - Order of routes is preserved.
//! - Credential fields are redacted in `Debug` and `Display` implementations.

#![forbid(unsafe_code)]

use std::fmt;

/// Maximum allowable length for a domain selector (RFC 1035 / 5321).
pub const MAX_DOMAIN_SELECTOR_LEN: usize = 253;

/// Maximum allowable length for a relay host name or address.
pub const MAX_RELAY_HOST_LEN: usize = 255;

/// Maximum allowable length for a relay username.
pub const MAX_USERNAME_LEN: usize = 256;

/// Maximum allowable length for a relay password.
pub const MAX_PASSWORD_LEN: usize = 1024;

/// Default SMTP port when unspecified.
pub const DEFAULT_SMTP_PORT: u16 = 25;

/// Error encountered while parsing or exporting SMTP routing definitions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpRouteError {
    /// Line syntax is malformed (e.g. missing `:` separator).
    MalformedLine { line: usize, details: String },
    /// Relay host is empty or contains forbidden characters.
    InvalidRelayHost { line: usize, details: String },
    /// Domain selector contains forbidden characters or exceeds length limits.
    InvalidDomainSelector { line: usize, details: String },
    /// Port is out of range 1..=65535 or not a valid number.
    InvalidPort { line: usize, details: String },
    /// Authentication block is malformed (e.g. missing second `|` delimiter).
    MalformedAuth { line: usize, details: String },
    /// Username is empty, contains forbidden characters, or exceeds length limit.
    InvalidUsername { line: usize, details: String },
    /// Password exceeds length limit or contains forbidden control characters.
    InvalidPassword { line: usize, details: String },
    /// A domain selector is defined more than once.
    DuplicateDomainSelector { line: usize, selector: String },
    /// Input contains forbidden control characters.
    ControlCharacter { line: usize, field: &'static str },
}

impl SmtpRouteError {
    /// 1-based line or entry index where the error occurred.
    pub fn line(&self) -> usize {
        match *self {
            Self::MalformedLine { line, .. }
            | Self::InvalidRelayHost { line, .. }
            | Self::InvalidDomainSelector { line, .. }
            | Self::InvalidPort { line, .. }
            | Self::MalformedAuth { line, .. }
            | Self::InvalidUsername { line, .. }
            | Self::InvalidPassword { line, .. }
            | Self::DuplicateDomainSelector { line, .. }
            | Self::ControlCharacter { line, .. } => line,
        }
    }
}

impl fmt::Display for SmtpRouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLine { line, details } => {
                write!(f, "line {line}: malformed route definition: {details}")
            }
            Self::InvalidRelayHost { line, details } => {
                write!(f, "line {line}: invalid relay host: {details}")
            }
            Self::InvalidDomainSelector { line, details } => {
                write!(f, "line {line}: invalid domain selector: {details}")
            }
            Self::InvalidPort { line, details } => {
                write!(f, "line {line}: invalid port: {details}")
            }
            Self::MalformedAuth { line, details } => {
                write!(f, "line {line}: malformed auth credentials: {details}")
            }
            Self::InvalidUsername { line, details } => {
                write!(f, "line {line}: invalid username: {details}")
            }
            Self::InvalidPassword { line, details } => {
                write!(f, "line {line}: invalid password: {details}")
            }
            Self::DuplicateDomainSelector { line, selector } => {
                if selector.is_empty() {
                    write!(f, "line {line}: duplicate default route definition")
                } else {
                    write!(f, "line {line}: duplicate domain selector '{selector}'")
                }
            }
            Self::ControlCharacter { line, field } => {
                write!(f, "line {line}: forbidden control character in {field}")
            }
        }
    }
}

impl std::error::Error for SmtpRouteError {}

/// Authentication credentials for an SMTP relay.
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpAuth {
    pub username: String,
    pub password: String,
}

impl SmtpAuth {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: password.into(),
        }
    }
}

impl fmt::Debug for SmtpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for SmtpAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}|***", self.username)
    }
}

/// A typed the legacy server SMTP route entry.
#[derive(Clone, PartialEq, Eq)]
pub struct SmtpRoute {
    /// Domain selector for this route. `None` or `Some("")` represents the default route.
    pub domain_selector: Option<String>,
    /// Hostname or IP address of the target relay.
    pub relay_host: String,
    /// Target SMTP port (defaults to 25).
    pub port: u16,
    /// Optional authentication credentials.
    pub auth: Option<SmtpAuth>,
    /// Whether this route is disabled. Disabled routes are omitted on export.
    pub disabled: bool,
}

impl SmtpRoute {
    /// Create a new enabled route with default port 25 and no authentication.
    pub fn new(
        domain_selector: Option<impl Into<String>>,
        relay_host: impl Into<String>,
    ) -> Result<Self, SmtpRouteError> {
        let selector = domain_selector.map(Into::into);
        let host = relay_host.into();
        let route = Self {
            domain_selector: selector,
            relay_host: host,
            port: DEFAULT_SMTP_PORT,
            auth: None,
            disabled: false,
        };
        route.validate(1)?;
        Ok(route)
    }

    /// Set a custom port for this route.
    pub fn with_port(mut self, port: u16) -> Result<Self, SmtpRouteError> {
        if port == 0 {
            return Err(SmtpRouteError::InvalidPort {
                line: 1,
                details: "port must be between 1 and 65535".to_string(),
            });
        }
        self.port = port;
        Ok(self)
    }

    /// Set authentication credentials for this route.
    pub fn with_auth(
        mut self,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Result<Self, SmtpRouteError> {
        let auth = SmtpAuth::new(username, password);
        self.auth = Some(auth);
        self.validate(1)?;
        Ok(self)
    }

    /// Set whether this route is disabled.
    pub fn set_disabled(&mut self, disabled: bool) {
        self.disabled = disabled;
    }

    /// Returns `true` if this route is disabled.
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }

    /// Returns `true` if this route is the default route (empty or `None` selector).
    pub fn is_default(&self) -> bool {
        self.domain_selector
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    }

    /// Returns the domain selector string if specified, or `None` if default.
    pub fn domain_selector(&self) -> Option<&str> {
        match self.domain_selector.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(s),
            _ => None,
        }
    }

    /// Returns the relay host.
    pub fn relay_host(&self) -> &str {
        &self.relay_host
    }

    /// Returns the target port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the authentication configuration if configured.
    pub fn auth(&self) -> Option<&SmtpAuth> {
        self.auth.as_ref()
    }

    /// Validate route constraints, returning a 1-based error if invalid.
    pub fn validate(&self, line: usize) -> Result<(), SmtpRouteError> {
        // Domain selector validation
        if let Some(selector) = self.domain_selector() {
            if selector.len() > MAX_DOMAIN_SELECTOR_LEN {
                return Err(SmtpRouteError::InvalidDomainSelector {
                    line,
                    details: format!(
                        "domain selector exceeds maximum length of {MAX_DOMAIN_SELECTOR_LEN} characters"
                    ),
                });
            }
            if selector.contains(':') || selector.contains(';') {
                return Err(SmtpRouteError::InvalidDomainSelector {
                    line,
                    details: "domain selector must not contain ':' or ';'".to_string(),
                });
            }
            for ch in selector.chars() {
                if is_control_char(ch) {
                    return Err(SmtpRouteError::ControlCharacter {
                        line,
                        field: "domain selector",
                    });
                }
            }
        }

        // Relay host validation
        let host = self.relay_host.trim();
        if host.is_empty() {
            return Err(SmtpRouteError::InvalidRelayHost {
                line,
                details: "relay host cannot be empty".to_string(),
            });
        }
        if host.len() > MAX_RELAY_HOST_LEN {
            return Err(SmtpRouteError::InvalidRelayHost {
                line,
                details: format!(
                    "relay host exceeds maximum length of {MAX_RELAY_HOST_LEN} characters"
                ),
            });
        }
        if host.contains(':') || host.contains(';') {
            return Err(SmtpRouteError::InvalidRelayHost {
                line,
                details: "relay host must not contain ':' or ';'".to_string(),
            });
        }
        for ch in host.chars() {
            if is_control_char(ch) {
                return Err(SmtpRouteError::ControlCharacter {
                    line,
                    field: "relay host",
                });
            }
        }

        // Port validation
        if self.port == 0 {
            return Err(SmtpRouteError::InvalidPort {
                line,
                details: "port must be between 1 and 65535".to_string(),
            });
        }

        // Authentication validation
        if let Some(auth) = &self.auth {
            if auth.username.is_empty() {
                return Err(SmtpRouteError::InvalidUsername {
                    line,
                    details: "username cannot be empty when auth is configured".to_string(),
                });
            }
            if auth.username.len() > MAX_USERNAME_LEN {
                return Err(SmtpRouteError::InvalidUsername {
                    line,
                    details: format!(
                        "username exceeds maximum length of {MAX_USERNAME_LEN} characters"
                    ),
                });
            }
            if auth.username.contains('|') {
                return Err(SmtpRouteError::InvalidUsername {
                    line,
                    details: "username must not contain '|'".to_string(),
                });
            }
            for ch in auth.username.chars() {
                if is_control_char(ch) {
                    return Err(SmtpRouteError::ControlCharacter {
                        line,
                        field: "username",
                    });
                }
            }

            if auth.password.len() > MAX_PASSWORD_LEN {
                return Err(SmtpRouteError::InvalidPassword {
                    line,
                    details: format!(
                        "password exceeds maximum length of {MAX_PASSWORD_LEN} characters"
                    ),
                });
            }
            for ch in auth.password.chars() {
                if is_control_char(ch) {
                    return Err(SmtpRouteError::ControlCharacter {
                        line,
                        field: "password",
                    });
                }
            }
        }

        Ok(())
    }
}

impl fmt::Debug for SmtpRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpRoute")
            .field("domain_selector", &self.domain_selector)
            .field("relay_host", &self.relay_host)
            .field("port", &self.port)
            .field("auth", &self.auth)
            .field("disabled", &self.disabled)
            .finish()
    }
}

impl fmt::Display for SmtpRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let selector = self.domain_selector().unwrap_or("");
        let port_part = if self.port != DEFAULT_SMTP_PORT {
            format!(";{}", self.port)
        } else {
            String::new()
        };
        let auth_part = if let Some(auth) = &self.auth {
            format!("|{}|***", auth.username)
        } else {
            String::new()
        };
        write!(f, "{}:{}{port_part}{auth_part}", selector, self.relay_host)
    }
}

/// An ordered collection of typed the legacy server SMTP routes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SmtpRoutes {
    routes: Vec<SmtpRoute>,
}

impl SmtpRoutes {
    /// Create a new empty routes list.
    pub fn new() -> Self {
        Self { routes: Vec::new() }
    }

    /// Reference to the internal routes slice.
    pub fn routes(&self) -> &[SmtpRoute] {
        &self.routes
    }

    /// Mutable reference to the internal routes vector.
    pub fn routes_mut(&mut self) -> &mut Vec<SmtpRoute> {
        &mut self.routes
    }

    /// Returns the number of routes.
    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Returns `true` if there are no routes.
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    /// Append a new route to the collection, verifying validation and uniqueness.
    pub fn add_route(&mut self, route: SmtpRoute) -> Result<(), SmtpRouteError> {
        let line = self.routes.len() + 1;
        route.validate(line)?;

        // Check for duplicate selector
        let target_selector = route.domain_selector();
        for existing in &self.routes {
            let existing_selector = existing.domain_selector();
            match (target_selector, existing_selector) {
                (None, None) => {
                    return Err(SmtpRouteError::DuplicateDomainSelector {
                        line,
                        selector: String::new(),
                    });
                }
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {
                    return Err(SmtpRouteError::DuplicateDomainSelector {
                        line,
                        selector: a.to_string(),
                    });
                }
                _ => {}
            }
        }

        self.routes.push(route);
        Ok(())
    }

    /// Retrieve the default route.
    ///
    /// the legacy server convention:
    /// - An explicit route with an empty domain selector is the default route.
    /// - If no route has an empty domain selector, the first route in the list is the default.
    /// - Returns `None` if the list is empty.
    pub fn default_route(&self) -> Option<&SmtpRoute> {
        self.routes
            .iter()
            .find(|r| r.is_default())
            .or_else(|| self.routes.first())
    }

    /// Look up the appropriate route for a destination domain.
    ///
    /// # Case Behavior & Fallback
    /// Domain selectors are evaluated using ASCII case-insensitivity (e.g. `EXAMPLE.COM`
    /// matches a selector configured as `example.com`).
    ///
    /// If an enabled route with a matching domain selector exists, it is returned.
    /// If no domain-specific route matches, the call falls back to the default route
    /// (via `default_route()`), provided the default route is not disabled.
    /// If no route matches and no active default route is available, returns `None`.
    pub fn route_for_domain(&self, domain: &str) -> Option<&SmtpRoute> {
        let trimmed_domain = domain.trim();

        // 1. Try matching enabled domain-specific routes (case-insensitive)
        if let Some(route) = self.routes.iter().find(|r| {
            !r.disabled
                && r.domain_selector()
                    .is_some_and(|s| s.eq_ignore_ascii_case(trimmed_domain))
        }) {
            return Some(route);
        }

        // 2. Fall back to default route if enabled
        match self.default_route() {
            Some(default) if !default.disabled => Some(default),
            _ => None,
        }
    }

    /// Validate all routes in the collection, ensuring field constraints and selector uniqueness.
    pub fn validate(&self) -> Result<(), SmtpRouteError> {
        for (idx, route) in self.routes.iter().enumerate() {
            let line = idx + 1;
            route.validate(line)?;

            // Check duplicates against previous routes
            let current_selector = route.domain_selector();
            for prior in &self.routes[..idx] {
                let prior_selector = prior.domain_selector();
                match (current_selector, prior_selector) {
                    (None, None) => {
                        return Err(SmtpRouteError::DuplicateDomainSelector {
                            line,
                            selector: String::new(),
                        });
                    }
                    (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {
                        return Err(SmtpRouteError::DuplicateDomainSelector {
                            line,
                            selector: a.to_string(),
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
}

impl IntoIterator for SmtpRoutes {
    type Item = SmtpRoute;
    type IntoIter = std::vec::IntoIter<SmtpRoute>;

    fn into_iter(self) -> Self::IntoIter {
        self.routes.into_iter()
    }
}

impl<'a> IntoIterator for &'a SmtpRoutes {
    type Item = &'a SmtpRoute;
    type IntoIter = std::slice::Iter<'a, SmtpRoute>;

    fn into_iter(self) -> Self::IntoIter {
        self.routes.iter()
    }
}

impl fmt::Debug for SmtpRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpRoutes")
            .field("routes", &self.routes)
            .finish()
    }
}

impl fmt::Display for SmtpRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, route) in self.routes.iter().enumerate() {
            if i > 0 {
                writeln!(f)?;
            }
            write!(f, "{route}")?;
        }
        Ok(())
    }
}

/// Helper function to check if a character is an ASCII control character.
#[inline]
fn is_control_char(c: char) -> bool {
    let u = c as u32;
    u <= 0x1f || u == 0x7f
}

/// Parse a multi-line the legacy server SMTP routing configuration string into typed `SmtpRoutes`.
///
/// Ignores empty or whitespace-only lines while preserving 1-based line numbering for error reporting.
pub fn parse_definition(input: &str) -> Result<SmtpRoutes, SmtpRouteError> {
    let mut routes = SmtpRoutes::new();

    for (idx, raw_line) in input.lines().enumerate() {
        let line_num = idx + 1;
        let line = raw_line.trim_end_matches(['\r', '\n']);

        // Empty lines are ignored
        if line.trim().is_empty() {
            continue;
        }

        let route = parse_route_line(line, line_num)?;

        // Duplicate selector check
        let target_selector = route.domain_selector();
        for existing in &routes.routes {
            let existing_selector = existing.domain_selector();
            match (target_selector, existing_selector) {
                (None, None) => {
                    return Err(SmtpRouteError::DuplicateDomainSelector {
                        line: line_num,
                        selector: String::new(),
                    });
                }
                (Some(a), Some(b)) if a.eq_ignore_ascii_case(b) => {
                    return Err(SmtpRouteError::DuplicateDomainSelector {
                        line: line_num,
                        selector: a.to_string(),
                    });
                }
                _ => {}
            }
        }

        routes.routes.push(route);
    }

    Ok(routes)
}

/// Parse a single route line: `[domainSelector]:relayHost[;port][|username|password]`.
fn parse_route_line(line: &str, line_num: usize) -> Result<SmtpRoute, SmtpRouteError> {
    // 1. Separate domainSelector and the remainder at the first `:`
    let (selector_part, remainder) =
        line.split_once(':')
            .ok_or_else(|| SmtpRouteError::MalformedLine {
                line: line_num,
                details: "missing ':' separating domain selector and relay host".to_string(),
            })?;

    let domain_selector = {
        let trimmed = selector_part.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    };

    // 2. Separate host/port from optional auth at the first `|`
    let (host_port_part, auth) = match remainder.split_once('|') {
        Some((hp, auth_remainder)) => {
            // auth_remainder should contain username|password
            let (username, password) =
                auth_remainder
                    .split_once('|')
                    .ok_or_else(|| SmtpRouteError::MalformedAuth {
                        line: line_num,
                        details: "missing second '|' separating username and password".to_string(),
                    })?;

            (
                hp,
                Some(SmtpAuth {
                    username: username.to_string(),
                    password: password.to_string(),
                }),
            )
        }
        None => (remainder, None),
    };

    // 3. Separate relayHost from optional port at `;`
    let (relay_host, port) = match host_port_part.split_once(';') {
        Some((h, p_str)) => {
            let trimmed_host = h.trim();
            let trimmed_port = p_str.trim();

            if trimmed_port.is_empty() {
                return Err(SmtpRouteError::InvalidPort {
                    line: line_num,
                    details: "port number cannot be empty after ';'".to_string(),
                });
            }

            let parsed_port =
                trimmed_port
                    .parse::<u16>()
                    .map_err(|_| SmtpRouteError::InvalidPort {
                        line: line_num,
                        details: format!("invalid port number '{trimmed_port}'"),
                    })?;

            if parsed_port == 0 {
                return Err(SmtpRouteError::InvalidPort {
                    line: line_num,
                    details: "port must be between 1 and 65535".to_string(),
                });
            }

            (trimmed_host.to_string(), parsed_port)
        }
        None => (host_port_part.trim().to_string(), DEFAULT_SMTP_PORT),
    };

    let route = SmtpRoute {
        domain_selector,
        relay_host,
        port,
        auth,
        disabled: false,
    };

    route.validate(line_num)?;
    Ok(route)
}

/// Export typed `SmtpRoutes` to the canonical the legacy server text format.
///
/// - Disabled routes are omitted.
/// - Order of routes is preserved.
/// - Port defaults to 25 and is omitted during export.
/// - Returns a 1-based error if any route fails validation.
pub fn export_definition(routes: &SmtpRoutes) -> Result<String, SmtpRouteError> {
    routes.validate()?;

    let mut output = String::new();
    for route in &routes.routes {
        // Disabled routes are not exported
        if route.disabled {
            continue;
        }

        let selector = route.domain_selector().unwrap_or("");
        output.push_str(selector);
        output.push(':');
        output.push_str(route.relay_host());

        if route.port != DEFAULT_SMTP_PORT {
            output.push(';');
            output.push_str(&route.port.to_string());
        }

        if let Some(auth) = &route.auth {
            output.push('|');
            output.push_str(&auth.username);
            output.push('|');
            output.push_str(&auth.password);
        }

        output.push('\n');
    }

    Ok(output)
}

/// Convenience round-trip helper: parses the input definition and exports the result.
pub fn round_trip(input: &str) -> Result<String, SmtpRouteError> {
    let routes = parse_definition(input)?;
    export_definition(&routes)
}
