extern crate rmail;

use rmail::smtp_routes::{
    SmtpRoute, SmtpRouteError, SmtpRoutes, export_definition, parse_definition, round_trip,
};

#[test]
fn test_default_route() {
    let input = ":relay.example.com";
    let routes = parse_definition(input).expect("valid default route");
    assert_eq!(routes.len(), 1);

    let route = &routes.routes()[0];
    assert!(route.is_default());
    assert_eq!(route.domain_selector(), None);
    assert_eq!(route.relay_host(), "relay.example.com");
    assert_eq!(route.port(), 25);
    assert!(route.auth().is_none());
    assert!(!route.is_disabled());

    // default_route() returns this route
    let default = routes.default_route().expect("default route exists");
    assert_eq!(default.relay_host(), "relay.example.com");

    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(exported, ":relay.example.com\n");
}

#[test]
fn test_domain_route() {
    let input = "example.com:mail.example.com";
    let routes = parse_definition(input).expect("valid domain route");
    assert_eq!(routes.len(), 1);

    let route = &routes.routes()[0];
    assert!(!route.is_default());
    assert_eq!(route.domain_selector(), Some("example.com"));
    assert_eq!(route.relay_host(), "mail.example.com");
    assert_eq!(route.port(), 25);
    assert!(route.auth().is_none());

    // Lookup for domain
    let matched = routes
        .route_for_domain("example.com")
        .expect("matched domain");
    assert_eq!(matched.relay_host(), "mail.example.com");

    // Lookup for non-matching domain falls back to first route as default
    let fallback = routes
        .route_for_domain("other.com")
        .expect("fallback to first route");
    assert_eq!(fallback.relay_host(), "mail.example.com");

    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(exported, "example.com:mail.example.com\n");
}

#[test]
fn test_custom_port() {
    let input = "example.com:relay.example.com;587\n:backup.relay.org;2525";
    let routes = parse_definition(input).expect("valid routes with ports");
    assert_eq!(routes.len(), 2);

    assert_eq!(routes.routes()[0].port(), 587);
    assert_eq!(routes.routes()[1].port(), 2525);

    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(
        exported,
        "example.com:relay.example.com;587\n:backup.relay.org;2525\n"
    );

    // Port 25 should be omitted on export even if explicitly specified in input
    let explicit_25 = "example.com:relay.example.com;25";
    let routes_25 = parse_definition(explicit_25).expect("valid port 25");
    assert_eq!(routes_25.routes()[0].port(), 25);
    let exported_25 = export_definition(&routes_25).expect("export succeeds");
    assert_eq!(exported_25, "example.com:relay.example.com\n");
}

#[test]
fn test_auth() {
    let input = ":relay.example.com;587|myuser|secretpass";
    let routes = parse_definition(input).expect("valid route with auth");
    assert_eq!(routes.len(), 1);

    let route = &routes.routes()[0];
    let auth = route.auth().expect("auth is present");
    assert_eq!(auth.username, "myuser");
    assert_eq!(auth.password, "secretpass");

    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(exported, ":relay.example.com;587|myuser|secretpass\n");
}

#[test]
fn test_password_containing_pipe() {
    let input = ":relay.example.com;465|operator|my|complex|pass|word|123#";
    let routes = parse_definition(input).expect("valid route with pipe in password");
    assert_eq!(routes.len(), 1);

    let route = &routes.routes()[0];
    let auth = route.auth().expect("auth is present");
    assert_eq!(auth.username, "operator");
    assert_eq!(auth.password, "my|complex|pass|word|123#");

    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(
        exported,
        ":relay.example.com;465|operator|my|complex|pass|word|123#\n"
    );

    // Round-trip verification
    let re_parsed = parse_definition(&exported).expect("round trip re-parse");
    assert_eq!(
        re_parsed.routes()[0].auth().unwrap().password,
        "my|complex|pass|word|123#"
    );
}

#[test]
fn test_empty_lines() {
    let input = r#"

example.com:relay1.example.com

   
:default.relay.org;587|user|pass


"#;
    let routes = parse_definition(input).expect("skips empty and whitespace lines");
    assert_eq!(routes.len(), 2);
    assert_eq!(routes.routes()[0].domain_selector(), Some("example.com"));
    assert_eq!(routes.routes()[1].domain_selector(), None);

    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(
        exported,
        "example.com:relay1.example.com\n:default.relay.org;587|user|pass\n"
    );
}

#[test]
fn test_disabled_export() {
    let mut routes = SmtpRoutes::new();

    let route1 = SmtpRoute::new(Some("domain1.com"), "relay1.com").unwrap();
    let mut route2 = SmtpRoute::new(Some("domain2.com"), "relay2.com").unwrap();
    route2.set_disabled(true);
    let route3 = SmtpRoute::new(None::<&str>, "relay3.com").unwrap();

    routes.add_route(route1).unwrap();
    routes.add_route(route2).unwrap();
    routes.add_route(route3).unwrap();

    assert_eq!(routes.len(), 3);
    assert!(routes.routes()[1].is_disabled());

    // Export must omit disabled route2 and preserve order of route1 and route3
    let exported = export_definition(&routes).expect("export succeeds");
    assert_eq!(exported, "domain1.com:relay1.com\n:relay3.com\n");
}

#[test]
fn test_malformed_lines() {
    // Missing colon
    let err = parse_definition("missing_colon_relay.com").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::MalformedLine { .. }));

    // Empty relay host
    let err = parse_definition("example.com:").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::InvalidRelayHost { .. }));

    // Invalid port (0)
    let err = parse_definition("example.com:relay.com;0").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::InvalidPort { .. }));

    // Non-numeric port
    let err = parse_definition("example.com:relay.com;xyz").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::InvalidPort { .. }));

    // Port > 65535
    let err = parse_definition("example.com:relay.com;70000").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::InvalidPort { .. }));

    // Auth missing second delimiter
    let err = parse_definition("example.com:relay.com|useronly").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::MalformedAuth { .. }));

    // Username empty
    let err = parse_definition("example.com:relay.com||pass").unwrap_err();
    assert_eq!(err.line(), 1);
    assert!(matches!(err, SmtpRouteError::InvalidUsername { .. }));

    // Control character in relay host on line 3
    let input = "route1.com:relay1.com\n\nroute2.com:re\x07lay2.com\n";
    let err = parse_definition(input).unwrap_err();
    assert_eq!(err.line(), 3);
    assert!(matches!(err, SmtpRouteError::ControlCharacter { .. }));
}

#[test]
fn test_duplicate_selectors() {
    // Duplicate default route
    let input = ":relay1.com\n:relay2.com";
    let err = parse_definition(input).unwrap_err();
    assert_eq!(err.line(), 2);
    assert!(matches!(
        err,
        SmtpRouteError::DuplicateDomainSelector { line: 2, .. }
    ));

    // Duplicate domain selector (exact)
    let input = "example.com:relay1.com\nexample.com:relay2.com";
    let err = parse_definition(input).unwrap_err();
    assert_eq!(err.line(), 2);
    assert!(matches!(
        err,
        SmtpRouteError::DuplicateDomainSelector { line: 2, .. }
    ));

    // Duplicate domain selector (case-insensitive)
    let input = "EXAMPLE.COM:relay1.com\nexample.com:relay2.com";
    let err = parse_definition(input).unwrap_err();
    assert_eq!(err.line(), 2);
    assert!(matches!(
        err,
        SmtpRouteError::DuplicateDomainSelector { line: 2, .. }
    ));
}

#[test]
fn test_case_behavior() {
    let input =
        "example.com:mail.example.com;587\nSUB.DOMAIN.ORG:mail.sub.org\n:fallback.relay.com";
    let routes = parse_definition(input).expect("parse succeeds");

    // Case-insensitive lookup matches
    let r1 = routes
        .route_for_domain("EXAMPLE.COM")
        .expect("case-insensitive match");
    assert_eq!(r1.relay_host(), "mail.example.com");

    let r2 = routes
        .route_for_domain("sub.domain.org")
        .expect("case-insensitive match");
    assert_eq!(r2.relay_host(), "mail.sub.org");

    // Unknown domain falls back to default route
    let r3 = routes
        .route_for_domain("unrelated.net")
        .expect("fallback to default");
    assert_eq!(r3.relay_host(), "fallback.relay.com");
}

#[test]
fn test_round_trip() {
    let canonical = "example.com:relay1.org\nsub.example.com:relay2.org;587\n:default.relay.org;465|admin|p|a|s|s\n";
    let out = round_trip(canonical).expect("round trip succeeds");
    assert_eq!(out, canonical);

    // Parsing the output yields identical routes
    let original = parse_definition(canonical).unwrap();
    let re_parsed = parse_definition(&out).unwrap();
    assert_eq!(original, re_parsed);
}

#[test]
fn test_credential_redaction() {
    let secret = "VERY_CONFIDENTIAL_PASSWORD_987#";
    let route = SmtpRoute::new(Some("corp.com"), "smtp.corp.com")
        .unwrap()
        .with_port(587)
        .unwrap()
        .with_auth("corp_user", secret)
        .unwrap();

    let debug_route = format!("{route:?}");
    let display_route = format!("{route}");

    assert!(
        !debug_route.contains(secret),
        "Debug output must not contain plaintext password"
    );
    assert!(
        !display_route.contains(secret),
        "Display output must not contain plaintext password"
    );
    assert!(debug_route.contains("[REDACTED]"));
    assert!(display_route.contains("***"));

    let mut routes = SmtpRoutes::new();
    routes.add_route(route).unwrap();

    let debug_routes = format!("{routes:?}");
    let display_routes = format!("{routes}");

    assert!(
        !debug_routes.contains(secret),
        "Routes Debug output must not contain plaintext password"
    );
    assert!(
        !display_routes.contains(secret),
        "Routes Display output must not contain plaintext password"
    );
}
