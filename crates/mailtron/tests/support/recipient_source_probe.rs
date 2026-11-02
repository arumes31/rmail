//! Actual PG observations against every explicitly accounted Source case.
//! Source-only hooks and declared bounded deviations are not parity passes.
use mailtron::{
    envelope_address::{EnvelopeProfile, parse_envelope},
    smtp_auth::{
        RecipientError, RecipientLimits, RecipientRejection, RecipientResolution,
        RecipientTargetKind, SmtpAuthPolicy, SmtpAuthenticator,
    },
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgConnection;
use std::collections::BTreeSet;

const FIXTURE: &[u8] = include_bytes!("../fixtures/legacy-recipient-reference.json");
const FIXTURE_SHA: &str = "ea575ab7d67413ba86d015a4623b92d772ce483616f72289b29db17972e14ad4";
const PRINCIPAL: &str = "principal@auth.recipient-source.invalid";
const AUTH_DOMAIN: &str = "auth.recipient-source.invalid";
const HASH: &str = "$6$MailtronTest$CDf1EsS1JQHCMCbqPlUbCYMDvVHvCbIo02hJ7CCAeX10fLrxtIekp8Q65jIo2hNeOYHzMcjUDELXa1.Dwn8s60";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    Parity,
    RewriteRejection,
    BoundedExpansion,
    BoundedCycle,
    BackendFailure,
    SourceOnly,
}

fn classify(name: &str) -> Class {
    match name {
        "local-mailbox"
        | "external-relay-false"
        | "external-relay-true"
        | "external-relay-1"
        | "external-relay-\"true\""
        | "unknown-user"
        | "disabled-domain"
        | "disabled-user"
        | "internal-only-false"
        | "internal-only-true"
        | "discard"
        | "plus-strip"
        | "plus-before-force-route"
        | "dmarc-before-forward"
        | "dmarc-disabled-domain"
        | "forward-external-before-existing-user"
        | "forward-local-before-existing-user"
        | "forward-local-disabled-target"
        | "self-forward-existing-user"
        | "catchall-missing"
        | "catchall-disabled-user"
        | "non-redirect-mailbox-with-target"
        | "alias-external"
        | "alias-duplicates"
        | "alias-ordered"
        | "recursive-disabled-target"
        | "recursive-internal-target"
        | "recursive-discard-target"
        | "recursive-no-plus-strip"
        | "wildcard-includes-status-flags"
        | "deferred-db"
        | "idn-ace-domain-fallback"
        | "recursive-disabled-domain-target"
        | "recursive-force-route-still-expands-alias"
        | "direct-force-route-skips-alias"
        | "domain-flags-null"
        | "domain-flags-absent"
        | "user-flags-null"
        | "user-flags-absent"
        | "wildcard-null-and-absent-redirect-only"
        | "forward-raw-uppercase-domain"
        | "forward-unicode-domain-ace-fallback"
        | "direct-input-null-path"
        | "direct-input-bare-postmaster"
        | "catchall-source-route"
        | "catchall-254-byte-target" => Class::Parity,
        "direct-input-quoted-plus"
        | "quoted-plus-existing-user"
        | "catchall-255-byte-target"
        | "catchall-prebracketed-target" => Class::RewriteRejection,
        "alias-bad-and-valid"
        | "alias-empty"
        | "alias-null"
        | "alias-whitespace"
        | "wildcard-empty" => Class::BoundedExpansion,
        "alias-self-loop" | "alias-two-node-loop" => Class::BoundedCycle,
        "wildcard-lookup-error"
        | "db-error-domain-no-row"
        | "db-error-domain-with-row"
        | "db-error-user-no-row"
        | "db-error-user-with-row" => Class::BackendFailure,
        "srs-address-selection"
        | "mixed-discard-local-remote"
        | "valid-then-rejected-then-data"
        | "mx-discard"
        | "mx-local-lmtp"
        | "mx-force"
        | "mx-force-default-port"
        | "mx-remote"
        | "mx-specific-route"
        | "mx-wildcard-route"
        | "mx-route-default-port"
        | "mx-quoted-route"
        | "mx-blank-stops-following"
        | "relay-config-reload"
        | "mail-local-source"
        | "mail-remote-source"
        | "backend-raw-null-domain-row"
        | "backend-raw-null-user-row"
        | "direct-input-null"
        | "routes-malformed-no-hostport"
        | "routes-malformed-null-entry"
        | "bounce-without-discard-note"
        | "bounce-with-discard-note" => Class::SourceOnly,
        _ => panic!("unaccounted recipient Source case: {name}"),
    }
}

fn class_index(class: Class) -> usize {
    match class {
        Class::Parity => 0,
        Class::RewriteRejection => 1,
        Class::BoundedExpansion => 2,
        Class::BoundedCycle => 3,
        Class::BackendFailure => 4,
        Class::SourceOnly => 5,
    }
}

fn text<'a>(row: &'a Value, field: &str) -> Option<&'a str> {
    match row.get(field) {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value),
        _ => panic!("unsupported Source text fixture type: {field}"),
    }
}

fn flag(row: &Value, field: &str) -> Option<bool> {
    match row.get(field) {
        None | Some(Value::Null) => None,
        Some(Value::Number(value)) if value.as_i64() == Some(0) => Some(false),
        Some(Value::Number(value)) if value.as_i64() == Some(1) => Some(true),
        _ => panic!("unsupported Source flag fixture type: {field}"),
    }
}

// Interpolated SQL uses only fixed test-owned view identifiers. All fixture
// text, synthetic passwords and numeric identities use bound parameters.
async fn execute(owner: &mut PgConnection, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(owner)
        .await
        .unwrap_or_else(|error| {
            panic!(
                "recipient Source fixture write failed, SQLSTATE {:?}",
                error.as_database_error().and_then(|e| e.code())
            )
        });
}

async fn prepare(owner: &mut PgConnection) -> (i64, i64) {
    execute(owner, "BEGIN; CREATE TABLE mailtron.recipient_source_saved_activation AS SELECT generation_id FROM mailtron.identity_activation WHERE singleton; CREATE TABLE mailtron.recipient_source_saved_policy AS SELECT * FROM mailtron.smtp_recipient_policy; DELETE FROM mailtron.smtp_recipient_policy; INSERT INTO mailtron.smtp_recipient_policy(singleton,enabled,profile,source_key,authenticated_relay,policy_version) VALUES(true,true,'LegacyRecipientV1','synthetic-recipient-source-corpus',false,1)").await;
    let import: i64 = sqlx::query_scalar("INSERT INTO mailtron.identity_imports(source_key,codec_version,descriptor,fingerprint,table_count,row_count) VALUES('synthetic-recipient-source-corpus',1,decode('00','hex'),decode(repeat('00',32),'hex'),3,9) RETURNING id")
        .fetch_one(&mut *owner).await.expect("synthetic recipient Source import identity");
    sqlx::query("INSERT INTO mailtron.identity_import_rows(import_id,table_ordinal,ordinal,payload) SELECT $1,t,n,decode('00','hex') FROM (VALUES(0::bigint,2::bigint),(1,5),(2,2)) AS slots(t,total) CROSS JOIN LATERAL generate_series(0::bigint,total-1) n")
        .bind(import).execute(&mut *owner).await.expect("synthetic recipient source ordinal slots");
    let generation: i64 = sqlx::query_scalar("INSERT INTO mailtron.identity_generations(import_id,mapping,projection_version,domain_count,user_count,status) VALUES($1,decode('00','hex'),1,1,1,'active') RETURNING id")
        .bind(import).fetch_one(&mut *owner).await.expect("synthetic recipient Source generation");
    sqlx::query("INSERT INTO mailtron.identity_domains(generation_id,import_id,source_table_ordinal,source_row_ordinal,name,disabled,forward,force_route,domain_bin) VALUES($1,$2,2,0,$3,false,false,false,false)")
        .bind(generation).bind(import).bind(AUTH_DOMAIN).execute(&mut *owner).await.expect("synthetic recipient auth domain");
    sqlx::query("INSERT INTO mailtron.identity_users(generation_id,import_id,source_table_ordinal,source_row_ordinal,address,username,password,home,domain_name,uid,gid,disabled,redirect_only,discard,internal_only) VALUES($1,$2,2,1,$3,'principal',$4,'/synthetic',$5,10001,10001,false,false,false,false)")
        .bind(generation).bind(import).bind(PRINCIPAL).bind(HASH).bind(AUTH_DOMAIN).execute(&mut *owner).await.expect("synthetic recipient auth account");
    sqlx::query("UPDATE mailtron.identity_activation SET generation_id=$1 WHERE singleton")
        .bind(generation)
        .execute(&mut *owner)
        .await
        .expect("synthetic recipient Source activation");
    execute(owner, "COMMIT").await;
    (import, generation)
}

async fn load_case(owner: &mut PgConnection, input: &Value, import: i64, generation: i64) {
    let domains = input["domains"].as_array().expect("Source domains");
    let users = input["users"].as_array().expect("Source users");
    assert!(
        domains.len() <= 2 && users.len() <= 5,
        "new fixture requires explicit raw slot admission"
    );
    execute(owner, "BEGIN").await;
    sqlx::query("DELETE FROM mailtron.identity_users WHERE generation_id=$1 AND address<>$2")
        .bind(generation)
        .bind(PRINCIPAL)
        .execute(&mut *owner)
        .await
        .expect("replace only own recipient rows");
    sqlx::query("DELETE FROM mailtron.identity_domains WHERE generation_id=$1 AND name<>$2")
        .bind(generation)
        .bind(AUTH_DOMAIN)
        .execute(&mut *owner)
        .await
        .expect("replace only own recipient domains");
    for (ordinal, row) in domains.iter().enumerate() {
        let name = text(row, "name").expect("Source domain name");
        assert_ne!(
            name, AUTH_DOMAIN,
            "Source dataset collided with separate auth principal"
        );
        sqlx::query("INSERT INTO mailtron.identity_domains(generation_id,import_id,source_table_ordinal,source_row_ordinal,name,disabled,forward,forward_domain,force_route,force_route_host,domain_bin,domain_bin_address) VALUES($1,$2,0,$3,$4,$5,$6,$7,$8,$9,$10,$11)")
            .bind(generation).bind(import).bind(ordinal as i64).bind(name)
            .bind(flag(row,"disabled")).bind(flag(row,"forward")).bind(text(row,"forwardDomain"))
            .bind(flag(row,"forceRoute")).bind(text(row,"forceRouteHost"))
            .bind(flag(row,"domainBin")).bind(text(row,"domainBinAddress"))
            .execute(&mut *owner).await.expect("project Source recipient domain fields");
    }
    for (ordinal, row) in users.iter().enumerate() {
        let address = text(row, "address").expect("Source user address");
        assert_ne!(
            address, PRINCIPAL,
            "Source dataset collided with separate auth principal"
        );
        let username = address.rsplit_once('@').map_or(address, |(user, _)| user);
        sqlx::query("INSERT INTO mailtron.identity_users(generation_id,import_id,source_table_ordinal,source_row_ordinal,address,username,password,home,domain_name,uid,gid,disabled,redirect_only,redirect_to_legacy,discard,internal_only) VALUES($1,$2,1,$3,$4,$5,'non-auth-recipient','/synthetic',$6,10001,10001,$7,$8,$9,$10,$11)")
            .bind(generation).bind(import).bind(ordinal as i64).bind(address).bind(username)
            .bind(text(row,"domainName")).bind(flag(row,"disabled")).bind(flag(row,"redirectOnly"))
            .bind(text(row,"redirectTo")).bind(flag(row,"discard")).bind(flag(row,"internalOnly"))
            .execute(&mut *owner).await.expect("project Source recipient user fields");
    }
    // The Source checks === true, rather than JavaScript truthiness, here.
    sqlx::query("UPDATE mailtron.smtp_recipient_policy SET authenticated_relay=$1")
        .bind(input["relaying"].as_bool() == Some(true))
        .execute(&mut *owner)
        .await
        .expect("explicit Source-shaped relay policy");
    sqlx::query(
        "UPDATE mailtron.identity_generations SET domain_count=$1,user_count=$2 WHERE id=$3",
    )
    .bind(domains.len() as i64 + 1)
    .bind(users.len() as i64 + 1)
    .bind(generation)
    .execute(&mut *owner)
    .await
    .expect("synthetic generation actual row counts");
    execute(owner, "COMMIT").await;
}

fn assert_parity(case: &Value, actual: RecipientResolution) {
    let name = case["name"].as_str().expect("Source name");
    assert_eq!(
        case["outcome"], "completed",
        "ordinary Source case did not complete: {name}"
    );
    let next = case["events"]
        .as_array()
        .expect("Source events")
        .iter()
        .find(|event| event["event"] == "next")
        .expect("Source RCPT callback")["args"]
        .as_array()
        .expect("Source callback args");
    let targets = case["action_results"][0]["notes"]["new_rcpt_to"]
        .as_array()
        .expect("Source RCPT targets");
    match next.first().and_then(Value::as_i64) {
        None => {
            assert!(
                next.is_empty() && targets.is_empty(),
                "Source continuation must retain no replacement targets: {name}"
            );
            assert!(
                matches!(actual, RecipientResolution::NotLocal),
                "Source plugin CONT differs: {name}"
            );
        }
        Some(902) => {
            assert!(
                targets.is_empty(),
                "Source rejection unexpectedly has targets: {name}"
            );
            let expected = match name {
                "disabled-domain" | "dmarc-disabled-domain" => RecipientRejection::DisabledDomain,
                "unknown-user" | "disabled-user" => RecipientRejection::UnknownUser,
                "internal-only-false" => RecipientRejection::InternalOnly,
                _ => panic!("unaccounted Source rejection: {name}"),
            };
            assert!(
                matches!(actual, RecipientResolution::Rejected(reason) if reason == expected),
                "Source rejection differs: {name}"
            );
        }
        Some(906) => {
            let RecipientResolution::Resolved(plan) = actual else {
                panic!("Source target resolution differs: {name}")
            };
            let expected: Vec<&str> = targets
                .iter()
                .map(|target| target["$address"].as_str().expect("actual Source address"))
                .collect();
            let observed: Vec<&str> = plan
                .targets()
                .iter()
                .map(|target| target.address())
                .collect();
            assert_eq!(
                observed, expected,
                "actual Source ordered targets/duplicates differ: {name}"
            );
            assert!(plan.policy_version() > 0 && plan.routing_version() > 0);
            assert_eq!(plan.execution_profile(), "LegacyRecipientBoundedV1");
            for (target, source) in plan.targets().iter().zip(targets) {
                let expected_kind = if name == "discard" {
                    RecipientTargetKind::Discard
                } else if name == "dmarc-before-forward" {
                    RecipientTargetKind::DmarcReports
                } else if case["input"]["domains"]
                    .as_array()
                    .expect("Source domains")
                    .iter()
                    .any(|domain| domain["name"] == source["host"])
                {
                    RecipientTargetKind::LocalDomain
                } else {
                    RecipientTargetKind::Remote
                };
                assert_eq!(
                    target.kind(),
                    expected_kind,
                    "Source-shaped target domain role differs: {name}"
                );
                let expected_route = match name {
                    "plus-before-force-route" | "direct-force-route-skips-alias" => {
                        case["input"]["domains"][0]["forceRouteHost"].as_str()
                    }
                    _ => None,
                };
                assert_eq!(
                    target.force_route_host(),
                    expected_route,
                    "direct force route evidence differs: {name}"
                );
            }
        }
        _ => panic!("unsupported Source callback code: {name}"),
    }
}

fn assert_source_only(case: &Value) {
    let name = case["name"].as_str().expect("Source name");
    let input = &case["input"];
    match name {
        "direct-input-null" => {
            assert!(input["recipient"].is_null());
            assert_eq!(case["outcome"], "source_exception");
            assert_eq!(case["error"]["$error"], "TypeError");
        }
        "routes-malformed-no-hostport" | "routes-malformed-null-entry" => {
            assert_eq!(case["outcome"], "source_exception");
            assert!(input["routes"].is_array());
        }
        "backend-raw-null-domain-row" | "backend-raw-null-user-row" => {
            assert_eq!(case["outcome"], "completed");
            let overrides = input["db_row_overrides"]
                .as_object()
                .expect("Source backend row override");
            assert_eq!(overrides.len(), 1);
            assert!(overrides.values().all(Value::is_null));
        }
        "srs-address-selection" => {
            assert_eq!(case["outcome"], "completed");
            assert!(input["srsed"].is_string());
        }
        "mixed-discard-local-remote" | "valid-then-rejected-then-data" => {
            assert_eq!(case["outcome"], "completed");
            assert!(
                input["recipients"]
                    .as_array()
                    .expect("Source mixed transaction")
                    .len()
                    > 1
            );
            assert!(
                case["action_results"]
                    .as_array()
                    .expect("Source mixed transitions")
                    .len()
                    > 1
            );
        }
        "mail-local-source" | "mail-remote-source" => {
            assert_eq!(case["outcome"], "completed");
            assert!(input["sender"].is_string());
        }
        "bounce-without-discard-note" | "bounce-with-discard-note" => {
            assert_eq!(case["outcome"], "completed");
            assert!(input["bounce_notes"].is_object());
        }
        "mx-discard"
        | "mx-local-lmtp"
        | "mx-force"
        | "mx-force-default-port"
        | "mx-remote"
        | "mx-specific-route"
        | "mx-wildcard-route"
        | "mx-route-default-port"
        | "mx-quoted-route"
        | "mx-blank-stops-following"
        | "relay-config-reload" => {
            assert_eq!(case["outcome"], "completed");
            assert!(input["mx_domain"].is_string());
        }
        _ => panic!("unaccounted Source-only component: {name}"),
    }
}

fn assert_source_rewrite_rejection(case: &Value) {
    let name = case["name"].as_str().expect("Source name");
    assert_eq!(
        case["outcome"], "completed",
        "Source rewrite failure must reach the hook callback: {name}"
    );
    let callback = case["events"]
        .as_array()
        .expect("Source events")
        .iter()
        .find(|event| event["event"] == "next")
        .expect("Source rewrite rejection callback");
    assert_eq!(
        callback["args"][0], 902,
        "Source rewrite rejection must actually DENY: {name}"
    );
    let targets = case["action_results"][0]["notes"]["new_rcpt_to"]
        .as_array()
        .expect("Source rewrite targets");
    assert!(
        targets.is_empty(),
        "Source rewrite rejection must retain no replacement targets: {name}"
    );
}

async fn cleanup(owner: &mut PgConnection, import: i64, generation: i64) {
    execute(owner, "BEGIN; UPDATE mailtron.identity_activation SET generation_id=(SELECT generation_id FROM mailtron.recipient_source_saved_activation) WHERE singleton; DELETE FROM mailtron.smtp_recipient_policy; INSERT INTO mailtron.smtp_recipient_policy SELECT * FROM mailtron.recipient_source_saved_policy").await;
    let restored: bool = sqlx::query_scalar("SELECT (SELECT count(*)=1 FROM mailtron.recipient_source_saved_activation) AND (SELECT bool_and(a.generation_id IS NOT DISTINCT FROM s.generation_id) FROM mailtron.identity_activation a CROSS JOIN mailtron.recipient_source_saved_activation s WHERE a.singleton) AND (SELECT count(*) FROM mailtron.smtp_recipient_policy)=(SELECT count(*) FROM mailtron.recipient_source_saved_policy) AND NOT EXISTS(SELECT 1 FROM mailtron.recipient_source_saved_policy s LEFT JOIN mailtron.smtp_recipient_policy p ON p.singleton=s.singleton WHERE ROW(s.enabled,s.profile,s.source_key,s.authenticated_relay) IS DISTINCT FROM ROW(p.enabled,p.profile,p.source_key,p.authenticated_relay))")
        .fetch_one(&mut *owner).await.expect("original activation and raw recipient policy restoration");
    assert!(
        restored,
        "original activation/policy values must be restored without rewinding issued tokens"
    );
    sqlx::query("DELETE FROM mailtron.identity_users WHERE generation_id=$1")
        .bind(generation)
        .execute(&mut *owner)
        .await
        .expect("remove own Source recipient users");
    sqlx::query("DELETE FROM mailtron.identity_domains WHERE generation_id=$1")
        .bind(generation)
        .execute(&mut *owner)
        .await
        .expect("remove own Source recipient domains");
    sqlx::query("DELETE FROM mailtron.identity_generations WHERE id=$1 AND import_id=$2")
        .bind(generation)
        .bind(import)
        .execute(&mut *owner)
        .await
        .expect("remove own Source generation");
    sqlx::query("DELETE FROM mailtron.identity_import_rows WHERE import_id=$1")
        .bind(import)
        .execute(&mut *owner)
        .await
        .expect("remove own Source raw slots");
    sqlx::query("DELETE FROM mailtron.identity_imports WHERE id=$1")
        .bind(import)
        .execute(&mut *owner)
        .await
        .expect("remove own Source import");
    let removed: bool = sqlx::query_scalar("SELECT NOT EXISTS(SELECT 1 FROM mailtron.identity_users WHERE generation_id=$1) AND NOT EXISTS(SELECT 1 FROM mailtron.identity_domains WHERE generation_id=$1) AND NOT EXISTS(SELECT 1 FROM mailtron.identity_generations WHERE id=$1) AND NOT EXISTS(SELECT 1 FROM mailtron.identity_import_rows WHERE import_id=$2) AND NOT EXISTS(SELECT 1 FROM mailtron.identity_imports WHERE id=$2)")
        .bind(generation).bind(import).fetch_one(&mut *owner).await.expect("own Source fixture cleanup observation");
    assert!(
        removed,
        "only the separate Source fixture must be completely removed"
    );
    execute(owner, "DROP TABLE mailtron.recipient_source_saved_activation; DROP TABLE mailtron.recipient_source_saved_policy; COMMIT").await;
}

pub async fn run(owner: &mut PgConnection) {
    let sha: String = Sha256::digest(FIXTURE)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(sha, FIXTURE_SHA, "actual Source fixture changed");
    let fixture: Value = serde_json::from_slice(FIXTURE).expect("actual recipient Source fixture");
    let cases = fixture["cases"]
        .as_array()
        .expect("all actual Source cases");
    assert_eq!(cases.len(), 85);
    assert_eq!(fixture["case_count"], 85);
    assert_eq!(
        fixture["counts"],
        serde_json::json!({"completed":80,"source_exception":3,"harness_limit":2})
    );
    let mut seen = BTreeSet::new();
    let mut counts = [0; 6];
    // Account for every name before any database mutation or partial success.
    for case in cases {
        let name = case["name"].as_str().expect("actual Source case name");
        assert!(seen.insert(name), "duplicate Source case name: {name}");
        counts[class_index(classify(name))] += 1;
    }
    assert_eq!(
        counts,
        [46, 4, 5, 2, 5, 23],
        "explicit85case accounting changed"
    );
    let (import, generation) = prepare(owner).await;
    let auth = SmtpAuthenticator::new(
        &std::env::var("MAILTRON_TEST_APP_URL").expect("isolated Source PG URL"),
        SmtpAuthPolicy::default(),
    )
    .expect("actual Source PG authenticator");
    let grant = auth
        .authenticate_grant(PRINCIPAL, b"Mailtron-synthetic-login-42")
        .await
        .expect("actual Source PG password verification")
        .expect("actual Source PG grant");
    let mut completed = [0; 6];
    for case in cases {
        let name = case["name"].as_str().expect("Source name");
        let class = classify(name);
        if class == Class::SourceOnly {
            assert_source_only(case);
        } else {
            load_case(owner, &case["input"], import, generation).await;
            let recipient =
                text(&case["input"], "recipient").expect("typed resolver input must be string");
            let envelope =
                parse_envelope(recipient, EnvelopeProfile::Strict).unwrap_or_else(|error| {
                    panic!("actual Source input parse mismatch for {name}: {error:?}")
                });
            // PostgreSQL has no SQLite callback(error,row) result. Deliberate
            // ACL failure is a real, differently positioned backend error; it
            // proves fail-closed behavior, not exact backend-role parity.
            let denied_view = if class == Class::BackendFailure {
                assert!(case["input"]["db_errors"].is_object());
                let view = if name.starts_with("db-error-domain-") {
                    "identity_recipient_domains"
                } else {
                    "identity_recipient_users"
                };
                execute(
                    owner,
                    &format!("REVOKE SELECT ON mailtron.{view} FROM mailtron_app"),
                )
                .await;
                Some(view)
            } else {
                None
            };
            let result = auth
                .inspect_recipient(
                    &grant,
                    &envelope,
                    EnvelopeProfile::Strict,
                    RecipientLimits::default(),
                )
                .await;
            // Restore actual privileges before ANY assertion on the result.
            if let Some(view) = denied_view {
                execute(
                    owner,
                    &format!("GRANT SELECT ON mailtron.{view} TO mailtron_app"),
                )
                .await;
            }
            match class {
                Class::Parity => assert_parity(
                    case,
                    result.unwrap_or_else(|error| {
                        panic!("ordinary Source resolver failed for {name}: {error:?}")
                    }),
                ),
                Class::RewriteRejection
                | Class::BoundedExpansion
                | Class::BoundedCycle
                | Class::BackendFailure => {
                    let expected = match class {
                        Class::BoundedCycle => {
                            assert_eq!(
                                case["outcome"], "harness_limit",
                                "Source cycle is harness exhaustion, not DENY"
                            );
                            RecipientError::Cycle
                        }
                        Class::BackendFailure => RecipientError::Unavailable,
                        Class::RewriteRejection => {
                            assert_source_rewrite_rejection(case);
                            RecipientError::InvalidExpansion
                        }
                        _ if name == "wildcard-empty" => RecipientError::EmptyExpansion,
                        _ => RecipientError::InvalidExpansion,
                    };
                    match result {
                        Err(error) => assert_eq!(
                            error, expected,
                            "declared mapping/deviation differs: {name}"
                        ),
                        Ok(_) => panic!(
                            "bounded mapping must not produce successful recipient observation: {name}"
                        ),
                    }
                }
                Class::SourceOnly => unreachable!("Source-only cases do not execute the resolver"),
            }
        }
        completed[class_index(class)] += 1;
        println!("recipient-source case={name} class={class:?} completed=true");
    }
    assert_eq!(
        completed, counts,
        "every accounted Source case must finish its declared check"
    );
    cleanup(owner, import, generation).await;
    println!(
        "recipient-source summary: all85accounted; ordinaryPGparity46; SourceRewriteRejectionMapping4; boundedMalformed5; boundedCycle2; actualPGBackendFailure5; SourceOnlyPending23; actualPGResolverCases62; noSMTPorQueueAcceptanceClaim"
    );
}
