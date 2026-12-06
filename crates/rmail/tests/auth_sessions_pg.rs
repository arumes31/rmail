//! Fresh-PostgreSQL contract for state shared by instances on one database
//! (migration 55): two-factor enable, webmail session revocations,
//! login-failure counters and IMAP bans.
//!
//! Runs only with the isolated lab roles:
//! `RMAIL_TEST_MIGRATOR_URL`, `RMAIL_TEST_APP_URL`, `RMAIL_TEST_DOVECOT_URL`.

use std::time::Duration;

use rmail::admin_session::AdminUserLookup;
use rmail::admin_users::{PgAdminUsers, hash_password};
use rmail::failure_throttle::{FailureThrottle, LoginKeys};
use sqlx::postgres::PgPoolOptions;

async fn pool(name: &str) -> sqlx::PgPool {
    let url = std::env::var(name).unwrap_or_else(|_| panic!("missing {name}"));
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&url)
        .await
        .expect("isolated pool")
}

#[tokio::test]
#[ignore = "requires fresh isolated PostgreSQL and service-role env"]
async fn shared_auth_state_postgres_contract() {
    let migrator_url = std::env::var("RMAIL_TEST_MIGRATOR_URL").expect("migrator URL");
    rmail::migration::run(&migrator_url)
        .await
        .expect("migrations");
    let owner = pool("RMAIL_TEST_MIGRATOR_URL").await;
    let app = pool("RMAIL_TEST_APP_URL").await;
    let dovecot = pool("RMAIL_TEST_DOVECOT_URL").await;

    // Two-factor enable only wins while none is set.
    sqlx::query("INSERT INTO rmail.admin_users(username,password_hash) VALUES('totp-race',$1)")
        .bind(hash_password(b"totp race password").unwrap())
        .execute(&owner)
        .await
        .unwrap();
    let admins = PgAdminUsers::new(app.clone());
    const FIRST: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const SECOND: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    assert_eq!(
        admins.set_totp("totp-race", Some(FIRST.into())).await,
        Ok(true)
    );
    assert_eq!(
        admins.set_totp("totp-race", Some(SECOND.into())).await,
        Ok(false),
        "a concurrent enable cannot replace the enrolled secret"
    );
    assert_eq!(admins.totp("totp-race").await, Ok(Some(FIRST.into())));
    assert_eq!(admins.set_totp("totp-race", None).await, Ok(true));
    assert_eq!(
        admins.set_totp("totp-race", Some(SECOND.into())).await,
        Ok(true)
    );

    // Revocations: every older session except the kept one, or one by id.
    let revoked = |id: &'static str, created_ms: i64| {
        let app = app.clone();
        async move {
            sqlx::query_scalar::<_, bool>("SELECT rmail.webmail_session_revoked($1,$2,$3)")
                .bind("ann@example.test")
                .bind(id)
                .bind(created_ms)
                .fetch_one(&app)
                .await
                .unwrap()
        }
    };
    let now_ms: i64 =
        sqlx::query_scalar("SELECT (extract(epoch FROM clock_timestamp())*1000)::bigint")
            .fetch_one(&app)
            .await
            .unwrap();
    assert!(!revoked("aa", now_ms - 1000).await);
    sqlx::query("SELECT rmail.webmail_session_revoke('ann@example.test','','bb',3600)")
        .execute(&app)
        .await
        .unwrap();
    assert!(revoked("aa", now_ms - 1000).await, "older sessions end");
    assert!(!revoked("bb", now_ms - 1000).await, "the kept one stays");
    assert!(!revoked("cc", now_ms + 60_000).await, "newer sessions stay");
    assert!(
        revoked("dd", now_ms + 500).await,
        "a session from a clock running slightly ahead still ends"
    );
    // A second sign-out-everywhere keeping another session adds to the first.
    sqlx::query("SELECT rmail.webmail_session_revoke('ann@example.test','','aa',3600)")
        .execute(&app)
        .await
        .unwrap();
    assert!(
        revoked("aa", now_ms - 1000).await,
        "still ended by the first"
    );
    assert!(revoked("bb", now_ms - 1000).await, "ended by the second");
    sqlx::query("SELECT rmail.webmail_session_revoke('ann@example.test','cc','',3600)")
        .execute(&app)
        .await
        .unwrap();
    assert!(revoked("cc", now_ms + 60_000).await);
    // Only the service role, and only through the functions.
    assert!(
        sqlx::query("SELECT * FROM rmail.webmail_session_revocations")
            .execute(&app)
            .await
            .is_err()
    );
    assert!(
        sqlx::query("SELECT rmail.webmail_session_revoke('x@y','','',1)")
            .execute(&dovecot)
            .await
            .is_err()
    );

    // Two instances (throttles) share one failure budget.
    let first = FailureThrottle::new(3, Duration::from_secs(600)).unwrap();
    let second = FailureThrottle::new(3, Duration::from_secs(600)).unwrap();
    first.share(app.clone(), "contract");
    second.share(app.clone(), "contract");
    let keys = LoginKeys::new(Some("192.0.2.7".parse().unwrap()), "bob@example.test");
    let now = rmail::failure_throttle::now_ms();
    for throttle in [&first, &second, &first] {
        throttle.reserve_login_shared(&keys, now).await.unwrap();
    }
    assert!(
        second.reserve_login_shared(&keys, now).await.is_err(),
        "three failures on two instances reach the limit of three"
    );
    // A success on either instance clears the client and login pair.
    first.succeed_login(&keys);
    let mut cleared = false;
    for _ in 0..200 {
        if second.reserve_login_shared(&keys, now).await.is_ok() {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(cleared, "the shared undo arrives");
    // Single keys (admin authenticator codes) share one budget too.
    for throttle in [&first, &second, &first] {
        assert!(throttle.reserve_shared("totp:bob", now).await.unwrap());
    }
    assert!(
        second.reserve_shared("totp:bob", now).await.is_err(),
        "three codes on two instances reach the limit of three"
    );
    // A verifier error gives the attempt back on every instance.
    second.release_shared("totp:bob", true);
    let mut released = false;
    for _ in 0..200 {
        if first.reserve_shared("totp:bob", now).await.is_ok() {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(released, "the shared release arrives");
    first.clear_shared("totp:bob");
    let mut reset = false;
    for _ in 0..200 {
        if second.reserve_shared("totp:bob", now).await.is_ok() {
            reset = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(reset, "a success resets the shared count");
    assert!(
        sqlx::query("SELECT * FROM rmail.login_failures")
            .execute(&app)
            .await
            .is_err()
    );

    // Bans: the limit holds across instances, a ban answers every caller,
    // and lifting it is shared too.
    let fail = || {
        let app = app.clone();
        async move {
            sqlx::query_scalar::<_, Option<i64>>(
                "SELECT rmail.login_ban_failure('198.51.100.9'::inet,3,600,3600)",
            )
            .fetch_one(&app)
            .await
            .unwrap()
        }
    };
    assert_eq!(fail().await, None);
    assert_eq!(fail().await, None);
    let until = fail().await.expect("banned at the third failure");
    assert_eq!(fail().await, Some(until), "still banned, not counted again");
    let active: Vec<(String, i64)> = sqlx::query_as("SELECT * FROM rmail.login_bans_active()")
        .fetch_all(&app)
        .await
        .unwrap();
    assert_eq!(active, vec![("198.51.100.9".to_owned(), until)]);
    let lifted: bool = sqlx::query_scalar("SELECT rmail.login_ban_lift('198.51.100.9'::inet)")
        .fetch_one(&app)
        .await
        .unwrap();
    assert!(lifted);
    assert_eq!(fail().await, None, "a lifted ban starts over");

    // Password spraying (migration 57): the exemption check and the ban are
    // one statement. A client that signed in recently is never banned.
    sqlx::query("SELECT rmail.login_known_ip_touch('198.51.100.30'::inet)")
        .execute(&app)
        .await
        .unwrap();
    let spray_ban = |peer: &'static str| {
        let app = app.clone();
        async move {
            sqlx::query_scalar::<_, Option<i64>>("SELECT rmail.login_spray_ban($1::inet,86400,30)")
                .bind(peer)
                .fetch_one(&app)
                .await
                .unwrap()
        }
    };
    assert_eq!(spray_ban("198.51.100.30").await, None, "exempt");
    let until = spray_ban("198.51.100.31").await.expect("banned");
    let active: Vec<(String, i64)> = sqlx::query_as("SELECT * FROM rmail.login_bans_active()")
        .fetch_all(&app)
        .await
        .unwrap();
    assert!(active.contains(&("198.51.100.31".to_owned(), until)));
    assert!(!active.iter().any(|(peer, _)| peer == "198.51.100.30"));
    assert!(
        sqlx::query("SELECT * FROM rmail.login_known_ips")
            .execute(&app)
            .await
            .is_err(),
        "the table itself is closed to the app role"
    );
}
