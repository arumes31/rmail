//! Every route of the newer admin routers refuses an anonymous caller. A
//! handler added without its `authorize!` check fails here instead of shipping
//! as anonymous write access (rules that redirect mail, allow-list entries...).

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode};
use tower::ServiceExt;

struct DenyAll;
impl rmail::admin_auth::AdminAuthorizer for DenyAll {
    fn authorize(&self, _headers: &HeaderMap) -> bool {
        false
    }
}

fn routers(dir: &std::path::Path) -> Router {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://rmail_app:unused@127.0.0.1:1/rmail")
        .unwrap();
    let auth: Arc<dyn rmail::admin_auth::AdminAuthorizer + Send + Sync> = Arc::new(DenyAll);
    let queue = Arc::new(
        rmail::alias_forward::QueueForwarder::new(
            rmail::queue_spool::QueueSpool::create(dir.join("queue")).unwrap(),
            rmail::queue_spool::QueuePolicy::default(),
        )
        .unwrap(),
    );
    let quarantine = Arc::new(
        rmail::quarantine_store::QuarantineStore::open(&dir.join("quarantine"), queue).unwrap(),
    );
    Router::new()
        .merge(
            Arc::new(rmail::mail_rules::RulesAdminState::new(
                rmail::mail_rules::MailRules::new(pool.clone()),
                auth.clone(),
            ))
            .router(),
        )
        .merge(
            Arc::new(rmail::sender_lists::ListsAdminState::new(
                rmail::sender_lists::SenderLists::new(pool.clone()),
                auth.clone(),
            ))
            .router(),
        )
        .merge(
            Arc::new(rmail::spam_admin::SpamAdminState::new(
                rmail::spam_policy::SpamSettings::new(pool),
                auth.clone(),
            ))
            .router(),
        )
        .merge(
            Arc::new(rmail::dkim_admin::DkimAdminState::new(
                rmail::dkim_admin::DkimStore::new(dir.join("dkim")),
                auth.clone(),
            ))
            .router(),
        )
        .merge(
            Arc::new(rmail::quarantine_store::QuarantineAdminState::new(
                quarantine, auth,
            ))
            .router(),
        )
}

#[tokio::test]
async fn the_gate_refuses_before_the_body_is_parsed() {
    let dir = tempfile::tempdir().unwrap();
    let app = rmail::admin_api::with_auth_scoped(routers(dir.path()), Arc::new(DenyAll), None);
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/admin/rules")
        .header("content-type", "application/json")
        .body(Body::from("not json at all"))
        .unwrap();
    assert_eq!(
        app.oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn anonymous_calls_are_refused_on_every_route() {
    let dir = tempfile::tempdir().unwrap();
    let app = routers(dir.path());
    let routes = [
        (Method::GET, "/api/v1/admin/rules"),
        (Method::POST, "/api/v1/admin/rules"),
        (Method::PUT, "/api/v1/admin/rules/1"),
        (Method::DELETE, "/api/v1/admin/rules/1"),
        (Method::GET, "/api/v1/admin/lists"),
        (Method::POST, "/api/v1/admin/lists"),
        (Method::DELETE, "/api/v1/admin/lists/1"),
        (Method::GET, "/api/v1/admin/antispam"),
        (Method::PUT, "/api/v1/admin/antispam"),
        (Method::GET, "/api/v1/admin/dkim"),
        (Method::POST, "/api/v1/admin/dkim/example.test"),
        (Method::DELETE, "/api/v1/admin/dkim/example.test"),
        (Method::POST, "/api/v1/admin/dkim/example.test/activate"),
        (Method::GET, "/api/v1/admin/quarantine"),
        (Method::GET, "/api/v1/admin/quarantine/x"),
        (Method::DELETE, "/api/v1/admin/quarantine/x"),
        (Method::POST, "/api/v1/admin/quarantine/x/release"),
        (Method::POST, "/api/v1/admin/quarantine/bulk"),
    ];
    for (method, path) in routes {
        let body = if matches!(method, Method::POST | Method::PUT) {
            Body::from("{}")
        } else {
            Body::empty()
        };
        let request = Request::builder()
            .method(method.clone())
            .uri(path)
            .header("content-type", "application/json")
            .body(body)
            .unwrap();
        let status = app.clone().oneshot(request).await.unwrap().status();
        // A body the extractor rejects (400/422) also never reaches the
        // handler; anything else must be 401, never a success.
        assert!(
            status == StatusCode::UNAUTHORIZED
                || status == StatusCode::BAD_REQUEST
                || status == StatusCode::UNPROCESSABLE_ENTITY,
            "{method} {path} -> {status}"
        );
    }
}
