//! Admin view of calendar and address book sharing across all mailboxes.
//! Shares live with each collection (`.shares.json`, see [`crate::dav_server`]);
//! users manage their own through the webmail, the admin sees and changes all.
//!
//! ```text
//! GET    /api/v1/admin/sharing   {"shares":[{"owner","kind","collection","address","write"}]}
//! PUT    /api/v1/admin/sharing   {"owner","kind","collection","address","write"}  add or change
//! DELETE /api/v1/admin/sharing   {"owner","kind","collection","address"}          revoke
//! ```
//! `kind` is `calendar` or `contacts`.

use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::admin_audit::{Client, client_ip};
use crate::admin_auth::AdminAuthorizer;
use crate::dav_server::{Kind, Share};

pub struct SharingAdminState {
    root: PathBuf,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl SharingAdminState {
    pub fn new(root: PathBuf, authorizer: Arc<dyn AdminAuthorizer + Send + Sync>) -> Self {
        Self { root, authorizer }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(
                "/api/v1/admin/sharing",
                get(list).put(upsert).delete(revoke),
            )
            .with_state(self)
    }
}

#[derive(Deserialize)]
struct ShareRequest {
    owner: String,
    kind: String,
    collection: String,
    address: String,
    #[serde(default)]
    write: bool,
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Calendar => "calendar",
        Kind::Contacts => "contacts",
    }
}

/// Validated (owner, kind, collection, address) or the reason for a 400.
fn parse(request: &ShareRequest) -> Result<(String, Kind, String, String), &'static str> {
    let kind = match request.kind.as_str() {
        "calendar" => Kind::Calendar,
        "contacts" => Kind::Contacts,
        _ => return Err("kind must be calendar or contacts"),
    };
    let owner = request.owner.trim().to_ascii_lowercase();
    let address = request.address.trim().to_ascii_lowercase();
    let is_address = |a: &str| a.contains('@') && crate::dav_server::valid_segment(a);
    if !is_address(&owner) || !is_address(&address) || owner == address {
        return Err("owner and address must be two different mailbox addresses");
    }
    if !crate::dav_server::valid_segment(&request.collection) {
        return Err("invalid collection name");
    }
    Ok((owner, kind, request.collection.clone(), address))
}

async fn list(State(state): State<Arc<SharingAdminState>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let root = state.root.clone();
    let found = tokio::task::spawn_blocking(move || crate::dav_server::all_shares(&root))
        .await
        .unwrap_or_default();
    let shares: Vec<_> = found
        .into_iter()
        .flat_map(|(owner, kind, collection, list)| {
            list.into_iter().map(move |share| {
                json!({ "owner": owner, "kind": kind_name(kind), "collection": collection,
                        "address": share.address, "write": share.write })
            })
        })
        .collect();
    Json(json!({ "shares": shares })).into_response()
}

async fn upsert(
    State(state): State<Arc<SharingAdminState>>,
    client: Client,
    headers: HeaderMap,
    Json(request): Json<ShareRequest>,
) -> Response {
    change(state, client, headers, request, true).await
}

async fn revoke(
    State(state): State<Arc<SharingAdminState>>,
    client: Client,
    headers: HeaderMap,
    Json(request): Json<ShareRequest>,
) -> Response {
    change(state, client, headers, request, false).await
}

async fn change(
    state: Arc<SharingAdminState>,
    client: Client,
    headers: HeaderMap,
    request: ShareRequest,
    add: bool,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let (owner, kind, collection, address) = match parse(&request) {
        Ok(parsed) => parsed,
        Err(message) => return reply(StatusCode::BAD_REQUEST, message),
    };
    let root = state.root.clone();
    let write = request.write;
    let audit_target = format!("{owner} {} {collection} -> {address}", kind_name(kind));
    let result = tokio::task::spawn_blocking(move || {
        // Locked read-modify-write: concurrent edits of one list keep each other.
        crate::dav_server::update_shares(&root, &owner, kind, &collection, |list| {
            list.retain(|s| !s.address.eq_ignore_ascii_case(&address));
            if add {
                list.push(Share { address, write });
            }
        })
    })
    .await;
    match result {
        Ok(Ok(())) => {
            crate::admin_audit::record_global(
                &headers,
                client_ip(client),
                if add { "share.set" } else { "share.revoke" },
                &audit_target,
                json!({ "write": write }),
            )
            .await;
            Json(json!({ "ok": true })).into_response()
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            reply(StatusCode::NOT_FOUND, "no such calendar or address book")
        }
        _ => reply(
            StatusCode::INTERNAL_SERVER_ERROR,
            "could not save the shares",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt as _;

    struct Allow;
    impl AdminAuthorizer for Allow {
        fn authorize(&self, headers: &HeaderMap) -> bool {
            headers.contains_key("authorization")
        }
    }

    async fn call(router: &Router, method: &str, body: Option<&str>) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri("/api/v1/admin/sharing")
            .header("authorization", "Bearer t")
            .header("content-type", "application/json");
        let response = router
            .clone()
            .oneshot(
                request
                    .body(Body::from(body.unwrap_or("").to_owned()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn admin_lists_adds_changes_and_revokes_shares() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("ann@example.com/calendars/default")).unwrap();
        let router = Arc::new(SharingAdminState::new(
            root.path().to_owned(),
            Arc::new(Allow),
        ))
        .router();
        let share = r#"{"owner":"Ann@example.com","kind":"calendar","collection":"default","address":"bob@example.com","write":true}"#;
        assert_eq!(call(&router, "PUT", Some(share)).await.0, StatusCode::OK);
        let (_, listed) = call(&router, "GET", None).await;
        assert!(
            listed.contains(r#""owner":"ann@example.com""#) && listed.contains(r#""write":true"#),
            "{listed}"
        );
        // Same address again replaces the entry (read only now), no duplicate.
        call(&router, "PUT", Some(&share.replace("true", "false"))).await;
        let (_, listed) = call(&router, "GET", None).await;
        assert_eq!(listed.matches("bob@example.com").count(), 1, "{listed}");
        assert!(listed.contains(r#""write":false"#));
        assert_eq!(call(&router, "DELETE", Some(share)).await.0, StatusCode::OK);
        assert_eq!(call(&router, "GET", None).await.1, r#"{"shares":[]}"#);
        // Unknown collection, bad kind, self-share.
        let missing = share.replace("default", "team");
        assert_eq!(
            call(&router, "PUT", Some(&missing)).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&router, "PUT", Some(&share.replace("calendar", "mail")))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let own = share.replace("bob@example.com", "ann@example.com");
        assert_eq!(
            call(&router, "PUT", Some(&own)).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admin_shares_are_all_kept() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("ann@example.com/calendars/default")).unwrap();
        let router = Arc::new(SharingAdminState::new(
            root.path().to_owned(),
            Arc::new(Allow),
        ))
        .router();
        let calls: Vec<_> = (0..16)
            .map(|n| {
                let router = router.clone();
                tokio::spawn(async move {
                    let body = format!(
                        r#"{{"owner":"ann@example.com","kind":"calendar","collection":"default","address":"u{n}@example.com"}}"#
                    );
                    call(&router, "PUT", Some(&body)).await.0
                })
            })
            .collect();
        for call in calls {
            assert_eq!(call.await.unwrap(), StatusCode::OK);
        }
        let kept = crate::dav_server::read_shares(
            root.path(),
            "ann@example.com",
            Kind::Calendar,
            "default",
        );
        assert_eq!(kept.len(), 16);
    }
}
