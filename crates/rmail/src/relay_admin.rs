//! Relay routes ("smarthosts", send connectors) for outbound mail, edited in
//! the admin center and stored in `rmail.server_settings` (key
//! `smtp-routes`). The queue reads the shared in-memory copy.
//!
//! ```text
//! GET /api/v1/admin/relays   {"routes":[{domain,host,port,username,has_password,disabled}]}
//! PUT /api/v1/admin/relays   {"routes":[{domain,host,port,username,password?,disabled}]}
//! ```
//!
//! An empty `domain` is the default route for every other domain; without
//! one, the first route is the default. A route with a
//! username signs in after STARTTLS. Leaving the password out on PUT keeps
//! the stored one for the same host and username. Passwords are stored
//! sealed with [`crate::secret_box`] when `RMAIL_SECRET_KEY_FILE` is set.

use std::sync::{Arc, RwLock};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::admin_auth::AdminAuthorizer;
use crate::smtp_routes::{SmtpAuth, SmtpRoute, SmtpRoutes};

const KEY: &str = "smtp-routes";
/// Associated data for sealed relay passwords.
const SECRET_CONTEXT: &str = "relay-password";

pub type SharedRoutes = Arc<RwLock<SmtpRoutes>>;

/// One stored route (the password is only ever written, never shown).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct StoredRoute {
    #[serde(default)]
    domain: String,
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    disabled: bool,
}

fn default_port() -> u16 {
    crate::smtp_routes::DEFAULT_SMTP_PORT
}

#[derive(Default, Deserialize, Serialize)]
struct Stored {
    routes: Vec<StoredRoute>,
}

fn build(stored: &[StoredRoute]) -> Result<SmtpRoutes, String> {
    let mut routes = SmtpRoutes::new();
    for entry in stored {
        let selector = Some(entry.domain.trim()).filter(|d| !d.is_empty());
        let mut route = SmtpRoute::new(selector, entry.host.trim())
            .and_then(|route| route.with_port(entry.port))
            .map_err(|error| error.to_string())?;
        if !entry.username.is_empty() {
            let password = crate::secret_box::open(
                SECRET_CONTEXT,
                entry.password.as_deref().unwrap_or_default(),
            )
            .map_err(|_| "a stored relay password cannot be decrypted".to_owned())?;
            route.auth = Some(SmtpAuth::new(entry.username.clone(), password));
        }
        route.set_disabled(entry.disabled);
        routes.add_route(route).map_err(|error| error.to_string())?;
    }
    routes.validate().map_err(|error| error.to_string())?;
    Ok(routes)
}

async fn load_stored(pool: &PgPool) -> Result<Stored, sqlx::Error> {
    let value: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM rmail.server_settings WHERE key = $1")
            .bind(KEY)
            .fetch_optional(pool)
            .await?;
    Ok(value
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default())
}

/// How many stored relay passwords are plaintext (written before a secret
/// key was configured); with `key` they are sealed in place. See
/// [`crate::secret_box::legacy_plaintext`].
pub(crate) async fn legacy_passwords(
    pool: &PgPool,
    key: Option<&crate::secret_box::SecretBox>,
) -> Result<usize, &'static str> {
    let database = |_| "the database is unavailable";
    let Some((mut value, revision)) = sqlx::query_as::<_, (serde_json::Value, i64)>(
        "SELECT value, revision FROM rmail.server_settings WHERE key = $1",
    )
    .bind(KEY)
    .fetch_optional(pool)
    .await
    .map_err(database)?
    else {
        return Ok(0);
    };
    let mut found = 0;
    let routes = value.get_mut("routes").and_then(|r| r.as_array_mut());
    for route in routes.into_iter().flatten() {
        let Some(password) = route.get_mut("password") else {
            continue;
        };
        let Some(plain) = password
            .as_str()
            .filter(|p| !p.is_empty() && !crate::secret_box::is_sealed(p))
        else {
            continue;
        };
        found += 1;
        if let Some(key) = key {
            let sealed = key
                .seal(SECRET_CONTEXT, plain)
                .map_err(|_| "a secret could not be sealed")?;
            *password = sealed.into();
        }
    }
    if found > 0 && key.is_some() {
        // Only the revision read above: a save since then sealed its own.
        sqlx::query(
            "UPDATE rmail.server_settings SET value = $2, revision = revision + 1,
                updated_at = CURRENT_TIMESTAMP WHERE key = $1 AND revision = $3",
        )
        .bind(KEY)
        .bind(value)
        .bind(revision)
        .execute(pool)
        .await
        .map_err(database)?;
    }
    Ok(found)
}

/// Fill `shared` from the database (startup).
pub async fn load(pool: &PgPool, shared: &SharedRoutes) -> Result<(), &'static str> {
    // Retried while the database starts, like the other startup settings.
    let stored: Stored = crate::admin_settings::startup_setting_result(pool, KEY)
        .await
        .map_err(|_| "cannot read the relay routes")?
        .and_then(|value| serde_json::from_value(value).ok())
        .unwrap_or_default();
    let routes = build(&stored.routes).map_err(|_| "stored relay routes are invalid")?;
    if let Ok(mut current) = shared.write() {
        *current = routes;
    }
    Ok(())
}

pub struct RelayAdmin {
    pool: PgPool,
    shared: SharedRoutes,
    authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
}

impl RelayAdmin {
    pub fn new(
        pool: PgPool,
        shared: SharedRoutes,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Self {
        Self {
            pool,
            shared,
            authorizer,
        }
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route("/api/v1/admin/relays", get(show).put(update))
            .layer(axum::extract::DefaultBodyLimit::max(32 * 1024))
            .with_state(self)
    }
}

fn reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn show(State(state): State<Arc<RelayAdmin>>, headers: HeaderMap) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match load_stored(&state.pool).await {
        Ok(stored) => {
            let routes: Vec<serde_json::Value> = stored
                .routes
                .iter()
                .map(|r| {
                    json!({
                        "domain": r.domain, "host": r.host, "port": r.port,
                        "username": r.username,
                        "has_password": r.password.as_deref().is_some_and(|p| !p.is_empty()),
                        "disabled": r.disabled,
                    })
                })
                .collect();
            Json(json!({ "routes": routes })).into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    }
}

async fn update(
    State(state): State<Arc<RelayAdmin>>,
    headers: HeaderMap,
    client: Option<axum::Extension<crate::http_guard::ClientAddr>>,
    Json(mut request): Json<Stored>,
) -> Response {
    if !state.authorizer.authorize(&headers) {
        return reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    if request.routes.len() > 100 {
        return reply(StatusCode::BAD_REQUEST, "too many relay routes");
    }
    let old = match load_stored(&state.pool).await {
        Ok(old) => old,
        Err(_) => return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable"),
    };
    for route in &mut request.routes {
        if route.username.is_empty() {
            route.password = None;
        } else if route.password.as_deref().is_none_or(str::is_empty) {
            // Kept password: re-seal so legacy plaintext gets encrypted too.
            let kept = old
                .routes
                .iter()
                .find(|o| o.host.eq_ignore_ascii_case(&route.host) && o.username == route.username)
                .and_then(|o| o.password.as_deref())
                .map(|stored| crate::secret_box::open(SECRET_CONTEXT, stored));
            route.password = match kept {
                Some(Ok(plain)) => Some(plain),
                Some(Err(_)) => {
                    return reply(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "a stored relay password cannot be decrypted",
                    );
                }
                None => None,
            };
        }
        if let Some(plain) = route.password.take() {
            match crate::secret_box::seal(SECRET_CONTEXT, &plain) {
                Ok(sealed) => route.password = Some(sealed),
                Err(_) => {
                    return reply(StatusCode::SERVICE_UNAVAILABLE, "secret key unavailable");
                }
            }
        }
    }
    let routes = match build(&request.routes) {
        Ok(routes) => routes,
        Err(message) => return reply(StatusCode::BAD_REQUEST, &message),
    };
    let value = match serde_json::to_value(&request) {
        Ok(value) => value,
        Err(_) => return reply(StatusCode::BAD_REQUEST, "invalid relay routes"),
    };
    let saved = sqlx::query(
        "INSERT INTO rmail.server_settings(key, value) VALUES($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value,
            revision = rmail.server_settings.revision + 1, updated_at = CURRENT_TIMESTAMP",
    )
    .bind(KEY)
    .bind(value)
    .execute(&state.pool)
    .await;
    if saved.is_err() {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "settings unavailable");
    }
    if let Ok(mut current) = state.shared.write() {
        *current = routes;
    }
    let hosts: Vec<&str> = request.routes.iter().map(|r| r.host.as_str()).collect();
    crate::admin_audit::record(
        &state.pool,
        &headers,
        client.map(|axum::Extension(crate::http_guard::ClientAddr(ip))| ip),
        "relay.update",
        "",
        json!({ "routes": request.routes.len(), "hosts": hosts }),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_routes_build_and_reject_bad_input() {
        let stored = vec![
            StoredRoute {
                domain: "example.com".into(),
                host: "relay.example.net".into(),
                port: 587,
                username: "u".into(),
                password: Some("p".into()),
                disabled: false,
            },
            StoredRoute {
                host: "fallback.example.net".into(),
                port: 25,
                ..StoredRoute::default()
            },
        ];
        let routes = build(&stored).unwrap();
        let route = routes.route_for_domain("EXAMPLE.com").unwrap();
        assert_eq!(
            (route.relay_host(), route.port()),
            ("relay.example.net", 587)
        );
        assert_eq!(route.auth().unwrap().username, "u");
        assert_eq!(
            routes.route_for_domain("other.org").unwrap().relay_host(),
            "fallback.example.net"
        );
        let bad = vec![StoredRoute {
            host: "bad host:x".into(),
            port: 25,
            ..StoredRoute::default()
        }];
        assert!(build(&bad).is_err());
        let zero = vec![StoredRoute {
            host: "relay.example.net".into(),
            port: 0,
            ..StoredRoute::default()
        }];
        assert!(build(&zero).is_err());
    }
}
