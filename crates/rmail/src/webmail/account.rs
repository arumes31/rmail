//! Identities, password change and app passwords.

use super::*;

/// The mailbox address plus forward-only aliases (groups) that deliver to it.
pub(crate) async fn identity_list(pool: &sqlx::PgPool, address: &str) -> Vec<String> {
    let lower = address.to_ascii_lowercase();
    let mut list = vec![address.to_owned()];
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT address, redirect_to_legacy FROM rmail.identity_recipient_users \
         WHERE redirect_only IS TRUE AND disabled IS NOT TRUE \
           AND lower(redirect_to_legacy) LIKE '%' || $1 || '%' \
           AND NOT EXISTS (SELECT 1 FROM rmail.alias_expiry e \
                           WHERE e.address = lower(address) AND e.expires_at <= now())",
    )
    .bind(&lower)
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    for (alias, targets) in rows {
        let delivers_here = targets
            .unwrap_or_default()
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case(&lower));
        let alias = alias.to_ascii_lowercase();
        if delivers_here && !list.iter().any(|a| a.eq_ignore_ascii_case(&alias)) {
            list.push(alias);
        }
    }
    list
}

pub(super) async fn identities(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let list = match &state.pool {
        Some(pool) => identity_list(pool, &address).await,
        None => vec![address],
    };
    Json(json!({ "identities": list })).into_response()
}

#[derive(Deserialize)]
pub(super) struct PasswordChange {
    pub(super) current: String,
    pub(super) new: String,
}

pub(super) async fn change_password(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    client: Option<axum::extract::Extension<crate::http_guard::ClientAddr>>,
    Json(change): Json<PasswordChange>,
) -> Response {
    let Some(address) = state.users.signed_in(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let Some(pool) = state.pool.clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "password changes are unavailable",
        );
    };
    let new = zeroize::Zeroizing::new(change.new.into_bytes());
    if let Err(problem) = crate::admin_users::check_new_password(&new) {
        return reply(StatusCode::BAD_REQUEST, problem);
    }
    // A stolen session must not become a password-guessing oracle: the
    // current-password check shares the sign-in failure budget.
    if let Some(refused) =
        crate::passkeys::mailbox_password(&state.users, client, &address, Some(change.current))
            .await
    {
        return refused;
    }
    let hash_input = new.clone();
    let hash =
        match tokio::task::spawn_blocking(move || crate::admin_users::hash_password(&hash_input))
            .await
        {
            Ok(Ok(hash)) => hash,
            _ => return reply(StatusCode::SERVICE_UNAVAILABLE, "password change failed"),
        };
    // The same narrow function the admin center uses; the 0029 trigger also
    // ends imported WebAuthn session passwords.
    match sqlx::query("SELECT rmail.admin_mailbox_upsert($1, NULL, $2, NULL, NULL, NULL, NULL)")
        .bind(&address)
        .bind(hash)
        .execute(&pool)
        .await
    {
        Ok(_) => {
            // Other sessions end now; this one continues with a grant for
            // the new password (or ends at its next re-check without one).
            let grant = state
                .users
                .authenticator()
                .authenticate_grant(&address, &new)
                .await
                .ok()
                .flatten();
            state.users.password_changed(&headers, grant);
            StatusCode::NO_CONTENT.into_response()
        }
        Err(_) => reply(StatusCode::SERVICE_UNAVAILABLE, "password change failed"),
    }
}

/// The signed-in user's own app passwords. Never a shared mailbox's: the
/// delegation layer refuses `X-Rmail-Mailbox` on these routes.
pub(super) async fn app_passwords(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
) -> Response {
    let (address, pool) = match app_password_context(&state, &headers) {
        Ok(context) => context,
        Err(response) => return response,
    };
    match crate::mailbox_admin::app_password_list(&pool, &address).await {
        Ok(list) => Json(json!({ "app_passwords": list })).into_response(),
        Err(response) => response,
    }
}

pub(super) fn app_password_context(
    state: &WebmailState,
    headers: &HeaderMap,
) -> Result<(String, sqlx::PgPool), Response> {
    let address = state
        .users
        .signed_in(headers)
        .ok_or_else(|| reply(StatusCode::UNAUTHORIZED, "sign in first"))?;
    let pool = state.pool.clone().ok_or_else(|| {
        reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "app passwords are unavailable",
        )
    })?;
    Ok((address, pool))
}

#[derive(Deserialize)]
pub(super) struct NewAppPassword {
    pub(super) name: String,
    #[serde(default)]
    pub(super) current: Option<String>,
}

/// Create an app password (the limit is the admin one); the plaintext is in
/// this reply only.
pub(super) async fn add_app_password(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    Json(request): Json<NewAppPassword>,
) -> Response {
    let (address, pool) = match app_password_context(&state, &headers) {
        Ok(context) => context,
        Err(response) => return response,
    };
    // As for a password change: a stolen session alone must not mint a
    // password that outlives it, and the check shares the sign-in budget.
    if let Some(refused) =
        crate::passkeys::mailbox_password(&state.users, client, &address, request.current).await
    {
        return refused;
    }
    let (id, name, password) =
        match crate::mailbox_admin::app_password_add(&pool, &address, &request.name).await {
            Ok(created) => created,
            Err(response) => return response,
        };
    let _ = crate::admin_audit::spawn_record_as(
        &pool,
        format!("user:{address}"),
        crate::admin_audit::client_ip(client),
        "mailbox.app_password.add",
        &address,
        json!({ "id": id, "name": name }),
    )
    .await;
    let mut response = (
        StatusCode::CREATED,
        Json(json!({ "id": id, "name": name, "password": password.as_str() })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

pub(super) async fn revoke_app_password(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    client: crate::admin_audit::Client,
    axum::extract::Path(id): axum::extract::Path<i64>,
) -> Response {
    let (address, pool) = match app_password_context(&state, &headers) {
        Ok(context) => context,
        Err(response) => return response,
    };
    if let Err(response) = crate::mailbox_admin::app_password_revoke(&pool, &address, id).await {
        return response;
    }
    let _ = crate::admin_audit::spawn_record_as(
        &pool,
        format!("user:{address}"),
        crate::admin_audit::client_ip(client),
        "mailbox.app_password.revoke",
        &address,
        json!({ "id": id }),
    )
    .await;
    StatusCode::NO_CONTENT.into_response()
}
