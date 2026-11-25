//! Meeting invitations in messages.

use super::*;

/// The invitation (iTIP REQUEST) in a message, never one filed as junk.
pub(super) fn invitation(
    mailbox: &UserMailbox,
    folder: &str,
    uid: u32,
) -> Result<String, Response> {
    let none = || reply(StatusCode::NOT_FOUND, "no invitation in this message");
    if folder.eq_ignore_ascii_case("Junk") {
        return Err(none());
    }
    let message = load(mailbox, folder, uid)?;
    if crate::spam_policy::is_junk(&message.raw) {
        return Err(none());
    }
    crate::itip::calendar_part(&message.raw, crate::itip::Method::Request).ok_or_else(none)
}

pub(super) async fn invite(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> Response {
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    blocking(move || {
        let ics = invitation(&mailbox, &query.folder, query.uid)?;
        Ok(Json(crate::itip::describe(&ics)).into_response())
    })
    .await
}

#[derive(Deserialize)]
pub(super) struct InviteAnswer {
    pub(super) folder: String,
    pub(super) uid: u32,
    pub(super) partstat: String,
}

/// Answer an invitation: REPLY to the organiser through submission (as the
/// invited identity), then file or (declined) remove the calendar copy.
pub(super) async fn answer_invite(
    State(state): State<Arc<WebmailState>>,
    headers: HeaderMap,
    Json(answer): Json<InviteAnswer>,
) -> Response {
    let Some((address, grant)) = state.users.session_grant(&headers) else {
        return reply(StatusCode::UNAUTHORIZED, "sign in first");
    };
    let (Some((services, runtime)), Some(dav_root)) =
        (state.submit.get().cloned(), state.dav_root.clone())
    else {
        return reply(StatusCode::SERVICE_UNAVAILABLE, "sending is not configured");
    };
    let mailbox = match state.open(&headers) {
        Ok(mailbox) => mailbox,
        Err(response) => return response,
    };
    let identities = match &state.pool {
        Some(pool) => identity_list(pool, &address).await,
        None => vec![address.clone()],
    };
    blocking(move || {
        let ics = invitation(&mailbox, &answer.folder, answer.uid)?;
        let me = crate::itip::invited_as(&ics, &identities)
            .ok_or_else(|| reply(StatusCode::FORBIDDEN, "you are not on the invitation"))?;
        // Checked before anything is sent.
        let path =
            crate::itip::invite_path(&dav_root, &address, &ics, &identities).map_err(|error| {
                match error.kind() {
                    std::io::ErrorKind::PermissionDenied => reply(
                        StatusCode::FORBIDDEN,
                        "this invitation claims to be organised by you",
                    ),
                    std::io::ErrorKind::AlreadyExists => reply(
                        StatusCode::CONFLICT,
                        "another event in your calendar has this invitation's ID",
                    ),
                    std::io::ErrorKind::InvalidData => reply(
                        StatusCode::CONFLICT,
                        "your calendar has a newer version of this invitation",
                    ),
                    _ => reply(StatusCode::BAD_REQUEST, "cannot answer this invitation"),
                }
            })?;
        // The shared DAV collection caps, before the answer goes out.
        if answer.partstat != "DECLINED" && !crate::dav_server::fits(&path, ics.len()) {
            return Err(reply(
                StatusCode::INSUFFICIENT_STORAGE,
                "your calendar is full",
            ));
        }
        let now = crate::util::unix_now();
        let (ics_reply, organizer) = crate::itip::reply_for(&ics, &me, &answer.partstat, now)
            .ok_or_else(|| reply(StatusCode::BAD_REQUEST, "cannot answer this invitation"))?;
        let recipients = [organizer];
        let message = crate::itip::compose(
            &me,
            &recipients,
            crate::itip::Method::Reply,
            &ics_reply,
            now,
        );
        services
            .submit_as(runtime, grant, &me, &recipients, &message)
            .map_err(|failure| reply(StatusCode::UNPROCESSABLE_ENTITY, &failure.text))?;
        if crate::itip::file_invite(&path, &ics, &me, &answer.partstat).is_err() {
            return Err(reply(
                StatusCode::SERVICE_UNAVAILABLE,
                "answer sent; calendar unavailable",
            ));
        }
        Ok(Json(json!({ "answered": answer.partstat })).into_response())
    })
    .await
}
