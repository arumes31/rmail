//! ActiveSync (protocol 14.1, MS-ASCMD) for mail on phones:
//! FolderSync, Sync (new mail, read flags, deletes, fetch), Ping (push),
//! SendMail / SmartReply / SmartForward, MoveItems, GetItemEstimate,
//! ItemOperations (bodies, attachments), Settings and a no-op Provision.
//!
//! ```text
//! OPTIONS|POST /Microsoft-Server-ActiveSync?Cmd=…&DeviceId=…&DeviceType=…
//! GET          /api/v1/admin/mobile/devices                       (admin)
//! POST         /api/v1/admin/mobile/devices/block {address,device,blocked}
//! DELETE       /api/v1/admin/mobile/devices?address=&device=      (remove partnership)
//! ```
//!
//! Sign-in is HTTP Basic with the mailbox password. Sync state lives in
//! `<data>/activesync/<address>/<device>/`: per folder the last two sync
//! keys with the message UIDs and read flags the phone has, so a lost
//! response can be retried with the previous key.
//! shortcut: mail only; calendar and contacts sync over ActiveSync, remote
//! wipe and enforced device policies are not implemented yet (CalDAV and
//! CardDAV cover calendars and contacts). Base64-encoded request lines
//! (older Windows clients) are not decoded.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::admin_auth::AdminAuthorizer;
use crate::imap::{AuthenticatedUser, FlagUpdate, Mailbox, Message, StoreMode};
use crate::maildir_mailbox::MaildirMailboxLimits;
use crate::smtp_auth::SmtpAuthenticator;
use crate::user_mailbox::UserMailbox;
use crate::wbxml::{self, Element};

const PATH: &str = "/Microsoft-Server-ActiveSync";
const VERSIONS: &str = "2.5,12.0,12.1,14.0,14.1";
const COMMANDS: &str = "Sync,SendMail,SmartForward,SmartReply,FolderSync,MoveItems,GetItemEstimate,Settings,Ping,ItemOperations,Provision";
const WBXML: &str = "application/vnd.ms-sync.wbxml";
const MAX_REQUEST: usize = 40 * 1024 * 1024;
const MAX_WINDOW: usize = 200;
const PING_CHECK: Duration = Duration::from_secs(20);

pub struct ActiveSync {
    mail_root: PathBuf,
    state_root: PathBuf,
    auth: SmtpAuthenticator,
    throttle: Arc<crate::failure_throttle::FailureThrottle>,
    submit: OnceLock<(crate::submit::SubmitServices, tokio::runtime::Handle)>,
    stop: tokio::sync::watch::Receiver<bool>,
}

impl ActiveSync {
    pub fn new(
        mail_root: PathBuf,
        state_root: PathBuf,
        auth: SmtpAuthenticator,
        throttle: Arc<crate::failure_throttle::FailureThrottle>,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Self {
        Self {
            mail_root,
            state_root,
            auth,
            throttle,
            submit: OnceLock::new(),
            stop,
        }
    }

    /// Allow SendMail. Call inside the server runtime.
    pub fn enable_sending(&self, mut services: crate::submit::SubmitServices) {
        services.auth = self.auth.clone();
        let _ = self
            .submit
            .set((services, tokio::runtime::Handle::current()));
    }

    pub fn router(self: Arc<Self>) -> Router {
        Router::new()
            .route(PATH, any(endpoint))
            .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST))
            .with_state(self)
    }

    pub fn admin_router(
        self: Arc<Self>,
        authorizer: Arc<dyn AdminAuthorizer + Send + Sync>,
    ) -> Router {
        Router::new()
            .route(
                "/api/v1/admin/mobile/devices",
                get(list_devices).delete(remove_device),
            )
            .route("/api/v1/admin/mobile/devices/block", post(block_device))
            .with_state((self, authorizer))
    }

    fn device_dir(&self, address: &str, device: &str) -> Option<PathBuf> {
        (valid_address(address) && valid_device(device))
            .then(|| self.state_root.join(address).join(device))
    }
}

fn valid_device(device: &str) -> bool {
    (1..=64).contains(&device.len()) && device.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_address(address: &str) -> bool {
    address.len() <= 320
        && address.split_once('@').is_some_and(|(user, domain)| {
            !user.is_empty()
                && !domain.is_empty()
                && !address.contains(['/', '\\'])
                && !address.contains("..")
                && !address.starts_with('.')
                && address.chars().all(|c| !c.is_control())
        })
}

// ---- protocol endpoint -------------------------------------------------

#[derive(Deserialize)]
struct EasQuery {
    #[serde(rename = "Cmd", default)]
    cmd: String,
    #[serde(rename = "DeviceId", default)]
    device_id: String,
    #[serde(rename = "DeviceType", default)]
    device_type: String,
    #[serde(rename = "SaveInSent", default)]
    save_in_sent: String,
}

fn unauthorized() -> Response {
    let mut response = StatusCode::UNAUTHORIZED.into_response();
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"Rmail ActiveSync\", charset=\"UTF-8\""),
    );
    response
}

fn with_eas_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert("MS-Server-ActiveSync", HeaderValue::from_static("14.1"));
    headers.insert("MS-ASProtocolVersions", HeaderValue::from_static(VERSIONS));
    headers.insert("MS-ASProtocolCommands", HeaderValue::from_static(COMMANDS));
    response
}

fn wbxml_reply(root: &Element) -> Response {
    (
        [(header::CONTENT_TYPE, HeaderValue::from_static(WBXML))],
        wbxml::encode(root),
    )
        .into_response()
}

async fn endpoint(
    State(state): State<Arc<ActiveSync>>,
    method: Method,
    Query(query): Query<EasQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((address, grant)) =
        crate::dav_server::basic_sign_in(&state.auth, &state.throttle, &headers).await
    else {
        return unauthorized();
    };
    if method == Method::OPTIONS {
        return with_eas_headers(StatusCode::OK.into_response());
    }
    if method != Method::POST {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Some(device_dir) = state.device_dir(&address, &query.device_id) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if device_dir.join("blocked").exists() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    touch_device(&device_dir, &query, &user_agent);
    let is_mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("message/rfc822"));
    let request = if body.is_empty() || is_mime {
        None
    } else {
        match wbxml::decode(&body) {
            Ok(doc) => Some(doc),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    let session = Session {
        state: state.clone(),
        address,
        device_dir,
    };
    let response = match query.cmd.as_str() {
        "FolderSync" => {
            session
                .blocking(move |s| s.folder_sync(request.as_ref()))
                .await
        }
        "Sync" => session.blocking(move |s| s.sync(request.as_ref())).await,
        "GetItemEstimate" => {
            session
                .blocking(move |s| s.estimate(request.as_ref()))
                .await
        }
        "MoveItems" => {
            session
                .blocking(move |s| s.move_items(request.as_ref()))
                .await
        }
        "ItemOperations" => {
            session
                .blocking(move |s| s.item_operations(request.as_ref()))
                .await
        }
        "Ping" => session.ping(request).await,
        "Settings" => settings(&session.address, request.as_ref()),
        "Provision" => provision(request.as_ref()),
        "SendMail" | "SmartReply" | "SmartForward" => {
            let save = query.save_in_sent.eq_ignore_ascii_case("T");
            session
                .send(
                    &query.cmd,
                    Arc::new(grant),
                    request,
                    is_mime.then_some(body),
                    save,
                )
                .await
        }
        _ => StatusCode::NOT_IMPLEMENTED.into_response(),
    };
    with_eas_headers(response)
}

#[derive(Default, Deserialize, Serialize)]
struct DeviceRecord {
    device_type: String,
    user_agent: String,
    first_seen: u64,
    last_seen: u64,
    last_command: String,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn touch_device(dir: &Path, query: &EasQuery, user_agent: &str) {
    let path = dir.join("device.json");
    let mut record: DeviceRecord = read_json(&path).unwrap_or_default();
    let now = now_secs();
    if record.first_seen == 0 {
        record.first_seen = now;
    }
    // Write at most once a minute per device (Ping arrives constantly).
    if now.saturating_sub(record.last_seen) < 60 && record.last_command == query.cmd {
        return;
    }
    record.last_seen = now;
    record.last_command = query.cmd.chars().take(32).collect();
    record.device_type = query.device_type.chars().take(64).collect();
    record.user_agent = user_agent.chars().take(200).collect();
    let _ = write_json(&path, &record);
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Atomic write (temp file + rename).
fn write_json<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension("tmp");
    std::fs::write(
        &temp,
        serde_json::to_vec(value).map_err(std::io::Error::other)?,
    )?;
    std::fs::rename(temp, path)
}

/// Sync state of one folder: what the phone holds after `key`.
#[derive(Clone, Default, Deserialize, Serialize)]
struct Snapshot {
    key: u32,
    /// UID -> read.
    items: BTreeMap<u32, bool>,
}

#[derive(Clone, Default, Deserialize, Serialize)]
struct CollectionState {
    current: Snapshot,
    previous: Option<Snapshot>,
    uid_validity: u32,
    filter_days: Option<u64>,
    body_type: u8,
    truncation: Option<usize>,
}

#[derive(Default, Deserialize, Serialize)]
struct FolderState {
    key: u32,
    folders: Vec<String>,
}

struct Session {
    state: Arc<ActiveSync>,
    address: String,
    device_dir: PathBuf,
}

impl Session {
    async fn blocking<F>(self, work: F) -> Response
    where
        F: FnOnce(&Session) -> Response + Send + 'static,
    {
        tokio::task::spawn_blocking(move || work(&self))
            .await
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    }

    fn mailbox(&self) -> Option<UserMailbox> {
        let (user, domain) = self.address.split_once('@')?;
        let mut mailbox =
            UserMailbox::new(&self.state.mail_root, MaildirMailboxLimits::default()).ok()?;
        mailbox
            .activate(&AuthenticatedUser {
                username: user.to_owned(),
                domain: Some(domain.to_owned()),
            })
            .ok()?;
        Some(mailbox)
    }

    fn collection_path(&self, folder: &str) -> PathBuf {
        use sha2::Digest as _;
        let digest = sha2::Sha256::digest(folder.as_bytes());
        let name: String = digest[..12].iter().map(|b| format!("{b:02x}")).collect();
        self.device_dir.join(format!("c-{name}.json"))
    }

    // ---- FolderSync ----

    fn folder_sync(&self, request: Option<&Element>) -> Response {
        let key = request
            .and_then(|r| r.child_text("FolderHierarchy:SyncKey"))
            .unwrap_or("0");
        let Some(mailbox) = self.mailbox() else {
            return folder_status(6);
        };
        let Ok(entries) = mailbox.entries() else {
            return folder_status(6);
        };
        let delimiter = mailbox.delimiter();
        let current: Vec<String> = entries
            .into_iter()
            .map(|e| e.name)
            .filter(|n| n.len() <= 64)
            .collect();
        let path = self.device_dir.join("folders.json");
        let stored: FolderState = read_json(&path).unwrap_or_default();
        let known: Vec<String> = match key {
            "0" => Vec::new(),
            key if key.parse::<u32>().ok() == Some(stored.key) && stored.key > 0 => stored.folders,
            _ => return folder_status(9),
        };
        let mut changes = Element::new("FolderHierarchy:Changes");
        let added: Vec<&String> = current.iter().filter(|f| !known.contains(f)).collect();
        let removed: Vec<&String> = known.iter().filter(|f| !current.contains(f)).collect();
        changes.push(Element::text(
            "FolderHierarchy:Count",
            (added.len() + removed.len()).to_string(),
        ));
        for folder in removed {
            changes.push(
                Element::new("FolderHierarchy:Delete")
                    .with(Element::text("FolderHierarchy:ServerId", folder.as_str())),
            );
        }
        for folder in added {
            let (parent, display) = match folder.rsplit_once(delimiter) {
                Some((parent, name)) if current.iter().any(|f| f == parent) => (parent, name),
                _ => ("0", folder.as_str()),
            };
            changes.push(
                Element::new("FolderHierarchy:Add")
                    .with(Element::text("FolderHierarchy:ServerId", folder.as_str()))
                    .with(Element::text("FolderHierarchy:ParentId", parent))
                    .with(Element::text("FolderHierarchy:DisplayName", display))
                    .with(Element::text(
                        "FolderHierarchy:Type",
                        folder_type(folder).to_string(),
                    )),
            );
        }
        let next = if key == "0" { 1 } else { stored.key + 1 };
        if write_json(
            &path,
            &FolderState {
                key: next,
                folders: current,
            },
        )
        .is_err()
        {
            return folder_status(6);
        }
        wbxml_reply(
            &Element::new("FolderHierarchy:FolderSync")
                .with(Element::text("FolderHierarchy:Status", "1"))
                .with(Element::text("FolderHierarchy:SyncKey", next.to_string()))
                .with(changes),
        )
    }

    // ---- Sync ----

    fn sync(&self, request: Option<&Element>) -> Response {
        let Some(collections) = request.and_then(|r| r.child("AirSync:Collections")) else {
            // An empty Sync repeats the previous request; ask for a full one.
            return wbxml_reply(
                &Element::new("AirSync:Sync").with(Element::text("AirSync:Status", "13")),
            );
        };
        let window = request
            .and_then(|r| r.child_text("AirSync:WindowSize"))
            .and_then(|w| w.parse::<usize>().ok());
        let Some(mut mailbox) = self.mailbox() else {
            return sync_status(5);
        };
        let mut out = Element::new("AirSync:Collections");
        for collection in collections.children_named("AirSync:Collection") {
            out.push(self.sync_collection(&mut mailbox, collection, window));
        }
        wbxml_reply(&Element::new("AirSync:Sync").with(out))
    }

    fn sync_collection(
        &self,
        mailbox: &mut UserMailbox,
        request: &Element,
        window: Option<usize>,
    ) -> Element {
        let folder = request.child_text("AirSync:CollectionId").unwrap_or("");
        let key = request.child_text("AirSync:SyncKey").unwrap_or("0");
        let reply = |key: &str, status: &str| {
            Element::new("AirSync:Collection")
                .with(Element::text("AirSync:SyncKey", key))
                .with(Element::text("AirSync:CollectionId", folder))
                .with(Element::text("AirSync:Status", status))
        };
        let path = self.collection_path(folder);
        let mut state: CollectionState = read_json(&path).unwrap_or_default();
        apply_options(&mut state, request.child("AirSync:Options"));
        let Ok(Some(snapshot)) = mailbox.snapshot(folder) else {
            return reply(key, "8"); // object not found
        };
        if key == "0" {
            state.current = Snapshot {
                key: 1,
                items: BTreeMap::new(),
            };
            state.previous = None;
            state.uid_validity = snapshot.uid_validity;
            return match write_json(&path, &state) {
                Ok(()) => reply("1", "1"),
                Err(_) => reply(key, "5"),
            };
        }
        let base = match key.parse::<u32>() {
            Ok(k) if k == state.current.key => state.current.clone(),
            Ok(k) if state.previous.as_ref().is_some_and(|p| p.key == k) => {
                state.previous.clone().unwrap_or_default()
            }
            _ => return reply("0", "3"),
        };
        if snapshot.uid_validity != state.uid_validity {
            return reply("0", "3"); // folder was recreated: start over
        }
        let mut held = base.items.clone();
        let mut responses = Element::new("AirSync:Responses");
        // Phone -> server changes.
        if let Some(commands) = request.child("AirSync:Commands") {
            let deletes_as_moves = request
                .child_text("AirSync:DeletesAsMoves")
                .is_none_or(|v| v != "0");
            for command in &commands.children {
                let Some(uid) = command
                    .child_text("AirSync:ServerId")
                    .and_then(|id| uid_of(id, folder))
                else {
                    continue;
                };
                match command.name {
                    "AirSync:Change" => {
                        let data = command.child("AirSync:ApplicationData");
                        if let Some(read) = data.and_then(|d| d.child_text("Email:Read")) {
                            let read = read == "1";
                            let _ = mailbox.store_flags(
                                folder,
                                uid,
                                &FlagUpdate {
                                    mode: if read {
                                        StoreMode::Add
                                    } else {
                                        StoreMode::Remove
                                    },
                                    flags: vec!["\\Seen".into()],
                                },
                            );
                            held.insert(uid, read);
                        }
                        if let Some(flag) = data.and_then(|d| d.child("Email:Flag")) {
                            let flagged = flag.child_text("Email:FlagStatus") == Some("2");
                            let _ = mailbox.store_flags(
                                folder,
                                uid,
                                &FlagUpdate {
                                    mode: if flagged {
                                        StoreMode::Add
                                    } else {
                                        StoreMode::Remove
                                    },
                                    flags: vec!["\\Flagged".into()],
                                },
                            );
                        }
                    }
                    "AirSync:Delete" => {
                        let trash = "Trash";
                        let moved = deletes_as_moves
                            && folder != trash
                            && mailbox.copy(folder, &[uid], trash, true).is_ok();
                        if !moved {
                            let _ = mailbox.expunge(folder, &[uid]);
                        }
                        held.remove(&uid);
                    }
                    "AirSync:Fetch" => {
                        let mut fetched = Element::new("AirSync:Fetch")
                            .with(Element::text("AirSync:ServerId", server_id(folder, uid)));
                        match snapshot.messages.iter().find(|m| m.uid == uid) {
                            Some(message) => {
                                let mut message = message.clone();
                                let _ = mailbox.load_body(folder, &mut message);
                                fetched.push(Element::text("AirSync:Status", "1"));
                                fetched.push(application_data(&message, &state, folder));
                            }
                            None => fetched.push(Element::text("AirSync:Status", "8")),
                        }
                        responses.push(fetched);
                    }
                    _ => {}
                }
            }
        }
        // Server -> phone changes.
        let Ok(Some(snapshot)) = mailbox.snapshot(folder) else {
            return reply(key, "8");
        };
        let since = state
            .filter_days
            .map(|days| now_secs().saturating_sub(days * 86_400));
        let visible: Vec<&Message> = snapshot
            .messages
            .iter()
            .filter(|m| since.is_none_or(|s| internal_date_secs(&m.internal_date) >= s))
            .collect();
        let window = window.unwrap_or(100).clamp(1, MAX_WINDOW);
        let get_changes = key != "0"
            && request
                .child("AirSync:GetChanges")
                .is_none_or(|g| g.text.as_deref() != Some("0"));
        let mut commands = Element::new("AirSync:Commands");
        let mut more = false;
        if get_changes {
            let present: BTreeMap<u32, bool> = visible
                .iter()
                .map(|m| (m.uid, m.flags.iter().any(|f| f == "\\Seen")))
                .collect();
            let gone: Vec<u32> = held
                .keys()
                .filter(|uid| !present.contains_key(uid))
                .copied()
                .collect();
            let mut sent = 0;
            for uid in gone {
                if sent >= window {
                    more = true;
                    break;
                }
                commands.push(
                    Element::new("AirSync:Delete")
                        .with(Element::text("AirSync:ServerId", server_id(folder, uid))),
                );
                held.remove(&uid);
                sent += 1;
            }
            for (&uid, &read) in &present {
                if let Some(old) = held.get_mut(&uid)
                    && *old != read
                {
                    if sent >= window {
                        more = true;
                        break;
                    }
                    commands.push(
                        Element::new("AirSync:Change")
                            .with(Element::text("AirSync:ServerId", server_id(folder, uid)))
                            .with(
                                Element::new("AirSync:ApplicationData").with(Element::text(
                                    "Email:Read",
                                    if read { "1" } else { "0" },
                                )),
                            ),
                    );
                    *old = read;
                    sent += 1;
                }
            }
            // Newest mail first.
            for message in visible.iter().rev() {
                if held.contains_key(&message.uid) {
                    continue;
                }
                if sent >= window {
                    more = true;
                    break;
                }
                let mut message = (*message).clone();
                let _ = mailbox.load_body(folder, &mut message);
                commands.push(
                    Element::new("AirSync:Add")
                        .with(Element::text(
                            "AirSync:ServerId",
                            server_id(folder, message.uid),
                        ))
                        .with(application_data(&message, &state, folder)),
                );
                held.insert(
                    message.uid,
                    present.get(&message.uid).copied().unwrap_or(false),
                );
                sent += 1;
            }
        }
        let next = base.key + 1;
        state.previous = Some(base);
        state.current = Snapshot {
            key: next,
            items: held,
        };
        if write_json(&path, &state).is_err() {
            return reply(key, "5");
        }
        let mut element = reply(&next.to_string(), "1");
        if !commands.children.is_empty() {
            element.push(commands);
        }
        if !responses.children.is_empty() {
            element.push(responses);
        }
        if more {
            element.push(Element::new("AirSync:MoreAvailable"));
        }
        element
    }

    // ---- GetItemEstimate ----

    fn estimate(&self, request: Option<&Element>) -> Response {
        let Some(mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut root = Element::new("GetItemEstimate:GetItemEstimate");
        let collections = request.and_then(|r| r.child("GetItemEstimate:Collections"));
        for collection in collections
            .iter()
            .flat_map(|c| c.children_named("GetItemEstimate:Collection"))
        {
            let folder = collection
                .child_text("GetItemEstimate:CollectionId")
                .unwrap_or("");
            let state: CollectionState =
                read_json(&self.collection_path(folder)).unwrap_or_default();
            let mut response = Element::new("GetItemEstimate:Response");
            match mailbox.snapshot(folder) {
                Ok(Some(snapshot)) => {
                    let pending = snapshot
                        .messages
                        .iter()
                        .filter(|m| !state.current.items.contains_key(&m.uid))
                        .count()
                        + state
                            .current
                            .items
                            .keys()
                            .filter(|uid| !snapshot.messages.iter().any(|m| m.uid == **uid))
                            .count();
                    response.push(Element::text("GetItemEstimate:Status", "1"));
                    response.push(
                        Element::new("GetItemEstimate:Collection")
                            .with(Element::text("GetItemEstimate:CollectionId", folder))
                            .with(Element::text(
                                "GetItemEstimate:Estimate",
                                pending.to_string(),
                            )),
                    );
                }
                _ => response.push(Element::text("GetItemEstimate:Status", "2")),
            }
            root.push(response);
        }
        wbxml_reply(&root)
    }

    // ---- MoveItems ----

    fn move_items(&self, request: Option<&Element>) -> Response {
        let Some(mut mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut root = Element::new("Move:MoveItems");
        for item in request.iter().flat_map(|r| r.children_named("Move:Move")) {
            let source_id = item.child_text("Move:SrcMsgId").unwrap_or("");
            let from = item.child_text("Move:SrcFldId").unwrap_or("");
            let to = item.child_text("Move:DstFldId").unwrap_or("");
            let mut response =
                Element::new("Move:Response").with(Element::text("Move:SrcMsgId", source_id));
            let next_uid = mailbox.snapshot(to).ok().flatten().map(|s| s.uid_next);
            let status = match (uid_of(source_id, from), next_uid) {
                (None, _) => "1",       // invalid source
                (_, None) => "2",       // invalid destination
                _ if from == to => "4", // same folder
                (Some(uid), Some(next)) => match mailbox.copy(from, &[uid], to, true) {
                    Ok(moved) if moved.contains(&uid) => {
                        response.push(Element::text("Move:DstMsgId", server_id(to, next)));
                        "3"
                    }
                    _ => "5",
                },
            };
            response
                .children
                .insert(1, Element::text("Move:Status", status));
            root.push(response);
        }
        wbxml_reply(&root)
    }

    // ---- ItemOperations ----

    fn item_operations(&self, request: Option<&Element>) -> Response {
        let Some(mailbox) = self.mailbox() else {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        };
        let mut response = Element::new("ItemOperations:Response");
        for fetch in request
            .iter()
            .flat_map(|r| r.children_named("ItemOperations:Fetch"))
        {
            response.push(self.fetch_item(&mailbox, fetch));
        }
        wbxml_reply(
            &Element::new("ItemOperations:ItemOperations")
                .with(Element::text("ItemOperations:Status", "1"))
                .with(response),
        )
    }

    fn fetch_item(&self, mailbox: &UserMailbox, fetch: &Element) -> Element {
        let failed = |status: &str| {
            Element::new("ItemOperations:Fetch")
                .with(Element::text("ItemOperations:Status", status))
        };
        // Attachment: FileReference "<folder>:<uid>:<part>".
        if let Some(reference) = fetch.child_text("AirSyncBase:FileReference") {
            let Some((rest, part)) = reference.rsplit_once(':') else {
                return failed("15");
            };
            let (Some((folder, uid)), Ok(part)) = (split_id(rest), part.parse::<usize>()) else {
                return failed("15");
            };
            let Some(message) = load_message(mailbox, folder, uid) else {
                return failed("15");
            };
            let parts = crate::mime::parts(&message.raw);
            let Some(part) = parts.get(part) else {
                return failed("15");
            };
            return Element::new("ItemOperations:Fetch")
                .with(Element::text("ItemOperations:Status", "1"))
                .with(Element::text("AirSyncBase:FileReference", reference))
                .with(
                    Element::new("ItemOperations:Properties")
                        .with(Element::text(
                            "AirSyncBase:ContentType",
                            part.media_type.as_str(),
                        ))
                        .with(Element::text(
                            "ItemOperations:Data",
                            base64::engine::general_purpose::STANDARD.encode(&part.body),
                        )),
                );
        }
        let Some(id) = fetch.child_text("AirSync:ServerId") else {
            return failed("2");
        };
        let folder = fetch.child_text("AirSync:CollectionId");
        let Some((folder, uid)) = folder
            .and_then(|f| uid_of(id, f).map(|uid| (f, uid)))
            .or_else(|| split_id(id))
        else {
            return failed("6");
        };
        let Some(message) = load_message(mailbox, folder, uid) else {
            return failed("6");
        };
        let mut state: CollectionState =
            read_json(&self.collection_path(folder)).unwrap_or_default();
        apply_options(&mut state, fetch.child("ItemOperations:Options"));
        let mut data = application_data(&message, &state, folder);
        data.name = "ItemOperations:Properties";
        Element::new("ItemOperations:Fetch")
            .with(Element::text("ItemOperations:Status", "1"))
            .with(Element::text("AirSync:CollectionId", folder))
            .with(Element::text("AirSync:ServerId", id))
            .with(Element::text("AirSync:Class", "Email"))
            .with(data)
    }

    // ---- Ping ----

    async fn ping(self, request: Option<Element>) -> Response {
        let saved = self.device_dir.join("ping.json");
        #[derive(Default, Deserialize, Serialize)]
        struct PingSettings {
            heartbeat: u64,
            folders: Vec<String>,
        }
        let mut settings: PingSettings = read_json(&saved).unwrap_or_default();
        if let Some(request) = &request {
            if let Some(beat) = request
                .child_text("Ping:HeartbeatInterval")
                .and_then(|h| h.parse::<u64>().ok())
            {
                settings.heartbeat = beat;
            }
            if let Some(folders) = request.child("Ping:Folders") {
                settings.folders = folders
                    .children_named("Ping:Folder")
                    .filter(|f| f.child_text("Ping:Class").is_none_or(|c| c == "Email"))
                    .filter_map(|f| f.child_text("Ping:Id").map(str::to_owned))
                    .take(64)
                    .collect();
            }
            let _ = write_json(&saved, &settings);
        }
        if settings.folders.is_empty() || settings.heartbeat == 0 {
            return wbxml_reply(&Element::new("Ping:Ping").with(Element::text("Ping:Status", "3")));
        }
        if !(60..=3540).contains(&settings.heartbeat) {
            return wbxml_reply(
                &Element::new("Ping:Ping")
                    .with(Element::text("Ping:Status", "5"))
                    .with(Element::text(
                        "Ping:HeartbeatInterval",
                        settings.heartbeat.clamp(60, 3540).to_string(),
                    )),
            );
        }
        // Answer before common proxies cut idle requests.
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(settings.heartbeat.min(540));
        let session = Arc::new(self);
        let mut stop = session.state.stop.clone();
        loop {
            let folders = settings.folders.clone();
            let check = session.clone();
            let changed = tokio::task::spawn_blocking(move || check.changed_folders(&folders))
                .await
                .unwrap_or_default();
            if !changed.is_empty() {
                let mut list = Element::new("Ping:Folders");
                for folder in changed {
                    list.push(Element::text("Ping:Folder", folder));
                }
                return wbxml_reply(
                    &Element::new("Ping:Ping")
                        .with(Element::text("Ping:Status", "2"))
                        .with(list),
                );
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::select! {
                _ = tokio::time::sleep(PING_CHECK.min(deadline - now)) => {}
                _ = stop.changed() => break,
            }
        }
        wbxml_reply(&Element::new("Ping:Ping").with(Element::text("Ping:Status", "1")))
    }

    /// Folders whose messages or read flags differ from what the phone has.
    fn changed_folders(&self, folders: &[String]) -> Vec<String> {
        let Some(mailbox) = self.mailbox() else {
            return Vec::new();
        };
        folders
            .iter()
            .filter(|folder| {
                let state: CollectionState =
                    read_json(&self.collection_path(folder)).unwrap_or_default();
                let Ok(Some(snapshot)) = mailbox.snapshot(folder) else {
                    return false;
                };
                let since = state
                    .filter_days
                    .map(|days| now_secs().saturating_sub(days * 86_400));
                let present: BTreeMap<u32, bool> = snapshot
                    .messages
                    .iter()
                    .filter(|m| since.is_none_or(|s| internal_date_secs(&m.internal_date) >= s))
                    .map(|m| (m.uid, m.flags.iter().any(|f| f == "\\Seen")))
                    .collect();
                present != state.current.items
            })
            .cloned()
            .collect()
    }

    // ---- SendMail / SmartReply / SmartForward ----

    async fn send(
        self,
        command: &str,
        grant: Arc<crate::smtp_auth::SmtpAuthGrant>,
        request: Option<Element>,
        raw: Option<Bytes>,
        save_query: bool,
    ) -> Response {
        let (mime, save) = match (&request, raw) {
            (Some(doc), _) => (
                doc.child("ComposeMail:Mime").and_then(|m| {
                    m.opaque
                        .clone()
                        .or_else(|| m.text.clone().map(String::into_bytes))
                }),
                doc.child("ComposeMail:SaveInSentItems").is_some(),
            ),
            (None, Some(raw)) => (Some(raw.to_vec()), save_query),
            (None, None) => (None, false),
        };
        let status_reply = |status: &str| {
            let name = match command {
                "SmartReply" => "ComposeMail:SmartReply",
                "SmartForward" => "ComposeMail:SmartForward",
                _ => "ComposeMail:SendMail",
            };
            wbxml_reply(&Element::new(name).with(Element::text("ComposeMail:Status", status)))
        };
        let Some(mime) = mime else {
            return status_reply("103"); // invalid request
        };
        let Some((services, runtime)) = self.state.submit.get().cloned() else {
            return status_reply("110");
        };
        let (message, recipients) = strip_bcc(&mime);
        if recipients.is_empty() {
            return status_reply("103");
        }
        let sender = self.address.clone();
        let sent_root = crate::user_mailbox::user_maildir_path(
            &self.state.mail_root,
            &AuthenticatedUser {
                username: sender.split('@').next().unwrap_or("").to_owned(),
                domain: sender.split_once('@').map(|(_, d)| d.to_owned()),
            },
        )
        .ok();
        let outcome = tokio::task::spawn_blocking(move || {
            services.submit_as(runtime, grant, &sender, &recipients, &message)?;
            if save
                && let Some(root) = sent_root
                && crate::webmail::file_copy(&root, "Sent", &message, &['S']).is_err()
            {
                eprintln!("activesync: could not file the Sent copy");
            }
            Ok::<(), crate::lmtp::Failure>(())
        })
        .await;
        match outcome {
            Ok(Ok(())) => StatusCode::OK.into_response(),
            Ok(Err(failure)) if failure.code < 500 => status_reply("111"),
            _ => status_reply("110"),
        }
    }
}

fn folder_status(status: u8) -> Response {
    wbxml_reply(
        &Element::new("FolderHierarchy:FolderSync")
            .with(Element::text("FolderHierarchy:Status", status.to_string())),
    )
}

fn sync_status(status: u8) -> Response {
    wbxml_reply(
        &Element::new("AirSync:Sync").with(Element::text("AirSync:Status", status.to_string())),
    )
}

/// Folder type codes (MS-ASCMD 2.2.3.186.3).
fn folder_type(name: &str) -> u8 {
    match name.to_ascii_lowercase().as_str() {
        "inbox" => 2,
        "drafts" => 3,
        "trash" | "deleted items" => 4,
        "sent" | "sent items" => 5,
        _ => 12,
    }
}

fn server_id(folder: &str, uid: u32) -> String {
    format!("{folder}:{uid}")
}

fn uid_of(id: &str, folder: &str) -> Option<u32> {
    id.strip_prefix(folder)?.strip_prefix(':')?.parse().ok()
}

fn split_id(id: &str) -> Option<(&str, u32)> {
    let (folder, uid) = id.rsplit_once(':')?;
    Some((folder, uid.parse().ok()?))
}

fn load_message(mailbox: &UserMailbox, folder: &str, uid: u32) -> Option<Message> {
    let snapshot = mailbox.snapshot(folder).ok()??;
    let mut message = snapshot.messages.into_iter().find(|m| m.uid == uid)?;
    mailbox.load_body(folder, &mut message).ok()?;
    Some(message)
}

fn apply_options(state: &mut CollectionState, options: Option<&Element>) {
    let Some(options) = options else {
        if state.body_type == 0 {
            state.body_type = 1;
        }
        return;
    };
    if let Some(filter) = options.child_text("AirSync:FilterType") {
        state.filter_days = match filter {
            "1" => Some(1),
            "2" => Some(3),
            "3" => Some(7),
            "4" => Some(14),
            "5" => Some(31),
            "6" => Some(92),
            "7" => Some(183),
            _ => None,
        };
    }
    // Prefer MIME, then HTML, then plain text among the requested types.
    let preferences: Vec<(u8, Option<usize>)> = options
        .children_named("AirSyncBase:BodyPreference")
        .filter_map(|p| {
            let kind = p.child_text("AirSyncBase:Type")?.parse::<u8>().ok()?;
            let truncation = p
                .child_text("AirSyncBase:TruncationSize")
                .and_then(|t| t.parse().ok());
            Some((kind, truncation))
        })
        .collect();
    let mime_support = options.child_text("AirSync:MIMESupport").unwrap_or("0");
    for wanted in [4u8, 2, 1] {
        if let Some(&(kind, truncation)) = preferences.iter().find(|(k, _)| *k == wanted) {
            if kind == 4 && mime_support == "0" && preferences.len() > 1 {
                continue;
            }
            state.body_type = kind;
            state.truncation = truncation;
            return;
        }
    }
    if state.body_type == 0 {
        state.body_type = 1;
    }
}

/// Email `ApplicationData` for one message (headers, flags and body).
fn application_data(message: &Message, state: &CollectionState, folder: &str) -> Element {
    let (head, _) = crate::mime::split(&message.raw);
    let fields = crate::mime::header_fields(head);
    let field = |name: &str| {
        crate::mime::header(&fields, name)
            .map(crate::mime::decode_words)
            .unwrap_or_default()
    };
    let read = message.flags.iter().any(|f| f == "\\Seen");
    let flagged = message.flags.iter().any(|f| f == "\\Flagged");
    let parts = crate::mime::parts(&message.raw);
    let text = |media: &str| {
        parts
            .iter()
            .find(|p| !p.attachment && p.media_type == media)
            .map(crate::mime::Part::text)
    };
    let html = text("text/html");
    let native = if html.is_some() { "2" } else { "1" };
    let (kind, content) = match state.body_type {
        4 => (4, String::from_utf8_lossy(&message.raw).into_owned()),
        2 => (
            2,
            html.clone().unwrap_or_else(|| {
                format!(
                    "<pre>{}</pre>",
                    escape_html(&text("text/plain").unwrap_or_default())
                )
            }),
        ),
        _ => (
            1,
            text("text/plain")
                .or_else(|| html.as_deref().map(strip_html))
                .unwrap_or_default(),
        ),
    };
    let full = content.len();
    let (content, truncated) = match state.truncation {
        Some(limit) if limit < full => {
            let mut end = limit;
            while !content.is_char_boundary(end) {
                end -= 1;
            }
            (content[..end].to_owned(), true)
        }
        _ => (content, false),
    };
    let mut body = Element::new("AirSyncBase:Body")
        .with(Element::text("AirSyncBase:Type", kind.to_string()))
        .with(Element::text(
            "AirSyncBase:EstimatedDataSize",
            full.to_string(),
        ));
    if truncated {
        body.push(Element::text("AirSyncBase:Truncated", "1"));
    }
    body.push(Element::text("AirSyncBase:Data", content));
    let to = field("to");
    let mut data = Element::new("AirSync:ApplicationData")
        .with(Element::text("Email:To", to.clone()))
        .with(Element::text("Email:Cc", field("cc")))
        .with(Element::text("Email:From", field("from")))
        .with(Element::text("Email:Subject", field("subject")))
        .with(Element::text("Email:ReplyTo", field("reply-to")))
        .with(Element::text(
            "Email:DateReceived",
            iso_time(internal_date_secs(&message.internal_date)),
        ))
        .with(Element::text("Email:DisplayTo", to))
        .with(Element::text("Email:ThreadTopic", field("subject")))
        .with(Element::text("Email:Importance", "1"))
        .with(Element::text("Email:Read", if read { "1" } else { "0" }))
        .with(body);
    // Attachments are listed for HTML/plain bodies; MIME carries them inline.
    if kind != 4 {
        let mut attachments = Element::new("AirSyncBase:Attachments");
        for (index, part) in parts.iter().enumerate() {
            if !(part.attachment || (part.filename.is_some() && part.content_id.is_none())) {
                continue;
            }
            attachments.push(
                Element::new("AirSyncBase:Attachment")
                    .with(Element::text(
                        "AirSyncBase:DisplayName",
                        part.filename
                            .clone()
                            .unwrap_or_else(|| format!("part-{index}")),
                    ))
                    .with(Element::text(
                        "AirSyncBase:FileReference",
                        format!("{folder}:{}:{index}", message.uid),
                    ))
                    .with(Element::text("AirSyncBase:Method", "1"))
                    .with(Element::text(
                        "AirSyncBase:EstimatedDataSize",
                        part.body.len().to_string(),
                    )),
            );
        }
        if !attachments.children.is_empty() {
            data.push(attachments);
        }
    }
    data.push(Element::text("Email:MessageClass", "IPM.Note"));
    data.push(Element::text("Email:InternetCPID", "65001"));
    data.push(if flagged {
        Element::new("Email:Flag").with(Element::text("Email:FlagStatus", "2"))
    } else {
        Element::new("Email:Flag")
    });
    data.push(Element::text(
        "Email:ContentClass",
        "urn:content-classes:message",
    ));
    data.push(Element::text("AirSyncBase:NativeBodyType", native));
    data
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Crude text from HTML for phones that only take plain text.
fn strip_html(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    out.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// IMAP INTERNALDATE (`07-Feb-2024 12:00:00 +0000`) as Unix seconds.
fn internal_date_secs(value: &str) -> u64 {
    let parse = || -> Option<u64> {
        let mut parts = value.split_whitespace();
        let date = parts.next()?;
        let time = parts.next()?;
        let zone = parts.next().unwrap_or("+0000");
        let mut d = date.split('-');
        let day: i64 = d.next()?.trim().parse().ok()?;
        let month_name = d.next()?;
        let month = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ]
        .iter()
        .position(|m| m.eq_ignore_ascii_case(month_name))? as i64
            + 1;
        let year: i64 = d.next()?.parse().ok()?;
        let mut t = time.split(':');
        let (h, m, s): (i64, i64, i64) = (
            t.next()?.parse().ok()?,
            t.next()?.parse().ok()?,
            t.next()?.parse().ok()?,
        );
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let digits = zone.trim_start_matches(['+', '-']);
        let offset = digits.get(..2)?.parse::<i64>().ok()? * 3600
            + digits.get(2..4)?.parse::<i64>().ok()? * 60;
        let days = days_from_civil(year, month, day);
        let secs = days * 86_400 + h * 3600 + m * 60 + s - sign * offset;
        u64::try_from(secs).ok()
    };
    parse().unwrap_or(0)
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn iso_time(secs: u64) -> String {
    let (y, m, d) = crate::queue_dsn::civil_from_days((secs / 86_400) as i64);
    let s = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.000Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

/// Recipients from To/Cc/Bcc, and the message without its Bcc header.
fn strip_bcc(mime: &[u8]) -> (Vec<u8>, Vec<String>) {
    let (head, body) = crate::mime::split(mime);
    let fields = crate::mime::header_fields(head);
    let mut recipients = Vec::new();
    for (name, value) in &fields {
        if ["to", "cc", "bcc"].contains(&name.to_ascii_lowercase().as_str()) {
            recipients.extend(addresses(value));
        }
    }
    recipients.sort();
    recipients.dedup();
    let text = String::from_utf8_lossy(head);
    let mut kept = String::with_capacity(text.len());
    let mut skipping = false;
    for line in text.split_inclusive('\n') {
        let continuation = line.starts_with([' ', '\t']);
        if !continuation {
            skipping = line.len() >= 4 && line[..4].eq_ignore_ascii_case("bcc:");
        }
        if !skipping {
            kept.push_str(line);
        }
    }
    let mut message = kept.into_bytes();
    if !message.ends_with(b"\n") {
        message.extend_from_slice(b"\r\n");
    }
    message.extend_from_slice(b"\r\n");
    message.extend_from_slice(body);
    (message, recipients)
}

/// Addresses in a header value: `<a@b>` forms or bare `a@b` tokens.
fn addresses(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut quoted = false;
    let mut current = String::new();
    let flush = |item: &str, out: &mut Vec<String>| {
        let item = item.trim();
        let address = match (item.rfind('<'), item.rfind('>')) {
            (Some(start), Some(end)) if start < end => &item[start + 1..end],
            _ => item,
        };
        let address = address.trim().to_ascii_lowercase();
        if address.contains('@') && !address.contains([' ', '"', ',']) && address.len() <= 320 {
            out.push(address);
        }
    };
    for c in value.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            ',' | ';' if !quoted => {
                flush(&current, &mut out);
                current.clear();
            }
            c => current.push(c),
        }
    }
    flush(&current, &mut out);
    out
}

fn settings(address: &str, request: Option<&Element>) -> Response {
    let mut root = Element::new("Settings:Settings").with(Element::text("Settings:Status", "1"));
    if let Some(request) = request {
        if request.child("Settings:DeviceInformation").is_some() {
            root.push(
                Element::new("Settings:DeviceInformation")
                    .with(Element::text("Settings:Status", "1")),
            );
        }
        if request.child("Settings:UserInformation").is_some() {
            root.push(
                Element::new("Settings:UserInformation")
                    .with(Element::text("Settings:Status", "1"))
                    .with(
                        Element::new("Settings:Get").with(
                            Element::new("Settings:EmailAddresses")
                                .with(Element::text("Settings:SmtpAddress", address)),
                        ),
                    ),
            );
        }
    }
    wbxml_reply(&root)
}

/// Provisioning without enforced policies: the device gets a policy key and
/// an empty policy document, so clients that insist on it can continue.
fn provision(request: Option<&Element>) -> Response {
    let policy_type = request
        .and_then(|r| r.child("Provision:Policies"))
        .and_then(|p| p.child("Provision:Policy"))
        .and_then(|p| p.child_text("Provision:PolicyType"))
        .unwrap_or("MS-EAS-Provisioning-WBXML")
        .to_owned();
    let acknowledged = request
        .and_then(|r| r.child("Provision:Policies"))
        .and_then(|p| p.child("Provision:Policy"))
        .and_then(|p| p.child_text("Provision:PolicyKey"))
        .is_some();
    let mut policy = Element::new("Provision:Policy")
        .with(Element::text("Provision:PolicyType", policy_type))
        .with(Element::text("Provision:Status", "1"))
        .with(Element::text("Provision:PolicyKey", "1307200001"));
    if !acknowledged {
        policy.push(
            Element::new("Provision:Data").with(
                Element::new("Provision:EASProvisionDoc")
                    .with(Element::text("Provision:DevicePasswordEnabled", "0")),
            ),
        );
    }
    let mut root = Element::new("Provision:Provision").with(Element::text("Provision:Status", "1"));
    if request
        .and_then(|r| r.child("Settings:DeviceInformation"))
        .is_some()
    {
        root.push(
            Element::new("Settings:DeviceInformation").with(Element::text("Settings:Status", "1")),
        );
    }
    root.push(Element::new("Provision:Policies").with(policy));
    wbxml_reply(&root)
}

// ---- admin: mobile devices --------------------------------------------

type AdminState = (Arc<ActiveSync>, Arc<dyn AdminAuthorizer + Send + Sync>);

fn admin_reply(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

async fn list_devices(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let root = sync.state_root.clone();
    let devices = tokio::task::spawn_blocking(move || {
        let mut out = Vec::new();
        for user in std::fs::read_dir(&root).into_iter().flatten().flatten() {
            let address = user.file_name().to_string_lossy().into_owned();
            for device in std::fs::read_dir(user.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                let record: DeviceRecord =
                    read_json(&device.path().join("device.json")).unwrap_or_default();
                out.push(json!({
                    "address": address,
                    "device": device.file_name().to_string_lossy(),
                    "device_type": record.device_type,
                    "user_agent": record.user_agent,
                    "first_seen": iso_time(record.first_seen),
                    "last_seen": iso_time(record.last_seen),
                    "blocked": device.path().join("blocked").exists(),
                }));
                if out.len() >= 10_000 {
                    return out;
                }
            }
        }
        out
    })
    .await
    .unwrap_or_default();
    Json(json!({ "devices": devices })).into_response()
}

#[derive(Deserialize)]
struct DeviceKey {
    address: String,
    device: String,
    #[serde(default)]
    blocked: bool,
}

async fn block_device(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Json(request): Json<DeviceKey>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(dir) = sync.device_dir(&request.address.to_ascii_lowercase(), &request.device) else {
        return admin_reply(StatusCode::BAD_REQUEST, "invalid device");
    };
    let marker = dir.join("blocked");
    let result = if request.blocked {
        std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&marker, b""))
    } else {
        match std::fs::remove_file(&marker) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    };
    match result {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(_) => admin_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not change the device",
        ),
    }
}

async fn remove_device(
    State((sync, authorizer)): State<AdminState>,
    headers: HeaderMap,
    Query(request): Query<DeviceKey>,
) -> Response {
    if !authorizer.authorize(&headers) {
        return admin_reply(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    let Some(dir) = sync.device_dir(&request.address.to_ascii_lowercase(), &request.device) else {
        return admin_reply(StatusCode::BAD_REQUEST, "invalid device");
    };
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            admin_reply(StatusCode::NOT_FOUND, "no such device")
        }
        Err(_) => admin_reply(
            StatusCode::SERVICE_UNAVAILABLE,
            "could not remove the device",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(uid: u32, raw: &str, seen: bool) -> Message {
        Message {
            uid,
            flags: if seen {
                vec!["\\Seen".into()]
            } else {
                Vec::new()
            },
            internal_date: "07-Feb-2024 12:00:00 +0100".into(),
            raw: raw.as_bytes().to_vec(),
            size: raw.len() as u64,
            source: None,
        }
    }

    async fn decoded(response: Response) -> Element {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        wbxml::decode(&bytes).unwrap()
    }

    fn collection(doc: &Element) -> &Element {
        doc.child("AirSync:Collections")
            .unwrap()
            .child("AirSync:Collection")
            .unwrap()
    }

    fn sync_request(key: &str, commands: Option<Element>) -> Element {
        let mut collection = Element::new("AirSync:Collection")
            .with(Element::text("AirSync:SyncKey", key))
            .with(Element::text("AirSync:CollectionId", "INBOX"));
        if let Some(commands) = commands {
            collection.push(commands);
        }
        Element::new("AirSync:Sync").with(Element::new("AirSync:Collections").with(collection))
    }

    #[tokio::test]
    async fn folder_sync_and_mail_sync_with_flags_retry_and_bad_keys() {
        let root = tempfile::tempdir().unwrap();
        let mail_root = root.path().join("mail");
        let inbox = mail_root.join("example.test/ann/Maildir");
        let maildir = crate::maildir::Maildir::create(&inbox).unwrap();
        let limits = crate::maildir::MaildirLimits::default();
        for subject in ["one", "two"] {
            maildir
                .deliver(
                    format!("Subject: {subject}\r\nFrom: b@example.org\r\n\r\nbody {subject}\r\n")
                        .as_bytes(),
                    limits,
                )
                .unwrap();
        }
        let (_stop_tx, stop) = tokio::sync::watch::channel(false);
        let state = Arc::new(ActiveSync::new(
            mail_root,
            root.path().join("activesync"),
            SmtpAuthenticator::new("postgres://u:p@127.0.0.1:1/x", Default::default()).unwrap(),
            crate::submit::default_throttle(),
            stop,
        ));
        let session = Session {
            state,
            address: "ann@example.test".into(),
            device_dir: root.path().join("activesync/ann@example.test/dev1"),
        };

        let folders = decoded(
            session.folder_sync(Some(
                &Element::new("FolderHierarchy:FolderSync")
                    .with(Element::text("FolderHierarchy:SyncKey", "0")),
            )),
        )
        .await;
        assert_eq!(folders.child_text("FolderHierarchy:SyncKey"), Some("1"));
        let adds: Vec<_> = folders
            .child("FolderHierarchy:Changes")
            .unwrap()
            .children_named("FolderHierarchy:Add")
            .collect();
        assert!(adds.iter().any(
            |a| a.child_text("FolderHierarchy:ServerId") == Some("INBOX")
                && a.child_text("FolderHierarchy:Type") == Some("2")
        ));
        let stale = decoded(
            session.folder_sync(Some(
                &Element::new("FolderHierarchy:FolderSync")
                    .with(Element::text("FolderHierarchy:SyncKey", "7")),
            )),
        )
        .await;
        assert_eq!(stale.child_text("FolderHierarchy:Status"), Some("9"));

        let first = decoded(session.sync(Some(&sync_request("0", None)))).await;
        assert_eq!(collection(&first).child_text("AirSync:SyncKey"), Some("1"));
        let full = decoded(session.sync(Some(&sync_request("1", None)))).await;
        let c = collection(&full);
        assert_eq!(c.child_text("AirSync:SyncKey"), Some("2"));
        let added: Vec<String> = c
            .child("AirSync:Commands")
            .unwrap()
            .children_named("AirSync:Add")
            .map(|a| a.child_text("AirSync:ServerId").unwrap().to_owned())
            .collect();
        assert_eq!(added.len(), 2);

        // The phone marks one read; the server records it and does not echo it.
        let change = Element::new("AirSync:Commands").with(
            Element::new("AirSync:Change")
                .with(Element::text("AirSync:ServerId", added[0].as_str()))
                .with(
                    Element::new("AirSync:ApplicationData").with(Element::text("Email:Read", "1")),
                ),
        );
        let changed = decoded(session.sync(Some(&sync_request("2", Some(change))))).await;
        assert!(collection(&changed).child("AirSync:Commands").is_none());
        let uid = uid_of(&added[0], "INBOX").unwrap();
        let snapshot = session
            .mailbox()
            .unwrap()
            .snapshot("INBOX")
            .unwrap()
            .unwrap();
        assert!(
            snapshot
                .messages
                .iter()
                .any(|m| m.uid == uid && m.flags.iter().any(|f| f == "\\Seen"))
        );

        // New mail arrives; a retried key 2 still works, a random key resets.
        maildir
            .deliver(b"Subject: three\r\n\r\nx\r\n", limits)
            .unwrap();
        let next = decoded(session.sync(Some(&sync_request("3", None)))).await;
        assert_eq!(
            collection(&next)
                .child("AirSync:Commands")
                .unwrap()
                .children
                .len(),
            1
        );
        let retry = decoded(session.sync(Some(&sync_request("3", None)))).await;
        assert_eq!(collection(&retry).child_text("AirSync:Status"), Some("1"));
        let bad = decoded(session.sync(Some(&sync_request("99", None)))).await;
        assert_eq!(collection(&bad).child_text("AirSync:Status"), Some("3"));
        assert!(session.changed_folders(&["INBOX".into()]).is_empty());
    }

    #[test]
    fn dates_addresses_and_bcc() {
        assert_eq!(
            internal_date_secs("07-Feb-2024 12:00:00 +0100"),
            1_707_303_600
        );
        assert_eq!(iso_time(1_707_303_600), "2024-02-07T11:00:00.000Z");
        assert_eq!(
            addresses("\"Doe, Jane\" <Jane@Example.com>, bob@example.org; x"),
            vec!["jane@example.com", "bob@example.org"]
        );
        let (message, recipients) = strip_bcc(
            b"From: a@example.com\r\nTo: b@example.com\r\nBcc: hidden@example.com,\r\n other@example.com\r\nSubject: s\r\n\r\nbody",
        );
        assert_eq!(
            recipients,
            vec!["b@example.com", "hidden@example.com", "other@example.com"]
        );
        let text = String::from_utf8(message).unwrap();
        assert!(!text.to_ascii_lowercase().contains("hidden"));
        assert!(text.contains("Subject: s\r\n\r\nbody"));
    }

    #[test]
    fn application_data_carries_headers_body_and_attachments() {
        let raw = "From: Ann <ann@example.com>\r\nTo: bob@example.com\r\nSubject: Hi\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nHello Bob\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nPDF\r\n--b--\r\n";
        let state = CollectionState {
            body_type: 1,
            truncation: Some(5),
            ..CollectionState::default()
        };
        let data = application_data(&message(7, raw, true), &state, "INBOX");
        assert_eq!(data.child_text("Email:Subject"), Some("Hi"));
        assert_eq!(data.child_text("Email:Read"), Some("1"));
        let body = data.child("AirSyncBase:Body").unwrap();
        assert_eq!(body.child_text("AirSyncBase:Data"), Some("Hello"));
        assert_eq!(body.child_text("AirSyncBase:Truncated"), Some("1"));
        let attachment = data.child("AirSyncBase:Attachments").unwrap().children[0].clone();
        assert_eq!(
            attachment.child_text("AirSyncBase:DisplayName"),
            Some("a.pdf")
        );
        assert_eq!(
            attachment.child_text("AirSyncBase:FileReference"),
            Some("INBOX:7:1")
        );
        // The tree encodes with the code page tables.
        assert!(wbxml::decode(&wbxml::encode(&data)).is_ok());
    }

    #[test]
    fn options_pick_the_richest_requested_body() {
        let mut state = CollectionState::default();
        let options = Element::new("AirSync:Options")
            .with(Element::text("AirSync:FilterType", "3"))
            .with(Element::text("AirSync:MIMESupport", "2"))
            .with(
                Element::new("AirSyncBase:BodyPreference")
                    .with(Element::text("AirSyncBase:Type", "2"))
                    .with(Element::text("AirSyncBase:TruncationSize", "5000")),
            )
            .with(
                Element::new("AirSyncBase:BodyPreference")
                    .with(Element::text("AirSyncBase:Type", "4")),
            );
        apply_options(&mut state, Some(&options));
        assert_eq!((state.body_type, state.filter_days), (4, Some(7)));
        assert_eq!(folder_type("INBOX"), 2);
        assert_eq!(uid_of("INBOX:12", "INBOX"), Some(12));
        assert_eq!(split_id("Work:Projects:9"), Some(("Work:Projects", 9)));
        assert!(!valid_device("../x") && valid_device("ApplF4KX1234"));
        assert!(!valid_address("../x@y") && valid_address("ann@example.com"));
    }
}
