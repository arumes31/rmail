//! WBXML (WAP Binary XML 1.3) as ActiveSync uses it (MS-ASWBXML):
//! no attributes, no string table, UTF-8, tags from fixed code pages.
//! Documents decode into a small element tree and encode back.

use std::collections::HashMap;
use std::sync::OnceLock;

const SWITCH_PAGE: u8 = 0x00;
const END: u8 = 0x01;
const STR_I: u8 = 0x03;
const OPAQUE: u8 = 0xC3;
const HAS_CONTENT: u8 = 0x40;
const HAS_ATTRIBUTES: u8 = 0x80;
/// Bounds a hostile request: nesting and element count.
const MAX_DEPTH: usize = 32;
const MAX_ELEMENTS: usize = 200_000;

/// An element: `page:name`, text, opaque bytes or children.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Element {
    pub name: &'static str,
    pub text: Option<String>,
    pub opaque: Option<Vec<u8>>,
    pub children: Vec<Element>,
}

impl Element {
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            ..Self::default()
        }
    }

    pub fn text(name: &'static str, value: impl Into<String>) -> Self {
        Self {
            name,
            text: Some(value.into()),
            ..Self::default()
        }
    }

    pub fn opaque(name: &'static str, value: Vec<u8>) -> Self {
        Self {
            name,
            opaque: Some(value),
            ..Self::default()
        }
    }

    pub fn with(mut self, child: Element) -> Self {
        self.children.push(child);
        self
    }

    pub fn push(&mut self, child: Element) {
        self.children.push(child);
    }

    /// First child named `name`.
    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// Text of the first child named `name`.
    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.child(name).and_then(|c| c.text.as_deref())
    }

    /// Text or UTF-8 opaque content of this element.
    pub fn value(&self) -> Option<String> {
        self.text.clone().or_else(|| {
            self.opaque
                .as_ref()
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        })
    }
}

/// Code pages (MS-ASWBXML 2.1.2.1), tokens from 0x05. Names are
/// `Page:Tag`; only pages the server handles are listed.
const PAGES: &[(u8, &str, &[&str])] = &[
    (
        0,
        "AirSync",
        &[
            "Sync",
            "Responses",
            "Add",
            "Change",
            "Delete",
            "Fetch",
            "SyncKey",
            "ClientId",
            "ServerId",
            "Status",
            "Collection",
            "Class",
            "Version",
            "CollectionId",
            "GetChanges",
            "MoreAvailable",
            "WindowSize",
            "Commands",
            "Options",
            "FilterType",
            "Truncation",
            "RTFTruncation",
            "Conflict",
            "Collections",
            "ApplicationData",
            "DeletesAsMoves",
            "NotifyGUID",
            "Supported",
            "SoftDelete",
            "MIMESupport",
            "MIMETruncation",
            "Wait",
            "Limit",
            "Partial",
            "ConversationMode",
            "MaxItems",
            "HeartbeatInterval",
        ],
    ),
    (
        1,
        "Contacts",
        &[
            "Anniversary",
            "AssistantName",
            "AssistantPhoneNumber",
            "Birthday",
            "Body",
            "BodySize",
            "BodyTruncated",
            "Business2PhoneNumber",
            "BusinessAddressCity",
            "BusinessAddressCountry",
            "BusinessAddressPostalCode",
            "BusinessAddressState",
            "BusinessAddressStreet",
            "BusinessFaxNumber",
            "BusinessPhoneNumber",
            "CarPhoneNumber",
            "Categories",
            "Category",
            "Children",
            "Child",
            "CompanyName",
            "Department",
            "Email1Address",
            "Email2Address",
            "Email3Address",
            "FileAs",
            "FirstName",
            "Home2PhoneNumber",
            "HomeAddressCity",
            "HomeAddressCountry",
            "HomeAddressPostalCode",
            "HomeAddressState",
            "HomeAddressStreet",
            "HomeFaxNumber",
            "HomePhoneNumber",
            "JobTitle",
            "LastName",
            "MiddleName",
            "MobilePhoneNumber",
            "OfficeLocation",
            "OtherAddressCity",
            "OtherAddressCountry",
            "OtherAddressPostalCode",
            "OtherAddressState",
            "OtherAddressStreet",
            "PagerNumber",
            "RadioPhoneNumber",
            "Spouse",
            "Suffix",
            "Title",
            "WebPage",
            "YomiCompanyName",
            "YomiFirstName",
            "YomiLastName",
            "CompressedRTF",
            "Picture",
            "Alias",
            "WeightedRank",
        ],
    ),
    (
        2,
        "Email",
        &[
            "Attachment",
            "Attachments",
            "AttName",
            "AttSize",
            "Att0Id",
            "AttMethod",
            "AttRemoved",
            "Body",
            "BodySize",
            "BodyTruncated",
            "DateReceived",
            "DisplayName",
            "DisplayTo",
            "Importance",
            "MessageClass",
            "Subject",
            "Read",
            "To",
            "Cc",
            "From",
            "ReplyTo",
            "AllDayEvent",
            "Categories",
            "Category",
            "DTStamp",
            "EndTime",
            "InstanceType",
            "BusyStatus",
            "Location",
            "MeetingRequest",
            "Organizer",
            "RecurrenceId",
            "Reminder",
            "ResponseRequested",
            "Recurrences",
            "Recurrence",
            "Recurrence_Type",
            "Recurrence_Until",
            "Recurrence_Occurrences",
            "Recurrence_Interval",
            "Recurrence_DayOfWeek",
            "Recurrence_DayOfMonth",
            "Recurrence_WeekOfMonth",
            "Recurrence_MonthOfYear",
            "StartTime",
            "Sensitivity",
            "TimeZone",
            "GlobalObjId",
            "ThreadTopic",
            "MIMEData",
            "MIMETruncated",
            "MIMESize",
            "InternetCPID",
            "Flag",
            "FlagStatus",
            "ContentClass",
            "FlagType",
            "CompleteTime",
            "DisallowNewTimeProposal",
        ],
    ),
    (
        4,
        "Calendar",
        &[
            "TimeZone",
            "AllDayEvent",
            "Attendees",
            "Attendee",
            "Email",
            "Name",
            "Body",
            "BodyTruncated",
            "BusyStatus",
            "Categories",
            "Category",
            "CompressedRTF",
            "DtStamp",
            "EndTime",
            "Exception",
            "Exceptions",
            "Deleted",
            "ExceptionStartTime",
            "Location",
            "MeetingStatus",
            "OrganizerEmail",
            "OrganizerName",
            "Recurrence",
            "Type",
            "Until",
            "Occurrences",
            "Interval",
            "DayOfWeek",
            "DayOfMonth",
            "WeekOfMonth",
            "MonthOfYear",
            "Reminder",
            "Sensitivity",
            "Subject",
            "StartTime",
            "UID",
            "AttendeeStatus",
            "AttendeeType",
            // 0x2B-0x32 are unassigned (MS-ASWBXML).
            "Unused2B",
            "Unused2C",
            "Unused2D",
            "Unused2E",
            "Unused2F",
            "Unused30",
            "Unused31",
            "Unused32",
            "DisallowNewTimeProposal",
            "ResponseRequested",
            "AppointmentReplyTime",
            "ResponseType",
            "CalendarType",
            "IsLeapMonth",
            "FirstDayOfWeek",
            "OnlineMeetingConfLink",
            "OnlineMeetingExternalLink",
            "ClientUid",
        ],
    ),
    (
        5,
        "Move",
        &[
            "MoveItems",
            "Move",
            "SrcMsgId",
            "SrcFldId",
            "DstFldId",
            "Response",
            "Status",
            "DstMsgId",
        ],
    ),
    (
        6,
        "GetItemEstimate",
        &[
            "GetItemEstimate",
            "Version",
            "Collections",
            "Collection",
            "Class",
            "CollectionId",
            "DateTime",
            "Estimate",
            "Response",
            "Status",
        ],
    ),
    (
        8,
        "MeetingResponse",
        &[
            "CalendarId",
            "CollectionId",
            "MeetingResponse",
            "RequestId",
            "Request",
            "Result",
            "Status",
            "UserResponse",
            "Version",
            "InstanceId",
        ],
    ),
    (
        7,
        "FolderHierarchy",
        &[
            "Folders",
            "Folder",
            "DisplayName",
            "ServerId",
            "ParentId",
            "Type",
            "Response",
            "Status",
            "ContentClass",
            "Changes",
            "Add",
            "Delete",
            "Update",
            "SyncKey",
            "FolderCreate",
            "FolderDelete",
            "FolderUpdate",
            "FolderSync",
            "Count",
        ],
    ),
    (
        13,
        "Ping",
        &[
            "Ping",
            "AutdState",
            "Status",
            "HeartbeatInterval",
            "Folders",
            "Folder",
            "Id",
            "Class",
            "MaxFolders",
        ],
    ),
    (
        14,
        "Provision",
        &[
            "Provision",
            "Policies",
            "Policy",
            "PolicyType",
            "PolicyKey",
            "Data",
            "Status",
            "RemoteWipe",
            "EASProvisionDoc",
            "DevicePasswordEnabled",
            "AlphanumericDevicePasswordRequired",
            "DeviceEncryptionEnabled",
            "PasswordRecoveryEnabled",
            "DocumentBrowseEnabled",
            "AttachmentsEnabled",
            "MinDevicePasswordLength",
            "MaxInactivityTimeDeviceLock",
            "MaxDevicePasswordFailedAttempts",
            "MaxAttachmentSize",
            "AllowSimpleDevicePassword",
            "DevicePasswordExpiration",
            "DevicePasswordHistory",
        ],
    ),
    (
        17,
        "AirSyncBase",
        &[
            "BodyPreference",
            "Type",
            "TruncationSize",
            "AllOrNone",
            "Reserved",
            "Body",
            "Data",
            "EstimatedDataSize",
            "Truncated",
            "Attachments",
            "Attachment",
            "DisplayName",
            "FileReference",
            "Method",
            "ContentId",
            "ContentLocation",
            "IsInline",
            "NativeBodyType",
            "ContentType",
            "Preview",
            "BodyPartPreference",
            "BodyPart",
            "Status",
            "Add",
            "Delete",
            "ClientId",
            "Content",
            "Location",
            "Annotation",
            "Street",
            "City",
            "State",
            "Country",
            "PostalCode",
            "Latitude",
            "Longitude",
            "Accuracy",
            "Altitude",
            "AltitudeAccuracy",
            "LocationUri",
            "InstanceId",
        ],
    ),
    (
        15,
        "Search",
        &[
            "Search",
            "Stores",
            "Store",
            "Name",
            "Query",
            "Options",
            "Range",
            "Status",
            "Response",
            "Result",
            "Properties",
            "Total",
            "EqualTo",
            "Value",
            "And",
            "Or",
            "FreeText",
            "Reserved",
            "DeepTraversal",
            "LongId",
            "RebuildResults",
            "LessThan",
            "GreaterThan",
            "Schema",
            "Supported",
            "UserName",
            "Password",
            "ConversationId",
            "Picture",
            "MaxSize",
            "MaxPictures",
        ],
    ),
    (
        16,
        "GAL",
        &[
            "DisplayName",
            "Phone",
            "Office",
            "Title",
            "Company",
            "Alias",
            "FirstName",
            "LastName",
            "HomePhone",
            "MobilePhone",
            "EmailAddress",
            "Picture",
            "Status",
            "Data",
        ],
    ),
    (
        18,
        "Settings",
        &[
            "Settings",
            "Status",
            "Get",
            "Set",
            "Oof",
            "OofState",
            "StartTime",
            "EndTime",
            "OofMessage",
            "AppliesToInternal",
            "AppliesToExternalKnown",
            "AppliesToExternalUnknown",
            "Enabled",
            "ReplyMessage",
            "BodyType",
            "DevicePassword",
            "Password",
            "DeviceInformation",
            "Model",
            "IMEI",
            "FriendlyName",
            "OS",
            "OSLanguage",
            "PhoneNumber",
            "UserInformation",
            "EmailAddresses",
            "SmtpAddress",
            "UserAgent",
            "EnableOutboundSMS",
            "MobileOperator",
            "PrimarySmtpAddress",
            "Accounts",
            "Account",
            "AccountId",
            "AccountName",
            "UserDisplayName",
            "SendDisabled",
            "Unused",
            "RightsManagementInformation",
        ],
    ),
    (
        20,
        "ItemOperations",
        &[
            "ItemOperations",
            "Fetch",
            "Store",
            "Options",
            "Range",
            "Total",
            "Properties",
            "Data",
            "Status",
            "Response",
            "Version",
            "Schema",
            "Part",
            "EmptyFolderContents",
            "DeleteSubFolders",
            "UserName",
            "Password",
            "Move",
            "DstFldId",
            "ConversationId",
            "MoveAlways",
        ],
    ),
    (
        21,
        "ComposeMail",
        &[
            "SendMail",
            "SmartForward",
            "SmartReply",
            "SaveInSentItems",
            "ReplaceMime",
            "Unused",
            "Source",
            "FolderId",
            "ItemId",
            "LongId",
            "InstanceId",
            "Mime",
            "ClientId",
            "Status",
            "AccountId",
            "Reserved",
            "Forwardees",
            "Forwardee",
            "Name",
            "Email",
        ],
    ),
    (
        22,
        "Email2",
        &[
            "UmCallerID",
            "UmUserNotes",
            "UmAttDuration",
            "UmAttOrder",
            "ConversationId",
            "ConversationIndex",
            "LastVerbExecuted",
            "LastVerbExecutionTime",
            "ReceivedAsBcc",
            "Sender",
            "CalendarType",
            "IsLeapMonth",
            "AccountId",
            "FirstDayOfWeek",
            "MeetingMessageType",
            "Reserved",
            "IsDraft",
            "Bcc",
            "Send",
        ],
    ),
];

struct Tables {
    by_token: HashMap<(u8, u8), &'static str>,
    by_name: HashMap<&'static str, (u8, u8)>,
}

fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let mut by_token = HashMap::new();
        let mut by_name = HashMap::new();
        for (page, prefix, tags) in PAGES {
            for (index, tag) in tags.iter().enumerate() {
                let name: &'static str = Box::leak(format!("{prefix}:{tag}").into_boxed_str());
                let token = 0x05 + index as u8;
                by_token.insert((*page, token), name);
                by_name.insert(name, (*page, token));
            }
        }
        Tables { by_token, by_name }
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WbxmlError;

impl std::fmt::Display for WbxmlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid WBXML")
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    page: u8,
    elements: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, WbxmlError> {
        let byte = *self.bytes.get(self.at).ok_or(WbxmlError)?;
        self.at += 1;
        Ok(byte)
    }

    fn mb_u32(&mut self) -> Result<u32, WbxmlError> {
        let mut value: u32 = 0;
        for _ in 0..5 {
            let byte = self.byte()?;
            value = value.checked_mul(128).ok_or(WbxmlError)? | u32::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(WbxmlError)
    }

    fn element(&mut self, tag: u8, depth: usize) -> Result<Element, WbxmlError> {
        if depth > MAX_DEPTH || tag & HAS_ATTRIBUTES != 0 {
            return Err(WbxmlError);
        }
        self.elements += 1;
        if self.elements > MAX_ELEMENTS {
            return Err(WbxmlError);
        }
        let name = *tables()
            .by_token
            .get(&(self.page, tag & 0x3f))
            .ok_or(WbxmlError)?;
        let mut element = Element::new(name);
        if tag & HAS_CONTENT == 0 {
            return Ok(element);
        }
        loop {
            match self.byte()? {
                END => return Ok(element),
                SWITCH_PAGE => self.page = self.byte()?,
                STR_I => {
                    let start = self.at;
                    let len = self.bytes[start..]
                        .iter()
                        .position(|&b| b == 0)
                        .ok_or(WbxmlError)?;
                    let text = std::str::from_utf8(&self.bytes[start..start + len])
                        .map_err(|_| WbxmlError)?;
                    element.text.get_or_insert_with(String::new).push_str(text);
                    self.at = start + len + 1;
                }
                OPAQUE => {
                    let len = self.mb_u32()? as usize;
                    let end = self.at.checked_add(len).ok_or(WbxmlError)?;
                    let data = self.bytes.get(self.at..end).ok_or(WbxmlError)?;
                    element.opaque = Some(data.to_vec());
                    self.at = end;
                }
                tag if tag & 0x3f >= 0x05 => {
                    let child = self.element(tag, depth + 1)?;
                    element.children.push(child);
                }
                _ => return Err(WbxmlError),
            }
        }
    }
}

/// Decode one document.
pub fn decode(bytes: &[u8]) -> Result<Element, WbxmlError> {
    let mut reader = Reader {
        bytes,
        at: 0,
        page: 0,
        elements: 0,
    };
    let _version = reader.byte()?;
    let _public_id = reader.mb_u32()?;
    if reader.mb_u32()? != 0x6a {
        return Err(WbxmlError); // UTF-8 only
    }
    if reader.mb_u32()? != 0 {
        return Err(WbxmlError); // no string table
    }
    loop {
        match reader.byte()? {
            SWITCH_PAGE => reader.page = reader.byte()?,
            tag => return reader.element(tag, 0),
        }
    }
}

fn write_mb_u32(out: &mut Vec<u8>, mut value: u32) {
    let mut bytes = vec![(value & 0x7f) as u8];
    value >>= 7;
    while value > 0 {
        bytes.push((value & 0x7f) as u8 | 0x80);
        value >>= 7;
    }
    bytes.reverse();
    out.extend_from_slice(&bytes);
}

fn write(out: &mut Vec<u8>, page: &mut u8, element: &Element) {
    let &(element_page, token) = tables()
        .by_name
        .get(element.name)
        .expect("element names come from the code page tables");
    if element_page != *page {
        out.extend_from_slice(&[SWITCH_PAGE, element_page]);
        *page = element_page;
    }
    let content =
        element.text.is_some() || element.opaque.is_some() || !element.children.is_empty();
    out.push(if content { token | HAS_CONTENT } else { token });
    if !content {
        return;
    }
    if let Some(text) = &element.text {
        out.push(STR_I);
        // NUL terminates inline strings.
        out.extend(text.bytes().filter(|&b| b != 0));
        out.push(0);
    }
    if let Some(data) = &element.opaque {
        out.push(OPAQUE);
        write_mb_u32(out, data.len() as u32);
        out.extend_from_slice(data);
    }
    for child in &element.children {
        write(out, page, child);
    }
    out.push(END);
}

/// Encode one document. Panics only on element names missing from the
/// tables, which the server never builds.
pub fn encode(root: &Element) -> Vec<u8> {
    let mut out = vec![0x03, 0x01, 0x6a, 0x00];
    let mut page = 0;
    write(&mut out, &mut page, root);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_decodes_a_real_folder_sync_request() {
        // FolderSync with SyncKey 0, as iOS sends it.
        let request = [
            0x03, 0x01, 0x6a, 0x00, 0x00, 0x07, 0x56, 0x52, 0x03, b'0', 0x00, 0x01, 0x01,
        ];
        let doc = decode(&request).unwrap();
        assert_eq!(doc.name, "FolderHierarchy:FolderSync");
        assert_eq!(doc.child_text("FolderHierarchy:SyncKey"), Some("0"));
        assert_eq!(encode(&doc), request);

        let tree = Element::new("AirSync:Sync").with(
            Element::new("AirSync:Collections").with(
                Element::new("AirSync:Collection")
                    .with(Element::text("AirSync:SyncKey", "1"))
                    .with(Element::new("AirSync:GetChanges"))
                    .with(Element::new("AirSyncBase:Body").with(Element::opaque(
                        "AirSyncBase:Data",
                        "héllo".as_bytes().to_vec(),
                    )))
                    .with(Element::text("Email:Subject", "x")),
            ),
        );
        let decoded = decode(&encode(&tree)).unwrap();
        assert_eq!(decoded, tree);
        assert_eq!(
            decoded.children[0].children[0]
                .child("AirSyncBase:Body")
                .unwrap()
                .children[0]
                .value()
                .as_deref(),
            Some("héllo")
        );
    }

    #[test]
    fn search_gal_and_email2_tokens_match_ms_aswbxml() {
        // Literal bytes, so a shifted table fails (a round trip would not).
        let request = [
            0x03, 0x01, 0x6a, 0x00, 0x00, 0x0f, 0x45, 0x47, 0x48, 0x03, b'G', b'A', b'L', 0x00,
            0x01, 0x49, 0x03, b'j', 0x00, 0x01, 0x4a, 0x4b, 0x03, b'0', 0x00, 0x01, 0x01, 0x01,
            0x00, 0x10, 0x4f, 0x03, b'a', 0x00, 0x01, 0x00, 0x16, 0x15, 0x56, 0x03, b'b', 0x00,
            0x01, 0x17, 0x01,
        ];
        let doc = decode(&request).unwrap();
        assert_eq!(doc.name, "Search:Search");
        let store = doc.child("Search:Store").unwrap();
        assert_eq!(store.child_text("Search:Name"), Some("GAL"));
        assert_eq!(store.child_text("Search:Query"), Some("j"));
        let options = store.child("Search:Options").unwrap();
        assert_eq!(options.child_text("Search:Range"), Some("0"));
        assert_eq!(doc.child_text("GAL:EmailAddress"), Some("a"));
        assert!(doc.child("Email2:IsDraft").is_some());
        assert_eq!(doc.child_text("Email2:Bcc"), Some("b"));
        assert!(doc.child("Email2:Send").is_some());
    }

    #[test]
    fn version_16_tokens_match_ms_aswbxml() {
        let token = |name: &str| tables().by_name.get(name).copied();
        assert_eq!(token("AirSyncBase:Add"), Some((17, 0x1C)));
        assert_eq!(token("AirSyncBase:Content"), Some((17, 0x1F)));
        assert_eq!(token("AirSyncBase:Location"), Some((17, 0x20)));
        assert_eq!(token("AirSyncBase:InstanceId"), Some((17, 0x2D)));
        assert_eq!(token("Calendar:AttendeeType"), Some((4, 0x2A)));
        assert_eq!(token("Calendar:DisallowNewTimeProposal"), Some((4, 0x33)));
        assert_eq!(token("Calendar:ClientUid"), Some((4, 0x3C)));
        assert_eq!(token("ComposeMail:AccountId"), Some((21, 0x13)));
        assert_eq!(token("ComposeMail:Forwardees"), Some((21, 0x15)));
        assert_eq!(token("ComposeMail:Email"), Some((21, 0x18)));
        assert_eq!(token("Settings:StartTime"), Some((18, 0x0B)));
        assert_eq!(token("Settings:EndTime"), Some((18, 0x0C)));
        assert_eq!(
            token("Settings:RightsManagementInformation"),
            Some((18, 0x2B))
        );
        assert_eq!(token("Email2:LastVerbExecuted"), Some((22, 0x0B)));
    }

    #[test]
    fn rejects_garbage_truncation_and_deep_nesting() {
        assert!(decode(b"").is_err());
        assert!(decode(&[0x03, 0x01, 0x6a, 0x00, 0x56, 0x03, b'x']).is_err());
        assert!(
            decode(&[0x03, 0x01, 0x04, 0x00, 0x05, 0x01]).is_err(),
            "not UTF-8"
        );
        let mut deep = vec![0x03, 0x01, 0x6a, 0x00];
        deep.extend(std::iter::repeat_n(0x45u8, 100));
        assert!(decode(&deep).is_err());
        let mut big = vec![
            0x03, 0x01, 0x6a, 0x00, 0x45, 0xC3, 0x8f, 0xff, 0xff, 0xff, 0x7f,
        ];
        big.push(0x01);
        assert!(decode(&big).is_err());
    }
}
