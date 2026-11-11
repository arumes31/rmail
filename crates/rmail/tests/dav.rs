use std::collections::HashSet;

use rmail::dav::{
    DavEngine, DavError, DavHeaders, DavMethod, DavReportQuery, DavRequest, DavStatus, DavStore,
    Depth, InMemoryDavStore, MAX_DESTINATION_LEN, MAX_LOCK_TOKEN_LEN, MAX_REQUEST_BODY_SIZE,
    MAX_XML_DEPTH, PropertyName, PropertyValue, ResourceKind, XmlError, parse_xml, xml_escape,
};

// =========================================================================
// 1. Method and Header Parsing Tests
// =========================================================================

#[test]
fn test_method_parsing() {
    assert_eq!("OPTIONS".parse::<DavMethod>().unwrap(), DavMethod::Options);
    assert_eq!(
        "PROPFIND".parse::<DavMethod>().unwrap(),
        DavMethod::Propfind
    );
    assert_eq!(
        "PROPPATCH".parse::<DavMethod>().unwrap(),
        DavMethod::Proppatch
    );
    assert_eq!("MKCOL".parse::<DavMethod>().unwrap(), DavMethod::Mkcol);
    assert_eq!("GET".parse::<DavMethod>().unwrap(), DavMethod::Get);
    assert_eq!("HEAD".parse::<DavMethod>().unwrap(), DavMethod::Head);
    assert_eq!("PUT".parse::<DavMethod>().unwrap(), DavMethod::Put);
    assert_eq!("DELETE".parse::<DavMethod>().unwrap(), DavMethod::Delete);
    assert_eq!("COPY".parse::<DavMethod>().unwrap(), DavMethod::Copy);
    assert_eq!("MOVE".parse::<DavMethod>().unwrap(), DavMethod::Move);
    assert_eq!("LOCK".parse::<DavMethod>().unwrap(), DavMethod::Lock);
    assert_eq!("UNLOCK".parse::<DavMethod>().unwrap(), DavMethod::Unlock);
    assert_eq!("REPORT".parse::<DavMethod>().unwrap(), DavMethod::Report);

    // Case insensitivity & whitespace trimming
    assert_eq!(
        " propfind ".parse::<DavMethod>().unwrap(),
        DavMethod::Propfind
    );
    assert_eq!("report".parse::<DavMethod>().unwrap(), DavMethod::Report);

    // Unknown method
    let err = "BREW".parse::<DavMethod>().unwrap_err();
    assert_eq!(err, DavError::InvalidMethod("BREW".to_string()));
}

#[test]
fn test_depth_parsing() {
    assert_eq!("0".parse::<Depth>().unwrap(), Depth::Zero);
    assert_eq!("1".parse::<Depth>().unwrap(), Depth::One);
    assert_eq!("infinity".parse::<Depth>().unwrap(), Depth::Infinity);
    assert_eq!("Infinity".parse::<Depth>().unwrap(), Depth::Infinity);
    assert_eq!("INFINITY".parse::<Depth>().unwrap(), Depth::Infinity);

    let err = "2".parse::<Depth>().unwrap_err();
    assert_eq!(err, DavError::InvalidDepth("2".to_string()));
}

#[test]
fn test_overwrite_parsing() {
    assert!(DavHeaders::parse_overwrite(None).unwrap());
    assert!(DavHeaders::parse_overwrite(Some("T")).unwrap());
    assert!(DavHeaders::parse_overwrite(Some("t")).unwrap());
    assert!(!DavHeaders::parse_overwrite(Some("F")).unwrap());
    assert!(!DavHeaders::parse_overwrite(Some("f")).unwrap());

    assert!(DavHeaders::parse_overwrite(Some("yes")).is_err());
    assert!(DavHeaders::parse_overwrite(Some("0")).is_err());
}

#[test]
fn test_destination_parsing() {
    // Relative path
    let p1 = DavHeaders::parse_destination("/calendars/user/dest.ics").unwrap();
    assert_eq!(p1, "/calendars/user/dest.ics");

    // Absolute URL
    let p2 = DavHeaders::parse_destination("http://mail.example.com/dav/contacts/").unwrap();
    assert_eq!(p2, "/dav/contacts/");

    // Normalized path (removing redundant slashes and dots)
    let p3 = DavHeaders::parse_destination("/dav/./folder//item.txt").unwrap();
    assert_eq!(p3, "/dav/folder/item.txt");

    // Path traversal outside root
    assert!(DavHeaders::parse_destination("/dav/../../outside").is_err());

    // Empty or oversized destination
    assert!(DavHeaders::parse_destination("").is_err());
    let long_dest = format!("/dav/{}", "a".repeat(MAX_DESTINATION_LEN + 10));
    assert!(DavHeaders::parse_destination(&long_dest).is_err());
}

#[test]
fn test_lock_token_headers() {
    let t1 = DavHeaders::parse_lock_token_header(
        "<opaquelocktoken:fe184f3e-8c76-424b-91e8-78a2e1d74653>",
    )
    .unwrap();
    assert_eq!(t1, "opaquelocktoken:fe184f3e-8c76-424b-91e8-78a2e1d74653");

    // Bare token
    let t2 = DavHeaders::parse_lock_token_header("urn:uuid:12345").unwrap();
    assert_eq!(t2, "urn:uuid:12345");

    // If header parsing
    let if_tokens = DavHeaders::parse_if_tokens(
        "(<opaquelocktoken:abc-123>) (<urn:uuid:xyz-789> [\"etag-test\"])",
    );
    assert_eq!(
        if_tokens,
        vec!["opaquelocktoken:abc-123", "urn:uuid:xyz-789"]
    );

    let headers = DavHeaders {
        lock_token: Some("<opaquelocktoken:t1>".into()),
        if_header: Some("(<opaquelocktoken:t2>)".into()),
        ..Default::default()
    };
    let all = headers.all_supplied_tokens();
    let mut expected = HashSet::new();
    expected.insert("opaquelocktoken:t1".to_string());
    expected.insert("opaquelocktoken:t2".to_string());
    assert_eq!(all, expected);

    // Oversized lock token
    let long_tok = format!("<{}>", "x".repeat(MAX_LOCK_TOKEN_LEN + 1));
    assert!(DavHeaders::parse_lock_token_header(&long_tok).is_err());
}

// =========================================================================
// 2. PROPFIND Depth Tests
// =========================================================================

#[test]
fn test_propfind_depth_hierarchy() {
    let mut store = InMemoryDavStore::new();
    store
        .create_collection("/folder/", ResourceKind::Collection)
        .unwrap();
    store
        .put_resource("/folder/item1.txt", "text/plain", b"Item 1".to_vec())
        .unwrap();
    store
        .create_collection("/folder/subfolder/", ResourceKind::Collection)
        .unwrap();
    store
        .put_resource(
            "/folder/subfolder/item2.txt",
            "text/plain",
            b"Item 2".to_vec(),
        )
        .unwrap();

    let mut engine = DavEngine::new(store);

    // Depth: 0 -> only target /folder/
    let req0 = DavRequest {
        method: DavMethod::Propfind,
        path: "/folder/".into(),
        headers: DavHeaders {
            depth: Some(Depth::Zero),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp0 = engine.execute(&req0).unwrap();
    assert_eq!(resp0.status, DavStatus::MultiStatus);
    let xml0 = String::from_utf8(resp0.body).unwrap();
    assert!(xml0.contains("<D:href>/folder/</D:href>"));
    assert!(!xml0.contains("<D:href>/folder/item1.txt</D:href>"));
    assert!(!xml0.contains("<D:href>/folder/subfolder/</D:href>"));
    assert!(!xml0.contains("<D:href>/folder/subfolder/item2.txt</D:href>"));

    // Depth: 1 -> /folder/, /folder/item1.txt, /folder/subfolder/
    let req1 = DavRequest {
        method: DavMethod::Propfind,
        path: "/folder/".into(),
        headers: DavHeaders {
            depth: Some(Depth::One),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp1 = engine.execute(&req1).unwrap();
    assert_eq!(resp1.status, DavStatus::MultiStatus);
    let xml1 = String::from_utf8(resp1.body).unwrap();
    assert!(xml1.contains("<D:href>/folder/</D:href>"));
    assert!(xml1.contains("<D:href>/folder/item1.txt</D:href>"));
    assert!(xml1.contains("<D:href>/folder/subfolder/</D:href>"));
    assert!(!xml1.contains("<D:href>/folder/subfolder/item2.txt</D:href>"));

    // Depth: infinity -> all 4 resources
    let req_inf = DavRequest {
        method: DavMethod::Propfind,
        path: "/folder/".into(),
        headers: DavHeaders {
            depth: Some(Depth::Infinity),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp_inf = engine.execute(&req_inf).unwrap();
    assert_eq!(resp_inf.status, DavStatus::MultiStatus);
    let xml_inf = String::from_utf8(resp_inf.body).unwrap();
    assert!(xml_inf.contains("<D:href>/folder/</D:href>"));
    assert!(xml_inf.contains("<D:href>/folder/item1.txt</D:href>"));
    assert!(xml_inf.contains("<D:href>/folder/subfolder/</D:href>"));
    assert!(xml_inf.contains("<D:href>/folder/subfolder/item2.txt</D:href>"));
}

#[test]
fn test_propfind_property_filtering() {
    let mut store = InMemoryDavStore::new();
    let res = store
        .put_resource("/test.txt", "text/plain", b"Hello".to_vec())
        .unwrap();

    let mut engine = DavEngine::new(store);

    let propfind_body = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:propfind xmlns:D="DAV:">
  <D:prop>
    <D:getetag/>
    <D:nonexistent-prop/>
  </D:prop>
</D:propfind>"#;

    let req = DavRequest {
        method: DavMethod::Propfind,
        path: "/test.txt".into(),
        headers: DavHeaders {
            depth: Some(Depth::Zero),
            ..Default::default()
        },
        body: propfind_body.as_bytes().to_vec(),
    };

    let resp = engine.execute(&req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);
    let xml = String::from_utf8(resp.body).unwrap();

    // 200 OK for getetag
    assert!(xml.contains("<D:getetag>"));
    assert!(xml.contains(&xml_escape(&res.etag)));
    assert!(xml.contains("HTTP/1.1 200 OK"));

    // 404 Not Found for nonexistent-prop
    assert!(xml.contains("<D:nonexistent-prop/>"));
    assert!(xml.contains("HTTP/1.1 404 Not Found"));
}

// =========================================================================
// 3. ETag Preconditions Tests
// =========================================================================

#[test]
fn test_etag_preconditions() {
    let mut store = InMemoryDavStore::new();
    let res = store
        .put_resource("/file.txt", "text/plain", b"initial data".to_vec())
        .unwrap();
    let etag = res.etag.clone();

    let mut engine = DavEngine::new(store);

    // If-Match: matching ETag succeeds
    let req_match = DavRequest {
        method: DavMethod::Put,
        path: "/file.txt".into(),
        headers: DavHeaders {
            if_match: Some(etag.clone()),
            ..Default::default()
        },
        body: b"updated data".to_vec(),
    };
    let resp = engine.execute(&req_match).unwrap();
    assert_eq!(resp.status, DavStatus::NoContent);
    let new_etag = resp.get_header("ETag").unwrap().to_string();
    assert_ne!(etag, new_etag);

    // If-Match: old/wrong ETag fails with 412
    let req_bad_match = DavRequest {
        method: DavMethod::Put,
        path: "/file.txt".into(),
        headers: DavHeaders {
            if_match: Some(etag.clone()), // old etag
            ..Default::default()
        },
        body: b"bad update".to_vec(),
    };
    let err = engine.execute(&req_bad_match).unwrap_err();
    assert_eq!(err.status(), DavStatus::PreconditionFailed);
    assert!(matches!(err, DavError::PreconditionFailed(_)));

    // If-Match: * on non-existent resource fails with 412
    let req_star_missing = DavRequest {
        method: DavMethod::Put,
        path: "/missing.txt".into(),
        headers: DavHeaders {
            if_match: Some("*".into()),
            ..Default::default()
        },
        body: b"data".to_vec(),
    };
    let err = engine.execute(&req_star_missing).unwrap_err();
    assert_eq!(err.status(), DavStatus::PreconditionFailed);

    // If-None-Match: * on existing resource fails with 412
    let req_none_match_existing = DavRequest {
        method: DavMethod::Put,
        path: "/file.txt".into(),
        headers: DavHeaders {
            if_none_match: Some("*".into()),
            ..Default::default()
        },
        body: b"data".to_vec(),
    };
    let err = engine.execute(&req_none_match_existing).unwrap_err();
    assert_eq!(err.status(), DavStatus::PreconditionFailed);

    // If-None-Match: * on non-existent resource succeeds (201 Created)
    let req_none_match_new = DavRequest {
        method: DavMethod::Put,
        path: "/new_file.txt".into(),
        headers: DavHeaders {
            if_none_match: Some("*".into()),
            ..Default::default()
        },
        body: b"brand new".to_vec(),
    };
    let resp = engine.execute(&req_none_match_new).unwrap();
    assert_eq!(resp.status, DavStatus::Created);

    // If-None-Match: matching current ETag fails with 412
    let req_none_match_exact = DavRequest {
        method: DavMethod::Put,
        path: "/file.txt".into(),
        headers: DavHeaders {
            if_none_match: Some(new_etag.clone()),
            ..Default::default()
        },
        body: b"data".to_vec(),
    };
    let err = engine.execute(&req_none_match_exact).unwrap_err();
    assert_eq!(err.status(), DavStatus::PreconditionFailed);
}

// =========================================================================
// 4. Lock Tokens and Preconditions Tests
// =========================================================================

#[test]
fn test_lock_and_unlock_flow() {
    let mut store = InMemoryDavStore::new();
    store
        .put_resource("/locked.txt", "text/plain", b"Protected content".to_vec())
        .unwrap();

    let mut engine = DavEngine::new(store);

    // 1. LOCK the resource
    let lock_body = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
  <D:owner><D:href>mailto:user@example.com</D:href></D:owner>
</D:lockinfo>"#;

    let lock_req = DavRequest {
        method: DavMethod::Lock,
        path: "/locked.txt".into(),
        headers: DavHeaders::default(),
        body: lock_body.as_bytes().to_vec(),
    };

    let lock_resp = engine.execute(&lock_req).unwrap();
    assert_eq!(lock_resp.status, DavStatus::Ok);
    let lock_token_hdr = lock_resp.get_header("Lock-Token").unwrap();
    let token = DavHeaders::parse_lock_token_header(lock_token_hdr).unwrap();
    assert!(token.starts_with("opaquelocktoken:"));

    // 2. PUT without lock token -> 423 Locked
    let put_no_token = DavRequest {
        method: DavMethod::Put,
        path: "/locked.txt".into(),
        headers: DavHeaders::default(),
        body: b"Unauthenticated overwrite".to_vec(),
    };
    let err = engine.execute(&put_no_token).unwrap_err();
    assert_eq!(err.status(), DavStatus::Locked);

    // 3. PUT with wrong token -> 423 Locked
    let put_wrong_token = DavRequest {
        method: DavMethod::Put,
        path: "/locked.txt".into(),
        headers: DavHeaders {
            lock_token: Some("<opaquelocktoken:wrong-token>".into()),
            ..Default::default()
        },
        body: b"Bad token overwrite".to_vec(),
    };
    let err = engine.execute(&put_wrong_token).unwrap_err();
    assert_eq!(err.status(), DavStatus::Locked);

    // 4. PUT with correct token in If header -> 204 NoContent
    let put_ok = DavRequest {
        method: DavMethod::Put,
        path: "/locked.txt".into(),
        headers: DavHeaders {
            if_header: Some(format!("(<{token}>)")),
            ..Default::default()
        },
        body: b"Authorized update".to_vec(),
    };
    let resp = engine.execute(&put_ok).unwrap();
    assert_eq!(resp.status, DavStatus::NoContent);

    // 5. UNLOCK with invalid token -> 409 Conflict
    let unlock_bad = DavRequest {
        method: DavMethod::Unlock,
        path: "/locked.txt".into(),
        headers: DavHeaders {
            lock_token: Some("<opaquelocktoken:wrong>".into()),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let err = engine.execute(&unlock_bad).unwrap_err();
    assert_eq!(err.status(), DavStatus::Conflict);

    // 6. UNLOCK with valid token -> 204 NoContent
    let unlock_ok = DavRequest {
        method: DavMethod::Unlock,
        path: "/locked.txt".into(),
        headers: DavHeaders {
            lock_token: Some(format!("<{token}>")),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp = engine.execute(&unlock_ok).unwrap();
    assert_eq!(resp.status, DavStatus::NoContent);

    // 7. PUT now succeeds without token
    let put_after_unlock = DavRequest {
        method: DavMethod::Put,
        path: "/locked.txt".into(),
        headers: DavHeaders::default(),
        body: b"Free update".to_vec(),
    };
    let resp = engine.execute(&put_after_unlock).unwrap();
    assert_eq!(resp.status, DavStatus::NoContent);
}

// =========================================================================
// 5. COPY / MOVE Overwrite and Depth Tests
// =========================================================================

#[test]
fn test_copy_and_move_semantics() {
    let mut store = InMemoryDavStore::new();
    store
        .put_resource("/src.txt", "text/plain", b"Source Data".to_vec())
        .unwrap();
    store
        .put_resource("/dest.txt", "text/plain", b"Existing Dest".to_vec())
        .unwrap();

    let mut engine = DavEngine::new(store);

    // COPY to existing with Overwrite: F -> 412 Precondition Failed
    let copy_no_overwrite = DavRequest {
        method: DavMethod::Copy,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/dest.txt".into()),
            overwrite: Some(false),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let err = engine.execute(&copy_no_overwrite).unwrap_err();
    assert_eq!(err.status(), DavStatus::PreconditionFailed);

    // COPY with Depth: 1 -> Invalid Depth error
    let copy_depth_one = DavRequest {
        method: DavMethod::Copy,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/dest.txt".into()),
            depth: Some(Depth::One),
            overwrite: Some(true),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let err = engine.execute(&copy_depth_one).unwrap_err();
    assert_eq!(err.status(), DavStatus::BadRequest);

    // COPY with Overwrite: T -> 204 NoContent
    let copy_overwrite = DavRequest {
        method: DavMethod::Copy,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/dest.txt".into()),
            overwrite: Some(true),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp = engine.execute(&copy_overwrite).unwrap();
    assert_eq!(resp.status, DavStatus::NoContent);

    // COPY to new destination -> 201 Created
    let copy_new = DavRequest {
        method: DavMethod::Copy,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/copied.txt".into()),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp = engine.execute(&copy_new).unwrap();
    assert_eq!(resp.status, DavStatus::Created);

    // MOVE with Depth != Infinity -> 400 Bad Request
    let move_depth0 = DavRequest {
        method: DavMethod::Move,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/moved.txt".into()),
            depth: Some(Depth::Zero),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let err = engine.execute(&move_depth0).unwrap_err();
    assert_eq!(err.status(), DavStatus::BadRequest);

    // MOVE with Overwrite: F to existing destination -> 412 Precondition Failed
    let move_no_overwrite = DavRequest {
        method: DavMethod::Move,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/dest.txt".into()),
            overwrite: Some(false),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let err = engine.execute(&move_no_overwrite).unwrap_err();
    assert_eq!(err.status(), DavStatus::PreconditionFailed);

    // MOVE with Overwrite: T -> succeeds and deletes source
    let move_ok = DavRequest {
        method: DavMethod::Move,
        path: "/src.txt".into(),
        headers: DavHeaders {
            destination: Some("/dest.txt".into()),
            overwrite: Some(true),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let resp = engine.execute(&move_ok).unwrap();
    assert_eq!(resp.status, DavStatus::NoContent);

    // Source is now gone (404)
    let get_src = DavRequest {
        method: DavMethod::Get,
        path: "/src.txt".into(),
        headers: DavHeaders::default(),
        body: Vec::new(),
    };
    let err = engine.execute(&get_src).unwrap_err();
    assert_eq!(err.status(), DavStatus::NotFound);

    // Missing destination parent -> 409 Conflict
    let move_missing_parent = DavRequest {
        method: DavMethod::Move,
        path: "/dest.txt".into(),
        headers: DavHeaders {
            destination: Some("/nonexistent_folder/item.txt".into()),
            ..Default::default()
        },
        body: Vec::new(),
    };
    let err = engine.execute(&move_missing_parent).unwrap_err();
    assert_eq!(err.status(), DavStatus::Conflict);
}

// =========================================================================
// 6. XML REPORT Parsing and Execution Tests
// =========================================================================

#[test]
fn test_calendar_query_and_multiget_report() {
    let mut store = InMemoryDavStore::new();
    store
        .create_collection("/calendars/", ResourceKind::Collection)
        .unwrap();
    store
        .create_collection("/calendars/user/", ResourceKind::Calendar)
        .unwrap();

    let ics1 = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:evt1@test.com\nDTSTART:20261110T090000Z\nDTEND:20261110T100000Z\nSUMMARY:Meeting\nEND:VEVENT\nEND:VCALENDAR";
    let ics2 = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:evt2@test.com\nDTSTART:20261215T090000Z\nDTEND:20261215T100000Z\nSUMMARY:Winter Holiday\nEND:VEVENT\nEND:VCALENDAR";

    store
        .put_resource(
            "/calendars/user/evt1.ics",
            "text/calendar; charset=utf-8",
            ics1.as_bytes().to_vec(),
        )
        .unwrap();
    store
        .put_resource(
            "/calendars/user/evt2.ics",
            "text/calendar; charset=utf-8",
            ics2.as_bytes().to_vec(),
        )
        .unwrap();

    let mut engine = DavEngine::new(store);

    // 1. calendar-query for November 2026
    let cal_query_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <C:filter>
    <C:comp-filter name="VCALENDAR">
      <C:comp-filter name="VEVENT">
        <C:time-range start="20261101T000000Z" end="20261130T235959Z"/>
      </C:comp-filter>
    </C:comp-filter>
  </C:filter>
</C:calendar-query>"#;

    // Verify report query parsing
    let parsed_query = DavReportQuery::parse_xml(cal_query_xml).unwrap();
    assert!(matches!(parsed_query, DavReportQuery::CalendarQuery(_)));

    let req = DavRequest {
        method: DavMethod::Report,
        path: "/calendars/user/".into(),
        headers: DavHeaders::default(),
        body: cal_query_xml.as_bytes().to_vec(),
    };
    let resp = engine.execute(&req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);
    let xml = String::from_utf8(resp.body).unwrap();

    // evt1 matched (November), evt2 did not (December)
    assert!(xml.contains("/calendars/user/evt1.ics"));
    assert!(xml.contains("<C:calendar-data>"));
    assert!(xml.contains("SUMMARY:Meeting"));
    assert!(!xml.contains("/calendars/user/evt2.ics"));

    // 2. calendar-multiget
    let cal_multiget_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <D:href>/calendars/user/evt1.ics</D:href>
  <D:href>/calendars/user/evt2.ics</D:href>
  <D:href>/calendars/user/missing.ics</D:href>
</C:calendar-multiget>"#;

    let multiget_req = DavRequest {
        method: DavMethod::Report,
        path: "/calendars/user/".into(),
        headers: DavHeaders::default(),
        body: cal_multiget_xml.as_bytes().to_vec(),
    };
    let resp = engine.execute(&multiget_req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);
    let xml = String::from_utf8(resp.body).unwrap();

    assert!(xml.contains("/calendars/user/evt1.ics"));
    assert!(xml.contains("/calendars/user/evt2.ics"));
    assert!(xml.contains("/calendars/user/missing.ics"));
    assert!(xml.contains("HTTP/1.1 404 Not Found"));
}

#[test]
fn test_addressbook_query_and_sync_collection_report() {
    let mut store = InMemoryDavStore::new();
    store
        .create_collection("/contacts/", ResourceKind::Collection)
        .unwrap();
    store
        .create_collection("/contacts/user/", ResourceKind::AddressBook)
        .unwrap();

    let vcf1 = "BEGIN:VCARD\nVERSION:3.0\nFN:Alice Wonderland\nEMAIL:alice@example.com\nEND:VCARD";
    let vcf2 = "BEGIN:VCARD\nVERSION:3.0\nFN:Bob Builder\nEMAIL:bob@example.com\nEND:VCARD";

    store
        .put_resource(
            "/contacts/user/c1.vcf",
            "text/vcard; charset=utf-8",
            vcf1.as_bytes().to_vec(),
        )
        .unwrap();
    store
        .put_resource(
            "/contacts/user/c2.vcf",
            "text/vcard; charset=utf-8",
            vcf2.as_bytes().to_vec(),
        )
        .unwrap();

    let mut engine = DavEngine::new(store);

    // 1. addressbook-query searching FN for "Alice"
    let addr_query_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<CARD:addressbook-query xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
  <D:prop>
    <D:getetag/>
    <CARD:address-data/>
  </D:prop>
  <CARD:filter test="anyof">
    <CARD:prop-filter name="FN">
      <CARD:text-match match-type="contains">Alice</CARD:text-match>
    </CARD:prop-filter>
  </CARD:filter>
</CARD:addressbook-query>"#;

    let req = DavRequest {
        method: DavMethod::Report,
        path: "/contacts/user/".into(),
        headers: DavHeaders::default(),
        body: addr_query_xml.as_bytes().to_vec(),
    };
    let resp = engine.execute(&req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);
    let xml = String::from_utf8(resp.body).unwrap();

    assert!(xml.contains("/contacts/user/c1.vcf"));
    assert!(xml.contains("Alice Wonderland"));
    assert!(!xml.contains("/contacts/user/c2.vcf"));

    // 2. sync-collection report
    let sync_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:sync-collection xmlns:D="DAV:">
  <D:sync-token></D:sync-token>
  <D:sync-level>1</D:sync-level>
  <D:prop>
    <D:getetag/>
  </D:prop>
</D:sync-collection>"#;

    let sync_req = DavRequest {
        method: DavMethod::Report,
        path: "/contacts/user/".into(),
        headers: DavHeaders::default(),
        body: sync_xml.as_bytes().to_vec(),
    };
    let resp = engine.execute(&sync_req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);
    let xml = String::from_utf8(resp.body).unwrap();

    assert!(xml.contains("<D:sync-token>http://rmail.local/sync/"));
    assert!(xml.contains("/contacts/user/c1.vcf"));
    assert!(xml.contains("/contacts/user/c2.vcf"));
}

// =========================================================================
// 7. Multistatus XML Escaping Tests
// =========================================================================

#[test]
fn test_multistatus_escaping() {
    assert_eq!(
        xml_escape("Tom & Jerry <friends> 'fast' \"quotes\""),
        "Tom &amp; Jerry &lt;friends&gt; &apos;fast&apos; &quot;quotes&quot;"
    );

    let mut store = InMemoryDavStore::new();
    let special_path = "/file&with<special>\"chars'.txt";
    store
        .put_resource(special_path, "text/plain", b"Data".to_vec())
        .unwrap();

    // Set a dead property with XML special characters
    store
        .set_dead_property(
            special_path,
            PropertyName::dav("custom-note"),
            PropertyValue::Text("Rock & Roll <500> \"Great\" 'yes'".into()),
        )
        .unwrap();

    let mut engine = DavEngine::new(store);

    let req = DavRequest {
        method: DavMethod::Propfind,
        path: special_path.into(),
        headers: DavHeaders {
            depth: Some(Depth::Zero),
            ..Default::default()
        },
        body: Vec::new(),
    };

    let resp = engine.execute(&req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);
    let xml = String::from_utf8(resp.body).unwrap();

    // Verify escaped href
    assert!(xml.contains("/file&amp;with&lt;special&gt;&quot;chars&apos;.txt"));
    // Verify escaped property value
    assert!(xml.contains("Rock &amp; Roll &lt;500&gt; &quot;Great&quot; &apos;yes&apos;"));

    // Verify roundtrip parse of the generated multistatus XML
    let parsed_tree = parse_xml(&xml).unwrap();
    assert_eq!(parsed_tree.qname.local_name, "multistatus");
    let resp_el = parsed_tree.find_child("DAV:", "response").unwrap();
    let href_el = resp_el.find_child("DAV:", "href").unwrap();
    assert_eq!(href_el.text_content(), special_path);
}

// =========================================================================
// 8. Malformed XML and Size Limit Tests
// =========================================================================

#[test]
fn test_malformed_xml_rejection() {
    // Mismatched closing tag
    let err1 = parse_xml("<root><child></other></root>").unwrap_err();
    assert!(matches!(err1, XmlError::MismatchedClosingTag { .. }));

    // Unexpected EOF / unclosed tag
    let err2 = parse_xml("<root><child>").unwrap_err();
    assert_eq!(err2, XmlError::UnexpectedEof);

    // Unclosed comment
    let err3 = parse_xml("<root><!-- comment without end</root>").unwrap_err();
    assert_eq!(err3, XmlError::UnclosedComment);

    // Unclosed CDATA
    let err4 = parse_xml("<root><![CDATA[ raw unclosed</root>").unwrap_err();
    assert_eq!(err4, XmlError::UnclosedCData);

    // Unknown entity
    let err5 = parse_xml("<root>&unknownEntity;</root>").unwrap_err();
    assert!(matches!(err5, XmlError::InvalidEntity(_)));

    // Forbidding DOCTYPE
    let err6 = parse_xml("<!DOCTYPE foo><root/>").unwrap_err();
    assert!(matches!(err6, XmlError::MalformedTag(_)));

    // Empty document
    let err7 = parse_xml("   \n\t  ").unwrap_err();
    assert_eq!(err7, XmlError::EmptyDocument);
}

#[test]
fn test_xml_size_and_depth_limits() {
    // 1. Exceeded XML Nesting Depth (> MAX_XML_DEPTH = 32)
    let mut deep_xml = String::new();
    for i in 0..MAX_XML_DEPTH + 5 {
        deep_xml.push_str(&format!("<level{i}>"));
    }
    deep_xml.push_str("leaf");
    for i in (0..MAX_XML_DEPTH + 5).rev() {
        deep_xml.push_str(&format!("</level{i}>"));
    }
    let err_depth = parse_xml(&deep_xml).unwrap_err();
    assert_eq!(
        err_depth,
        XmlError::ExceededMaxDepth {
            limit: MAX_XML_DEPTH
        }
    );

    // 2. Exceeded Request Body Size (> 1 MiB)
    let oversized_bytes = vec![b'a'; MAX_REQUEST_BODY_SIZE + 10];
    let mut engine = DavEngine::new(InMemoryDavStore::new());
    let req_oversized = DavRequest {
        method: DavMethod::Put,
        path: "/large.bin".into(),
        headers: DavHeaders::default(),
        body: oversized_bytes,
    };
    let err_size = engine.execute(&req_oversized).unwrap_err();
    assert_eq!(err_size.status(), DavStatus::PayloadTooLarge);
    assert!(matches!(err_size, DavError::PayloadTooLarge { .. }));

    // 3. Exceeded Lock Token Length
    let long_token = format!("<{}>", "a".repeat(MAX_LOCK_TOKEN_LEN + 5));
    let err_tok = DavHeaders::parse_lock_token_header(&long_token).unwrap_err();
    assert_eq!(err_tok.status(), DavStatus::PayloadTooLarge);

    // 4. Exceeded Destination Length
    let long_dest = format!("/path/{}", "d".repeat(MAX_DESTINATION_LEN + 5));
    let err_dest = DavHeaders::parse_destination(&long_dest).unwrap_err();
    assert_eq!(err_dest.status(), DavStatus::PayloadTooLarge);
}

#[test]
fn test_proppatch_execution() {
    let mut store = InMemoryDavStore::new();
    store
        .put_resource("/profile.txt", "text/plain", b"User Profile".to_vec())
        .unwrap();

    let mut engine = DavEngine::new(store);

    let proppatch_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:propertyupdate xmlns:D="DAV:" xmlns:N="http://example.com/ns/">
  <D:set>
    <D:prop>
      <N:author>John Doe</N:author>
      <N:category>Admin</N:category>
    </D:prop>
  </D:set>
  <D:remove>
    <D:prop>
      <N:oldprop/>
    </D:prop>
  </D:remove>
</D:propertyupdate>"#;

    let req = DavRequest {
        method: DavMethod::Proppatch,
        path: "/profile.txt".into(),
        headers: DavHeaders::default(),
        body: proppatch_xml.as_bytes().to_vec(),
    };

    let resp = engine.execute(&req).unwrap();
    assert_eq!(resp.status, DavStatus::MultiStatus);

    let res = engine.store.get_resource("/profile.txt").unwrap().unwrap();
    let author_key = PropertyName::new("http://example.com/ns/", "author");
    let category_key = PropertyName::new("http://example.com/ns/", "category");

    assert_eq!(
        res.dead_properties.get(&author_key),
        Some(&PropertyValue::Text("John Doe".into()))
    );
    assert_eq!(
        res.dead_properties.get(&category_key),
        Some(&PropertyValue::Text("Admin".into()))
    );
}
