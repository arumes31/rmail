use rmail::dav::{
    DavError, DavReportQuery, Depth, MAX_MULTIGET_HREFS, MAX_REQUEST_BODY_SIZE, MAX_XML_DEPTH,
    PropertyName, XmlError, parse_xml, xml_escape,
};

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
fn test_calendar_query_and_multiget_report() {
    let ics1 = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:evt1@test.com\nDTSTART:20261110T090000Z\nDTEND:20261110T100000Z\nSUMMARY:Meeting\nEND:VEVENT\nEND:VCALENDAR";
    let ics2 = "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nUID:evt2@test.com\nDTSTART:20261215T090000Z\nDTEND:20261215T100000Z\nSUMMARY:Winter Holiday\nEND:VEVENT\nEND:VCALENDAR";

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
    let DavReportQuery::CalendarQuery(query) = DavReportQuery::parse_xml(cal_query_xml).unwrap()
    else {
        panic!("not a calendar-query");
    };
    assert_eq!(
        query.props,
        vec![
            PropertyName::new("DAV:", "getetag"),
            PropertyName::new("urn:ietf:params:xml:ns:caldav", "calendar-data"),
        ]
    );
    let filter = query.comp_filter.unwrap();
    // November matches, December does not.
    assert!(filter.matches(ics1));
    assert!(!filter.matches(ics2));

    let cal_multiget_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data/>
  </D:prop>
  <D:href>/calendars/user/evt1.ics</D:href>
  <D:href>/calendars//user/./evt2.ics</D:href>
  <D:href>/calendars/user/missing.ics</D:href>
</C:calendar-multiget>"#;
    let DavReportQuery::CalendarMultiget(multiget) =
        DavReportQuery::parse_xml(cal_multiget_xml).unwrap()
    else {
        panic!("not a calendar-multiget");
    };
    assert_eq!(
        multiget.hrefs,
        [
            "/calendars/user/evt1.ics",
            "/calendars/user/evt2.ics",
            "/calendars/user/missing.ics"
        ]
    );

    let traversal = cal_multiget_xml.replace("/calendars/user/missing.ics", "/../escape.ics");
    assert!(DavReportQuery::parse_xml(&traversal).is_err());

    let mut flood = String::from(
        r#"<C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">"#,
    );
    for i in 0..=MAX_MULTIGET_HREFS {
        flood.push_str(&format!("<D:href>/c/{i}.ics</D:href>"));
    }
    flood.push_str("</C:calendar-multiget>");
    assert!(matches!(
        DavReportQuery::parse_xml(&flood),
        Err(DavError::PayloadTooLarge { .. })
    ));
}

#[test]
fn test_addressbook_query_and_sync_collection_report() {
    let vcf1 = "BEGIN:VCARD\nVERSION:3.0\nFN:Alice Wonderland\nEMAIL:alice@example.com\nEND:VCARD";
    let vcf2 = "BEGIN:VCARD\nVERSION:3.0\nFN:Bob Builder\nEMAIL:bob@example.com\nEND:VCARD";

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
    let DavReportQuery::AddressbookQuery(query) =
        DavReportQuery::parse_xml(addr_query_xml).unwrap()
    else {
        panic!("not an addressbook-query");
    };
    assert!(!query.test_all);
    assert!(query.matches(vcf1));
    assert!(!query.matches(vcf2));

    let sync_xml = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:sync-collection xmlns:D="DAV:">
  <D:sync-token>http://rmail.local/sync/7</D:sync-token>
  <D:sync-level>1</D:sync-level>
  <D:prop>
    <D:getetag/>
  </D:prop>
</D:sync-collection>"#;
    let DavReportQuery::SyncCollection(sync) = DavReportQuery::parse_xml(sync_xml).unwrap() else {
        panic!("not a sync-collection");
    };
    assert_eq!(
        sync.sync_token.as_deref(),
        Some("http://rmail.local/sync/7")
    );
    assert_eq!(sync.sync_level, Depth::One);
    assert_eq!(sync.props, vec![PropertyName::new("DAV:", "getetag")]);

    assert!(matches!(
        DavReportQuery::parse_xml(r#"<D:propfind xmlns:D="DAV:"/>"#),
        Err(DavError::UnsupportedMediaType(_))
    ));
}

#[test]
fn test_xml_escaping() {
    let special = "Tom & Jerry <friends> 'fast' \"quotes\"";
    let escaped = xml_escape(special);
    assert_eq!(
        escaped,
        "Tom &amp; Jerry &lt;friends&gt; &apos;fast&apos; &quot;quotes&quot;"
    );
    let parsed = parse_xml(&format!(r#"<D:href xmlns:D="DAV:">{escaped}</D:href>"#)).unwrap();
    assert_eq!(parsed.text_content(), special);
}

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

    let oversized = format!("<a>{}</a>", "a".repeat(MAX_REQUEST_BODY_SIZE));
    assert!(matches!(
        parse_xml(&oversized),
        Err(XmlError::ExceededMaxBytes { .. })
    ));
}
