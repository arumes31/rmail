//! Integration tests for bounded DMARC aggregate-report parsing.

use std::net::{IpAddr, Ipv4Addr};

use rmail::dmarc::{AlignmentMode, DmarcDisposition, FailureOptions};
use rmail::dmarc_report::{
    self, AuthResult, DmarcLimits, DmarcReportError, DmarcSummaryError, LimitKind, SummaryLimits,
};

const HEADER: &str = concat!(
    "<feedback>",
    "<version>1.0</version>",
    "<report_metadata>",
    "<org_name>Example Org</org_name>",
    "<email>dmarc@example.com</email>",
    "<report_id>report-1</report_id>",
    "<date_range><begin>1700000000</begin><end>1700086400</end></date_range>",
    "</report_metadata>",
    "<policy_published><domain>example.com</domain><p>none</p></policy_published>",
);
const FOOTER: &str = "</feedback>";

fn report_with(records: &str) -> String {
    format!("{HEADER}{records}{FOOTER}")
}

fn simple_record(source_ip: &str, count: u64, disposition: &str, header_from: &str) -> String {
    format!(
        concat!(
            "<record>",
            "<row>",
            "<source_ip>{source_ip}</source_ip>",
            "<count>{count}</count>",
            "<policy_evaluated><disposition>{disposition}</disposition></policy_evaluated>",
            "</row>",
            "<identifiers><header_from>{header_from}</header_from></identifiers>",
            "<auth_results></auth_results>",
            "</record>"
        ),
        source_ip = source_ip,
        count = count,
        disposition = disposition,
        header_from = header_from,
    )
}

fn report_with_date(begin: &str, end: &str) -> String {
    format!(
        concat!(
            "<feedback><version>1.0</version><report_metadata>",
            "<org_name>Org</org_name><email>dmarc@example.com</email>",
            "<report_id>report-1</report_id>",
            "<date_range><begin>{begin}</begin><end>{end}</end></date_range>",
            "</report_metadata>",
            "<policy_published><domain>example.com</domain><p>none</p></policy_published>",
            "</feedback>"
        ),
        begin = begin,
        end = end,
    )
}

const COMPLETE_REPORT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- A complete report with a namespace prefix, comments, and extensions. -->
<d:feedback xmlns:d="urn:ietf:params:xml:ns:dmarc-2.0"
            xmlns="urn:ietf:params:xml:ns:dmarc-2.0"
            note="a&amp;b">
  <?reporting-agent ignored?>
  <d:version>1.0</d:version>
  <d:report_metadata>
    <d:org_name>Example &amp; Co</d:org_name>
    <d:email>dmarc&#64;example.com</d:email>
    <d:extra_contact_info>https://example.com/dmarc</d:extra_contact_info>
    <d:report_id><![CDATA[report-123]]></d:report_id>
    <d:date_range>
      <d:begin>1700000000</d:begin>
      <d:end>1700086400</d:end>
    </d:date_range>
    <d:error>first error</d:error>
    <d:error>second error</d:error>
  </d:report_metadata>
  <d:policy_published>
    <d:domain>example.com</d:domain>
    <d:adkim>s</d:adkim>
    <d:aspf>r</d:aspf>
    <d:p>reject</d:p>
    <d:sp>quarantine</d:sp>
    <d:pct>50</d:pct>
    <d:fo>1:d:s</d:fo>
  </d:policy_published>
  <d:future_extension>
    <d:nested>ignored</d:nested>
  </d:future_extension>
  <d:record>
    <d:row>
      <d:source_ip>2001:db8::1</d:source_ip>
      <d:count>7</d:count>
      <d:policy_evaluated>
        <d:disposition>quarantine</d:disposition>
        <d:dkim>fail</d:dkim>
        <d:spf>pass</d:spf>
        <d:reason>
          <d:type>forwarded</d:type>
          <d:comment>mailing list</d:comment>
        </d:reason>
      </d:policy_evaluated>
    </d:row>
    <d:identifiers>
      <d:header_from>example.com</d:header_from>
      <d:envelope_from>bounce@example.com</d:envelope_from>
      <d:envelope_to>recipient@example.net</d:envelope_to>
    </d:identifiers>
    <d:auth_results>
      <d:dkim>
        <d:domain>example.com</d:domain>
        <d:selector>s1</d:selector>
        <d:result>fail</d:result>
        <d:human_result>bad &amp; stale</d:human_result>
      </d:dkim>
      <d:dkim>
        <d:domain>mail.example.com</d:domain>
        <d:selector>s2</d:selector>
        <d:result>pass</d:result>
      </d:dkim>
      <d:spf>
        <d:domain>example.com</d:domain>
        <d:scope>mfrom</d:scope>
        <d:result>pass</d:result>
      </d:spf>
      <d:spf>
        <d:domain>sub.example.com</d:domain>
        <d:scope>helo</d:scope>
        <d:result>softfail</d:result>
      </d:spf>
    </d:auth_results>
  </d:record>
</d:feedback>"#;

#[test]
fn parses_a_complete_report() {
    let report = dmarc_report::parse(COMPLETE_REPORT).expect("complete report");

    assert_eq!(report.version, "1.0");
    assert_eq!(report.report_metadata.org_name, "Example & Co");
    assert_eq!(report.report_metadata.email, "dmarc@example.com");
    assert_eq!(report.report_metadata.report_id, "report-123");
    assert_eq!(report.report_metadata.date_range.begin, 1_700_000_000);
    assert_eq!(report.report_metadata.date_range.end, 1_700_086_400);
    assert_eq!(
        report.report_metadata.errors,
        vec!["first error".to_string(), "second error".to_string()]
    );

    let policy = &report.policy_published;
    assert_eq!(policy.domain, "example.com");
    assert_eq!(policy.adkim, Some(AlignmentMode::Strict));
    assert_eq!(policy.aspf, Some(AlignmentMode::Relaxed));
    assert_eq!(policy.p, DmarcDisposition::Reject);
    assert_eq!(policy.sp, Some(DmarcDisposition::Quarantine));
    assert_eq!(policy.pct, Some(50));
    assert_eq!(
        policy.fo,
        Some(FailureOptions {
            all_failures: true,
            dkim_failure: true,
            spf_failure: true,
        })
    );

    assert_eq!(report.records.len(), 1);
    let record = &report.records[0];
    assert_eq!(
        record.row.source_ip,
        "2001:db8::1".parse::<IpAddr>().unwrap()
    );
    assert_eq!(record.row.count, 7);
    assert_eq!(
        record.row.policy_evaluated.disposition,
        DmarcDisposition::Quarantine
    );
    assert_eq!(record.row.policy_evaluated.dkim, Some(AuthResult::Fail));
    assert_eq!(record.row.policy_evaluated.spf, Some(AuthResult::Pass));
    assert_eq!(record.row.policy_evaluated.reasons.len(), 1);
    assert_eq!(record.row.policy_evaluated.reasons[0].kind, "forwarded");
    assert_eq!(
        record.row.policy_evaluated.reasons[0].comment.as_deref(),
        Some("mailing list")
    );

    assert_eq!(record.identifiers.header_from, "example.com");
    assert_eq!(
        record.identifiers.envelope_from.as_deref(),
        Some("bounce@example.com")
    );
    assert_eq!(
        record.identifiers.envelope_to.as_deref(),
        Some("recipient@example.net")
    );

    assert_eq!(record.auth_results.dkim.len(), 2);
    assert_eq!(record.auth_results.dkim[0].domain, "example.com");
    assert_eq!(record.auth_results.dkim[0].selector.as_deref(), Some("s1"));
    assert_eq!(record.auth_results.dkim[0].result, AuthResult::Fail);
    assert_eq!(
        record.auth_results.dkim[0].human_result.as_deref(),
        Some("bad & stale")
    );
    assert_eq!(record.auth_results.dkim[1].domain, "mail.example.com");
    assert_eq!(record.auth_results.dkim[1].selector.as_deref(), Some("s2"));
    assert_eq!(record.auth_results.dkim[1].result, AuthResult::Pass);
    assert_eq!(record.auth_results.dkim[1].human_result, None);

    assert_eq!(record.auth_results.spf.len(), 2);
    assert_eq!(record.auth_results.spf[0].domain, "example.com");
    assert_eq!(record.auth_results.spf[0].scope.as_deref(), Some("mfrom"));
    assert_eq!(record.auth_results.spf[0].result, AuthResult::Pass);
    assert_eq!(record.auth_results.spf[1].domain, "sub.example.com");
    assert_eq!(record.auth_results.spf[1].scope.as_deref(), Some("helo"));
    assert_eq!(record.auth_results.spf[1].result, AuthResult::SoftFail);
}

#[test]
fn parses_multiple_records_and_preserves_duplicates() {
    let duplicate = simple_record("192.0.2.10", 2, "none", "example.com");
    let records = format!(
        "{duplicate}{duplicate}{}",
        simple_record("192.0.2.11", 1, "reject", "example.com")
    );
    let xml = report_with(&records);
    let report = dmarc_report::parse(&xml).expect("multiple records");

    assert_eq!(report.records.len(), 3);
    assert_eq!(report.records[0], report.records[1]);
    assert_eq!(report.records[0].row.count, 2);

    let summary = report.summarize().expect("summary");
    assert_eq!(summary.total_count, 5);
    assert_eq!(summary.by_disposition.none, 4);
    assert_eq!(summary.by_disposition.quarantine, 0);
    assert_eq!(summary.by_disposition.reject, 1);
    assert_eq!(
        summary.by_source_ip[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))],
        4
    );
    assert_eq!(
        summary.by_source_ip[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))],
        1
    );
}

#[test]
fn handles_missing_optional_fields() {
    let xml = concat!(
        "<feedback>",
        "<version>1.0</version>",
        "<report_metadata>",
        "<org_name>Org</org_name>",
        "<email>dmarc@example.com</email>",
        "<report_id>report-1</report_id>",
        "<date_range><begin>1</begin><end>2</end></date_range>",
        "</report_metadata>",
        "<policy_published><domain>example.com</domain><p>none</p></policy_published>",
        "<record>",
        "<row>",
        "<source_ip>192.0.2.5</source_ip>",
        "<count>1</count>",
        "<policy_evaluated><disposition>none</disposition></policy_evaluated>",
        "</row>",
        "<identifiers><header_from>example.com</header_from></identifiers>",
        "<auth_results></auth_results>",
        "</record>",
        "</feedback>"
    );
    let report = dmarc_report::parse(xml).expect("minimal report");
    let policy = &report.policy_published;
    assert_eq!(policy.adkim, None);
    assert_eq!(policy.aspf, None);
    assert_eq!(policy.sp, None);
    assert_eq!(policy.pct, None);
    assert_eq!(policy.fo, None);
    assert!(report.report_metadata.errors.is_empty());

    let record = &report.records[0];
    assert_eq!(record.row.policy_evaluated.dkim, None);
    assert_eq!(record.row.policy_evaluated.spf, None);
    assert!(record.row.policy_evaluated.reasons.is_empty());
    assert_eq!(record.identifiers.envelope_from, None);
    assert_eq!(record.identifiers.envelope_to, None);
    assert!(record.auth_results.dkim.is_empty());
    assert!(record.auth_results.spf.is_empty());
}

#[test]
fn rejects_malformed_xml() {
    for xml in [
        "",
        "not XML",
        "<feedback><version>1.0</version>",
        "<feedback><version>1.0</version></other>",
        "<feedback><version>1.0</version></feedback>trailing",
        "<feedback><version>1.0</version></feedback><extra/>",
        "<feedback><version>1.0</version>",
        "<feedback attr=unquoted></feedback>",
        "<feedback><version>&bogus;</version></feedback>",
        "<feedback><version>1.0</version></feedback",
    ] {
        let error = dmarc_report::parse(xml).unwrap_err();
        assert!(
            matches!(
                error,
                DmarcReportError::MalformedXml { .. }
                    | DmarcReportError::MismatchedTag { .. }
                    | DmarcReportError::UnexpectedEof { .. }
            ),
            "xml {xml:?}: {error:?}"
        );
    }

    let error = dmarc_report::parse_bytes(b"<feedback>\xff</feedback>").unwrap_err();
    assert!(matches!(error, DmarcReportError::InvalidUtf8 { .. }));
}

#[test]
fn rejects_doctype_and_external_entities() {
    let xml = concat!(
        "<?xml version=\"1.0\"?>\n",
        "<!DOCTYPE feedback [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n",
        "<feedback><version>&xxe;</version></feedback>"
    );
    let error = dmarc_report::parse(xml).unwrap_err();
    assert_eq!(error, DmarcReportError::DoctypeNotAllowed { line: 2 });

    let error = dmarc_report::parse("<feedback><version>&xxe;</version></feedback>").unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::MalformedXml { detail, .. } if detail.contains("unknown entity")),
        "{error:?}"
    );

    let error = dmarc_report::parse(
        "<!DOCTYPE feedback SYSTEM \"http://example.invalid/report.dtd\"><feedback/>",
    )
    .unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::DoctypeNotAllowed { line: 1 }
    ));
}

#[test]
fn enforces_structural_and_size_limits() {
    let limits = DmarcLimits {
        max_bytes: 4,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits("<feedback/>", limits).unwrap_err();
    assert!(matches!(error, DmarcReportError::InputTooLarge { .. }));

    let deep = "<feedback><a><b/></a></feedback>";
    let limits = DmarcLimits {
        max_depth: 2,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits(deep, limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Depth,
            ..
        }
    ));

    let limits = DmarcLimits {
        max_elements: 2,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits(deep, limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Elements,
            ..
        }
    ));

    let limits = DmarcLimits {
        max_text_bytes: 4,
        ..DmarcLimits::default()
    };
    let error =
        dmarc_report::parse_with_limits("<feedback><version>hello</version></feedback>", limits)
            .unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Text,
            ..
        }
    ));

    let limits = DmarcLimits {
        max_attribute_bytes: 4,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits("<feedback note=\"hello\"/>", limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Attribute,
            ..
        }
    ));

    let limits = DmarcLimits {
        max_attributes_per_element: 0,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits("<feedback note=\"hello\"/>", limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::AttributesPerElement,
            ..
        }
    ));
}

#[test]
fn enforces_record_and_result_limits() {
    let records = format!(
        "{}{}",
        simple_record("192.0.2.1", 1, "none", "example.com"),
        simple_record("192.0.2.2", 1, "none", "example.com")
    );
    let xml = report_with(&records);
    let limits = DmarcLimits {
        max_records: 1,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits(&xml, limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Records,
            ..
        }
    ));

    let record = concat!(
        "<record><row>",
        "<source_ip>192.0.2.1</source_ip>",
        "<count>1</count>",
        "<policy_evaluated>",
        "<disposition>none</disposition>",
        "<reason><type>forwarded</type></reason>",
        "<reason><type>local_policy</type></reason>",
        "</policy_evaluated>",
        "</row>",
        "<identifiers><header_from>example.com</header_from></identifiers>",
        "<auth_results>",
        "<dkim><domain>example.com</domain><result>pass</result></dkim>",
        "<dkim><domain>mail.example.com</domain><result>pass</result></dkim>",
        "</auth_results>",
        "</record>"
    );
    let xml = report_with(record);

    let limits = DmarcLimits {
        max_auth_results_per_record: 1,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits(&xml, limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::AuthResults,
            ..
        }
    ));

    let limits = DmarcLimits {
        max_reasons_per_record: 1,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits(&xml, limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Reasons,
            ..
        }
    ));

    let xml = concat!(
        "<feedback><version>1.0</version><report_metadata>",
        "<org_name>Org</org_name><email>dmarc@example.com</email>",
        "<report_id>report-1</report_id>",
        "<date_range><begin>1</begin><end>2</end></date_range>",
        "<error>one</error><error>two</error>",
        "</report_metadata>",
        "<policy_published><domain>example.com</domain><p>none</p></policy_published>",
        "</feedback>"
    );
    let limits = DmarcLimits {
        max_errors: 1,
        ..DmarcLimits::default()
    };
    let error = dmarc_report::parse_with_limits(xml, limits).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::LimitExceeded {
            kind: LimitKind::Errors,
            ..
        }
    ));
}

#[test]
fn parses_and_validates_dates() {
    let report =
        dmarc_report::parse(&report_with_date("1700000000", "1700086400")).expect("valid dates");
    assert_eq!(report.report_metadata.date_range.begin, 1_700_000_000);
    assert_eq!(report.report_metadata.date_range.end, 1_700_086_400);

    let error = dmarc_report::parse(&report_with_date("not-a-date", "2")).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "begin"),
        "{error:?}"
    );

    let error = dmarc_report::parse(&report_with_date("18446744073709551616", "2")).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "begin"),
        "{error:?}"
    );

    let error = dmarc_report::parse(&report_with_date("2", "1")).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "date_range"),
        "{error:?}"
    );

    let error = dmarc_report::parse(&report_with_date("1.5", "2")).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "begin"),
        "{error:?}"
    );
}

#[test]
fn reports_typed_structural_errors() {
    let missing = concat!(
        "<feedback><version>1.0</version><report_metadata>",
        "<email>dmarc@example.com</email>",
        "<report_id>report-1</report_id>",
        "<date_range><begin>1</begin><end>2</end></date_range>",
        "</report_metadata>",
        "<policy_published><domain>example.com</domain><p>none</p></policy_published>",
        "</feedback>"
    );
    let error = dmarc_report::parse(missing).unwrap_err();
    assert_eq!(
        error,
        DmarcReportError::MissingElement {
            line: 1,
            parent: "report_metadata".to_string(),
            element: "org_name".to_string(),
        }
    );

    let duplicate = concat!(
        "<feedback><version>1.0</version><report_metadata>",
        "<org_name>Org</org_name><email>dmarc@example.com</email>",
        "<report_id>report-1</report_id>",
        "<date_range><begin>1</begin><end>2</end></date_range>",
        "</report_metadata>",
        "<policy_published><domain>example.com</domain><p>none</p><p>reject</p></policy_published>",
        "</feedback>"
    );
    let error = dmarc_report::parse(duplicate).unwrap_err();
    assert!(matches!(
        error,
        DmarcReportError::DuplicateElement { element, .. } if element == "p"
    ));

    let bad_policy = concat!(
        "<feedback><version>1.0</version><report_metadata>",
        "<org_name>Org</org_name><email>dmarc@example.com</email>",
        "<report_id>report-1</report_id>",
        "<date_range><begin>1</begin><end>2</end></date_range>",
        "</report_metadata>",
        "<policy_published><domain>example.com</domain><p>maybe</p></policy_published>",
        "</feedback>"
    );
    let error = dmarc_report::parse(bad_policy).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "p"),
        "{error:?}"
    );

    let bad_ip = report_with(&simple_record("not-an-ip", 1, "none", "example.com"));
    let error = dmarc_report::parse(&bad_ip).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "source_ip"),
        "{error:?}"
    );

    let bad_result = report_with(concat!(
        "<record><row>",
        "<source_ip>192.0.2.1</source_ip>",
        "<count>1</count>",
        "<policy_evaluated><disposition>none</disposition></policy_evaluated>",
        "</row>",
        "<identifiers><header_from>example.com</header_from></identifiers>",
        "<auth_results><dkim><domain>example.com</domain><result>maybe</result></dkim></auth_results>",
        "</record>"
    ));
    let error = dmarc_report::parse(&bad_result).unwrap_err();
    assert!(
        matches!(&error, DmarcReportError::InvalidValue { element, .. } if element == "result"),
        "{error:?}"
    );
}

const SUMMARY_REPORT: &str = r#"<feedback>
  <version>1.0</version>
  <report_metadata>
    <org_name>Org</org_name>
    <email>dmarc@example.com</email>
    <report_id>report-1</report_id>
    <date_range><begin>1700000000</begin><end>1700086400</end></date_range>
  </report_metadata>
  <policy_published>
    <domain>example.com</domain>
    <adkim>s</adkim>
    <aspf>r</aspf>
    <p>none</p>
  </policy_published>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip>
      <count>2</count>
      <policy_evaluated><disposition>none</disposition></policy_evaluated>
    </row>
    <identifiers><header_from>Example.COM.</header_from></identifiers>
    <auth_results>
      <dkim><domain>example.com</domain><result>pass</result></dkim>
      <dkim><domain>other.example</domain><result>pass</result></dkim>
      <spf><domain>sub.example.com</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>192.0.2.11</source_ip>
      <count>3</count>
      <policy_evaluated><disposition>quarantine</disposition></policy_evaluated>
    </row>
    <identifiers><header_from>example.com</header_from></identifiers>
    <auth_results>
      <dkim><domain>mail.example.com</domain><result>pass</result></dkim>
      <spf><domain>example.com</domain><result>pass</result></spf>
    </auth_results>
  </record>
  <record>
    <row>
      <source_ip>192.0.2.10</source_ip>
      <count>1</count>
      <policy_evaluated><disposition>reject</disposition></policy_evaluated>
    </row>
    <identifiers><header_from>other.test</header_from></identifiers>
    <auth_results>
      <dkim><domain>other.test</domain><result>pass</result></dkim>
      <spf><domain>other.test</domain><result>fail</result></spf>
    </auth_results>
  </record>
</feedback>"#;

#[test]
fn summarizes_dispositions_sources_and_aligned_domains() {
    let report = dmarc_report::parse(SUMMARY_REPORT).expect("summary report");
    let summary = report.summarize().expect("summary");

    assert_eq!(summary.total_count, 6);
    assert_eq!(summary.by_disposition.none, 2);
    assert_eq!(summary.by_disposition.quarantine, 3);
    assert_eq!(summary.by_disposition.reject, 1);

    assert_eq!(
        summary.by_source_ip[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))],
        3
    );
    assert_eq!(
        summary.by_source_ip[&IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11))],
        3
    );

    assert_eq!(summary.header_from_domains["example.com"], 5);
    assert_eq!(summary.header_from_domains["other.test"], 1);

    assert_eq!(summary.aligned_domains["example.com"], 5);
    assert_eq!(summary.aligned_domains["sub.example.com"], 2);
    assert_eq!(summary.aligned_domains["other.test"], 1);
    assert_eq!(summary.aligned_domains.get("mail.example.com"), None);
    assert_eq!(summary.aligned_domains.get("other.example"), None);

    let limits = SummaryLimits {
        max_source_ips: 1,
        max_domains: 100,
    };
    let error = report.summarize_with_limits(limits).unwrap_err();
    assert_eq!(error, DmarcSummaryError::SourceIpLimitExceeded { limit: 1 });

    let limits = SummaryLimits {
        max_source_ips: 100,
        max_domains: 1,
    };
    let error = report.summarize_with_limits(limits).unwrap_err();
    assert_eq!(error, DmarcSummaryError::DomainLimitExceeded { limit: 1 });
}

#[test]
fn associated_constructors_match_free_functions() {
    let from_text = dmarc_report::parse(SUMMARY_REPORT).expect("free parse");
    let from_method = dmarc_report::DmarcReport::parse(SUMMARY_REPORT).expect("method parse");
    assert_eq!(from_text, from_method);

    let limits = DmarcLimits::default();
    let from_bytes = dmarc_report::parse_bytes_with_limits(SUMMARY_REPORT.as_bytes(), limits)
        .expect("bytes parse");
    assert_eq!(from_bytes, from_text);
}
