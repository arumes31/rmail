//! Real bounded header/MIME owners; no attachment-policy or DATA authority.
use super::*;
use crate::{
    data_headers::{DataCollectionProfile, DataCollectorLimits},
    smtp_input::BufferEncoding,
};

async fn root_headers(
    factory: &HeaderDecodeFactory,
    lines: &[&[u8]],
) -> DecodedDataHeaderCollector {
    let mut root = DecodedDataHeaderCollector::new(
        factory,
        DataCollectionProfile {
            transaction_encoding: BufferEncoding::Utf8,
            source_max_header_lines: Some(1000),
            max_message_bytes: None,
            max_mime_parts: 1000,
        },
        DataCollectorLimits::default(),
        HeaderDecodeLimits::default(),
    )
    .await
    .unwrap();
    root.reset_counter_after_354().unwrap();
    for line in lines {
        root.observe_framed_line(line, 0).await.unwrap();
    }
    root.observe_framed_line(b"\r\n", 0).await.unwrap();
    assert_eq!(root.completed_decode_count(), 1);
    root
}

#[tokio::test]
async fn observed_root_ct_distinguishes_absent_empty_explicit_and_keeps_parser_default() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let cases: &[(&[&[u8]], Option<&str>)] = &[
        (&[], None),
        (&[b"Content-Type:\r\n"], Some("")),
        (&[b"Content-Type: text/plain\r\n"], Some("text/plain\n")),
    ];
    for &(lines, expected) in cases {
        let mut root = root_headers(&headers, lines).await;
        let mut tree = BodyTree::new(&factory, BodyOptions::default()).unwrap();
        tree.parse_more(b"payload\n", &root).await.unwrap();
        let stored = root
            .raw_headers()
            .fields()
            .find(|field| field.name() == "content-type");
        let observed = tree.observed_content_type(tree.root(), &root).unwrap();
        match (observed, expected, stored) {
            (None, None, None) => {}
            (Some(view), Some(expected), Some(field)) => {
                assert!(
                    std::ptr::eq(view.values(), field.values()),
                    "view copied the header values"
                );
                assert_eq!(
                    view.source_utf16().collect::<Vec<_>>(),
                    expected.encode_utf16().collect::<Vec<_>>()
                );
            }
            _ => panic!("missing/empty/explicit raw Content-Type presence was collapsed"),
        }
        assert_eq!(
            tree.part(tree.root()).unwrap().content_type.unwrap(),
            "text/plain".encode_utf16().collect::<Vec<_>>(),
            "public parser default changed"
        );
        assert!(matches!(
            tree.observed_content_type(usize::MAX, &root),
            Err(BodyError::InvalidState)
        ));
        tree.close().await.unwrap();
        root.close().await.unwrap();
    }
    headers.close().await.unwrap();
}

#[tokio::test]
async fn observed_ct_keeps_raw_duplicate_fold_and_encoded_word_get_join() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let mut root = root_headers(
        &headers,
        &[
            b"Content-Type: =?UTF-8?Q?Text/Plain?=\r\n",
            b"\t;charset=\"UTF-8\"\r\n",
            b"CONTENT-TYPE: application/octet-stream\r\n",
        ],
    )
    .await;
    let mut tree = BodyTree::new(&factory, BodyOptions::default()).unwrap();
    let view = tree.observed_content_type(0, &root).unwrap().unwrap();
    assert_eq!(
        view.values(),
        &[
            "=?UTF-8?Q?Text/Plain?=\n\t;charset=\"UTF-8\"\n".to_owned(),
            "application/octet-stream\n".to_owned(),
        ]
    );
    // Retained Source Header.get returns RAW this.headers[key].join('\n'),
    // including each stored value's own newline, not headers_decoded.
    let expected = "=?UTF-8?Q?Text/Plain?=\n\t;charset=\"UTF-8\"\n\napplication/octet-stream\n";
    assert_eq!(
        view.source_utf16().collect::<Vec<_>>(),
        expected.encode_utf16().collect::<Vec<_>>()
    );
    let decoded = root
        .decoded_fields()
        .find(|field| field.name() == "content-type")
        .unwrap();
    assert_ne!(
        decoded.values()[0].as_utf16(),
        view.values()[0].encode_utf16().collect::<Vec<_>>()
    );
    let work = tree.budget.work;
    let header_revision = root.header_revision();
    for _ in 0..3 {
        let again = tree.observed_content_type(0, &root).unwrap().unwrap();
        assert!(std::ptr::eq(again.values(), view.values()));
    }
    assert_eq!(
        tree.budget.work, work,
        "readonly borrowed observation mutated parsing work"
    );
    assert_eq!(root.header_revision(), header_revision);
    tree.close().await.unwrap();
    root.close().await.unwrap();
    headers.close().await.unwrap();
}

fn walk(
    tree: &BodyTree,
    root: &DecodedDataHeaderCollector,
    id: PartId,
    out: &mut Vec<(PartId, Option<Vec<u16>>)>,
) {
    let observed = tree
        .observed_content_type(id, root)
        .unwrap()
        .map(|view| view.source_utf16().collect());
    out.push((id, observed));
    for &child in tree.part(id).unwrap().children {
        walk(tree, root, child, out);
    }
}

#[tokio::test]
async fn observed_child_ct_uses_actual_child_headers_in_source_preorder() {
    let headers = Arc::new(HeaderDecodeFactory::new().await.unwrap());
    let factory = BodyFactory::new(
        headers.clone(),
        BodyProfile::default(),
        BodyLimits::default(),
    )
    .unwrap();
    let mut root = root_headers(
        &headers,
        &[b"Content-Type: multipart/mixed; boundary=outer\r\n"],
    )
    .await;
    let mut tree = BodyTree::new(&factory, BodyOptions::default()).unwrap();
    for line in [
        "--outer\n",
        "Content-Type: multipart/mixed; boundary=inner\n",
        "\n",
        "--inner\n",
        "\n",
        "missing\n",
        "--inner\n",
        "Content-Type:\n",
        "\n",
        "empty\n",
        "--inner--\n",
        "--outer\n",
        "Content-Type: text/plain\n",
        "\n",
        "explicit\n",
        "--outer--\n",
    ] {
        tree.parse_more(line.as_bytes(), &root).await.unwrap();
    }
    tree.parse_end(&[], &root).await.unwrap();
    assert_eq!(tree.part(0).unwrap().children, &[1, 4]);
    assert_eq!(tree.part(1).unwrap().children, &[2, 3]);
    let mut observed = Vec::new();
    walk(&tree, &root, tree.root(), &mut observed);
    let expected = [
        Some("multipart/mixed; boundary=outer\n"),
        Some("multipart/mixed; boundary=inner\n"),
        None,
        Some(""),
        Some("text/plain\n"),
    ]
    .into_iter()
    .enumerate()
    .map(|(id, value)| {
        (
            id,
            value.map(|value| value.encode_utf16().collect::<Vec<u16>>()),
        )
    })
    .collect::<Vec<_>>();
    assert_eq!(observed, expected);
    for id in [2, 3, 4] {
        assert_eq!(
            tree.part(id).unwrap().content_type.unwrap(),
            "text/plain".encode_utf16().collect::<Vec<_>>()
        );
    }
    let child_values = tree.parts[4]
        .headers
        .as_ref()
        .unwrap()
        .raw_headers()
        .fields()
        .find(|field| field.name() == "content-type")
        .unwrap()
        .values();
    assert!(
        std::ptr::eq(
            tree.observed_content_type(4, &root)
                .unwrap()
                .unwrap()
                .values(),
            child_values
        ),
        "child observation borrowed root or copied child raw header storage"
    );
    tree.close().await.unwrap();
    root.close().await.unwrap();
    headers.close().await.unwrap();
}
