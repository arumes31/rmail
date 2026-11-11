//! Local UDP/TCP integration tests for the bounded DNS client.
//!
//! Every server is a real loopback socket owned by the test. No external DNS
//! traffic is generated.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rmail::dns::{
    ConfigError, DnsError, DnsResolver, MemoryResolver, MxRecord, Record, RecordType,
    ResolverConfig, UdpTcpResolver,
};
use rmail::spf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

const RESPONSE_FLAGS: u16 = 0x8180;
const TRUNCATED_FLAGS: u16 = RESPONSE_FLAGS | 0x0200;

type Handler = Arc<dyn Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync>;

fn handler<F>(f: F) -> Handler
where
    F: Fn(&[u8]) -> Option<Vec<u8>> + Send + Sync + 'static,
{
    Arc::new(f)
}

struct FakeServer {
    addr: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl FakeServer {
    async fn start(udp: Handler, tcp: Handler) -> Self {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let udp_socket = UdpSocket::bind(addr).await.unwrap();

        let udp_task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 4096];
            loop {
                let Ok((length, peer)) = udp_socket.recv_from(&mut buffer).await else {
                    break;
                };
                if let Some(reply) = udp(&buffer[..length]) {
                    let _ = udp_socket.send_to(&reply, peer).await;
                }
            }
        });

        let tcp_task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp_listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&tcp);
                tokio::spawn(async move {
                    let mut length = [0u8; 2];
                    if stream.read_exact(&mut length).await.is_err() {
                        return;
                    }
                    let mut query = vec![0u8; usize::from(u16::from_be_bytes(length))];
                    if stream.read_exact(&mut query).await.is_err() {
                        return;
                    }
                    if let Some(reply) = handler(&query) {
                        let Ok(length) = u16::try_from(reply.len()) else {
                            return;
                        };
                        let _ = stream.write_all(&length.to_be_bytes()).await;
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        });

        Self {
            addr,
            tasks: vec![udp_task, tcp_task],
        }
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn config() -> ResolverConfig {
    ResolverConfig {
        timeout: Duration::from_millis(250),
        retries: 0,
        ..ResolverConfig::default()
    }
}

fn resolver_for(server: &FakeServer, config: ResolverConfig) -> UdpTcpResolver {
    UdpTcpResolver::new(ResolverConfig {
        server: server.addr,
        ..config
    })
    .unwrap()
}

fn question_end(query: &[u8]) -> usize {
    let mut position = 12;
    loop {
        let length = usize::from(query[position]);
        position += 1;
        if length == 0 {
            break;
        }
        position += length;
    }
    position + 4
}

fn question_name(query: &[u8]) -> String {
    let mut position = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(query[position]);
        position += 1;
        if length == 0 {
            break;
        }
        let label = std::str::from_utf8(&query[position..position + length]).unwrap();
        labels.push(label.to_owned());
        position += length;
    }
    labels.join(".")
}

fn question_type(query: &[u8]) -> u16 {
    let end = question_end(query);
    u16::from_be_bytes([query[end - 4], query[end - 3]])
}

fn response(query: &[u8], flags: u16, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&query[0..2]);
    message.extend_from_slice(&flags.to_be_bytes());
    message.extend_from_slice(&1u16.to_be_bytes());
    message.extend_from_slice(&u16::try_from(answers.len()).unwrap().to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&0u16.to_be_bytes());
    message.extend_from_slice(&query[12..question_end(query)]);
    for answer in answers {
        message.extend_from_slice(answer);
    }
    message
}

fn response_rcode(query: &[u8], rcode: u8) -> Vec<u8> {
    response(query, RESPONSE_FLAGS | u16::from(rcode), &[])
}

fn pointer(offset: usize) -> [u8; 2] {
    let offset = u16::try_from(offset).unwrap();
    [
        0xC0 | u8::try_from(offset >> 8).unwrap(),
        u8::try_from(offset & 0xFF).unwrap(),
    ]
}

fn rr(record_type: u16, rdata: &[u8]) -> Vec<u8> {
    let mut record = Vec::new();
    record.extend_from_slice(&pointer(12));
    record.extend_from_slice(&record_type.to_be_bytes());
    record.extend_from_slice(&1u16.to_be_bytes());
    record.extend_from_slice(&300u32.to_be_bytes());
    record.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    record.extend_from_slice(rdata);
    record
}

fn rr_a(address: Ipv4Addr) -> Vec<u8> {
    rr(1, &address.octets())
}

fn rr_aaaa(address: Ipv6Addr) -> Vec<u8> {
    rr(28, &address.octets())
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut wire = Vec::new();
    for label in name.split('.') {
        wire.push(u8::try_from(label.len()).unwrap());
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    wire
}

fn rr_cname(target: &str) -> Vec<u8> {
    rr(5, &encode_name(target))
}

fn rr_cname_pointer(offset: usize) -> Vec<u8> {
    rr(5, &pointer(offset))
}

fn rr_mx(preference: u16, exchange: &str) -> Vec<u8> {
    let mut rdata = preference.to_be_bytes().to_vec();
    rdata.extend_from_slice(&encode_name(exchange));
    rr(15, &rdata)
}

fn rr_mx_pointer(preference: u16, offset: usize) -> Vec<u8> {
    let mut rdata = preference.to_be_bytes().to_vec();
    rdata.extend_from_slice(&pointer(offset));
    rr(15, &rdata)
}

fn rr_txt(strings: &[&str]) -> Vec<u8> {
    let mut rdata = Vec::new();
    for string in strings {
        rdata.push(u8::try_from(string.len()).unwrap());
        rdata.extend_from_slice(string.as_bytes());
    }
    rr(16, &rdata)
}

#[tokio::test]
async fn resolves_a_and_aaaa_records() {
    let ipv4 = Ipv4Addr::new(192, 0, 2, 10);
    let ipv6: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let udp = handler(
        move |query| match (question_name(query).as_str(), question_type(query)) {
            ("example.test", 1) => Some(response(query, RESPONSE_FLAGS, &[rr_a(ipv4)])),
            ("example.test", 28) => Some(response(query, RESPONSE_FLAGS, &[rr_aaaa(ipv6)])),
            _ => Some(response_rcode(query, 3)),
        },
    );
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(&server, config());

    assert_eq!(resolver.a("Example.Test.").await.unwrap(), vec![ipv4]);
    assert_eq!(resolver.aaaa("example.test").await.unwrap(), vec![ipv6]);
}

#[tokio::test]
async fn resolves_mx_and_txt_records() {
    let udp = handler(|query| match question_name(query).as_str() {
        "mail.test" => Some(response(
            query,
            RESPONSE_FLAGS,
            &[
                rr_mx(20, "backup.test"),
                // Exchange compressed as a pointer to the question name.
                rr_mx_pointer(10, 12),
            ],
        )),
        "txt.test" => Some(response(
            query,
            RESPONSE_FLAGS,
            &[rr_txt(&["v=spf1 ", "-all"]), rr_txt(&["second-record"])],
        )),
        _ => Some(response_rcode(query, 3)),
    });
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(&server, config());

    assert_eq!(
        resolver.mx("mail.test").await.unwrap(),
        vec![
            MxRecord {
                preference: 10,
                exchange: "mail.test".to_owned(),
            },
            MxRecord {
                preference: 20,
                exchange: "backup.test".to_owned(),
            },
        ]
    );
    assert_eq!(
        resolver.txt("txt.test").await.unwrap(),
        vec!["v=spf1 -all".to_owned(), "second-record".to_owned()]
    );
}

#[tokio::test]
async fn reports_nxdomain_servfail_refused_and_nodata() {
    let udp = handler(|query| match question_name(query).as_str() {
        "missing.test" => Some(response_rcode(query, 3)),
        "broken.test" => Some(response_rcode(query, 2)),
        "refused.test" => Some(response_rcode(query, 5)),
        "empty.test" => Some(response(query, RESPONSE_FLAGS, &[])),
        _ => None,
    });
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(&server, config());

    assert_eq!(resolver.a("missing.test").await, Err(DnsError::NxDomain));
    assert_eq!(resolver.a("broken.test").await, Err(DnsError::ServFail));
    assert_eq!(resolver.a("refused.test").await, Err(DnsError::Refused));
    assert_eq!(resolver.a("empty.test").await, Err(DnsError::NoData));

    let empty = resolver.query("empty.test", RecordType::A).await.unwrap();
    assert!(empty.records.is_empty());
    assert!(!empty.authoritative);
    assert!(!empty.truncated);
}

#[tokio::test]
async fn truncated_udp_answer_falls_back_to_tcp() {
    let address = Ipv4Addr::new(192, 0, 2, 44);
    let udp = handler(|query| Some(response(query, TRUNCATED_FLAGS, &[])));
    let tcp = handler(move |query| Some(response(query, RESPONSE_FLAGS, &[rr_a(address)])));
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(&server, config());

    assert_eq!(resolver.a("tcp.test").await.unwrap(), vec![address]);
}

#[tokio::test]
async fn truncated_answer_without_tcp_fallback_is_an_error() {
    let udp = handler(|query| Some(response(query, TRUNCATED_FLAGS, &[])));
    let tcp = handler(|_| None);
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(
        &server,
        ResolverConfig {
            tcp_fallback: false,
            ..config()
        },
    );

    assert_eq!(resolver.a("tcp.test").await, Err(DnsError::Truncated));
}

#[tokio::test]
async fn timeout_is_reported_after_the_configured_deadline() {
    let udp = handler(|_| None);
    let tcp = handler(|_| None);
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(
        &server,
        ResolverConfig {
            timeout: Duration::from_millis(80),
            retries: 0,
            ..ResolverConfig::default()
        },
    );

    let result = tokio::time::timeout(Duration::from_secs(2), resolver.a("slow.test"))
        .await
        .unwrap();
    assert_eq!(result, Err(DnsError::Timeout));
}

#[tokio::test]
async fn timed_out_query_is_retried() {
    let address = Ipv4Addr::new(192, 0, 2, 55);
    let attempts = Arc::new(AtomicUsize::new(0));
    let server_attempts = Arc::clone(&attempts);
    let udp = handler(move |query| {
        if server_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
            None
        } else {
            Some(response(query, RESPONSE_FLAGS, &[rr_a(address)]))
        }
    });
    let tcp = handler(|_| None);
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(
        &server,
        ResolverConfig {
            timeout: Duration::from_millis(80),
            retries: 2,
            ..ResolverConfig::default()
        },
    );

    assert_eq!(resolver.a("retry.test").await.unwrap(), vec![address]);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn response_with_the_wrong_query_id_is_ignored() {
    let udp = handler(|query| {
        let mut reply = response(query, RESPONSE_FLAGS, &[rr_a(Ipv4Addr::new(192, 0, 2, 66))]);
        let id = u16::from_be_bytes([reply[0], reply[1]]).wrapping_add(1);
        reply[0..2].copy_from_slice(&id.to_be_bytes());
        Some(reply)
    });
    let tcp = handler(|_| None);
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(
        &server,
        ResolverConfig {
            timeout: Duration::from_millis(80),
            retries: 0,
            ..ResolverConfig::default()
        },
    );

    assert_eq!(resolver.a("id.test").await, Err(DnsError::Timeout));
}

#[tokio::test]
async fn response_with_a_different_question_is_ignored() {
    // Correct ID but a spoofed question (`qn.test` echoed as `xn.test`).
    let udp = handler(|query| {
        let mut reply = response(query, RESPONSE_FLAGS, &[rr_a(Ipv4Addr::new(192, 0, 2, 67))]);
        reply[13] = b'x';
        Some(reply)
    });
    let tcp = handler(|_| None);
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(
        &server,
        ResolverConfig {
            timeout: Duration::from_millis(80),
            retries: 0,
            ..ResolverConfig::default()
        },
    );

    assert_eq!(resolver.a("qn.test").await, Err(DnsError::Timeout));
}

#[tokio::test]
async fn query_ids_are_random() {
    let ids = Arc::new(std::sync::Mutex::new(Vec::new()));
    let server_ids = Arc::clone(&ids);
    let udp = handler(move |query| {
        server_ids
            .lock()
            .unwrap()
            .push(u16::from_be_bytes([query[0], query[1]]));
        Some(response(
            query,
            RESPONSE_FLAGS,
            &[rr_a(Ipv4Addr::new(192, 0, 2, 68))],
        ))
    });
    let tcp = handler(|_| None);
    let server = FakeServer::start(udp, tcp).await;
    let resolver = resolver_for(&server, config());
    for _ in 0..32 {
        resolver.a("ids.test").await.unwrap();
    }
    let ids = ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 32);
    let steps: std::collections::BTreeSet<u16> = ids
        .windows(2)
        .map(|pair| pair[1].wrapping_sub(pair[0]))
        .collect();
    // A counter (even a scrambled one) has a constant step; random IDs do not.
    assert!(steps.len() > 16, "query IDs look sequential: {ids:?}");
}

#[tokio::test]
async fn malformed_packets_are_rejected() {
    let udp = handler(|query| match question_name(query).as_str() {
        "short.test" => Some(query[..4].to_vec()),
        "forward.test" => Some(response(query, RESPONSE_FLAGS, &[rr(5, &pointer(0x0FFF))])),
        "self.test" => {
            let rdata_offset = question_end(query) + 12;
            Some(response(
                query,
                RESPONSE_FLAGS,
                &[rr(5, &pointer(rdata_offset))],
            ))
        }
        _ => None,
    });
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(&server, config());

    assert_eq!(resolver.a("short.test").await, Err(DnsError::Malformed));
    assert_eq!(resolver.a("forward.test").await, Err(DnsError::Malformed));
    assert_eq!(resolver.a("self.test").await, Err(DnsError::Malformed));
}

#[tokio::test]
async fn follows_cname_chain() {
    let address = Ipv4Addr::new(192, 0, 2, 77);
    let udp = handler(move |query| match question_name(query).as_str() {
        "alias.test" => Some(response(query, RESPONSE_FLAGS, &[rr_cname("real.test")])),
        "real.test" => Some(response(query, RESPONSE_FLAGS, &[rr_a(address)])),
        _ => Some(response_rcode(query, 3)),
    });
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(&server, config());

    let raw = resolver.query("alias.test", RecordType::A).await.unwrap();
    assert_eq!(raw.records, vec![Record::Cname("real.test".to_owned())]);
    assert_eq!(resolver.a("alias.test").await.unwrap(), vec![address]);
}

#[tokio::test]
async fn cname_loop_is_detected() {
    // The CNAME target is a compression pointer to the question name, so the
    // chain points at itself.
    let udp = handler(|query| Some(response(query, RESPONSE_FLAGS, &[rr_cname_pointer(12)])));
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(&server, config());

    assert_eq!(resolver.a("loop.test").await, Err(DnsError::CnameLoop));
}

#[tokio::test]
async fn cname_depth_is_bounded() {
    let udp = handler(|query| {
        let name = question_name(query);
        let index = name
            .strip_prefix('c')
            .and_then(|rest| rest.strip_suffix(".test"))
            .and_then(|digits| digits.parse::<u32>().ok())?;
        Some(response(
            query,
            RESPONSE_FLAGS,
            &[rr_cname(&format!("c{}.test", index + 1))],
        ))
    });
    let server = FakeServer::start(udp.clone(), udp).await;
    let resolver = resolver_for(
        &server,
        ResolverConfig {
            max_cname_depth: 2,
            ..config()
        },
    );

    assert_eq!(
        resolver.a("c0.test").await,
        Err(DnsError::CnameDepthExceeded)
    );
}

#[tokio::test]
async fn record_and_mx_bounds_are_enforced() {
    let udp = handler(|query| match question_name(query).as_str() {
        "many.test" => Some(response(
            query,
            RESPONSE_FLAGS,
            &[
                rr_a(Ipv4Addr::new(192, 0, 2, 1)),
                rr_a(Ipv4Addr::new(192, 0, 2, 2)),
            ],
        )),
        "mx.test" => Some(response(
            query,
            RESPONSE_FLAGS,
            &[rr_mx(10, "a.test"), rr_mx(20, "b.test")],
        )),
        _ => None,
    });
    let server = FakeServer::start(udp.clone(), udp).await;

    let record_limited = resolver_for(
        &server,
        ResolverConfig {
            max_records: 1,
            max_mx_exchanges: 1,
            ..config()
        },
    );
    assert_eq!(
        record_limited.a("many.test").await,
        Err(DnsError::TooManyRecords)
    );

    let mx_limited = resolver_for(
        &server,
        ResolverConfig {
            max_mx_exchanges: 1,
            ..config()
        },
    );
    assert_eq!(
        mx_limited.mx("mx.test").await,
        Err(DnsError::TooManyRecords)
    );
}

#[tokio::test]
async fn memory_resolver_supports_trait_objects_and_cnames() {
    let address = Ipv4Addr::new(192, 0, 2, 7);
    let mut memory = MemoryResolver::new();
    memory
        .insert("example.test", RecordType::A, vec![Record::A(address)])
        .unwrap();
    memory
        .insert(
            "example.test",
            RecordType::Txt,
            vec![Record::Txt("v=spf1 -all".to_owned())],
        )
        .unwrap();
    memory
        .insert(
            "mail.example.test",
            RecordType::Mx,
            vec![
                Record::Mx {
                    preference: 20,
                    exchange: "backup.example.test".to_owned(),
                },
                Record::Mx {
                    preference: 10,
                    exchange: "example.test".to_owned(),
                },
            ],
        )
        .unwrap();
    memory
        .insert(
            "alias.test",
            RecordType::A,
            vec![Record::Cname("example.test".to_owned())],
        )
        .unwrap();
    memory
        .insert_error("broken.test", RecordType::A, DnsError::ServFail)
        .unwrap();

    let resolver: &dyn DnsResolver = &memory;
    assert_eq!(resolver.a("example.test").await.unwrap(), vec![address]);
    assert_eq!(
        resolver.txt("example.test").await.unwrap(),
        vec!["v=spf1 -all".to_owned()]
    );
    assert_eq!(resolver.a("alias.test").await.unwrap(), vec![address]);
    assert_eq!(
        resolver.mx("mail.example.test").await.unwrap(),
        vec![
            MxRecord {
                preference: 10,
                exchange: "example.test".to_owned(),
            },
            MxRecord {
                preference: 20,
                exchange: "backup.example.test".to_owned(),
            },
        ]
    );
    assert_eq!(resolver.a("broken.test").await, Err(DnsError::ServFail));
    assert_eq!(resolver.a("unknown.test").await, Err(DnsError::NxDomain));
    assert_eq!(resolver.aaaa("example.test").await, Err(DnsError::NoData));
}

#[tokio::test]
async fn invalid_names_are_rejected_before_any_network_use() {
    let resolver = UdpTcpResolver::new(ResolverConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        ..ResolverConfig::default()
    })
    .unwrap();
    let long_label = "a".repeat(64);

    for name in [
        "",
        "bad..name",
        "bad label.test",
        long_label.as_str(),
        "ümlaut.test",
    ] {
        assert_eq!(resolver.a(name).await, Err(DnsError::InvalidName));
    }
}

#[test]
fn exposes_spf_compatible_conversions() {
    let converted = spf::MxRecord::from(MxRecord {
        preference: 10,
        exchange: "mail.example.test".to_owned(),
    });
    assert_eq!(converted.preference, 10);
    assert_eq!(converted.exchange.as_str(), "mail.example.test");

    assert_eq!(
        spf::DnsError::from(DnsError::NxDomain),
        spf::DnsError::NxDomain
    );
    assert_eq!(spf::DnsError::from(DnsError::NoData), spf::DnsError::NoData);
    assert_eq!(
        spf::DnsError::from(DnsError::ServFail),
        spf::DnsError::TempFail
    );
    assert!(DnsError::NoData.is_missing());
    assert!(!DnsError::Timeout.is_missing());
}

#[test]
fn rejects_invalid_configuration() {
    let base = ResolverConfig {
        server: "127.0.0.1:53".parse().unwrap(),
        ..ResolverConfig::default()
    };
    let invalid = |config: ResolverConfig| UdpTcpResolver::new(config).unwrap_err();

    assert_eq!(
        invalid(ResolverConfig {
            timeout: Duration::ZERO,
            ..base.clone()
        }),
        ConfigError::ZeroTimeout
    );
    assert_eq!(
        invalid(ResolverConfig {
            timeout: Duration::from_secs(31),
            ..base.clone()
        }),
        ConfigError::TimeoutTooLarge
    );
    assert_eq!(
        invalid(ResolverConfig {
            retries: 6,
            ..base.clone()
        }),
        ConfigError::TooManyRetries
    );
    assert_eq!(
        invalid(ResolverConfig {
            max_udp_response_bytes: 100,
            ..base.clone()
        }),
        ConfigError::InvalidUdpLimit
    );
    assert_eq!(
        invalid(ResolverConfig {
            max_tcp_response_bytes: 100,
            ..base.clone()
        }),
        ConfigError::InvalidTcpLimit
    );
    assert_eq!(
        invalid(ResolverConfig {
            max_records: 0,
            ..base.clone()
        }),
        ConfigError::InvalidRecordLimit
    );
    assert_eq!(
        invalid(ResolverConfig {
            max_mx_exchanges: 65,
            ..base.clone()
        }),
        ConfigError::InvalidMxLimit
    );
    assert_eq!(
        invalid(ResolverConfig {
            max_cname_depth: 17,
            ..base.clone()
        }),
        ConfigError::InvalidCnameDepth
    );
    assert_eq!(
        invalid(ResolverConfig {
            server: "127.0.0.1:0".parse().unwrap(),
            ..base.clone()
        }),
        ConfigError::InvalidServer
    );
    assert_eq!(
        invalid(ResolverConfig {
            server: "0.0.0.0:53".parse().unwrap(),
            ..base
        }),
        ConfigError::InvalidServer
    );
}
