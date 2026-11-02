//! Actual finished SenderMessageInput -> unpublished PG payload -> exact replay.
//! No accepted envelope, publisher grant, durable receipt or SMTP250 proof.
#[cfg(target_os = "linux")]
mod native {
    use mailtron::queue_payload::{PayloadError, PayloadLimits, prepare_message};
    use mailtron::{
        data_headers::{DataCollectionProfile, DataCollectorLimits, DataPhase, LineDisposition},
        header_decode::{HeaderDecodeFactory, HeaderDecodeLimits, HeaderPlacement},
        message_stream::{
            LineEndings, MessageStreamProfile, ReplayOptions, SpoolService, StreamLimits,
        },
        smtp_input::BufferEncoding,
        submission::{SenderInputSettings, SenderMessageInput, SenderStreamSettings},
    };
    use mailtron_config::{SmtpAddressProfile, SmtpInputProfile};
    use sha2::{Digest, Sha256};
    use sqlx::{
        ConnectOptions, Connection, PgConnection,
        postgres::{PgConnectOptions, PgPoolOptions},
    };
    use std::time::Duration;

    fn required(name: &str) -> String {
        std::env::var(name)
            .unwrap_or_else(|_| panic!("isolated payload-owner fixture missing {name}"))
    }

    fn payload_v1() -> ReplayOptions {
        ReplayOptions {
            line_endings: LineEndings::CrLf,
            dot_stuffed: Some(false),
            dot_stuffing: None,
            ending_dot: false,
            clamd_style: false,
            skip_headers: false,
        }
    }

    async fn owner(
        factory: &HeaderDecodeFactory,
        service: &SpoolService,
        disk: bool,
    ) -> SenderMessageInput {
        SenderMessageInput::from_mail_command_with_stream(
            factory,
            "FROM:<sender@example.test>",
            true,
            SenderInputSettings {
                mail: SmtpInputProfile {
                    rfc1869_strict: true,
                    address_profile: SmtpAddressProfile::Strict,
                    max_message_bytes: 0,
                    max_command_bytes: 65_536,
                },
                data: DataCollectionProfile {
                    transaction_encoding: BufferEncoding::Utf8,
                    source_max_header_lines: Some(1000),
                    max_message_bytes: None,
                    max_mime_parts: 1000,
                },
                collection: DataCollectorLimits::default(),
                decoding: HeaderDecodeLimits::default(),
            },
            SenderStreamSettings {
                service,
                uuid: if disk {
                    "queue-payload-disk"
                } else {
                    "queue-payload-memory"
                },
                profile: MessageStreamProfile {
                    spool_after: if disk { Some(0) } else { None },
                },
                limits: StreamLimits::default(),
            },
        )
        .await
        .expect("construct actual codec/header/spool owner")
    }

    fn contains(bytes: &[u8], needle: &[u8]) -> bool {
        bytes.windows(needle.len()).any(|part| part == needle)
    }

    async fn sealed_count(maintenance: &mut PgConnection) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM mailtron.queue_payload_preparations WHERE state='sealed'",
        )
        .fetch_one(maintenance)
        .await
        .expect("observe sealed preparations through separate maintenance connection")
    }

    #[tokio::test]
    #[ignore = "requires real Linux codec and disposable isolated PostgreSQL payload-owner fixture"]
    async fn queue_payload_same_owner_postgres_contract() {
        let migrator_url = required("MAILTRON_TEST_MIGRATOR_URL");
        mailtron::migration::run(&migrator_url)
            .await
            .expect("isolated payload migrations");
        let maintenance_options = migrator_url
            .parse::<PgConnectOptions>()
            .unwrap_or_else(|_| panic!("invalid isolated maintenance configuration"))
            .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
            .disable_statement_logging();
        let mut maintenance = tokio::time::timeout(
            Duration::from_secs(5),
            PgConnection::connect_with(&maintenance_options),
        )
        .await
        .expect("isolated maintenance connect timeout")
        .unwrap_or_else(|_| panic!("isolated maintenance connection failed"));
        let options = required("MAILTRON_TEST_APP_URL")
            .parse::<PgConnectOptions>()
            .unwrap_or_else(|_| panic!("invalid isolated app configuration"))
            .options([("statement_timeout", "5000"), ("lock_timeout", "3000")])
            .disable_statement_logging();
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await
            .unwrap_or_else(|_| panic!("isolated app pool connection failed"));
        let factory = HeaderDecodeFactory::new()
            .await
            .expect("actual pinned Linux codec");

        for disk in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
            let mut input = owner(&factory, &service, disk).await;
            input.reset_counter_after_354().unwrap();
            for line in [
                b"From: sender@example.test\r\n".as_slice(),
                b"Subject: original\r\n",
                b"\r\n",
            ] {
                input.observe_stream_line(line).await.unwrap();
            }
            // Small test oracle only. Product upload must not collect the mail.
            // More than one DB chunk, with independent byte-preservation cases.
            for _ in 0..80 {
                input
                    .observe_stream_line(
                        b"short-body-line-0123456789-ABCDEFGHIJKLMNOPQRSTUVWXYZ\r\n",
                    )
                    .await
                    .unwrap();
            }
            input.observe_stream_line(b"..dot\r\n").await.unwrap();
            input
                .observe_stream_line(b"binary:\0\xff\x80\r\n")
                .await
                .unwrap();
            input
                .observe_stream_line(b"last-body-line\r\n")
                .await
                .unwrap();
            assert_eq!(
                input.observe_stream_line(b".\r\n").await.unwrap(),
                LineDisposition::EndSeen
            );
            input.finish_stream().await.unwrap();
            assert_eq!(input.headers().phase(), DataPhase::RawFinished);
            assert!(input.stream_metadata().unwrap().is_finished());
            assert_eq!(input.stream_metadata().unwrap().spooling(), disk);
            assert_eq!(service.active_files(), usize::from(disk));

            // The queued bytes must use CURRENT headers from this same owner,
            // rather than replaying the original private spool headers directly.
            input
                .add_header("X-Queue-After-Finish", "current", HeaderPlacement::Append)
                .await
                .unwrap();
            let mut expected = Vec::new();
            let replay = input
                .replay_stream_to(payload_v1(), &mut expected)
                .await
                .unwrap();
            assert_eq!(replay.bytes_written, expected.len() as u64);
            assert!(contains(&expected, b"X-Queue-After-Finish: current\r\n"));
            assert!(
                contains(&expected, b"\r\n..dot\r\n"),
                "v1 preserves stored dot stuffing"
            );
            assert!(contains(&expected, b"binary:\0\xff\x80\r\n"));
            assert!(expected.ends_with(b"last-body-line\r\n"));
            assert!(
                !expected.ends_with(b"\r\n.\r\n"),
                "v1 omits transport ending Dot"
            );
            let digest: [u8; 32] = Sha256::digest(&expected).into();
            let before = sealed_count(&mut maintenance).await;

            let mut prepared = prepare_message(
                &pool,
                &mut input,
                PayloadLimits {
                    max_bytes: 16 * 1024,
                    max_chunks: 128,
                    chunk_bytes: 256,
                    operation_timeout: Duration::from_secs(10),
                },
            )
            .await
            .expect("prepare actual owner into unpublished PG payload");
            let summary = prepared.summary();
            assert_eq!(summary.bytes, expected.len() as u64);
            assert_eq!(summary.sha256, digest);
            assert!(summary.chunks > 1 && summary.chunks <= 128);
            // Field/type contract only; independent chain encoding assertions
            // belong to the storage protocol test once its format is fixed.
            let _: [u8; 32] = summary.chunk_chain;
            let mut actual = Vec::new();
            let mutable_preparation = &mut prepared;
            mutable_preparation
                .replay_to(&pool, &mut actual)
                .await
                .expect("replay exact prepared payload through actual app capability");
            assert_eq!(
                actual, expected,
                "PG roundtrip changed the same finished owner's bytes"
            );
            assert_eq!(sealed_count(&mut maintenance).await, before + 1);
            if disk {
                // Privileged fault injection on this isolated serial fixture,
                // never an app-table privilege or caller-supplied capability.
                // set_byte preserves length while changing one actual byte;
                // stored summary/chain remain the original commitments.
                let changed = sqlx::query(
                    "UPDATE mailtron.queue_payload_chunks
                     SET body=pg_catalog.set_byte(body,0,pg_catalog.get_byte(body,0) # 1)
                     WHERE sequence=0 AND preparation_id=(
                         SELECT id FROM mailtron.queue_payload_preparations
                         WHERE state='sealed' AND bytes=$1 AND raw_sha256=$2
                         ORDER BY id DESC LIMIT 1)",
                )
                .bind(i64::try_from(summary.bytes).unwrap())
                .bind(&summary.sha256[..])
                .execute(&mut maintenance)
                .await
                .expect("inject same-length private payload corruption");
                assert_eq!(changed.rows_affected(), 1);
                let mut unverified = Vec::new();
                assert_eq!(
                    prepared.replay_to(&pool, &mut unverified).await,
                    Err(PayloadError::Integrity),
                    "same-length stored corruption bypassed payload commitments"
                );
                // Failure may leave any unverified prefix at the destination.
                assert_eq!(sealed_count(&mut maintenance).await, before + 1);
            }
            prepared
                .abort(&pool)
                .await
                .expect("remove unpublished preparation");
            assert_eq!(sealed_count(&mut maintenance).await, before);

            input.close().await.unwrap();
            assert_eq!(
                service.active_files(),
                0,
                "actual spool close must return permit"
            );
            service.shutdown().await.unwrap();
            assert!(
                std::fs::read_dir(directory.path())
                    .unwrap()
                    .next()
                    .is_none()
            );
        }

        for aborted in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
            let mut input = owner(&factory, &service, true).await;
            input.reset_counter_after_354().unwrap();
            for line in [
                b"From: sender@example.test\r\n".as_slice(),
                b"\r\n",
                b"actual negative-case body\r\n",
            ] {
                input.observe_stream_line(line).await.unwrap();
            }
            assert_eq!(
                input.observe_stream_line(b".\r\n").await.unwrap(),
                LineDisposition::EndSeen
            );
            input.finish_stream().await.unwrap();
            assert!(input.stream_metadata().unwrap().is_finished());
            assert_eq!(service.active_files(), 1);
            if aborted {
                input.abort();
            }
            let before = sealed_count(&mut maintenance).await;
            let result = prepare_message(
                &pool,
                &mut input,
                PayloadLimits {
                    max_bytes: if aborted { 16 * 1024 } else { 1 },
                    max_chunks: 128,
                    chunk_bytes: 256,
                    operation_timeout: Duration::from_secs(10),
                },
            )
            .await;
            match result {
                Err(error) => assert_eq!(
                    error,
                    if aborted {
                        PayloadError::Source
                    } else {
                        PayloadError::LimitExceeded
                    }
                ),
                Ok(prepared) => {
                    prepared
                        .abort(&pool)
                        .await
                        .expect("remove unexpected preparation");
                    panic!("invalid actual message owner unexpectedly prepared");
                }
            }
            assert_eq!(
                sealed_count(&mut maintenance).await,
                before,
                "failed owner preparation created a sealed payload"
            );
            // Failed preparation can retain expiring uploading rows; absence
            // of a sealed payload is not a zero-orphan cleanup claim.
            input.close().await.unwrap();
            assert_eq!(service.active_files(), 0);
            service.shutdown().await.unwrap();
            assert!(
                std::fs::read_dir(directory.path())
                    .unwrap()
                    .next()
                    .is_none()
            );
        }
        // Real global admission failure precedes even private preparation
        // allocation and must not consume/replay this finished source owner.
        let directory = tempfile::tempdir().unwrap();
        let mut service = SpoolService::new(directory.path().to_path_buf(), 1).unwrap();
        let mut input = owner(&factory, &service, true).await;
        input.reset_counter_after_354().unwrap();
        for line in [
            b"From: sender@example.test\r\n".as_slice(),
            b"\r\n",
            b"actual budget-denied body\r\n",
        ] {
            input.observe_stream_line(line).await.unwrap();
        }
        assert_eq!(
            input.observe_stream_line(b".\r\n").await.unwrap(),
            LineDisposition::EndSeen
        );
        input.finish_stream().await.unwrap();
        assert!(input.stream_metadata().unwrap().is_finished());
        assert_eq!(service.active_files(), 1);
        let configured: i64 = sqlx::query_scalar(
            "SELECT max_preparations FROM mailtron.queue_payload_budget WHERE singleton",
        )
        .fetch_one(&mut maintenance)
        .await
        .unwrap();
        assert_eq!(
            configured, 4096,
            "fixture must start with the default parent budget"
        );
        let changed = sqlx::query(
            "UPDATE mailtron.queue_payload_budget SET max_preparations=0 WHERE singleton",
        )
        .execute(&mut maintenance)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        let before_sealed = sealed_count(&mut maintenance).await;
        let before_parents: i64 =
            sqlx::query_scalar("SELECT count(*) FROM mailtron.queue_payload_preparations")
                .fetch_one(&mut maintenance)
                .await
                .unwrap();
        let before_usage: (i64, i64, i64) = sqlx::query_as(
            "SELECT used_preparations,used_chunks,used_bytes FROM mailtron.queue_payload_budget WHERE singleton",
        ).fetch_one(&mut maintenance).await.unwrap();
        let result = prepare_message(&pool, &mut input, PayloadLimits::default()).await;
        // Restore the explicitly controlled fixture setting before checking
        // the returned category; this is never production configuration.
        let restored = sqlx::query(
            "UPDATE mailtron.queue_payload_budget SET max_preparations=4096 WHERE singleton",
        )
        .execute(&mut maintenance)
        .await
        .unwrap();
        assert_eq!(restored.rows_affected(), 1);
        match result {
            Err(error) => assert_eq!(error, PayloadError::BudgetExceeded),
            Ok(prepared) => {
                prepared
                    .abort(&pool)
                    .await
                    .expect("remove unexpected over-budget preparation");
                panic!("zero parent budget admitted a new preparation");
            }
        }
        assert_eq!(sealed_count(&mut maintenance).await, before_sealed);
        let after_parents: i64 =
            sqlx::query_scalar("SELECT count(*) FROM mailtron.queue_payload_preparations")
                .fetch_one(&mut maintenance)
                .await
                .unwrap();
        assert_eq!(
            after_parents, before_parents,
            "budget refusal allocated a parent"
        );
        let after_usage: (i64, i64, i64) = sqlx::query_as(
            "SELECT used_preparations,used_chunks,used_bytes FROM mailtron.queue_payload_budget WHERE singleton",
        ).fetch_one(&mut maintenance).await.unwrap();
        assert_eq!(
            after_usage, before_usage,
            "budget refusal changed aggregate usage"
        );
        assert_eq!(input.headers().phase(), DataPhase::RawFinished);
        assert!(input.stream_metadata().unwrap().is_finished());
        input.close().await.unwrap();
        assert_eq!(service.active_files(), 0);
        service.shutdown().await.unwrap();
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );

        maintenance
            .close()
            .await
            .expect("close maintenance observer");
        factory.close().await.unwrap();
        pool.close().await;
    }
}
