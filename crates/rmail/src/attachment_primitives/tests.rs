//! Real pinned Node; executed only by the owner's serial Linux runner.
use super::*;
use std::path::Path;

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}
fn timeout() -> Duration {
    Duration::from_secs(3)
}

async fn written(factory: &AttachmentPrimitiveFactory) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while factory
            .inner
            .writes
            .load(std::sync::atomic::Ordering::Acquire)
            == 0
        {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("actual child request flushed");
}

#[tokio::test]
async fn actual_ecmascript_backreferences_lookaround_utf16_and_invalid_patterns() {
    let factory = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified pinned Node");
    assert_eq!(
        factory
            .regex_i(&units(r"^(.)\1$"), &units("Aa"), timeout())
            .await,
        Ok(RegexResult::Match(true))
    );
    assert_eq!(
        factory
            .regex_i(
                &units(r"(?<=prefix)file(?=\.exe$)"),
                &units("PREFIXfile.EXE"),
                timeout()
            )
            .await,
        Ok(RegexResult::Match(true))
    );
    assert_eq!(
        factory
            .regex_i(&[b'^' as u16, 0xD800, b'$' as u16], &[0xD800], timeout())
            .await,
        Ok(RegexResult::Match(true))
    );
    assert_eq!(
        factory.regex_i(&units("["), &[], timeout()).await,
        Ok(RegexResult::InvalidPattern)
    );
    assert_eq!(
        factory
            .regex_i(&units("^allowed$"), &units("other"), timeout())
            .await,
        Ok(RegexResult::Match(false))
    );
    factory
        .close()
        .await
        .expect("child reaped after invalid-pattern continuation");
    assert_eq!(
        factory.regex_i(&units("["), &[], timeout()).await,
        Err(PrimitiveError::Unavailable)
    );
}

#[tokio::test]
async fn actual_string_primitives_preserve_no_match_case_and_empty_values() {
    let factory = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified pinned Node");
    assert_eq!(
        factory
            .string(
                StringPrimitive::ContentType,
                &units("Text/PLAIN; charset=utf8"),
                timeout()
            )
            .await,
        Ok(Some(units("Text/PLAIN")))
    );
    assert_eq!(
        factory
            .string(StringPrimitive::ContentType, &units("invalid"), timeout())
            .await,
        Ok(None)
    );
    assert_eq!(
        factory
            .string(
                StringPrimitive::FileExtension,
                &units("dir/name.EXE"),
                timeout()
            )
            .await,
        Ok(Some(units("exe")))
    );
    assert_eq!(
        factory
            .string(
                StringPrimitive::FileExtension,
                &units("no-extension"),
                timeout()
            )
            .await,
        Ok(None)
    );
    assert_eq!(
        factory
            .string(StringPrimitive::Lowercase, &[], timeout())
            .await,
        Ok(Some(vec![]))
    );
    assert_eq!(
        factory
            .string(
                StringPrimitive::Lowercase,
                &[0xD800, b'A' as u16],
                timeout()
            )
            .await,
        Ok(Some(vec![0xD800, b'a' as u16]))
    );
    assert_eq!(
        factory
            .string(
                StringPrimitive::PosixExtname,
                &units("dir/.hidden"),
                timeout()
            )
            .await,
        Ok(Some(vec![]))
    );
    factory.close().await.expect("child reaped");
}

#[tokio::test]
async fn actual_calendar_uses_explicit_zone_epoch_and_dst_with_west_positive_offset() {
    let factory = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified pinned Node");
    let utc = factory.calendar(0, "UTC", timeout()).await.unwrap();
    assert_eq!(
        utc,
        CalendarFields {
            year: 1970,
            month: 1,
            day: 1,
            dow: 4,
            hour: 0,
            minute: 0,
            second: 0,
            offset_minutes: 0
        }
    );
    let winter = factory
        .calendar(1_704_067_200_000, "Europe/Vienna", timeout())
        .await
        .unwrap();
    assert_eq!(
        (
            winter.year,
            winter.month,
            winter.day,
            winter.hour,
            winter.offset_minutes
        ),
        (2024, 1, 1, 1, -60)
    );
    let summer = factory
        .calendar(1_719_792_000_000, "Europe/Vienna", timeout())
        .await
        .unwrap();
    assert_eq!(
        (summer.month, summer.day, summer.hour, summer.offset_minutes),
        (7, 1, 2, -120)
    );
    let india = factory
        .calendar(0, "Asia/Kolkata", timeout())
        .await
        .unwrap();
    assert_eq!(
        (india.hour, india.minute, india.offset_minutes),
        (5, 30, -330)
    );
    assert_eq!(
        factory.calendar(0, "not/a/real-zone", timeout()).await,
        Err(PrimitiveError::InvalidInput)
    );
    assert_eq!(
        factory
            .calendar(8_640_000_000_000_001, "UTC", timeout())
            .await,
        Err(PrimitiveError::Limit)
    );
    assert_eq!(factory.calendar(0, "UTC", timeout()).await, Ok(utc));
    factory
        .close()
        .await
        .expect("invalid input did not poison the worker");
}

#[tokio::test]
async fn actual_redos_deadline_poisoning_retains_slot_until_child_is_reaped() {
    let factory = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified pinned Node");
    let pid = factory.inner.pid;
    let slots = PROCESS_SLOTS.get().unwrap().available_permits();
    let mut item = units(&"a".repeat(48_000));
    item.push(b'!' as u16);
    assert_eq!(
        factory
            .regex_i(&units("^(a+)+$"), &item, Duration::from_millis(100))
            .await,
        Err(PrimitiveError::Timeout)
    );
    factory
        .close()
        .await
        .expect("deadline cancellation killed AND waited");
    assert!(*factory.inner.done.borrow());
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "owned process disappeared"
    );
    assert_eq!(PROCESS_SLOTS.get().unwrap().available_permits(), slots + 1);
    assert_eq!(
        factory.regex_i(&[], &[], timeout()).await,
        Err(PrimitiveError::Unavailable)
    );
}

#[tokio::test]
async fn actual_future_drop_and_close_interrupt_flushed_redos_and_reap() {
    let factory = AttachmentPrimitiveFactory::new()
        .await
        .expect("verified pinned Node");
    let pid = factory.inner.pid;
    let cloned = factory.clone();
    let task = tokio::spawn(async move {
        let mut item = units(&"a".repeat(48_000));
        item.push(b'!' as u16);
        cloned
            .regex_i(&units("^(a+)+$"), &item, Duration::from_secs(30))
            .await
    });
    written(&factory).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    factory
        .close()
        .await
        .expect("dropped request killed and reaped");
    assert!(!Path::new(&format!("/proc/{pid}")).exists());

    let factory = AttachmentPrimitiveFactory::new()
        .await
        .expect("replacement only after cleanup");
    let cloned = factory.clone();
    let task = tokio::spawn(async move {
        let mut item = units(&"a".repeat(48_000));
        item.push(b'!' as u16);
        cloned
            .regex_i(&units("^(a+)+$"), &item, Duration::from_secs(30))
            .await
    });
    written(&factory).await;
    factory
        .close()
        .await
        .expect("close interrupts active operation without request deadline");
    assert_eq!(task.await.unwrap(), Err(PrimitiveError::Unavailable));
}

#[tokio::test]
async fn verified_node_runtime_rejects_missing_bundle_before_spawning() {
    let directory = tempfile::tempdir().unwrap();
    let result = AttachmentPrimitiveFactory::new_at(Some(directory.path().to_path_buf())).await;
    assert!(matches!(
        result,
        Err(PrimitiveError::Unavailable | PrimitiveError::Profile)
    ));
}
