use mailtron::queue_payload::{ReapLimits, reap_expired};
use std::ffi::OsString;

fn number(value: &OsString) -> Result<u64, &'static str> {
    let value = value.to_str().ok_or("invalid payload reaping limits")?;
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid payload reaping limits");
    }
    value.parse().map_err(|_| "invalid payload reaping limits")
}

pub async fn run(args: &[OsString]) -> Result<(), String> {
    let mut limits = ReapLimits::default();
    match args.len() {
        1 => {}
        4 => {
            limits.max_parents =
                u32::try_from(number(&args[1])?).map_err(|_| "invalid payload reaping limits")?;
            limits.max_chunks =
                u32::try_from(number(&args[2])?).map_err(|_| "invalid payload reaping limits")?;
            limits.max_bytes = number(&args[3])?;
        }
        _ => return Err("invalid payload reaping limits".into()),
    }
    limits.validate().map_err(|e| e.to_string())?;
    let url = std::env::var("MIGRATION_DATABASE_URL")
        .map_err(|_| "MIGRATION_DATABASE_URL is required and must be valid Unicode")?;
    let summary = reap_expired(&url, limits)
        .await
        .map_err(|e| e.to_string())?;
    println!(
        "parents_deleted={} chunks_deleted={} bytes_deleted={} parents_started={} more_expired={}",
        summary.parents_deleted,
        summary.chunks_deleted,
        summary.bytes_deleted,
        summary.parents_started,
        summary.more_expired
    );
    Ok(())
}
