use std::io::Read;

use flate2::read::GzDecoder;
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::manifest::CliProfile;
use ma_core::traits::ObjectStore;
use ma_obs::logs::{
    DEFAULT_LOG_HEAD_BYTES, DEFAULT_LOG_SPOOL_MAX_BYTES, DEFAULT_LOG_TAIL_BYTES, LogBus,
    LogBusConfig, LogIngestOptions, LogSpoolConfig, LogStreamEvent, ingest_port_5004_stream,
};
use ma_proto::{LogFrame, LogStreamKind, MAX_LOG_FRAME_LEN, write_frame_limited_async};
use ma_store::LocalFsObjectStore;
use tempfile::TempDir;

#[tokio::test]
async fn port_5004_redacts_sentinels_and_secrets_replays_on_attach_and_parses_cli_stdout() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let bus = LogBus::new(LogBusConfig::default());

    let flow_run_id = FlowRunId::new();
    let invocation_id = InvocationId::new();

    let (mut guest_tx, host_rx) = tokio::io::duplex(64 * 1024);

    let writer = tokio::spawn(async move {
        let frames = [
            LogFrame {
                stream: LogStreamKind::Stderr,
                seq: 1,
                ts_ms: 1_700_000_000_001,
                data: b"booting with ma_sec_abc123XYZ and raw-secret-999\n".to_vec(),
            },
            LogFrame {
                stream: LogStreamKind::Stdout,
                seq: 2,
                ts_ms: 1_700_000_000_002,
                data: br#"{"type":"result","model":"claude-sonnet-4","structured_output":{"verdict":"approve","note":"saw ma_sec_leak99"},"usage":{"input_tokens":500,"output_tokens":120}}"#.to_vec(),
            },
        ];
        for frame in frames {
            write_frame_limited_async(&mut guest_tx, &frame, MAX_LOG_FRAME_LEN)
                .await
                .unwrap();
        }
    });

    let opts = LogIngestOptions {
        cli_profile: CliProfile::Claude,
        extra_secrets: vec!["raw-secret-999".to_owned()],
        spool: LogSpoolConfig::default(),
    };

    let result = ingest_port_5004_stream(host_rx, &flow_run_id, &invocation_id, &bus, &store, opts)
        .await
        .unwrap();
    writer.await.unwrap();

    assert_eq!(result.total_frames, 2);
    assert!(!result.truncated);

    // Verify replay on attach contains redacted frames and zero raw secrets/sentinels
    let mut sub = bus.subscribe(&invocation_id).expect("replay should exist");
    let first = sub.recv().await.expect("frame 1");
    let LogStreamEvent::Frame(f1) = first else {
        panic!("expected Frame, got {first:?}");
    };
    assert_eq!(f1.seq, 1);
    assert_eq!(f1.stream, LogStreamKind::Stderr);
    assert!(!f1.text.contains("ma_sec_abc123XYZ"));
    assert!(!f1.text.contains("raw-secret-999"));
    assert!(f1.text.contains("[REDACTED_SENTINEL]"));
    assert!(f1.text.contains("[REDACTED_SECRET]"));

    let second = sub.recv().await.expect("frame 2");
    assert!(matches!(second, LogStreamEvent::Frame(f) if f.seq == 2));

    // Verify cli_profile stdout parser extracted both stdout_json (scrubbed) and llm_usage
    let parsed_json = result
        .stdout_parsed
        .stdout_json
        .expect("should parse stdout_json");
    assert_eq!(parsed_json["verdict"], "approve");
    assert_eq!(parsed_json["note"], "saw [REDACTED_SENTINEL]");

    let usage = result
        .stdout_parsed
        .llm_usage
        .expect("should extract cli llm_usage");
    assert_eq!(usage.model.as_deref(), Some("claude-sonnet-4"));
    assert_eq!(usage.usage.input_tokens, 500);
    assert_eq!(usage.usage.output_tokens, 120);

    // Verify gzipped log artifact in ObjectStore is redacted and valid gzip
    let meta = result.log_artifact.expect("gzipped log artifact stored");
    let gz_bytes = store.get(&meta.key).await.unwrap();
    let mut decoder = GzDecoder::new(&*gz_bytes);
    let mut plain = String::new();
    decoder.read_to_string(&mut plain).unwrap();
    assert!(!plain.contains("ma_sec_abc123XYZ"));
    assert!(!plain.contains("ma_sec_leak99"));
    assert!(!plain.contains("raw-secret-999"));
    assert!(plain.contains("[REDACTED_SENTINEL]"));
}

#[tokio::test]
async fn log_bus_emits_explicit_lagged_notice_when_subscriber_falls_behind() {
    let bus = LogBus::new(LogBusConfig {
        broadcast_capacity: 4,
        replay_ring_frames: 4,
        max_tracked_invocations: 16,
    });
    let inv = InvocationId::new();
    let publisher = bus.register(inv.clone());

    let mut sub = bus.subscribe(&inv).expect("subscription active");

    // Flood 20 frames while subscriber does not poll -> forces Lagged(n)
    for seq in 1..=20 {
        publisher.publish_frame(
            LogStreamKind::Stdout,
            seq,
            seq * 10,
            format!("line {seq}\n"),
        );
    }
    publisher.finish();

    let mut saw_lagged = 0_u64;
    let mut saw_frames = 0_u64;
    while let Some(ev) = sub.recv().await {
        match ev {
            LogStreamEvent::Lagged { skipped } => saw_lagged += skipped,
            LogStreamEvent::Frame(_) => saw_frames += 1,
            LogStreamEvent::EndOfStream => break,
        }
    }
    assert!(saw_lagged > 0, "must emit explicit Lagged(n) notice");
    assert!(saw_frames > 0, "must continue delivering frames after lag");
}

#[tokio::test]
async fn port_5004_enforces_10_mib_head_tail_cap_and_drains_excess_without_deadlocking_guest() {
    assert_eq!(DEFAULT_LOG_HEAD_BYTES, 1024 * 1024);
    assert_eq!(DEFAULT_LOG_TAIL_BYTES, 9 * 1024 * 1024);
    assert_eq!(DEFAULT_LOG_SPOOL_MAX_BYTES, 10 * 1024 * 1024);

    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let bus = LogBus::new(LogBusConfig::default());

    let flow_run_id = FlowRunId::new();
    let invocation_id = InvocationId::new();

    // Small 16 KiB duplex buffer guarantees the guest WOULD deadlock if the host stopped draining
    let (mut guest_tx, host_rx) = tokio::io::duplex(16 * 1024);

    // Send 12 MiB total in 64 KiB chunks (192 frames): distinct HEAD, MIDDLE, and TAIL markers
    let total_chunks: u64 = 192; // 192 * 64 KiB = 12 MiB
    let writer = tokio::spawn(async move {
        for seq in 0..total_chunks {
            let mut chunk = vec![b'M'; 64 * 1024];
            if seq == 0 {
                chunk[..11].copy_from_slice(b"HEAD_START:");
            }
            if seq == total_chunks - 1 {
                let len = chunk.len();
                chunk[len - 9..].copy_from_slice(b":TAIL_END");
            }
            let frame = LogFrame {
                stream: LogStreamKind::Stdout,
                seq: seq + 1,
                ts_ms: 1_700_000_000_000 + seq,
                data: chunk,
            };
            write_frame_limited_async(&mut guest_tx, &frame, MAX_LOG_FRAME_LEN)
                .await
                .unwrap();
        }
    });

    let result = ingest_port_5004_stream(
        host_rx,
        &flow_run_id,
        &invocation_id,
        &bus,
        &store,
        LogIngestOptions::default(),
    )
    .await
    .unwrap();

    // Guest writer task MUST complete cleanly without deadlocking!
    writer.await.unwrap();

    assert_eq!(result.total_frames, total_chunks);
    assert_eq!(result.total_bytes, 12 * 1024 * 1024);
    assert!(result.truncated);
    assert!(result.dropped_bytes >= 2 * 1024 * 1024);

    let meta = result.log_artifact.expect("compressed log artifact");
    let gz = store.get(&meta.key).await.unwrap();
    let mut decoder = GzDecoder::new(&*gz);
    let mut plain = Vec::new();
    decoder.read_to_end(&mut plain).unwrap();

    assert!(
        plain.len() <= DEFAULT_LOG_SPOOL_MAX_BYTES,
        "decompressed log {} exceeded 10 MiB cap",
        plain.len()
    );
    assert!(
        plain.starts_with(b"HEAD_START:"),
        "must preserve 1 MiB head"
    );
    assert!(plain.ends_with(b":TAIL_END"), "must preserve rolling tail");
    let plain_str = String::from_utf8_lossy(&plain);
    assert!(
        plain_str.contains("log truncated"),
        "must include explicit truncation marker"
    );
}
