use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use ma_core::domain::{FailureClass, FailureCode};
use ma_core::ids::{FlowRunId, InvocationId};
use ma_core::manifest::OutputMode;
use ma_core::traits::ObjectStore;
use ma_proto::{MAX_CHUNK_LEN, MAX_TRANSFER_FRAME_LEN, TransferMsg, write_frame_limited_async};
use ma_store::LocalFsObjectStore;
use ma_workspace::transfer::{
    DEFAULT_HARVEST_DEADLINE, FileSafetyMetadata, HarvestDirective, HarvestLimits, HarvestOptions,
    InvocationOutcome, PARTIAL_HARVEST_DEADLINE, SAFE_CBOR_CHUNK_LEN, StagePlan, StagedFile,
    collect_safe_harvest_paths, decide_harvest_policy, execute_harvest_for_outcome,
    guest_push_harvest, host_harvest_stream, validate_guest_entry_safety,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tempfile::TempDir;

async fn push_file_frames<W>(stream: &mut W, path: &str, data: &[u8])
where
    W: tokio::io::AsyncWrite + Unpin,
{
    write_frame_limited_async(
        &mut *stream,
        &TransferMsg::HarvestFileStart {
            path: path.to_owned(),
            size_bytes: data.len() as u64,
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
    for chunk in data.chunks(SAFE_CBOR_CHUNK_LEN) {
        write_frame_limited_async(
            &mut *stream,
            &TransferMsg::Chunk {
                data: chunk.to_vec(),
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
    }
    write_frame_limited_async(
        &mut *stream,
        &TransferMsg::FileEnd {
            sha256: hex::encode(Sha256::digest(data)),
        },
        MAX_TRANSFER_FRAME_LEN,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn stages_files_in_256kib_cbor_chunks_and_enforces_staging_caps() {
    let big_input = Bytes::from(vec![b'x'; MAX_CHUNK_LEN + 1024]);
    let plan = StagePlan::build(
        Bytes::from_static(br#"{"pr":42}"#),
        Bytes::from_static(b"Review PR #42"),
        vec![StagedFile {
            rel_path: "diff/patch.diff".to_owned(),
            data: big_input,
        }],
        vec![StagedFile {
            rel_path: "output-schema.json".to_owned(),
            data: Bytes::from_static(br#"{"type":"object"}"#),
        }],
    )
    .unwrap();

    assert_eq!(plan.manifest().files.len(), 4);

    let (mut host_side, mut guest_side) = tokio::io::duplex(512 * 1024);
    let writer_task = tokio::spawn(async move { plan.write_to_stream(&mut host_side).await });

    let mut chunk_count_for_patch = 0_usize;
    let mut in_patch = false;
    loop {
        let msg: TransferMsg =
            ma_proto::read_frame_limited_async(&mut guest_side, MAX_TRANSFER_FRAME_LEN)
                .await
                .unwrap();
        match msg {
            TransferMsg::StageFileStart { path, .. } => {
                in_patch = path == "inputs/diff/patch.diff";
            }
            TransferMsg::Chunk { data } => {
                assert!(data.len() <= MAX_CHUNK_LEN);
                if in_patch {
                    chunk_count_for_patch += 1;
                }
            }
            TransferMsg::FileEnd { .. } => {
                in_patch = false;
            }
            TransferMsg::TransferDone { file_count, .. } => {
                assert_eq!(file_count, 4);
                break;
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert_eq!(chunk_count_for_patch, 2);
    let (count, _bytes) = writer_task.await.unwrap().unwrap();
    assert_eq!(count, 4);

    // Oversized input.json (> 1 MiB) rejected.
    let err = StagePlan::build(
        Bytes::from(vec![b'a'; 1024 * 1024 + 1]),
        Bytes::from_static(b"ok"),
        Vec::new(),
        Vec::new(),
    )
    .expect_err("oversized input.json must be rejected");
    assert!(err.is_quota_exceeded());
    assert_eq!(
        err.failure_taxonomy(),
        (FailureClass::Resource, FailureCode::ArtifactQuotaExceeded)
    );

    // Oversized prompt.md (> 1 MiB) rejected.
    let err = StagePlan::build(
        Bytes::from_static(b"{}"),
        Bytes::from(vec![b'p'; 1024 * 1024 + 1]),
        Vec::new(),
        Vec::new(),
    )
    .expect_err("oversized prompt.md must be rejected");
    assert!(err.is_quota_exceeded());

    // More than 64 staged input files rejected.
    let too_many: Vec<StagedFile> = (0..65)
        .map(|i| StagedFile {
            rel_path: format!("f{i}.txt"),
            data: Bytes::from_static(b"ok"),
        })
        .collect();
    let err = StagePlan::build(
        Bytes::from_static(b"{}"),
        Bytes::from_static(b"ok"),
        too_many,
        Vec::new(),
    )
    .expect_err(">64 staged inputs must be rejected");
    assert!(err.is_quota_exceeded());

    // Path traversal in staged inputs rejected.
    let err = StagePlan::build(
        Bytes::from_static(b"{}"),
        Bytes::from_static(b"ok"),
        vec![StagedFile {
            rel_path: "../escape.txt".to_owned(),
            data: Bytes::from_static(b"evil"),
        }],
        Vec::new(),
    )
    .expect_err("traversal in staged input must be rejected");
    assert!(err.is_invalid_path());
}

#[tokio::test]
async fn harvests_artifacts_and_scrubs_sentinel_tokens_from_output_before_validation_and_storage() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();

    let raw_output = br#"{"verdict":"comment","summary":"leaked ma_sec_abc123XYZ_99 token"}"#;
    let report = b"# Detailed Security Review\nAll checks passed.\n";

    let (mut host_side, mut guest_side) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        push_file_frames(&mut guest_side, "output.json", raw_output).await;
        push_file_frames(&mut guest_side, "artifacts/reports/review.md", report).await;
        write_frame_limited_async(
            &mut guest_side,
            &TransferMsg::TransferDone {
                file_count: 2,
                total_bytes: (raw_output.len() + report.len()) as u64,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
    });

    let schema = json!({
        "type": "object",
        "required": ["verdict", "summary"],
        "properties": {
            "verdict": { "type": "string" },
            "summary": { "type": "string", "not": { "pattern": "ma_sec_" } }
        }
    });

    let directive = decide_harvest_policy(InvocationOutcome::NormalExitZero {
        output_mode: OutputMode::File,
    });
    let opts = HarvestOptions {
        flow_run_id: &run_id,
        invocation_id: &inv_id,
        directive,
        output_schema: Some(&schema),
        limits: HarvestLimits::default(),
    };

    let res = host_harvest_stream(&mut host_side, &store, &opts)
        .await
        .expect("scrubbed output must pass schema forbidding ma_sec_");

    assert!(res.sentinel_scrubbed);
    let out = res.output_json.expect("output.json present");
    let summary = out["summary"].as_str().unwrap();
    assert!(!summary.contains("ma_sec_"));
    assert!(summary.contains("[REDACTED_SENTINEL]"));

    let stored_output = store.get(&res.output_meta.unwrap().key).await.unwrap();
    let stored_str = String::from_utf8(stored_output.to_vec()).unwrap();
    assert!(!stored_str.contains("ma_sec_"));

    assert_eq!(res.artifacts.len(), 1);
    assert_eq!(res.artifacts[0].rel_path, "artifacts/reports/review.md");
    assert_eq!(
        store
            .get(&res.artifacts[0].meta.key)
            .await
            .unwrap()
            .as_ref(),
        report
    );
}

async fn assert_no_objects_left(
    store: &LocalFsObjectStore,
    run_id: &FlowRunId,
    inv_id: &InvocationId,
) {
    let leftover = store
        .list_prefix(&format!("runs/{run_id}/{inv_id}/"))
        .await
        .unwrap();
    assert_eq!(
        leftover,
        Vec::new(),
        "failed harvest must leave zero partial or corrupted objects in ObjectStore"
    );
}

#[tokio::test]
async fn host_harvest_rejects_oversized_output_and_single_artifact_with_rollback() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let directive = decide_harvest_policy(InvocationOutcome::NormalExitZero {
        output_mode: OutputMode::File,
    });

    // 1. Oversized output.json (> 1 MiB) -> (resource, artifact_quota_exceeded).
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let (mut host_side, mut guest_side) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let _ = write_frame_limited_async(
            &mut guest_side,
            &TransferMsg::HarvestFileStart {
                path: "output.json".to_owned(),
                size_bytes: 1024 * 1024 + 1,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await;
    });
    let opts = HarvestOptions {
        flow_run_id: &run_id,
        invocation_id: &inv_id,
        directive,
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let err = host_harvest_stream(&mut host_side, &store, &opts)
        .await
        .expect_err("oversized output.json must fail");
    assert!(err.is_quota_exceeded());
    assert_eq!(
        err.failure_taxonomy(),
        (FailureClass::Resource, FailureCode::ArtifactQuotaExceeded)
    );
    assert_no_objects_left(&store, &run_id, &inv_id).await;

    // 2. Oversized single artifact (> 50 MiB) rolls back prior committed artifact.
    let run_id2 = FlowRunId::new();
    let inv_id2 = InvocationId::new();
    let (mut host_side2, mut guest_side2) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        push_file_frames(&mut guest_side2, "artifacts/good.txt", b"first ok").await;
        let _ = write_frame_limited_async(
            &mut guest_side2,
            &TransferMsg::HarvestFileStart {
                path: "artifacts/huge.bin".to_owned(),
                size_bytes: 50 * 1024 * 1024 + 1,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await;
    });
    let opts2 = HarvestOptions {
        flow_run_id: &run_id2,
        invocation_id: &inv_id2,
        directive,
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let err2 = host_harvest_stream(&mut host_side2, &store, &opts2)
        .await
        .expect_err("single artifact > 50 MiB must fail");
    assert_eq!(
        err2.failure_taxonomy(),
        (FailureClass::Resource, FailureCode::ArtifactQuotaExceeded)
    );
    assert_no_objects_left(&store, &run_id2, &inv_id2).await;
}

#[expect(
    clippy::too_many_lines,
    reason = "covers >100 files, lying declared size, and cumulative total byte cap rollback scenarios"
)]
#[tokio::test]
async fn host_harvest_rejects_excess_count_total_bytes_and_lying_declared_size() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let directive = decide_harvest_policy(InvocationOutcome::NormalExitZero {
        output_mode: OutputMode::File,
    });

    // 1. Excess artifact file count (> 100 files) -> rollback all 100 prior files.
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let (mut host_side, mut guest_side) = tokio::io::duplex(512 * 1024);
    tokio::spawn(async move {
        for i in 0..100 {
            push_file_frames(&mut guest_side, &format!("artifacts/f{i}.txt"), b"x").await;
        }
        let _ = write_frame_limited_async(
            &mut guest_side,
            &TransferMsg::HarvestFileStart {
                path: "artifacts/f100.txt".to_owned(),
                size_bytes: 1,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await;
    });
    let opts = HarvestOptions {
        flow_run_id: &run_id,
        invocation_id: &inv_id,
        directive,
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let err = host_harvest_stream(&mut host_side, &store, &opts)
        .await
        .expect_err(">100 artifacts must fail");
    assert_eq!(
        err.failure_taxonomy(),
        (FailureClass::Resource, FailureCode::ArtifactQuotaExceeded)
    );
    assert_no_objects_left(&store, &run_id, &inv_id).await;

    // 2. Lying guest declaring 4 bytes then streaming 100 bytes.
    let run_id2 = FlowRunId::new();
    let inv_id2 = InvocationId::new();
    let (mut host_side2, mut guest_side2) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let _ = write_frame_limited_async(
            &mut guest_side2,
            &TransferMsg::HarvestFileStart {
                path: "artifacts/lie.txt".to_owned(),
                size_bytes: 4,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await;
        let _ = write_frame_limited_async(
            &mut guest_side2,
            &TransferMsg::Chunk {
                data: vec![b'z'; 100],
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await;
    });
    let opts2 = HarvestOptions {
        flow_run_id: &run_id2,
        invocation_id: &inv_id2,
        directive,
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let err2 = host_harvest_stream(&mut host_side2, &store, &opts2)
        .await
        .expect_err("lying guest exceeding declared size must fail");
    assert!(err2.is_quota_exceeded());
    assert_no_objects_left(&store, &run_id2, &inv_id2).await;

    // 3. Cumulative total artifact bytes cap breach rolls back prior committed artifact.
    let run_id3 = FlowRunId::new();
    let inv_id3 = InvocationId::new();
    let (mut host_side3, mut guest_side3) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        push_file_frames(&mut guest_side3, "artifacts/a.bin", &[1_u8; 60]).await;
        let _ = write_frame_limited_async(
            &mut guest_side3,
            &TransferMsg::HarvestFileStart {
                path: "artifacts/b.bin".to_owned(),
                size_bytes: 60,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await;
    });
    let opts3 = HarvestOptions {
        flow_run_id: &run_id3,
        invocation_id: &inv_id3,
        directive,
        output_schema: None,
        limits: HarvestLimits {
            max_artifacts_total_bytes: 100,
            ..HarvestLimits::default()
        },
    };
    let err3 = host_harvest_stream(&mut host_side3, &store, &opts3)
        .await
        .expect_err("cumulative total bytes breach must fail");
    assert_eq!(
        err3.failure_taxonomy(),
        (FailureClass::Resource, FailureCode::ArtifactQuotaExceeded)
    );
    assert_no_objects_left(&store, &run_id3, &inv_id3).await;
}

#[tokio::test]
async fn host_harvest_rejects_malicious_paths_and_sha256_corruption_cleanly() {
    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let directive = decide_harvest_policy(InvocationOutcome::NormalExitZero {
        output_mode: OutputMode::File,
    });

    for bad_path in [
        "../escape.txt",
        "artifacts/../../etc/passwd",
        "/etc/passwd",
        "artifacts\\win.txt",
        "artifacts/bad\0name",
        "artifacts/d2/d3/d4/d5/d6/d7/d8/d9.txt",
        "other/not-artifacts.txt",
    ] {
        let run_id = FlowRunId::new();
        let inv_id = InvocationId::new();
        let (mut host_side, mut guest_side) = tokio::io::duplex(64 * 1024);
        let p = bad_path.to_owned();
        tokio::spawn(async move {
            let _ = write_frame_limited_async(
                &mut guest_side,
                &TransferMsg::HarvestFileStart {
                    path: p,
                    size_bytes: 5,
                },
                MAX_TRANSFER_FRAME_LEN,
            )
            .await;
        });
        let opts = HarvestOptions {
            flow_run_id: &run_id,
            invocation_id: &inv_id,
            directive,
            output_schema: None,
            limits: HarvestLimits::default(),
        };
        let err = host_harvest_stream(&mut host_side, &store, &opts)
            .await
            .expect_err("malicious path must fail");
        assert!(
            err.is_invalid_path() || err.is_policy_violation(),
            "expected invalid_path or policy_violation for '{bad_path}', got: {err}"
        );
        assert_no_objects_left(&store, &run_id, &inv_id).await;
    }

    // Corrupted SHA-256 on FileEnd -> rejected & rolled back!
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let (mut host_side, mut guest_side) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        write_frame_limited_async(
            &mut guest_side,
            &TransferMsg::HarvestFileStart {
                path: "artifacts/corrupt.txt".to_owned(),
                size_bytes: 4,
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
        write_frame_limited_async(
            &mut guest_side,
            &TransferMsg::Chunk {
                data: b"data".to_vec(),
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
        write_frame_limited_async(
            &mut guest_side,
            &TransferMsg::FileEnd {
                sha256: "0".repeat(64),
            },
            MAX_TRANSFER_FRAME_LEN,
        )
        .await
        .unwrap();
    });
    let opts = HarvestOptions {
        flow_run_id: &run_id,
        invocation_id: &inv_id,
        directive,
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let err = host_harvest_stream(&mut host_side, &store, &opts)
        .await
        .expect_err("SHA-256 mismatch must fail");
    assert!(err.is_protocol());
    assert_no_objects_left(&store, &run_id, &inv_id).await;
}

#[tokio::test]
async fn guest_side_safety_checks_reject_symlinks_hardlinks_non_regular_cross_dev_and_deep_paths() {
    let ok_meta = FileSafetyMetadata {
        is_symlink: false,
        is_regular_file: true,
        nlink: 1,
        dev_id: 42,
        root_dev_id: 42,
    };
    validate_guest_entry_safety("artifacts/report.md", ok_meta).unwrap();

    // Symlink rejected.
    let err = validate_guest_entry_safety(
        "artifacts/link",
        FileSafetyMetadata {
            is_symlink: true,
            ..ok_meta
        },
    )
    .unwrap_err();
    assert!(err.is_policy_violation());

    // Non-regular file (FIFO/device/socket) rejected.
    let err = validate_guest_entry_safety(
        "artifacts/fifo",
        FileSafetyMetadata {
            is_regular_file: false,
            ..ok_meta
        },
    )
    .unwrap_err();
    assert!(err.is_policy_violation());

    // Hardlink (nlink != 1) rejected.
    let err = validate_guest_entry_safety(
        "artifacts/hardlink",
        FileSafetyMetadata {
            nlink: 2,
            ..ok_meta
        },
    )
    .unwrap_err();
    assert!(err.is_policy_violation());

    // Cross-device mount (st_dev != root_dev) rejected.
    let err = validate_guest_entry_safety(
        "artifacts/foreign",
        FileSafetyMetadata {
            dev_id: 99,
            ..ok_meta
        },
    )
    .unwrap_err();
    assert!(err.is_policy_violation());

    // Depth > 8 rejected in guest walker.
    let tmp = TempDir::new().unwrap();
    let deep = tmp.path().join("artifacts/d2/d3/d4/d5/d6/d7/d8");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("too-deep.txt"), b"x").unwrap();
    let err = collect_safe_harvest_paths(tmp.path(), false).unwrap_err();
    assert!(err.is_invalid_path());

    // Valid guest directory streams end-to-end via guest_push_harvest -> host_harvest_stream.
    let good_run = TempDir::new().unwrap();
    fs::create_dir_all(good_run.path().join("artifacts")).unwrap();
    fs::write(good_run.path().join("output.json"), br#"{"ok":true}"#).unwrap();
    fs::write(good_run.path().join("artifacts/patch.diff"), b"+new line\n").unwrap();

    let store_tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(store_tmp.path().join("objects")).unwrap();
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();
    let (mut host_side, mut guest_side) = tokio::io::duplex(128 * 1024);
    let run_path = good_run.path().to_path_buf();
    tokio::spawn(async move {
        guest_push_harvest(&run_path, true, &mut guest_side)
            .await
            .unwrap();
    });
    let opts = HarvestOptions {
        flow_run_id: &run_id,
        invocation_id: &inv_id,
        directive: decide_harvest_policy(InvocationOutcome::NormalExitZero {
            output_mode: OutputMode::File,
        }),
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let res = host_harvest_stream(&mut host_side, &store, &opts)
        .await
        .unwrap();
    assert_eq!(res.output_json, Some(json!({"ok": true})));
    assert_eq!(res.artifacts.len(), 1);
    assert_eq!(res.artifacts[0].rel_path, "artifacts/patch.diff");
}

#[tokio::test]
async fn harvest_policy_matrix_enforces_partial_diagnostic_and_skips_cancelled_oom_vmm_crash() {
    assert_eq!(
        decide_harvest_policy(InvocationOutcome::NormalExitZero {
            output_mode: OutputMode::File
        }),
        HarvestDirective::Full {
            include_output: true,
            deadline: DEFAULT_HARVEST_DEADLINE
        }
    );
    assert_eq!(
        decide_harvest_policy(InvocationOutcome::NormalExitZero {
            output_mode: OutputMode::StdoutJson
        }),
        HarvestDirective::Full {
            include_output: false,
            deadline: DEFAULT_HARVEST_DEADLINE
        }
    );
    assert_eq!(
        decide_harvest_policy(InvocationOutcome::Failed),
        HarvestDirective::PartialDiagnostic {
            deadline: PARTIAL_HARVEST_DEADLINE
        }
    );
    assert_eq!(
        decide_harvest_policy(InvocationOutcome::ExecutionTimeout),
        HarvestDirective::PartialDiagnostic {
            deadline: PARTIAL_HARVEST_DEADLINE
        }
    );
    for skip_outcome in [
        InvocationOutcome::Cancelled,
        InvocationOutcome::OomKilled,
        InvocationOutcome::VmmCrashed,
        InvocationOutcome::DaemonInterrupted,
    ] {
        assert_eq!(decide_harvest_policy(skip_outcome), HarvestDirective::Skip);
    }

    let tmp = TempDir::new().unwrap();
    let store = LocalFsObjectStore::new(tmp.path().join("objects")).unwrap();
    let run_id = FlowRunId::new();
    let inv_id = InvocationId::new();

    // Cancelled / OOM / VMM crash MUST skip Port 5005 completely without opening stream.
    for outcome in [
        InvocationOutcome::Cancelled,
        InvocationOutcome::OomKilled,
        InvocationOutcome::VmmCrashed,
    ] {
        let opened = Arc::new(AtomicBool::new(false));
        let opened_flag = Arc::clone(&opened);
        let res = execute_harvest_for_outcome(
            outcome,
            &run_id,
            &inv_id,
            None,
            HarvestLimits::default(),
            &store,
            |_dir| async move {
                opened_flag.store(true, Ordering::SeqCst);
                let (h, _g) = tokio::io::duplex(1024);
                Ok(h)
            },
        )
        .await
        .unwrap();
        assert!(res.is_none());
        assert!(
            !opened.load(Ordering::SeqCst),
            "Port 5005 must not be opened for {outcome:?}"
        );
    }

    // Failed / execution_timeout: partial: true diagnostic harvest NEVER exposes /run/output.json
    // downstream (even if guest pushes it), and bounds stalls cleanly at deadline!
    let (mut host_side, mut guest_side) = tokio::io::duplex(128 * 1024);
    tokio::spawn(async move {
        // Malicious/stale guest attempts to push output.json + a diagnostic artifact, then stalls.
        push_file_frames(&mut guest_side, "output.json", br#"{"verdict":"approve"}"#).await;
        push_file_frames(&mut guest_side, "artifacts/crash.log", b"stack trace\n").await;
        // Stall past the bounded partial diagnostic deadline without sending TransferDone.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let opts = HarvestOptions {
        flow_run_id: &run_id,
        invocation_id: &inv_id,
        directive: HarvestDirective::PartialDiagnostic {
            deadline: Duration::from_millis(120),
        },
        output_schema: None,
        limits: HarvestLimits::default(),
    };
    let partial_res = host_harvest_stream(&mut host_side, &store, &opts)
        .await
        .expect("partial diagnostic harvest returns collected artifacts on bounded deadline");

    assert!(partial_res.partial);
    assert!(partial_res.timed_out_partial);
    assert!(
        partial_res.output_json.is_none(),
        "/run/output.json must NEVER be exposed downstream on failed/execution_timeout"
    );
    assert!(partial_res.output_meta.is_none());
    assert_eq!(partial_res.artifacts.len(), 1);
    assert_eq!(partial_res.artifacts[0].rel_path, "artifacts/crash.log");
}
