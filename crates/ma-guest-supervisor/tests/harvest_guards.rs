use std::fs;
use std::io::Cursor;
use std::time::Duration;

use ma_guest_supervisor::harvest::{
    HarvestEntryMeta, HarvestRejection, MAX_HARVEST_DEPTH, harvest_run_root, validate_harvest_entry,
};
use ma_proto::{MAX_TRANSFER_FRAME_LEN, TransferMsg, read_frame_limited};
use sha2::{Digest, Sha256};

#[test]
fn validate_harvest_entry_accepts_regular_single_link_same_dev_within_depth() {
    let meta = HarvestEntryMeta {
        is_regular_file: true,
        dev: 42,
        nlink: 1,
        size_bytes: 128,
        depth: 2,
    };
    assert_eq!(
        validate_harvest_entry("artifacts/report.md", meta, 42, MAX_HARVEST_DEPTH),
        Ok(())
    );
}

#[test]
fn validate_harvest_entry_rejects_symlinks_hardlinks_cross_dev_deep_and_traversal() {
    let base = HarvestEntryMeta {
        is_regular_file: true,
        dev: 42,
        nlink: 1,
        size_bytes: 16,
        depth: 2,
    };

    // Non-regular file (symlink / FIFO / device)
    assert_eq!(
        validate_harvest_entry(
            "artifacts/link.txt",
            HarvestEntryMeta {
                is_regular_file: false,
                ..base
            },
            42,
            MAX_HARVEST_DEPTH,
        ),
        Err(HarvestRejection::NotRegularFile)
    );

    // Cross-device st_dev mismatch
    assert_eq!(
        validate_harvest_entry(
            "artifacts/other_fs.txt",
            HarvestEntryMeta { dev: 99, ..base },
            42,
            MAX_HARVEST_DEPTH,
        ),
        Err(HarvestRejection::CrossDevice {
            expected_dev: 42,
            actual_dev: 99,
        })
    );

    // Hardlink nlink > 1
    assert_eq!(
        validate_harvest_entry(
            "artifacts/hardlinked.txt",
            HarvestEntryMeta { nlink: 2, ..base },
            42,
            MAX_HARVEST_DEPTH,
        ),
        Err(HarvestRejection::Hardlink { nlink: 2 })
    );

    // Depth > 8
    assert_eq!(
        validate_harvest_entry(
            "artifacts/a/b/c/d/e/f/g/h.txt",
            HarvestEntryMeta { depth: 9, ..base },
            42,
            MAX_HARVEST_DEPTH,
        ),
        Err(HarvestRejection::MaxDepthExceeded {
            depth: 9,
            max_depth: 8,
        })
    );

    // Traversal / unsafe wire path
    assert!(matches!(
        validate_harvest_entry("artifacts/../etc/passwd", base, 42, MAX_HARVEST_DEPTH),
        Err(HarvestRejection::InvalidPath(_))
    ));
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri cannot interpret `fdopendir`, used by the harvest directory walker"
)]
fn harvest_run_root_streams_output_and_artifacts_with_sha256_and_rejects_excess_depth() {
    let tmp = tempfile::tempdir().unwrap();
    let run_root = tmp.path();
    let artifacts_dir = run_root.join("artifacts");
    fs::create_dir_all(artifacts_dir.join("nested")).unwrap();

    let output_bytes = br#"{"verdict":"approve"}"#;
    let report_bytes = b"# Security Report\nAll clear.\n";
    fs::write(run_root.join("output.json"), output_bytes).unwrap();
    fs::write(artifacts_dir.join("nested/report.md"), report_bytes).unwrap();

    // Create an overly deep file (depth 9 relative to /run/: artifacts/1/2/3/4/5/6/7/too_deep.txt)
    let deep_dir = artifacts_dir.join("1/2/3/4/5/6/7");
    fs::create_dir_all(&deep_dir).unwrap();
    fs::write(deep_dir.join("too_deep.txt"), b"should be rejected").unwrap();

    let mut wire = Vec::new();
    let report = harvest_run_root(run_root, true, Duration::from_secs(5), &mut wire).unwrap();

    assert_eq!(report.file_count, 2);
    assert_eq!(
        report.total_bytes,
        (output_bytes.len() + report_bytes.len()) as u64
    );
    assert!(report.rejected_count >= 1);

    let mut cursor = Cursor::new(wire);
    let mut saw_output = false;
    let mut saw_artifact = false;
    let mut saw_harvest_error = false;
    let mut saw_done = false;
    let mut current_path: Option<String> = None;
    let mut current_buf: Vec<u8> = Vec::new();

    while let Ok(msg) = read_frame_limited::<_, TransferMsg>(&mut cursor, MAX_TRANSFER_FRAME_LEN) {
        match msg {
            TransferMsg::HarvestFileStart { path, .. } => {
                current_path = Some(path);
                current_buf.clear();
            }
            TransferMsg::Chunk { data } => {
                current_buf.extend_from_slice(&data);
            }
            TransferMsg::FileEnd { sha256 } => {
                let expected = hex::encode(Sha256::digest(&current_buf));
                assert_eq!(sha256, expected);
                match current_path.as_deref() {
                    Some("output.json") => {
                        assert_eq!(current_buf, output_bytes);
                        saw_output = true;
                    }
                    Some("artifacts/nested/report.md") => {
                        assert_eq!(current_buf, report_bytes);
                        saw_artifact = true;
                    }
                    other => panic!("unexpected harvested file: {other:?}"),
                }
                current_path = None;
            }
            TransferMsg::HarvestError { .. } => {
                saw_harvest_error = true;
            }
            TransferMsg::TransferDone {
                file_count,
                total_bytes,
            } => {
                assert_eq!(file_count, 2);
                assert_eq!(
                    total_bytes,
                    (output_bytes.len() + report_bytes.len()) as u64
                );
                saw_done = true;
                break;
            }
            TransferMsg::StageFileStart { .. } => {
                panic!("unexpected StageFileStart during harvest")
            }
        }
    }

    assert!(saw_output, "expected output.json to be harvested");
    assert!(
        saw_artifact,
        "expected artifacts/nested/report.md to be harvested"
    );
    assert!(
        saw_harvest_error,
        "expected HarvestError for deep directory violation"
    );
    assert!(saw_done, "expected TransferDone frame");
}

#[test]
#[cfg_attr(
    miri,
    ignore = "Miri cannot interpret `fdopendir`, used by the harvest directory walker"
)]
fn harvest_run_root_skips_output_json_when_include_output_is_false() {
    let tmp = tempfile::tempdir().unwrap();
    let run_root = tmp.path();
    fs::create_dir_all(run_root.join("artifacts")).unwrap();
    fs::write(run_root.join("output.json"), br#"{"ignored":true}"#).unwrap();
    fs::write(run_root.join("artifacts/diag.log"), b"diagnostics").unwrap();

    let mut wire = Vec::new();
    let report = harvest_run_root(run_root, false, Duration::from_secs(5), &mut wire).unwrap();
    assert_eq!(report.file_count, 1);
    assert_eq!(report.total_bytes, b"diagnostics".len() as u64);
}
