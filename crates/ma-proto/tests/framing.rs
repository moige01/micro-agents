use std::io::Cursor;

use ma_proto::{
    GuestControlMsg, HostControlMsg, LogFrame, LogStreamKind, MAX_CONTROL_FRAME_LEN,
    MAX_LOG_FRAME_LEN, MAX_TRANSFER_FRAME_LEN, PORT_CONSULT, PORT_CONTROL, PORT_EGRESS_PROXY,
    PORT_LOGS, PORT_TRANSFER, PROTOCOL_VERSION, StageFileEntry, StageManifest, TransferMsg,
    WorkspaceMode, read_frame_limited, validate_relative_wire_path, write_frame_limited,
};

#[test]
fn port_constants_match_v1_contract() {
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(PORT_CONTROL, 5001);
    assert_eq!(PORT_EGRESS_PROXY, 5002);
    assert_eq!(PORT_CONSULT, 5003);
    assert_eq!(PORT_LOGS, 5004);
    assert_eq!(PORT_TRANSFER, 5005);
}

#[test]
fn round_trips_control_log_and_transfer_frames_synchronously() {
    let mut buf = Vec::new();
    let ready = GuestControlMsg::Ready {
        protocol_version: PROTOCOL_VERSION,
        uptime_ms: 42,
    };
    write_frame_limited(&mut buf, &ready, MAX_CONTROL_FRAME_LEN).unwrap();

    let prepare = HostControlMsg::Prepare {
        workspace_mode: WorkspaceMode::ReadOnly,
        egress_enabled: true,
        proxy_ca_pem: Some(b"-----BEGIN CERTIFICATE-----".to_vec()),
        agent_uid: 1000,
        agent_gid: 1000,
    };
    write_frame_limited(&mut buf, &prepare, MAX_CONTROL_FRAME_LEN).unwrap();

    let stage = HostControlMsg::Stage {
        manifest: StageManifest {
            files: vec![StageFileEntry {
                path: "input.json".to_owned(),
                size_bytes: 12,
                sha256: "a".repeat(64),
                read_only: true,
            }],
        },
    };
    write_frame_limited(&mut buf, &stage, MAX_CONTROL_FRAME_LEN).unwrap();

    let log = LogFrame {
        stream: LogStreamKind::Stdout,
        seq: 1,
        ts_ms: 1_700_000_000_000,
        data: b"hello\n".to_vec(),
    };
    write_frame_limited(&mut buf, &log, MAX_LOG_FRAME_LEN).unwrap();

    let chunk = TransferMsg::Chunk {
        data: b"payload".to_vec(),
    };
    write_frame_limited(&mut buf, &chunk, MAX_TRANSFER_FRAME_LEN).unwrap();

    let mut cursor = Cursor::new(buf);
    let got_ready: GuestControlMsg =
        read_frame_limited(&mut cursor, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(got_ready, ready);

    let got_prepare: HostControlMsg =
        read_frame_limited(&mut cursor, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(got_prepare, prepare);

    let got_stage: HostControlMsg = read_frame_limited(&mut cursor, MAX_CONTROL_FRAME_LEN).unwrap();
    assert_eq!(got_stage, stage);

    let got_log: LogFrame = read_frame_limited(&mut cursor, MAX_LOG_FRAME_LEN).unwrap();
    assert_eq!(got_log, log);

    let got_chunk: TransferMsg = read_frame_limited(&mut cursor, MAX_TRANSFER_FRAME_LEN).unwrap();
    assert_eq!(got_chunk, chunk);
}

#[test]
fn rejects_oversized_frame_before_allocating() {
    // Declare a 2 GiB frame header with zero payload bytes after it.
    let declared_len: u32 = 2 * 1024 * 1024 * 1024;
    let mut cursor = Cursor::new(declared_len.to_be_bytes().to_vec());
    let err =
        read_frame_limited::<_, GuestControlMsg>(&mut cursor, MAX_CONTROL_FRAME_LEN).unwrap_err();
    assert!(err.is_frame_too_large());
}

#[test]
fn rejects_zero_length_and_eof_frames() {
    let mut empty = Cursor::new(Vec::<u8>::new());
    let err =
        read_frame_limited::<_, GuestControlMsg>(&mut empty, MAX_CONTROL_FRAME_LEN).unwrap_err();
    assert!(err.is_eof());
}

#[test]
fn validates_safe_relative_wire_paths() {
    validate_relative_wire_path("output.json").unwrap();
    validate_relative_wire_path("artifacts/review-report.md").unwrap();
    assert!(
        validate_relative_wire_path("")
            .unwrap_err()
            .is_invalid_path()
    );
    assert!(
        validate_relative_wire_path("/etc/passwd")
            .unwrap_err()
            .is_invalid_path()
    );
    assert!(
        validate_relative_wire_path("../escape.txt")
            .unwrap_err()
            .is_invalid_path()
    );
    assert!(
        validate_relative_wire_path("a/../b")
            .unwrap_err()
            .is_invalid_path()
    );
    assert!(
        validate_relative_wire_path("a\\b")
            .unwrap_err()
            .is_invalid_path()
    );
    assert!(
        validate_relative_wire_path("a\0b")
            .unwrap_err()
            .is_invalid_path()
    );
    assert!(
        validate_relative_wire_path("1/2/3/4/5/6/7/8/9/too-deep")
            .unwrap_err()
            .is_invalid_path()
    );
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn round_trips_frames_over_tokio_duplex() {
    use ma_proto::{read_frame_limited_async, write_frame_limited_async};

    let (mut client, mut server) = tokio::io::duplex(4096);
    let msg = HostControlMsg::Exec {
        command: "claude".to_owned(),
        args: vec!["--print".to_owned()],
        env: vec![("KEY".to_owned(), "VAL".to_owned())],
        workdir: "/workspace".to_owned(),
    };
    write_frame_limited_async(&mut client, &msg, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();

    let got: HostControlMsg = read_frame_limited_async(&mut server, MAX_CONTROL_FRAME_LEN)
        .await
        .unwrap();
    assert_eq!(got, msg);
}
