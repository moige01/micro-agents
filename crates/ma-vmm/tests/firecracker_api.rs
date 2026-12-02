use std::io::Cursor;
use std::path::PathBuf;

use ma_vmm::firecracker::api::{
    DEFAULT_BOOT_ARGS, DEFAULT_GUEST_VSOCK_CID, VmPlanInput, build_vm_boot_plan,
    read_http_response, send_put_json_async,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn builds_complete_boot_plan_with_ro_rootfs_rw_scratch_optional_workspace_and_zero_virtio_net() {
    let input = VmPlanInput {
        vcpus: 2,
        memory_mib: 1024,
        kernel_image_path: PathBuf::from("/var/lib/micro-agents/assets/vmlinux"),
        initramfs_path: PathBuf::from("/var/lib/micro-agents/assets/initramfs.cpio.gz"),
        boot_args: DEFAULT_BOOT_ARGS.to_owned(),
        rootfs_path: PathBuf::from("/var/lib/micro-agents/images/abc.ext4"),
        scratch_path: PathBuf::from("/var/lib/micro-agents/sandboxes/sbx_1/scratch.ext4"),
        workspace_path: Some(PathBuf::from(
            "/var/lib/micro-agents/workspaces/snapshots/snap1.ext4",
        )),
        vsock_uds_path: PathBuf::from("/var/lib/micro-agents/sandboxes/sbx_1/vsock.sock"),
        guest_cid: DEFAULT_GUEST_VSOCK_CID,
    };

    let plan = build_vm_boot_plan(&input).unwrap();
    let paths: Vec<&str> = plan.iter().map(|c| c.path.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "/machine-config",
            "/boot-source",
            "/drives/rootfs",
            "/drives/scratch",
            "/drives/workspace",
            "/vsock",
            "/actions",
        ]
    );

    // Explicitly verify ZERO virtio-net / network-interfaces endpoints.
    assert!(
        !plan.iter().any(|c| c.path.contains("network-interfaces")),
        "Firecracker boot plan must configure zero virtio-net interfaces"
    );

    let rootfs_json: Value = serde_json::from_str(&plan[2].body_json).unwrap();
    assert_eq!(rootfs_json["drive_id"], "rootfs");
    assert_eq!(rootfs_json["is_read_only"], true);
    assert_eq!(rootfs_json["is_root_device"], false);

    let scratch_json: Value = serde_json::from_str(&plan[3].body_json).unwrap();
    assert_eq!(scratch_json["drive_id"], "scratch");
    assert_eq!(scratch_json["is_read_only"], false);

    let workspace_json: Value = serde_json::from_str(&plan[4].body_json).unwrap();
    assert_eq!(workspace_json["drive_id"], "workspace");
    assert_eq!(workspace_json["is_read_only"], true);

    let vsock_json: Value = serde_json::from_str(&plan[5].body_json).unwrap();
    assert_eq!(vsock_json["guest_cid"], 3);

    let action_json: Value = serde_json::from_str(&plan[6].body_json).unwrap();
    assert_eq!(action_json["action_type"], "InstanceStart");
}

#[test]
fn omits_workspace_drive_when_workspace_path_is_none_and_rejects_invalid_cid() {
    let mut input = VmPlanInput {
        vcpus: 1,
        memory_mib: 512,
        kernel_image_path: PathBuf::from("/assets/vmlinux"),
        initramfs_path: PathBuf::from("/assets/initramfs.cpio"),
        boot_args: DEFAULT_BOOT_ARGS.to_owned(),
        rootfs_path: PathBuf::from("/images/rootfs.ext4"),
        scratch_path: PathBuf::from("/sandboxes/s1/scratch.ext4"),
        workspace_path: None,
        vsock_uds_path: PathBuf::from("/sandboxes/s1/vsock.sock"),
        guest_cid: 3,
    };

    let plan = build_vm_boot_plan(&input).unwrap();
    assert!(!plan.iter().any(|c| c.path == "/drives/workspace"));

    input.guest_cid = 2; // CID 2 is reserved for host
    let err = build_vm_boot_plan(&input).unwrap_err();
    assert!(err.is_invalid_input());
}

#[test]
fn reads_micro_http_responses_back_to_back_without_waiting_for_eof() {
    // Two pipelined/keep-alive responses in one buffer (simulating open micro_http socket with no EOF).
    let raw = concat!(
        "HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\nConnection: keep-alive\r\n\r\n",
        "HTTP/1.1 400 Bad Request\r\nServer: Firecracker API\r\nContent-Length: 27\r\n\r\n",
        "{\"fault_message\":\"invalid\"}"
    );
    let mut cursor = Cursor::new(raw.as_bytes());

    let first = read_http_response(&mut cursor).unwrap();
    assert_eq!(first.status_code, 204);
    assert!(first.is_success());
    assert_eq!(first.body, "");

    let second = read_http_response(&mut cursor).unwrap();
    assert_eq!(second.status_code, 400);
    assert!(!second.is_success());
    assert_eq!(second.body, "{\"fault_message\":\"invalid\"}");
}

#[tokio::test]
async fn send_put_json_async_reuses_keep_alive_stream_without_eof() {
    let (mut client, mut server) = tokio::io::duplex(8192);

    let server_task = tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        // Request 1
        let n1 = server.read(&mut buf).await.unwrap();
        let req1 = String::from_utf8_lossy(&buf[..n1]);
        assert!(req1.starts_with("PUT /machine-config HTTP/1.1\r\n"));
        // Keep socket OPEN after sending 204 (exact micro_http behavior!)
        server
            .write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        // Request 2 on the same still-open connection
        let n2 = server.read(&mut buf).await.unwrap();
        let req2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(req2.starts_with("PUT /actions HTTP/1.1\r\n"));
        server
            .write_all(b"HTTP/1.1 204 No Content\r\nServer: Firecracker API\r\n\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();

        // Keep server alive until client finishes both calls (proving client never waits for EOF).
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    });

    let r1 = send_put_json_async(
        &mut client,
        "/machine-config",
        r#"{"vcpu_count":2,"mem_size_mib":512,"smt":false}"#,
    )
    .await
    .unwrap();
    assert_eq!(r1.status_code, 204);

    let r2 = send_put_json_async(
        &mut client,
        "/actions",
        r#"{"action_type":"InstanceStart"}"#,
    )
    .await
    .unwrap();
    assert_eq!(r2.status_code, 204);

    server_task.await.unwrap();
}
