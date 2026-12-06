use std::collections::BTreeMap;
use std::path::PathBuf;

use ma_vz_helper::{ALL_VSOCK_PORTS, DEFAULT_VZ_BOOT_ARGS, DiskSlot, VsockEndpoint, VzHelperSpec};

fn sample_spec(workspace: Option<PathBuf>) -> VzHelperSpec {
    let mut vsock_ports = BTreeMap::new();
    for port in ALL_VSOCK_PORTS {
        vsock_ports.insert(
            port,
            VsockEndpoint::UnixSocket {
                path: PathBuf::from(format!("/tmp/sbx_01/vsock.sock_{port}")),
            },
        );
    }
    VzHelperSpec {
        sandbox_id: "sbx_01JXYZ00000000000000000001".to_owned(),
        vcpus: 2,
        memory_mib: 512,
        kernel_image_path: PathBuf::from("/var/lib/micro-agents/assets/vmlinux"),
        initramfs_path: PathBuf::from("/var/lib/micro-agents/assets/initramfs.cpio.gz"),
        boot_args: DEFAULT_VZ_BOOT_ARGS.to_owned(),
        rootfs_path: PathBuf::from("/var/lib/micro-agents/images/rootfs.ext4"),
        scratch_path: PathBuf::from("/tmp/sbx_01/scratch.ext4"),
        workspace_path: workspace,
        vsock_ports,
        parent_death_fd: None,
        console_log_path: Some(PathBuf::from("/tmp/sbx_01/console.log")),
    }
}

#[test]
fn vz_helper_spec_round_trips_json_builds_ordered_block_plan_and_enforces_zero_virtio_net() {
    let with_ws = sample_spec(Some(PathBuf::from("/tmp/ws/repo.ext4")));
    assert_eq!(with_ws.virtio_net_count(), 0);
    assert_eq!(with_ws.memory_bytes(), 512 * 1024 * 1024);

    let json = with_ws.to_json().unwrap();
    let parsed = VzHelperSpec::from_json(&json).unwrap();
    assert_eq!(parsed, with_ws);

    let disks = parsed.disk_attachments();
    assert_eq!(disks.len(), 3);
    assert_eq!(disks[0].slot, DiskSlot::Rootfs);
    assert_eq!(disks[0].guest_device, "/dev/vda");
    assert!(disks[0].read_only);
    assert_eq!(disks[1].slot, DiskSlot::Scratch);
    assert_eq!(disks[1].guest_device, "/dev/vdb");
    assert!(!disks[1].read_only);
    assert_eq!(disks[2].slot, DiskSlot::Workspace);
    assert_eq!(disks[2].guest_device, "/dev/vdc");
    assert!(disks[2].read_only);

    // Without workspace only /dev/vda (RO) and /dev/vdb (RW) are attached.
    let without_ws = sample_spec(None);
    let disks_no_ws = without_ws.disk_attachments();
    assert_eq!(disks_no_ws.len(), 2);
    assert_eq!(disks_no_ws[0].guest_device, "/dev/vda");
    assert_eq!(disks_no_ws[1].guest_device, "/dev/vdb");

    // Smuggling a `network_devices` field must be rejected by deny_unknown_fields.
    let smuggled = json.replacen('{', r#"{"network_devices": ["virtio-net"],"#, 1);
    let err = VzHelperSpec::from_json(&smuggled).unwrap_err();
    assert!(err.is_invalid_config());

    // Invalid vcpus / memory / missing vsock port rejected.
    let mut bad_cpu = sample_spec(None);
    bad_cpu.vcpus = 0;
    assert!(bad_cpu.validate().unwrap_err().is_invalid_config());

    let mut bad_mem = sample_spec(None);
    bad_mem.memory_mib = 0;
    assert!(bad_mem.validate().unwrap_err().is_invalid_config());

    let mut missing_port = sample_spec(None);
    missing_port.vsock_ports.remove(&5005);
    assert!(missing_port.validate().unwrap_err().is_invalid_config());
}

#[test]
fn generates_and_validates_apple_virtualization_entitlements_plist() {
    use std::path::Path;

    use ma_vz_helper::entitlements::{
        VIRTUALIZATION_ENTITLEMENT, format_codesign_remediation, generate_entitlements_plist,
        parse_entitlements_has_virtualization, verify_codesign_entitlements,
    };

    let plist = generate_entitlements_plist();
    assert!(plist.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
    assert!(plist.contains("<!DOCTYPE plist"));
    assert!(plist.contains(VIRTUALIZATION_ENTITLEMENT));
    assert!(parse_entitlements_has_virtualization(&plist));

    // Explicit <false/> or missing key must be rejected.
    let denied = plist.replace("<true/>", "<false/>");
    assert!(!parse_entitlements_has_virtualization(&denied));
    assert!(!parse_entitlements_has_virtualization(
        "<plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>"
    ));

    let remediation = format_codesign_remediation(
        Path::new("/usr/local/bin/micro-agents-vz-helper"),
        Path::new("/tmp/vz.entitlements"),
    );
    assert!(remediation.contains("codesign --force --sign - --entitlements"));
    assert!(remediation.contains("micro-agents-vz-helper"));

    #[cfg(not(target_os = "macos"))]
    {
        let err = verify_codesign_entitlements(Path::new("/usr/local/bin/micro-agents-vz-helper"))
            .unwrap_err();
        assert!(err.is_unsupported());
    }
    #[cfg(target_os = "macos")]
    {
        let err = verify_codesign_entitlements(Path::new(
            "/nonexistent/micro-agents-vz-helper-test-binary",
        ))
        .unwrap_err();
        assert!(err.is_entitlement());
    }
}
