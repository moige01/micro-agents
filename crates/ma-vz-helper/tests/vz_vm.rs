use std::collections::BTreeMap;
use std::path::PathBuf;

use ma_vz_helper::vz_vm::VzMachinePlan;
use ma_vz_helper::{ALL_VSOCK_PORTS, DEFAULT_VZ_BOOT_ARGS, DiskSlot, VsockEndpoint, VzHelperSpec};

fn valid_spec(workspace: Option<PathBuf>) -> VzHelperSpec {
    let mut vsock_ports = BTreeMap::new();
    for port in ALL_VSOCK_PORTS {
        vsock_ports.insert(
            port,
            VsockEndpoint::UnixSocket {
                path: PathBuf::from(format!("/tmp/sbx_vz/vsock.sock_{port}")),
            },
        );
    }
    VzHelperSpec {
        sandbox_id: "sbx_01JXYZ00000000000000000009".to_owned(),
        vcpus: 2,
        memory_mib: 1024,
        kernel_image_path: PathBuf::from("/var/lib/micro-agents/assets/vmlinux"),
        initramfs_path: PathBuf::from("/var/lib/micro-agents/assets/initramfs.cpio.gz"),
        boot_args: DEFAULT_VZ_BOOT_ARGS.to_owned(),
        rootfs_path: PathBuf::from("/var/lib/micro-agents/images/rootfs.ext4"),
        scratch_path: PathBuf::from("/tmp/sbx_vz/scratch.ext4"),
        workspace_path: workspace,
        vsock_ports,
        parent_death_fd: None,
        console_log_path: Some(PathBuf::from("/tmp/sbx_vz/console.log")),
    }
}

#[tokio::test]
async fn vz_machine_plan_configures_block_only_zero_virtio_net_vm_and_rejects_non_macos_run() {
    let spec = valid_spec(Some(PathBuf::from("/tmp/ws/repo.ext4")));
    let plan = VzMachinePlan::from_spec(&spec).unwrap();

    assert_eq!(plan.cpu_count, 2);
    assert_eq!(plan.memory_size_bytes, 1024 * 1024 * 1024);
    assert_eq!(plan.network_device_count, 0);
    assert!(plan.entropy_device);
    assert_eq!(plan.vsock_ports, ALL_VSOCK_PORTS.to_vec());
    assert_eq!(plan.storage_devices.len(), 3);
    assert_eq!(plan.storage_devices[0].slot, DiskSlot::Rootfs);
    assert!(plan.storage_devices[0].read_only);
    assert_eq!(plan.storage_devices[1].slot, DiskSlot::Scratch);
    assert!(!plan.storage_devices[1].read_only);
    assert_eq!(plan.storage_devices[2].slot, DiskSlot::Workspace);
    assert!(plan.storage_devices[2].read_only);

    // Invalid spec must fail plan construction.
    let mut invalid = valid_spec(None);
    invalid.vcpus = 0;
    assert!(
        VzMachinePlan::from_spec(&invalid)
            .unwrap_err()
            .is_invalid_config()
    );

    #[cfg(not(target_os = "macos"))]
    {
        let err = ma_vz_helper::vz_vm::run_vm(spec, None).await.unwrap_err();
        assert!(err.is_unsupported());
    }
}
