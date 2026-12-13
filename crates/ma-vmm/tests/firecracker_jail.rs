use std::path::{Path, PathBuf};

use ma_core::ids::SandboxId;
use ma_vmm::firecracker::api::VmPlanInput;
use ma_vmm::firecracker::isolation::{
    JailerConfig, build_jailer_launch_spec, jail_exec_dir, jailer_cgroup_dir,
    jailer_cgroup_parent_dir, sanitize_jailer_id,
};
use ma_vmm::firecracker::jail::{JailLayout, StagedInput};

fn host_plan(workspace: Option<&str>) -> VmPlanInput {
    VmPlanInput {
        vcpus: 2,
        memory_mib: 512,
        kernel_image_path: PathBuf::from("/var/lib/ma/assets/vmlinux"),
        initramfs_path: PathBuf::from("/var/lib/ma/assets/initramfs.cpio.gz"),
        boot_args: "console=ttyS0".to_owned(),
        rootfs_path: PathBuf::from("/var/lib/ma/images/abc.ext4"),
        scratch_path: PathBuf::from("/srv/jailer/firecracker/sbx-1/root/scratch.ext4"),
        workspace_path: workspace.map(PathBuf::from),
        vsock_uds_path: PathBuf::from("/srv/jailer/firecracker/sbx-1/root/run/vsock.sock"),
        guest_cid: 3,
    }
}

fn layout() -> JailLayout {
    JailLayout::new("/srv/jailer/firecracker/sbx-1/root")
}

#[test]
fn boot_plan_paths_are_rewritten_relative_to_the_chroot() {
    let jailed = layout().jail_plan(&host_plan(Some("/var/lib/ma/ws/ws.ext4")));

    assert_eq!(jailed.kernel_image_path, Path::new("/vmlinux"));
    assert_eq!(jailed.initramfs_path, Path::new("/initramfs"));
    assert_eq!(jailed.rootfs_path, Path::new("/rootfs.ext4"));
    assert_eq!(jailed.scratch_path, Path::new("/scratch.ext4"));
    assert_eq!(
        jailed.workspace_path.as_deref(),
        Some(Path::new("/workspace.ext4"))
    );
    assert_eq!(jailed.vsock_uds_path, Path::new("/run/vsock.sock"));
}

#[test]
fn jail_plan_keeps_non_path_settings() {
    let host = host_plan(None);

    let jailed = layout().jail_plan(&host);

    assert_eq!(jailed.vcpus, host.vcpus);
    assert_eq!(jailed.memory_mib, host.memory_mib);
    assert_eq!(jailed.boot_args, host.boot_args);
    assert_eq!(jailed.guest_cid, host.guest_cid);
    assert_eq!(jailed.workspace_path, None);
}

#[test]
fn host_side_paths_live_inside_the_chroot() {
    let layout = layout();

    assert_eq!(
        layout.scratch_host_path(),
        Path::new("/srv/jailer/firecracker/sbx-1/root/scratch.ext4")
    );
    assert_eq!(
        layout.vsock_host_path(),
        Path::new("/srv/jailer/firecracker/sbx-1/root/run/vsock.sock")
    );
    assert_eq!(
        layout.run_dir_host_path(),
        Path::new("/srv/jailer/firecracker/sbx-1/root/run")
    );
    assert_eq!(
        layout.instance_dir(),
        Some(Path::new("/srv/jailer/firecracker/sbx-1"))
    );
}

#[test]
fn read_only_inputs_are_staged_into_the_chroot() {
    let staged = layout().read_only_inputs(&host_plan(Some("/var/lib/ma/ws/ws.ext4")));

    let root = Path::new("/srv/jailer/firecracker/sbx-1/root");
    assert_eq!(
        staged,
        vec![
            StagedInput {
                source: PathBuf::from("/var/lib/ma/assets/vmlinux"),
                destination: root.join("vmlinux"),
            },
            StagedInput {
                source: PathBuf::from("/var/lib/ma/assets/initramfs.cpio.gz"),
                destination: root.join("initramfs"),
            },
            StagedInput {
                source: PathBuf::from("/var/lib/ma/images/abc.ext4"),
                destination: root.join("rootfs.ext4"),
            },
            StagedInput {
                source: PathBuf::from("/var/lib/ma/ws/ws.ext4"),
                destination: root.join("workspace.ext4"),
            },
        ]
    );
}

#[test]
fn read_only_inputs_skip_an_absent_workspace() {
    let staged = layout().read_only_inputs(&host_plan(None));

    assert_eq!(staged.len(), 3);
    assert!(
        staged
            .iter()
            .all(|s| !s.destination.ends_with("workspace.ext4"))
    );
}

fn jailer(parent_cgroup: Option<&str>, cgroup_version: u8) -> JailerConfig {
    JailerConfig {
        chroot_base_dir: PathBuf::from("/srv/jailer"),
        parent_cgroup: parent_cgroup.map(str::to_owned),
        cgroup_version,
        ..JailerConfig::default()
    }
}

#[test]
fn launch_spec_chroot_lives_under_the_exec_dir() {
    let fc = Path::new("/opt/ma/assets/firecracker");
    let cfg = jailer(None, 2);
    let sbx = SandboxId::new();

    let launch = build_jailer_launch_spec(fc, &sbx, &cfg, 60_000, 60_000).unwrap();

    let id = sanitize_jailer_id(&sbx).unwrap();
    assert_eq!(
        jail_exec_dir(fc, &cfg),
        Path::new("/srv/jailer/firecracker")
    );
    assert_eq!(
        launch.chroot_root.unwrap(),
        jail_exec_dir(fc, &cfg).join(id).join("root")
    );
}

#[test]
fn jailer_cgroup_defaults_to_the_exec_name() {
    let fc = Path::new("/opt/ma/assets/firecracker");
    let sbx = SandboxId::new();
    let id = sanitize_jailer_id(&sbx).unwrap();

    let dir = jailer_cgroup_dir(fc, &sbx, &jailer(None, 2)).unwrap();

    assert_eq!(dir, Some(Path::new("/sys/fs/cgroup/firecracker").join(id)));
}

#[test]
fn jailer_cgroup_honours_parent_cgroup_and_skips_v1() {
    let fc = Path::new("/opt/ma/assets/firecracker");
    let sbx = SandboxId::new();
    let id = sanitize_jailer_id(&sbx).unwrap();

    assert_eq!(
        jailer_cgroup_dir(fc, &sbx, &jailer(Some("ma.slice"), 2)).unwrap(),
        Some(Path::new("/sys/fs/cgroup/ma.slice").join(id))
    );
    assert_eq!(jailer_cgroup_dir(fc, &sbx, &jailer(None, 1)).unwrap(), None);
}

#[test]
fn jailer_cgroup_parent_dir_honours_mount_override_and_skips_v1() {
    let fc = Path::new("/opt/ma/assets/firecracker");
    let sbx = SandboxId::new();
    let id = sanitize_jailer_id(&sbx).unwrap();
    let mut cfg = jailer(Some("/ma.slice"), 2);
    cfg.cgroup_v2_mount = PathBuf::from("/tmp/mock-cgroup");

    assert_eq!(
        jailer_cgroup_parent_dir(fc, &cfg),
        Some(PathBuf::from("/tmp/mock-cgroup/ma.slice"))
    );
    assert_eq!(
        jailer_cgroup_dir(fc, &sbx, &cfg).unwrap(),
        Some(PathBuf::from("/tmp/mock-cgroup/ma.slice").join(id))
    );
    assert_eq!(
        jailer_cgroup_parent_dir(fc, &jailer(None, 2)),
        Some(PathBuf::from("/sys/fs/cgroup/firecracker"))
    );
    assert_eq!(jailer_cgroup_parent_dir(fc, &jailer(None, 1)), None);
}

#[cfg(unix)]
mod unix_staging {
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    use ma_vmm::firecracker::jail::stage_read_only_input;

    fn own_ids(path: &std::path::Path) -> (u32, u32) {
        let meta = fs::metadata(path).unwrap();
        (meta.uid(), meta.gid())
    }

    #[test]
    fn world_readable_input_is_hard_linked() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("vmlinux");
        fs::write(&src, b"kernel").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o644)).unwrap();
        let dst = tmp.path().join("jail").join("vmlinux");
        let (uid, gid) = own_ids(&src);

        stage_read_only_input(&src, &dst, uid, gid).unwrap();

        assert_eq!(
            fs::metadata(&dst).unwrap().ino(),
            fs::metadata(&src).unwrap().ino()
        );
    }

    #[test]
    fn private_input_is_copied_read_only() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("rootfs.ext4");
        fs::write(&src, b"rootfs").unwrap();
        fs::set_permissions(&src, fs::Permissions::from_mode(0o600)).unwrap();
        let dst = tmp.path().join("jail").join("rootfs.ext4");
        let (uid, gid) = own_ids(&src);

        stage_read_only_input(&src, &dst, uid, gid).unwrap();

        let meta = fs::metadata(&dst).unwrap();
        assert_ne!(meta.ino(), fs::metadata(&src).unwrap().ino());
        assert_eq!(meta.mode() & 0o777, 0o400);
        assert_eq!(fs::read(&dst).unwrap(), b"rootfs");
        assert_eq!(
            fs::metadata(&src).unwrap().mode() & 0o777,
            0o600,
            "source image must stay untouched"
        );
    }
}
