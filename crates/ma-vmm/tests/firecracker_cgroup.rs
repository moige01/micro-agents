use std::fs;
use std::path::Path;

use ma_core::ids::SandboxId;
use ma_core::traits::ResourceProbe;
use ma_vmm::firecracker::cgroup::{
    CgroupLeaf, CgroupResourceProbe, cgroup_leaf_name, compute_cgroup_memory_max_bytes,
    parse_cpu_stat, parse_memory_bytes, parse_memory_events, parse_proc_memory,
    parse_proc_self_cgroup, resolve_delegated_cgroup_root,
};

#[test]
fn parses_cgroup_v2_memory_events_cpu_stat_and_proc_files() {
    let events =
        parse_memory_events("low 0\nhigh 3\nmax 12\noom 1\noom_kill 1\noom_group_kill 1\n");
    assert_eq!(events.high, 3);
    assert_eq!(events.max, 12);
    assert_eq!(events.oom, 1);
    assert_eq!(events.oom_kill, 1);
    assert_eq!(events.oom_group_kill, 1);
    assert!(events.is_oom_killed());

    let clean = parse_memory_events("low 0\noom 0\noom_kill 0\noom_group_kill 0\n");
    assert!(!clean.is_oom_killed());

    let cpu = parse_cpu_stat("usage_usec 2450123\nuser_usec 2000000\nsystem_usec 450123\n");
    assert_eq!(cpu.usage_usec, 2_450_123);
    assert_eq!(cpu.user_usec, 2_000_000);
    assert_eq!(cpu.system_usec, 450_123);
    assert_eq!(cpu.cpu_time_ms(), 2_450);

    assert_eq!(parse_memory_bytes("536870912\n"), Some(536_870_912));
    assert_eq!(parse_memory_bytes("max\n"), None);
    assert_eq!(parse_memory_bytes("not-a-number"), None);

    assert_eq!(
        parse_proc_self_cgroup("0::/system.slice/micro-agents.service\n"),
        Some("/system.slice/micro-agents.service".to_owned())
    );
    assert_eq!(parse_proc_self_cgroup("1:name=systemd:/foo\n"), None);

    let proc_mem = parse_proc_memory(
        "Name:\tfirecracker\nVmRSS:\t   28412 kB\nRssAnon:\t   21000 kB\n",
        Some(
            "Rss:               28412 kB\nPss:               24100 kB\nPrivate_Dirty:     20900 kB\n",
        ),
    );
    assert_eq!(proc_mem.vm_rss_kib, 28_412);
    assert_eq!(proc_mem.rss_anon_kib, 21_000);
    assert_eq!(proc_mem.pss_kib, 24_100);
    assert_eq!(proc_mem.private_dirty_kib, 20_900);

    assert_eq!(compute_cgroup_memory_max_bytes(512, 64), 576 * 1024 * 1024);
}

#[test]
fn cgroup_leaf_creates_control_files_reads_oom_and_kills_cleanly_in_mock_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let sbx_id = SandboxId::new();
    let mem_max = compute_cgroup_memory_max_bytes(512, 64);

    let leaf = CgroupLeaf::create(tmp.path(), &sbx_id, mem_max).unwrap();
    assert_eq!(
        fs::read_to_string(leaf.path().join("memory.max")).unwrap(),
        mem_max.to_string()
    );
    assert_eq!(
        fs::read_to_string(leaf.path().join("memory.oom.group")).unwrap(),
        "1"
    );

    leaf.add_pid(4242).unwrap();
    assert_eq!(
        fs::read_to_string(leaf.path().join("cgroup.procs")).unwrap(),
        "4242"
    );

    // Populate simulated kernel accounting files
    fs::write(leaf.path().join("memory.current"), "134217728\n").unwrap();
    fs::write(leaf.path().join("memory.peak"), "536870912\n").unwrap();
    fs::write(leaf.path().join("memory.events"), "oom 1\noom_kill 1\n").unwrap();
    fs::write(leaf.path().join("cpu.stat"), "usage_usec 125000\n").unwrap();

    let snap = leaf.read_snapshot(4096).unwrap();
    assert_eq!(snap.memory_current_bytes, 134_217_728);
    assert_eq!(snap.memory_peak_bytes, 536_870_912);
    assert_eq!(snap.cpu_time_ms, 125);
    assert!(snap.oom_killed);
    assert_eq!(snap.scratch_bytes, 4096);

    leaf.kill_all().unwrap();
    assert_eq!(
        fs::read_to_string(leaf.path().join("cgroup.kill")).unwrap(),
        "1"
    );
}

#[test]
fn cgroup_resource_probe_reports_leaf_oom_and_scratch_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path().join("runtime");
    let cgroup_root = tmp.path().join("cgroup");
    let sbx_id = SandboxId::new();

    let leaf_dir = cgroup_root.join(cgroup_leaf_name(&sbx_id));
    fs::create_dir_all(&leaf_dir).unwrap();
    fs::write(leaf_dir.join("memory.current"), "1048576\n").unwrap();
    fs::write(leaf_dir.join("memory.peak"), "2097152\n").unwrap();
    fs::write(leaf_dir.join("memory.events"), "oom_group_kill 1\n").unwrap();
    fs::write(leaf_dir.join("cpu.stat"), "usage_usec 50000\n").unwrap();

    let sandbox_dir = runtime_dir.join("sandboxes").join(sbx_id.as_str());
    fs::create_dir_all(&sandbox_dir).unwrap();
    fs::write(sandbox_dir.join("scratch.ext4"), vec![0_u8; 8192]).unwrap();

    let probe = CgroupResourceProbe::new(&runtime_dir, Some(cgroup_root));
    let snap = probe.sandbox_snapshot(&sbx_id, None).unwrap();
    assert_eq!(snap.memory_current_bytes, 1_048_576);
    assert_eq!(snap.memory_peak_bytes, 2_097_152);
    assert_eq!(snap.cpu_time_ms, 50);
    assert!(snap.oom_killed);
    assert_eq!(snap.scratch_bytes, 8192);
}

#[test]
fn resolves_nearest_writable_delegated_cgroup_ancestor_with_memory_controller() {
    let tmp = tempfile::tempdir().unwrap();
    let mount = tmp.path();

    // Simulate systemd user@1000.service -> app.slice -> run-123.scope hierarchy.
    let user_svc = mount.join("user.slice/user-1000.slice/user@1000.service");
    let app_slice = user_svc.join("app.slice");
    let scope = app_slice.join("run-123.scope");
    fs::create_dir_all(&scope).unwrap();

    fs::write(user_svc.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    fs::write(user_svc.join("cgroup.subtree_control"), "cpu memory pids\n").unwrap();
    fs::write(user_svc.join("cgroup.procs"), "").unwrap();

    fs::write(app_slice.join("cgroup.controllers"), "cpu pids\n").unwrap();
    fs::write(app_slice.join("cgroup.subtree_control"), "").unwrap();
    fs::write(app_slice.join("cgroup.procs"), "").unwrap();

    fs::write(scope.join("cgroup.controllers"), "cpu pids\n").unwrap();
    fs::write(scope.join("cgroup.subtree_control"), "").unwrap();
    fs::write(scope.join("cgroup.procs"), "4242\n").unwrap();

    let resolved = resolve_delegated_cgroup_root(
        mount,
        "/user.slice/user-1000.slice/user@1000.service/app.slice/run-123.scope",
    );
    assert_eq!(resolved.as_deref(), Some(user_svc.as_path()));
}

#[test]
fn enables_memory_controller_on_empty_delegated_service_parent_above_subgroup() {
    let tmp = tempfile::tempdir().unwrap();
    let mount = tmp.path();

    // Simulate micro-agents.service (Delegate=yes, DelegateSubgroup=daemon).
    let service_dir = mount.join("system.slice/micro-agents.service");
    let daemon_leaf = service_dir.join("daemon");
    fs::create_dir_all(&daemon_leaf).unwrap();

    fs::write(service_dir.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    fs::write(service_dir.join("cgroup.subtree_control"), "").unwrap();
    fs::write(service_dir.join("cgroup.procs"), "").unwrap();

    fs::write(daemon_leaf.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    fs::write(daemon_leaf.join("cgroup.subtree_control"), "").unwrap();
    fs::write(daemon_leaf.join("cgroup.procs"), "9001\n").unwrap();

    let resolved =
        resolve_delegated_cgroup_root(mount, "/system.slice/micro-agents.service/daemon");
    assert_eq!(resolved.as_deref(), Some(service_dir.as_path()));
    let subtree = fs::read_to_string(service_dir.join("cgroup.subtree_control")).unwrap();
    assert!(subtree.contains("memory"));
}

#[test]
fn rejects_unwritable_root_cgroup_and_accepts_writable_root_cgroup() {
    let tmp = tempfile::tempdir().unwrap();
    let mount = tmp.path();
    fs::write(mount.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
    fs::write(mount.join("cgroup.subtree_control"), "cpu memory pids\n").unwrap();
    let procs = mount.join("cgroup.procs");
    fs::write(&procs, "1\n").unwrap();

    // Writable root cgroup (e.g. root user in `/`) resolves to mount root.
    assert_eq!(
        resolve_delegated_cgroup_root(mount, "/").as_deref(),
        Some(mount)
    );

    // Read-only cgroup.procs (e.g. unprivileged user in `/`) must be rejected.
    let mut perms = fs::metadata(&procs).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&procs, perms).unwrap();
    let _restore = RestoreWritable(&procs);

    // Root ignores the read-only bit, so the file is still writable there and the
    // rejection cannot be observed; only assert it when the write really fails.
    if fs::OpenOptions::new().write(true).open(&procs).is_err() {
        assert_eq!(resolve_delegated_cgroup_root(mount, "/"), None);
    }
}

/// Restores the write bit on drop so tempdir cleanup succeeds even if an assertion fails.
struct RestoreWritable<'a>(&'a Path);

impl Drop for RestoreWritable<'_> {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(self.0) {
            let mut perms = meta.permissions();
            #[expect(
                clippy::permissions_set_readonly_false,
                reason = "test cleanup restores write permission on a private tempdir file"
            )]
            perms.set_readonly(false);
            let _ = fs::set_permissions(self.0, perms);
        }
    }
}

#[test]
fn returns_none_when_no_ancestor_exposes_memory_controller() {
    let tmp = tempfile::tempdir().unwrap();
    let mount = tmp.path();
    let leaf = mount.join("user.slice/session");
    fs::create_dir_all(&leaf).unwrap();
    fs::write(mount.join("cgroup.controllers"), "cpu pids\n").unwrap();
    fs::write(mount.join("cgroup.subtree_control"), "cpu pids\n").unwrap();
    fs::write(mount.join("cgroup.procs"), "").unwrap();
    fs::write(leaf.join("cgroup.controllers"), "cpu pids\n").unwrap();
    fs::write(leaf.join("cgroup.subtree_control"), "").unwrap();
    fs::write(leaf.join("cgroup.procs"), "123\n").unwrap();

    assert_eq!(
        resolve_delegated_cgroup_root(mount, "/user.slice/session"),
        None
    );
}
