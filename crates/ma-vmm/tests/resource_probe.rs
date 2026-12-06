#[cfg(feature = "test-util")]
use ma_core::ids::SandboxId;
#[cfg(feature = "test-util")]
use ma_core::traits::{HostResourceSnapshot, ResourceProbe, SandboxResourceSnapshot};
#[cfg(feature = "test-util")]
use ma_vmm::probe::FakeResourceProbe;
use ma_vmm::probe::{SystemResourceProbe, parse_psi_some_avg10};

#[cfg(feature = "test-util")]
#[test]
fn fake_resource_probe_controls_host_capacity_pressure_and_sandbox_oom() {
    let probe = FakeResourceProbe::with_capacity(8192, 4, 20_480);
    let dyn_probe: &dyn ResourceProbe = &probe;
    let host = dyn_probe.host_snapshot();
    assert_eq!(host.total_memory_bytes, 8192 * 1024 * 1024);
    assert_eq!(host.available_memory_bytes, 8192 * 1024 * 1024);
    assert_eq!(host.cpu_cores, 4);
    assert_eq!(host.disk_free_bytes, 20_480 * 1024 * 1024);
    assert!(!host.pressure_brake_active);

    probe.set_pressure_brake(true);
    assert!(probe.host_snapshot().pressure_brake_active);
    probe.set_pressure_brake(false);
    assert!(!probe.host_snapshot().pressure_brake_active);

    let sbx = SandboxId::new();
    assert!(probe.sandbox_snapshot(&sbx, None).is_none());

    probe.set_sandbox_oom(sbx.clone(), 512 * 1024 * 1024);
    let snap = probe.sandbox_snapshot(&sbx, Some(1234)).unwrap();
    assert!(snap.oom_killed);
    assert_eq!(snap.memory_peak_bytes, 512 * 1024 * 1024);

    // Custom explicit host snapshot replacement
    probe.set_host_snapshot(HostResourceSnapshot {
        total_memory_bytes: 4096 * 1024 * 1024,
        available_memory_bytes: 1024 * 1024 * 1024,
        cpu_cores: 2,
        disk_free_bytes: 4096 * 1024 * 1024,
        pressure_brake_active: true,
    });
    let updated = probe.host_snapshot();
    assert_eq!(updated.cpu_cores, 2);
    assert!(updated.pressure_brake_active);

    // Default sandbox snapshot fallback applies when no per-sandbox entry exists
    let other_sbx = SandboxId::new();
    probe.set_default_sandbox_snapshot(Some(SandboxResourceSnapshot {
        memory_current_bytes: 128 * 1024 * 1024,
        memory_peak_bytes: 256 * 1024 * 1024,
        cpu_time_ms: 42,
        oom_killed: true,
        scratch_bytes: 4096,
    }));
    let other_snap = probe.sandbox_snapshot(&other_sbx, None).unwrap();
    assert!(other_snap.oom_killed);
    assert_eq!(other_snap.memory_peak_bytes, 256 * 1024 * 1024);
}

#[test]
fn system_resource_probe_reports_host_memory_and_cpu_cores() {
    let tmp = tempfile::tempdir().unwrap();
    let probe = SystemResourceProbe::new(tmp.path());
    let snap = probe.host_snapshot();
    assert!(snap.total_memory_bytes > 0);
    assert!(snap.cpu_cores >= 1);
}

#[test]
fn parses_linux_psi_some_avg10_cleanly() {
    let psi = "some avg10=14.25 avg60=5.10 avg300=2.00 total=123456\n\
               full avg10=1.50 avg60=0.40 avg300=0.10 total=9876\n";
    assert_eq!(parse_psi_some_avg10(psi), Some(14.25));
    assert_eq!(parse_psi_some_avg10("malformed"), None);
}
