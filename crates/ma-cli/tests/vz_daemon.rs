use std::fs;
use std::sync::Arc;

use ma_core::config::RuntimeConfig;
use ma_core::ids::{InvocationId, SandboxId};
use ma_core::traits::{ObjectStore, ResourceProbe, StateStore};
use ma_obs::ring_buffer::{ActiveSandboxMeta, ProxyCountersSnapshot};
use ma_obs::rollups::{RollupStoreConfig, SqliteMetricsStore};
use ma_obs::service::{ObservabilityService, ObservabilityServiceConfig};
use ma_store::{LocalFsObjectStore, SqliteStateStore};
use ma_vmm::vz::{MacosResourceProbe, RusageV6Sample};

#[tokio::test]
async fn macos_rusage_probe_feeds_live_per_sandbox_telemetry_into_observability_live_snapshot() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime_dir = tmp.path();
    let sbx_id = SandboxId::new();
    let inv_id = InvocationId::new();

    let sbx_dir = runtime_dir.join("sandboxes").join(sbx_id.as_str());
    fs::create_dir_all(&sbx_dir).unwrap();
    fs::write(sbx_dir.join("scratch.ext4"), vec![0_u8; 32_768]).unwrap();

    let probe: Arc<dyn ResourceProbe> =
        Arc::new(MacosResourceProbe::with_sampler(runtime_dir, |pid| {
            (pid == 9001).then_some(RusageV6Sample {
                phys_footprint_bytes: 192 * 1024 * 1024,
                resident_size_bytes: 160 * 1024 * 1024,
                lifetime_max_phys_footprint_bytes: 320 * 1024 * 1024,
                user_time_ns: 2_000_000_000,
                system_time_ns: 500_000_000,
                wired_size_bytes: 0,
                diskio_bytesread: 0,
                diskio_byteswritten: 0,
            })
        }));

    let state =
        Arc::new(SqliteStateStore::open(runtime_dir.join("state").join("runtime.db")).unwrap());
    let objects = Arc::new(LocalFsObjectStore::new(runtime_dir.join("objects")).unwrap());
    let metrics =
        SqliteMetricsStore::open(runtime_dir.join("telemetry"), RollupStoreConfig::default())
            .unwrap();

    let obs = ObservabilityService::new(
        state as Arc<dyn StateStore>,
        objects as Arc<dyn ObjectStore>,
        probe,
        metrics,
        ObservabilityServiceConfig {
            vmm_backend_name: "vz".to_owned(),
            ..ObservabilityServiceConfig::default()
        },
    );

    let _sample = obs.sample_live_once(
        &[ActiveSandboxMeta {
            sandbox_id: sbx_id.clone(),
            invocation_id: inv_id,
            agent_name: "code-reviewer".to_owned(),
            flow_name: "pr-review".to_owned(),
            pid: Some(9001),
            proxy: ProxyCountersSnapshot::default(),
        }],
        ProxyCountersSnapshot::default(),
    );

    let live = obs.live_snapshot();
    assert_eq!(live.active_sandboxes.len(), 1);
    let active = &live.active_sandboxes[0];
    assert_eq!(active.sandbox_id, sbx_id);
    assert_eq!(active.memory_current_bytes, 192 * 1024 * 1024);
    assert_eq!(active.memory_peak_bytes, 320 * 1024 * 1024);
    assert_eq!(active.cpu_time_ms, 2_500);
    assert_eq!(active.scratch_bytes, 32_768);
}

#[tokio::test]
async fn daemon_vz_backend_arm_runs_macos_preflight_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    let args = ma_cli::cli::daemon::DaemonArgs {
        backend: Some("vz".to_owned()),
    };

    #[cfg(not(target_os = "macos"))]
    {
        let err = ma_cli::cli::daemon::execute(&args, cfg).await.unwrap_err();
        assert!(err.to_string().contains("macOS"));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (args, cfg);
    }
}

#[tokio::test]
async fn dev_vz_backend_arm_runs_macos_preflight_guard() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("agents")).unwrap();
    std::fs::create_dir_all(tmp.path().join("flows")).unwrap();
    std::fs::write(tmp.path().join("agents/a.yaml"), "schema_version: v1\n").unwrap();
    std::fs::write(tmp.path().join("flows/f.yaml"), "schema_version: v1\n").unwrap();
    let cfg = RuntimeConfig {
        runtime_dir: tmp.path().to_path_buf(),
        ..RuntimeConfig::default()
    };
    let args = ma_cli::cli::dev::DevArgs {
        manifests: tmp.path().to_path_buf(),
        http_bind: "127.0.0.1:0".to_owned(),
        backend: "vz".to_owned(),
        debounce_ms: 50,
        verbose: 0,
        log_file: None,
    };

    #[cfg(not(target_os = "macos"))]
    {
        let err =
            ma_cli::cli::dev::start_dev_runtime(&args, cfg, std::time::Duration::from_millis(50))
                .await
                .unwrap_err();
        assert!(err.to_string().contains("macOS"));
    }
    #[cfg(target_os = "macos")]
    {
        let _ = (args, cfg);
    }
}
