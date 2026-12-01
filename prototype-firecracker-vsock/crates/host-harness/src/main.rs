//! THROWAWAY PROTOTYPE — Host runner that boots Firecracker **Sandboxes** via REST
//! API, accepts guest-initiated `Ready` over `virtio-vsock`, runs a command
//! inside the guest, measures cold-start latency and memory overhead, and
//! verifies clean teardown.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use host_harness::{
    MemorySample, connect_host_to_guest_vsock, copy_sparse, firecracker_put, parse_proc_memory,
};
use proto_wire::{
    CONTROL_VSOCK_PORT, GuestMessage, HostMessage, PROBE_VSOCK_PORT, read_frame, write_frame,
};
use serde::Serialize;

#[derive(Serialize)]
struct MachineConfig {
    vcpu_count: u8,
    mem_size_mib: u32,
    smt: bool,
}

#[derive(Serialize)]
struct BootSource<'a> {
    kernel_image_path: &'a str,
    initrd_path: &'a str,
    boot_args: &'a str,
}

#[derive(Serialize)]
struct Drive<'a> {
    #[serde(rename = "drive_id")]
    id: &'a str,
    path_on_host: &'a str,
    is_root_device: bool,
    is_read_only: bool,
}

#[derive(Serialize)]
struct VsockConfig<'a> {
    guest_cid: u32,
    uds_path: &'a str,
}

#[derive(Serialize)]
struct InstanceAction<'a> {
    action_type: &'a str,
}

struct RunConfig {
    firecracker_bin: PathBuf,
    kernel_path: PathBuf,
    initrd_path: PathBuf,
    rootfs_path: PathBuf,
    scratch_template_path: PathBuf,
    work_root: PathBuf,
    iterations: usize,
    vcpus: u8,
    mem_mib: u32,
    no_seccomp: bool,
    verbose: bool,
}

#[derive(Debug)]
struct RunMetrics {
    iteration: usize,
    scratch_prep_ms: f64,
    fc_spawn_ms: f64,
    fc_config_ms: f64,
    fc_start_api_ms: f64,
    boot_to_ready_ms: f64,
    total_cold_start_ms: f64,
    guest_uptime_ms: u64,
    h2g_probe_ms: f64,
    exec_ms: f64,
    teardown_ms: f64,
    exit_code: Option<i32>,
    memory: MemorySample,
    guest_stdout: String,
    guest_stderr: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("host-harness failed: {err}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let cfg = parse_args()?;
    fs::create_dir_all(&cfg.work_root)?;

    println!(
        "Running {} Firecracker cold-start iterations (vcpus={}, mem={}MiB, seccomp={})",
        cfg.iterations,
        cfg.vcpus,
        cfg.mem_mib,
        if cfg.no_seccomp {
            "disabled"
        } else {
            "default"
        }
    );
    println!(
        "{:<4} {:>7} {:>7} {:>7} {:>7} {:>9} {:>9} {:>7} {:>7} {:>7} {:>8} {:>8} {:>8}",
        "iter",
        "disk",
        "spawn",
        "cfg",
        "start",
        "boot->rdy",
        "total",
        "g_up",
        "h2g",
        "exec",
        "tear",
        "rss_mb",
        "pss_mb"
    );

    let mut results = Vec::with_capacity(cfg.iterations);
    for iteration in 1..=cfg.iterations {
        let metrics = run_single_iteration(&cfg, iteration)?;
        println!(
            "{:<4} {:>7.1} {:>7.1} {:>7.1} {:>7.1} {:>9.1} {:>9.1} {:>7} {:>7.1} {:>7.1} {:>8.1} {:>8.1} {:>8.1}",
            metrics.iteration,
            metrics.scratch_prep_ms,
            metrics.fc_spawn_ms,
            metrics.fc_config_ms,
            metrics.fc_start_api_ms,
            metrics.boot_to_ready_ms,
            metrics.total_cold_start_ms,
            metrics.guest_uptime_ms,
            metrics.h2g_probe_ms,
            metrics.exec_ms,
            metrics.teardown_ms,
            kib_to_mib(metrics.memory.vm_rss_kib),
            kib_to_mib(metrics.memory.pss_kib),
        );
        results.push(metrics);
    }

    print_summary(&results);
    Ok(())
}

fn run_single_iteration(cfg: &RunConfig, iteration: usize) -> io::Result<RunMetrics> {
    let run_dir = cfg.work_root.join(format!("run-{iteration}"));
    if run_dir.exists() {
        fs::remove_dir_all(&run_dir)?;
    }
    fs::create_dir_all(&run_dir)?;

    let total_start = Instant::now();

    // 1. Clone sparse scratch ext4 disk from template.
    let t_disk = Instant::now();
    let scratch_path = run_dir.join("scratch.ext4");
    copy_sparse(&cfg.scratch_template_path, &scratch_path)?;
    let scratch_prep_ms = elapsed_ms(t_disk);

    // 2. Bind guest->host vsock UDS listener BEFORE booting Firecracker.
    let vsock_base = run_dir.join("vsock.sock");
    let control_uds = PathBuf::from(format!("{}_{CONTROL_VSOCK_PORT}", vsock_base.display()));
    let control_listener = UnixListener::bind(&control_uds)?;

    // 3. Spawn Firecracker VMM child process.
    let api_sock = run_dir.join("api.sock");
    let serial_log_path = run_dir.join("serial.log");
    let serial_out = fs::File::create(&serial_log_path)?;
    let serial_err = serial_out.try_clone()?;

    let t_spawn = Instant::now();
    let mut fc_cmd = Command::new(&cfg.firecracker_bin);
    fc_cmd
        .arg("--api-sock")
        .arg(&api_sock)
        .stdin(Stdio::null())
        .stdout(Stdio::from(serial_out))
        .stderr(Stdio::from(serial_err));
    if cfg.no_seccomp {
        fc_cmd.arg("--no-seccomp");
    }
    let mut child = fc_cmd.spawn()?;

    wait_for_api_socket(&api_sock, &mut child, Duration::from_secs(5))?;
    let fc_spawn_ms = elapsed_ms(t_spawn);

    let outcome = drive_sandbox(
        cfg,
        iteration,
        &api_sock,
        &vsock_base,
        &scratch_path,
        &control_listener,
        &mut child,
        total_start,
        scratch_prep_ms,
        fc_spawn_ms,
    );

    if (outcome.is_err() || cfg.verbose)
        && let Ok(log) = fs::read_to_string(&serial_log_path)
        && !log.trim().is_empty()
    {
        eprintln!("--- serial/vmm log (iter {iteration}) ---\n{log}--- end log ---");
    }

    if outcome.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_dir_all(&run_dir);
    outcome
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "throwaway prototype sequential driver for a single Sandbox lifecycle"
)]
fn drive_sandbox(
    cfg: &RunConfig,
    iteration: usize,
    api_sock: &Path,
    vsock_base: &Path,
    scratch_path: &Path,
    control_listener: &UnixListener,
    child: &mut Child,
    total_start: Instant,
    scratch_prep_ms: f64,
    fc_spawn_ms: f64,
) -> io::Result<RunMetrics> {
    // 4. Configure MicroVM via Firecracker REST API.
    let t_cfg = Instant::now();
    put_checked(
        api_sock,
        "/machine-config",
        &MachineConfig {
            vcpu_count: cfg.vcpus,
            mem_size_mib: cfg.mem_mib,
            smt: false,
        },
    )?;
    put_checked(
        api_sock,
        "/boot-source",
        &BootSource {
            kernel_image_path: path_str(&cfg.kernel_path)?,
            initrd_path: path_str(&cfg.initrd_path)?,
            boot_args: "console=ttyS0 reboot=k panic=1 pci=off quiet",
        },
    )?;
    put_checked(
        api_sock,
        "/drives/rootfs",
        &Drive {
            id: "rootfs",
            path_on_host: path_str(&cfg.rootfs_path)?,
            is_root_device: false,
            is_read_only: true,
        },
    )?;
    put_checked(
        api_sock,
        "/drives/scratch",
        &Drive {
            id: "scratch",
            path_on_host: path_str(scratch_path)?,
            is_root_device: false,
            is_read_only: false,
        },
    )?;
    put_checked(
        api_sock,
        "/vsock",
        &VsockConfig {
            guest_cid: 3,
            uds_path: path_str(vsock_base)?,
        },
    )?;
    let fc_config_ms = elapsed_ms(t_cfg);

    // 5. Boot MicroVM.
    let t_boot = Instant::now();
    put_checked(
        api_sock,
        "/actions",
        &InstanceAction {
            action_type: "InstanceStart",
        },
    )?;
    let fc_start_api_ms = elapsed_ms(t_boot);

    // 6. Accept guest-initiated Ready handshake over vsock port 5000.
    let mut control_stream = accept_with_timeout(control_listener, child, Duration::from_secs(10))?;
    control_stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    control_stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let ready: GuestMessage = read_frame(&mut control_stream).map_err(io::Error::other)?;
    let boot_to_ready_ms = elapsed_ms(t_boot);
    let total_cold_start_ms = elapsed_ms(total_start);

    let guest_uptime_ms = match ready {
        GuestMessage::Ready {
            boot_uptime_ms,
            overlay_mounted,
            supervisor_uid,
        } => {
            if !overlay_mounted || supervisor_uid != 0 {
                return Err(io::Error::other(format!(
                    "unexpected Ready payload: overlay_mounted={overlay_mounted}, uid={supervisor_uid}"
                )));
            }
            boot_uptime_ms
        }
        other => {
            return Err(io::Error::other(format!(
                "expected GuestMessage::Ready, got {other:?}"
            )));
        }
    };

    // 7. Validate host->guest vsock muxing (`CONNECT 5001\n` -> `OK <port>\n`).
    let t_h2g = Instant::now();
    let mut probe = connect_host_to_guest_vsock(vsock_base, PROBE_VSOCK_PORT)?;
    probe.write_all(b"PING\n")?;
    probe.flush()?;
    let mut pong = [0_u8; 5];
    probe.read_exact(&mut pong)?;
    if &pong != b"PONG\n" {
        return Err(io::Error::other(format!(
            "unexpected probe response: {:?}",
            String::from_utf8_lossy(&pong)
        )));
    }
    drop(probe);
    let h2g_probe_ms = elapsed_ms(t_h2g);

    // 8. Execute an unprivileged command inside the merged overlayfs rootfs.
    let t_exec = Instant::now();
    write_frame(
        &mut control_stream,
        &HostMessage::Exec {
            program: "/bin/sh".to_string(),
            args: vec![
                "-c".to_string(),
                "id && uname -r && touch /tmp/ephemeral && ls -l /tmp/ephemeral && (touch /etc/tamper 2>&1 || echo TAMPER_BLOCKED)".to_string(),
            ],
            uid: 1000,
            gid: 1000,
        },
    )
    .map_err(io::Error::other)?;

    let exec_resp: GuestMessage = read_frame(&mut control_stream).map_err(io::Error::other)?;
    let exec_ms = elapsed_ms(t_exec);

    let (guest_stdout, guest_stderr) = match exec_resp {
        GuestMessage::ExecResult {
            exit_code,
            stdout,
            stderr,
            ..
        } => {
            if exit_code != 0 {
                return Err(io::Error::other(format!(
                    "guest command exited with {exit_code}: stdout={stdout:?}, stderr={stderr:?}"
                )));
            }
            (stdout, stderr)
        }
        other => {
            return Err(io::Error::other(format!(
                "expected ExecResult, got {other:?}"
            )));
        }
    };

    // 9. Sample Firecracker memory footprint before teardown.
    let memory = sample_process_memory(child.id());

    // 10. Graceful shutdown and wait for clean VMM exit.
    let t_tear = Instant::now();
    write_frame(&mut control_stream, &HostMessage::Shutdown).map_err(io::Error::other)?;
    drop(control_stream);

    let exit_code = wait_child_with_timeout(child, Duration::from_secs(5))?;
    let teardown_ms = elapsed_ms(t_tear);

    Ok(RunMetrics {
        iteration,
        scratch_prep_ms,
        fc_spawn_ms,
        fc_config_ms,
        fc_start_api_ms,
        boot_to_ready_ms,
        total_cold_start_ms,
        guest_uptime_ms,
        h2g_probe_ms,
        exec_ms,
        teardown_ms,
        exit_code,
        memory,
        guest_stdout,
        guest_stderr,
    })
}

fn put_checked<T: Serialize>(api_sock: &Path, path: &str, payload: &T) -> io::Result<()> {
    let resp = firecracker_put(api_sock, path, payload)?;
    if (200..300).contains(&resp.status_code) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "Firecracker PUT {path} returned {}: {}",
            resp.status_code, resp.body
        )))
    }
}

fn wait_for_api_socket(api_sock: &Path, child: &mut Child, timeout: Duration) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if api_sock.exists() && UnixStream::connect(api_sock).is_ok() {
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            return Err(io::Error::other(format!(
                "firecracker exited early before creating api.sock: {status}"
            )));
        }
        thread::sleep(Duration::from_millis(1));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for firecracker api.sock",
    ))
}

fn accept_with_timeout(
    listener: &UnixListener,
    child: &mut Child,
    timeout: Duration,
) -> io::Result<UnixStream> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false)?;
                return Ok(stream);
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if let Some(status) = child.try_wait()? {
                    return Err(io::Error::other(format!(
                        "firecracker exited before guest sent Ready: {status}"
                    )));
                }
                thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "timed out waiting for guest Ready handshake on vsock port 5000",
    ))
}

fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> io::Result<Option<i32>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Ok(status.code());
        }
        thread::sleep(Duration::from_millis(1));
    }
    let _ = child.kill();
    let status = child.wait()?;
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!("firecracker did not exit within {timeout:?} after Shutdown (killed: {status})"),
    ))
}

fn sample_process_memory(pid: u32) -> MemorySample {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let smaps = fs::read_to_string(format!("/proc/{pid}/smaps_rollup")).ok();
    parse_proc_memory(&status, smaps.as_deref())
}

fn print_summary(results: &[RunMetrics]) {
    if results.is_empty() {
        return;
    }

    let totals = collect_sorted(results, |r| r.total_cold_start_ms);
    let boots = collect_sorted(results, |r| r.boot_to_ready_ms);
    let tears = collect_sorted(results, |r| r.teardown_ms);
    let rss = collect_sorted(results, |r| kib_to_mib(r.memory.vm_rss_kib));
    let pss = collect_sorted(results, |r| kib_to_mib(r.memory.pss_kib));
    let anon = collect_sorted(results, |r| kib_to_mib(r.memory.rss_anon_kib));
    let clean_exits = results.iter().filter(|r| r.exit_code == Some(0)).count();

    println!(
        "\n=== Summary ({} runs, {clean_exits}/{} clean exit_code=0) ===",
        results.len(),
        results.len()
    );
    println!(
        "Total cold start (disk+spawn+cfg+boot->Ready): min={:.1}ms  p50={:.1}ms  p95={:.1}ms  max={:.1}ms",
        totals[0],
        percentile(&totals, 50),
        percentile(&totals, 95),
        totals[totals.len() - 1]
    );
    println!(
        "Kernel+initramfs+overlayfs boot -> Ready:      min={:.1}ms  p50={:.1}ms  p95={:.1}ms  max={:.1}ms",
        boots[0],
        percentile(&boots, 50),
        percentile(&boots, 95),
        boots[boots.len() - 1]
    );
    println!(
        "Graceful Shutdown -> Firecracker exit:         min={:.1}ms  p50={:.1}ms  p95={:.1}ms  max={:.1}ms",
        tears[0],
        percentile(&tears, 50),
        percentile(&tears, 95),
        tears[tears.len() - 1]
    );
    println!(
        "Firecracker host memory (median):              VmRSS={:.1} MiB  RssAnon={:.1} MiB  PSS={:.1} MiB",
        percentile(&rss, 50),
        percentile(&anon, 50),
        percentile(&pss, 50)
    );

    if let Some(first) = results.first() {
        println!("\n=== Sample guest command output (run 1) ===");
        print!("{}", first.guest_stdout);
        if !first.guest_stderr.is_empty() {
            println!("stderr: {}", first.guest_stderr);
        }
    }
}

fn collect_sorted(results: &[RunMetrics], f: impl Fn(&RunMetrics) -> f64) -> Vec<f64> {
    let mut vals: Vec<f64> = results.iter().map(f).collect();
    vals.sort_by(f64::total_cmp);
    vals
}

fn percentile(sorted: &[f64], pct: usize) -> f64 {
    let idx = (sorted.len().saturating_sub(1) * pct) / 100;
    sorted[idx]
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

#[expect(
    clippy::cast_precision_loss,
    reason = "KiB memory counts fit comfortably within f64 exact integer range"
)]
fn kib_to_mib(kib: u64) -> f64 {
    (kib as f64) / 1024.0
}

fn path_str(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "non-UTF8 path"))
}

fn parse_args() -> io::Result<RunConfig> {
    let mut firecracker_bin = PathBuf::from("/usr/bin/firecracker");
    let mut kernel_path = PathBuf::from("/root/proto-assets/vmlinux-6.1.155");
    let mut initrd_path = PathBuf::from("/tmp/proto-assets/initramfs.cpio.gz");
    let mut rootfs_path = PathBuf::from("/tmp/proto-assets/rootfs.ext4");
    let mut scratch_template_path = PathBuf::from("/tmp/proto-assets/scratch-template.ext4");
    let mut work_root = PathBuf::from("/tmp/proto-runs");
    let mut iterations = 10_usize;
    let mut vcpus = 2_u8;
    let mut mem_mib = 128_u32;
    let mut no_seccomp = false;
    let mut verbose = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--firecracker" => firecracker_bin = next_path(&mut args, &arg)?,
            "--kernel" => kernel_path = next_path(&mut args, &arg)?,
            "--initrd" => initrd_path = next_path(&mut args, &arg)?,
            "--rootfs" => rootfs_path = next_path(&mut args, &arg)?,
            "--scratch-template" => scratch_template_path = next_path(&mut args, &arg)?,
            "--work-root" => work_root = next_path(&mut args, &arg)?,
            "--iterations" => iterations = next_val(&mut args, &arg)?,
            "--vcpus" => vcpus = next_val(&mut args, &arg)?,
            "--mem-mib" => mem_mib = next_val(&mut args, &arg)?,
            "--no-seccomp" => no_seccomp = true,
            "--verbose" => verbose = true,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown flag: {other}"),
                ));
            }
        }
    }

    Ok(RunConfig {
        firecracker_bin,
        kernel_path,
        initrd_path,
        rootfs_path,
        scratch_template_path,
        work_root,
        iterations,
        vcpus,
        mem_mib,
        no_seccomp,
        verbose,
    })
}

fn next_path(args: &mut impl Iterator<Item = String>, flag: &str) -> io::Result<PathBuf> {
    args.next().map(PathBuf::from).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing value for {flag}"),
        )
    })
}

fn next_val<T: std::str::FromStr>(
    args: &mut impl Iterator<Item = String>,
    flag: &str,
) -> io::Result<T> {
    let raw = args.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("missing value for {flag}"),
        )
    })?;
    raw.parse::<T>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid value for {flag}: {raw}"),
        )
    })
}
