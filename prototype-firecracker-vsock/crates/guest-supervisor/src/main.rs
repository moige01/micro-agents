//! THROWAWAY PROTOTYPE — Minimal static musl Rust PID 1 **Guest Supervisor**.
//!
//! Boots inside a Firecracker `initramfs`, mounts a read-only `ext4` rootfs
//! (`/dev/vda`) and ephemeral `ext4` scratch disk (`/dev/vdb`) via `overlayfs`,
//! initiates a `Ready` CBOR handshake over `virtio-vsock` port 5000, accepts a
//! host-initiated probe on port 5001, executes commands unprivileged inside the
//! merged rootfs, and cleanly triggers VM teardown on `Shutdown`.

use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use proto_wire::{
    CONTROL_VSOCK_PORT, GuestMessage, HostMessage, PROBE_VSOCK_PORT, read_frame, write_frame,
};

const LOWER_DIR: &str = "/mnt/lower";
const SCRATCH_DIR: &str = "/mnt/scratch";
const MERGED_DIR: &str = "/mnt/merged";

fn main() {
    if let Err(err) = run() {
        eprintln!("guest-supervisor fatal error: {err}");
        // Flush stderr before halting so serial console captures diagnostics.
        let _ = io::stderr().flush();
        reboot_vm();
    }
}

fn run() -> io::Result<()> {
    mount_essential_filesystems()?;
    let overlay_mounted = mount_overlay_rootfs()?;
    let boot_uptime_ms = read_uptime_ms();

    // Bind and listen on port 5001 BEFORE sending Ready so host-initiated probes never race.
    let probe_fd = bind_probe_listener()?;
    thread::spawn(move || {
        accept_probe_loop(&probe_fd);
    });

    let mut stream = connect_vsock(libc::VMADDR_CID_HOST, CONTROL_VSOCK_PORT)?;
    // SAFETY: `geteuid` has no preconditions and always succeeds.
    let supervisor_uid = unsafe { libc::geteuid() };

    write_frame(
        &mut stream,
        &GuestMessage::Ready {
            boot_uptime_ms,
            overlay_mounted,
            supervisor_uid,
        },
    )
    .map_err(io::Error::other)?;

    loop {
        let msg: HostMessage = match read_frame(&mut stream) {
            Ok(msg) => msg,
            Err(err) if err.is_eof() => break,
            Err(err) => return Err(io::Error::other(err)),
        };

        match msg {
            HostMessage::Exec {
                program,
                args,
                uid,
                gid,
            } => {
                let response = execute_in_merged(&program, &args, uid, gid);
                write_frame(&mut stream, &response).map_err(io::Error::other)?;
            }
            HostMessage::Shutdown => {
                drop(stream);
                unmount_best_effort();
                reboot_vm();
            }
        }
    }

    unmount_best_effort();
    reboot_vm();
}

fn mount_essential_filesystems() -> io::Result<()> {
    for (source, target, fstype) in [
        ("proc", "/proc", "proc"),
        ("sysfs", "/sys", "sysfs"),
        ("devtmpfs", "/dev", "devtmpfs"),
        ("tmpfs", "/run", "tmpfs"),
        ("tmpfs", "/tmp", "tmpfs"),
    ] {
        fs::create_dir_all(target)?;
        if let Err(err) = mount_fs(source, target, fstype, 0, None) {
            // `devtmpfs` may already be mounted by the kernel if configured.
            if err.raw_os_error() != Some(libc::EBUSY) {
                return Err(err);
            }
        }
    }
    Ok(())
}

fn mount_overlay_rootfs() -> io::Result<bool> {
    fs::create_dir_all(LOWER_DIR)?;
    fs::create_dir_all(SCRATCH_DIR)?;
    fs::create_dir_all(MERGED_DIR)?;

    // Wait briefly if virtio-blk devices are still settling.
    for attempt in 0..50 {
        if Path::new("/dev/vda").exists() && Path::new("/dev/vdb").exists() {
            break;
        }
        if attempt == 49 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "expected /dev/vda and /dev/vdb block devices",
            ));
        }
        thread::sleep(Duration::from_millis(2));
    }

    mount_fs("/dev/vda", LOWER_DIR, "ext4", libc::MS_RDONLY, None)?;
    mount_fs("/dev/vdb", SCRATCH_DIR, "ext4", 0, None)?;

    let upper = format!("{SCRATCH_DIR}/upper");
    let work = format!("{SCRATCH_DIR}/work");
    fs::create_dir_all(&upper)?;
    fs::create_dir_all(&work)?;

    let opts = format!("lowerdir={LOWER_DIR},upperdir={upper},workdir={work}");
    mount_fs("overlay", MERGED_DIR, "overlay", 0, Some(&opts))?;

    for (source, rel_target, fstype) in [
        ("proc", "proc", "proc"),
        ("sysfs", "sys", "sysfs"),
        ("devtmpfs", "dev", "devtmpfs"),
        ("tmpfs", "tmp", "tmpfs"),
    ] {
        let target = format!("{MERGED_DIR}/{rel_target}");
        fs::create_dir_all(&target)?;
        mount_fs(source, &target, fstype, 0, None)?;
    }
    fs::set_permissions(
        format!("{MERGED_DIR}/tmp"),
        fs::Permissions::from_mode(0o1777),
    )?;

    Ok(true)
}

fn mount_fs(
    source: &str,
    target: &str,
    fstype: &str,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_source = CString::new(source).map_err(|_| io::Error::other("interior NUL in source"))?;
    let c_target = CString::new(target).map_err(|_| io::Error::other("interior NUL in target"))?;
    let c_fstype = CString::new(fstype).map_err(|_| io::Error::other("interior NUL in fstype"))?;
    let c_data = data
        .map(CString::new)
        .transpose()
        .map_err(|_| io::Error::other("interior NUL in mount data"))?;

    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());

    // SAFETY: All CString pointers remain valid for the duration of `mount`.
    let rc = unsafe {
        libc::mount(
            c_source.as_ptr(),
            c_target.as_ptr(),
            c_fstype.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc != 0 {
        return Err(io::Error::new(
            io::Error::last_os_error().kind(),
            format!(
                "mount({source} -> {target}, {fstype}) failed: {}",
                io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

fn read_uptime_ms() -> u64 {
    let Ok(contents) = fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    let Some(first) = contents.split_whitespace().next() else {
        return 0;
    };
    let Ok(secs) = first.parse::<f64>() else {
        return 0;
    };
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "kernel uptime seconds is non-negative and fits in u64 ms"
    )]
    let ms = (secs * 1000.0).round() as u64;
    ms
}

struct VsockStream {
    fd: OwnedFd,
}

impl Read for VsockStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `self.fd` is a valid open socket fd and `buf` is writable for `buf.len()` bytes.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(usize::try_from(n).expect("non-negative read length"))
        }
    }
}

impl Write for VsockStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: `self.fd` is a valid open socket fd and `buf` is readable for `buf.len()` bytes.
        let n = unsafe { libc::write(self.fd.as_raw_fd(), buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(usize::try_from(n).expect("non-negative write length"))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn connect_vsock(cid: u32, port: u32) -> io::Result<VsockStream> {
    let mut last_err = io::Error::other("vsock connect failed");

    for _ in 0..50 {
        // SAFETY: Creating an AF_VSOCK stream socket has no memory safety preconditions.
        let raw_fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd` was just returned by `socket` and is owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // SAFETY: `sockaddr_vm` is a plain-old-data C struct valid when zero-initialized.
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::sa_family_t::try_from(libc::AF_VSOCK).expect("AF_VSOCK fits");
        addr.svm_cid = cid;
        addr.svm_port = port;

        let addr_len =
            libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_vm>()).expect("size fits");
        // SAFETY: `addr` points to a valid `sockaddr_vm` of length `addr_len`.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        if rc == 0 {
            return Ok(VsockStream { fd });
        }

        last_err = io::Error::last_os_error();
        thread::sleep(Duration::from_millis(2));
    }

    Err(last_err)
}

fn bind_probe_listener() -> io::Result<OwnedFd> {
    // SAFETY: Creating an AF_VSOCK stream socket has no memory safety preconditions.
    let raw_fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw_fd` was just returned by `socket`.
    let listen_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: `sockaddr_vm` is POD and valid when zeroed.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::sa_family_t::try_from(libc::AF_VSOCK).expect("AF_VSOCK fits");
    addr.svm_cid = libc::VMADDR_CID_ANY;
    addr.svm_port = PROBE_VSOCK_PORT;

    let addr_len =
        libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_vm>()).expect("size fits");
    // SAFETY: `addr` is a valid `sockaddr_vm`.
    if unsafe {
        libc::bind(
            listen_fd.as_raw_fd(),
            (&raw const addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `listen_fd` is bound and valid.
    if unsafe { libc::listen(listen_fd.as_raw_fd(), 4) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(listen_fd)
}

fn accept_probe_loop(listen_fd: &OwnedFd) {
    loop {
        // SAFETY: Passing null peer pointers to `accept` is valid on POSIX/Linux.
        let conn_fd = unsafe {
            libc::accept(
                listen_fd.as_raw_fd(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if conn_fd < 0 {
            continue;
        }
        // SAFETY: `conn_fd` is a newly accepted socket fd.
        let mut conn = VsockStream {
            fd: unsafe { OwnedFd::from_raw_fd(conn_fd) },
        };
        let mut buf = [0_u8; 64];
        if let Ok(n) = conn.read(&mut buf)
            && &buf[..n] == b"PING\n"
        {
            let _ = conn.write_all(b"PONG\n");
        }
    }
}

fn execute_in_merged(program: &str, args: &[String], uid: u32, gid: u32) -> GuestMessage {
    let start = Instant::now();
    let Ok(merged_c) = CString::new(MERGED_DIR) else {
        return GuestMessage::Error {
            message: "invalid merged dir".to_string(),
        };
    };
    let root_c = CString::new("/").expect("static slash has no NUL");

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", "/tmp");

    // SAFETY: Only async-signal-safe syscalls (`chroot`, `chdir`, `setgid`, `setuid`)
    // are executed in `pre_exec`, using pre-allocated `CString` buffers.
    unsafe {
        cmd.pre_exec(move || {
            if libc::chroot(merged_c.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::chdir(root_c.as_ptr()) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setgid(gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    match cmd.output() {
        Ok(output) => {
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            GuestMessage::ExecResult {
                exit_code: output.status.code().unwrap_or(-1),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                duration_ms,
            }
        }
        Err(err) => GuestMessage::Error {
            message: format!("failed to spawn {program}: {err}"),
        },
    }
}

fn unmount_best_effort() {
    // SAFETY: `sync` has no preconditions.
    unsafe {
        libc::sync();
    }
    for target in [
        format!("{MERGED_DIR}/tmp"),
        format!("{MERGED_DIR}/dev"),
        format!("{MERGED_DIR}/sys"),
        format!("{MERGED_DIR}/proc"),
        MERGED_DIR.to_string(),
        SCRATCH_DIR.to_string(),
        LOWER_DIR.to_string(),
    ] {
        if let Ok(c_target) = CString::new(target) {
            // SAFETY: `c_target` is a valid NUL-terminated path string.
            unsafe {
                libc::umount2(c_target.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
}

fn reboot_vm() -> ! {
    // SAFETY: Syncing and issuing `LINUX_REBOOT_CMD_RESTART` from PID 1 triggers
    // Firecracker's x86_64 i8042 reset controller so the VMM exits cleanly with code 0.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_RESTART);
    }
    loop {
        thread::sleep(Duration::from_mins(1));
    }
}
