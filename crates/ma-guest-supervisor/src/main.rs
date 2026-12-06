//! Thin PID 1 binary entrypoint for `guest-supervisor` packaged in `initramfs`.

use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use std::io::{self, Write};
    use std::sync::Arc;

    use ma_guest_supervisor::runtime::{GuestRuntime, LinuxGuestRuntime};
    use ma_guest_supervisor::supervisor::GuestSupervisor;
    use ma_guest_supervisor::transport::LinuxVsockTransport;

    let runtime = Arc::new(LinuxGuestRuntime::new());
    let transport = Arc::new(LinuxVsockTransport::host_default());
    let mut supervisor =
        GuestSupervisor::new(Arc::clone(&runtime) as Arc<dyn GuestRuntime>, transport);

    if let Err(err) = supervisor.run() {
        eprintln!("guest-supervisor fatal error: {err}");
        let _ = io::stderr().flush();
        let _ = runtime.shutdown_vm();
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!(
        "guest-supervisor is a Linux PID 1 initramfs binary and cannot boot as PID 1 on this host OS"
    );
    ExitCode::FAILURE
}
