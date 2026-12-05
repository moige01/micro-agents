//! Apple `Virtualization.framework` VM lifecycle controller and cross-platform plan builder.

use std::path::PathBuf;

use crate::parent_watch::ParentWatchHandle;
use crate::{ALL_VSOCK_PORTS, DiskAttachment, VzHelperError, VzHelperSpec};

/// Validated, platform-agnostic `Virtualization.framework` machine configuration plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VzMachinePlan {
    /// Owning Sandbox identifier.
    pub sandbox_id: String,
    /// Number of vCPUs configured on `VZVirtualMachineConfiguration.CPUCount`.
    pub cpu_count: u32,
    /// Guest RAM in bytes configured on `VZVirtualMachineConfiguration.memorySize`.
    pub memory_size_bytes: u64,
    /// Path to uncompressed Linux kernel (`VZLinuxBootLoader.kernelURL`).
    pub kernel_image_path: PathBuf,
    /// Path to `initramfs` (`VZLinuxBootLoader.initialRamdiskURL`).
    pub initramfs_path: PathBuf,
    /// Linux kernel command-line arguments (`VZLinuxBootLoader.commandLine`).
    pub boot_args: String,
    /// Ordered `VZVirtioBlockDeviceConfiguration` attachments (`/dev/vda`, `/dev/vdb`, optional `/dev/vdc`).
    pub storage_devices: Vec<DiskAttachment>,
    /// Canonical Guest-to-Host `VZVirtioSocketDevice` listener ports (`5001`–`5005`).
    pub vsock_ports: Vec<u32>,
    /// Explicit count of `VZVirtioNetworkDeviceConfiguration` interfaces (always `0`).
    pub network_device_count: usize,
    /// Whether `VZVirtioEntropyDeviceConfiguration` is attached (`true`).
    pub entropy_device: bool,
    /// Optional host path backing `VZVirtioConsoleDeviceSerialPortConfiguration`.
    pub console_log_path: Option<PathBuf>,
}

impl VzMachinePlan {
    /// Builds and validates a [`VzMachinePlan`] from a [`VzHelperSpec`].
    ///
    /// # Errors
    ///
    /// Returns [`VzHelperError`] if `spec` fails validation.
    pub fn from_spec(spec: &VzHelperSpec) -> Result<Self, VzHelperError> {
        spec.validate()?;
        Ok(Self {
            sandbox_id: spec.sandbox_id.clone(),
            cpu_count: spec.vcpus,
            memory_size_bytes: spec.memory_bytes(),
            kernel_image_path: spec.kernel_image_path.clone(),
            initramfs_path: spec.initramfs_path.clone(),
            boot_args: spec.boot_args.clone(),
            storage_devices: spec.disk_attachments(),
            vsock_ports: ALL_VSOCK_PORTS.to_vec(),
            network_device_count: spec.virtio_net_count(),
            entropy_device: true,
            console_log_path: spec.console_log_path.clone(),
        })
    }
}

/// Runs a `Virtualization.framework` Linux `MicroVM` according to `spec` until shutdown or parent death.
///
/// # Errors
///
/// Returns [`VzHelperError`] on invalid configuration, VM failure, or non-macOS host OS.
#[cfg_attr(
    not(target_os = "macos"),
    expect(
        clippy::unused_async,
        reason = "async on macOS where Virtualization.framework awaits start/stop and parent-death signals"
    )
)]
pub async fn run_vm(
    spec: VzHelperSpec,
    parent_watch: Option<ParentWatchHandle>,
) -> Result<(), VzHelperError> {
    let plan = VzMachinePlan::from_spec(&spec)?;
    #[cfg(target_os = "macos")]
    {
        macos_vz::run_macos_vm(plan, spec, parent_watch).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (plan, parent_watch);
        Err(VzHelperError::unsupported(
            "Apple Virtualization.framework is only available on macOS",
        ))
    }
}

/// Native macOS `Virtualization.framework` Objective-C runtime bridge.
///
/// Instantiates `VZLinuxBootLoader`, `VZVirtioBlockDeviceConfiguration` (`/dev/vda` RO, `/dev/vdb`
/// RW, optional `/dev/vdc` RO), `VZVirtioSocketDeviceConfiguration` (5 ports `5001`–`5005`),
/// `VZVirtioEntropyDeviceConfiguration`, and zero `VZVirtioNetworkDeviceConfiguration` interfaces.
#[cfg(target_os = "macos")]
mod macos_vz {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::fs::OpenOptions;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::ptr;
    use std::sync::{Arc, OnceLock};

    use tokio::signal::unix::{SignalKind, signal};
    use tokio::sync::oneshot;

    use super::VzMachinePlan;
    use crate::parent_watch::ParentWatchHandle;
    use crate::vsock_bridge::VsockBridgeRouter;
    use crate::{ALL_VSOCK_PORTS, VzHelperError, VzHelperSpec};

    type Id = *mut c_void;
    type Class = *mut c_void;
    type Sel = *mut c_void;
    type Bool = i8;
    type DispatchQueue = *mut c_void;

    const YES: Bool = 1;
    const NO: Bool = 0;

    #[link(name = "Foundation", kind = "framework")]
    #[link(name = "Virtualization", kind = "framework")]
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Class;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_allocateClassPair(
            superclass: Class,
            name: *const c_char,
            extra_bytes: usize,
        ) -> Class;
        fn objc_registerClassPair(cls: Class);
        fn class_addMethod(cls: Class, name: Sel, imp: *const c_void, types: *const c_char)
        -> Bool;
        fn class_addIvar(
            cls: Class,
            name: *const c_char,
            size: usize,
            alignment: u8,
            types: *const c_char,
        ) -> Bool;
        fn object_setInstanceVariable(
            obj: Id,
            name: *const c_char,
            value: *mut c_void,
        ) -> *mut c_void;
        fn object_getInstanceVariable(
            obj: Id,
            name: *const c_char,
            out_value: *mut *mut c_void,
        ) -> *mut c_void;
        fn objc_msgSend();
        fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueue;
        fn dispatch_sync_f(
            queue: DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
        fn dispatch_release(object: *mut c_void);
    }

    #[repr(C)]
    struct BlockDescriptor {
        reserved: libc::c_ulong,
        size: libc::c_ulong,
    }

    #[repr(C)]
    struct CompletionBlock {
        isa: *const c_void,
        flags: libc::c_int,
        reserved: libc::c_int,
        invoke: extern "C" fn(*mut CompletionBlock, Id),
        descriptor: *const BlockDescriptor,
        tx: *mut Option<oneshot::Sender<Result<(), String>>>,
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _NSConcreteStackBlock: c_void;
    }

    static COMPLETION_BLOCK_DESCRIPTOR: BlockDescriptor = BlockDescriptor {
        reserved: 0,
        size: std::mem::size_of::<CompletionBlock>() as libc::c_ulong,
    };

    extern "C" fn completion_invoke(block: *mut CompletionBlock, ns_error: Id) {
        // SAFETY: `block` was constructed by `run_macos_vm` and invoked once by Virtualization.framework.
        let tx_opt = unsafe { (*(*block).tx).take() };
        if let Some(tx) = tx_opt {
            if ns_error.is_null() {
                let _ = tx.send(Ok(()));
            } else {
                // SAFETY: `ns_error` is a valid non-null NSError* passed by Apple's framework.
                let msg = unsafe { ns_error_description(ns_error) };
                let _ = tx.send(Err(msg));
            }
        }
    }

    struct VsockDelegateContext {
        port: u32,
        router: VsockBridgeRouter,
        runtime_handle: tokio::runtime::Handle,
    }

    extern "C" fn delegate_should_accept(
        self_obj: Id,
        _cmd: Sel,
        _listener: Id,
        connection: Id,
        _socket_device: Id,
    ) -> Bool {
        if connection.is_null() {
            return NO;
        }
        let mut ctx_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `maCtx` ivar is registered on `MaVsockListenerDelegate` and holds `*mut VsockDelegateContext`.
        unsafe {
            object_getInstanceVariable(self_obj, c"maCtx".as_ptr(), &mut ctx_ptr);
        }
        if ctx_ptr.is_null() {
            return NO;
        }
        // SAFETY: `ctx_ptr` remains valid for the entire VM lifetime.
        let ctx = unsafe { &*(ctx_ptr as *const VsockDelegateContext) };

        // SAFETY: `fileDescriptor` returns the underlying POSIX socket fd on `VZVirtioSocketConnection`.
        let raw_fd: libc::c_int = unsafe { msg_send_0_i32(connection, sel(c"fileDescriptor")) };
        if raw_fd < 0 {
            return NO;
        }
        // Duplicate fd so our Tokio bridge owns an independent descriptor while VZ retains its own.
        // SAFETY: `dup` on a valid open file descriptor returns a new owned descriptor or -1.
        let dup_fd = unsafe { libc::dup(raw_fd) };
        if dup_fd < 0 {
            return NO;
        }
        // SAFETY: `dup_fd` is a freshly duplicated, exclusively owned POSIX fd.
        let owned_fd = unsafe { OwnedFd::from_raw_fd(dup_fd) };

        let router = ctx.router.clone();
        let port = ctx.port;
        ctx.runtime_handle.spawn(async move {
            if let Err(err) = router.bridge_guest_fd(port, owned_fd).await {
                tracing::debug!(port, %err, "vsock guest connection bridge ended");
            }
        });
        YES
    }

    fn vsock_delegate_class() -> Class {
        static CLASS: OnceLock<usize> = OnceLock::new();
        let raw = *CLASS.get_or_init(|| {
            // SAFETY: Registers a single Objective-C subclass of NSObject once per process.
            unsafe {
                let ns_object = objc_getClass(c"NSObject".as_ptr());
                let cls = objc_allocateClassPair(ns_object, c"MaVsockListenerDelegate".as_ptr(), 0);
                let ptr_size = std::mem::size_of::<*mut c_void>();
                let ptr_align = u8::try_from(ptr_size.trailing_zeros()).unwrap_or(3);
                class_addIvar(cls, c"maCtx".as_ptr(), ptr_size, ptr_align, c"^v".as_ptr());
                class_addMethod(
                    cls,
                    sel(c"listener:shouldAcceptNewConnection:fromSocketDevice:"),
                    delegate_should_accept as *const c_void,
                    c"c@:@@@".as_ptr(),
                );
                objc_registerClassPair(cls);
                cls as usize
            }
        });
        raw as Class
    }

    unsafe fn sel(name: &CStr) -> Sel {
        // SAFETY: `name` is a valid NUL-terminated C string.
        unsafe { sel_registerName(name.as_ptr()) }
    }

    unsafe fn cls(name: &CStr) -> Result<Class, VzHelperError> {
        // SAFETY: `name` is a valid NUL-terminated C string.
        let c = unsafe { objc_getClass(name.as_ptr()) };
        if c.is_null() {
            return Err(VzHelperError::vm(format!(
                "Objective-C class '{}' unavailable in Virtualization.framework",
                name.to_string_lossy()
            )));
        }
        Ok(c)
    }

    unsafe fn msg_send_0_id(obj: Id, s: Sel) -> Id {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `id`.
        unsafe {
            let f: extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s)
        }
    }

    unsafe fn msg_send_0_i32(obj: Id, s: Sel) -> libc::c_int {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `int`.
        unsafe {
            let f: extern "C" fn(Id, Sel) -> libc::c_int =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s)
        }
    }

    unsafe fn msg_send_0_usize(obj: Id, s: Sel) -> usize {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `NSUInteger`.
        unsafe {
            let f: extern "C" fn(Id, Sel) -> usize = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s)
        }
    }

    unsafe fn msg_send_1_id(obj: Id, s: Sel, a1: Id) -> Id {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector returning `id`.
        unsafe {
            let f: extern "C" fn(Id, Sel, Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1)
        }
    }

    unsafe fn msg_send_1_void_id(obj: Id, s: Sel, a1: Id) {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector returning `void`.
        unsafe {
            let f: extern "C" fn(Id, Sel, Id) = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_1_void_usize(obj: Id, s: Sel, a1: usize) {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector taking `NSUInteger`.
        unsafe {
            let f: extern "C" fn(Id, Sel, usize) = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_1_void_u64(obj: Id, s: Sel, a1: u64) {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector taking `uint64_t`.
        unsafe {
            let f: extern "C" fn(Id, Sel, u64) = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_1_bool_err(obj: Id, s: Sel, err_out: *mut Id) -> Bool {
        // SAFETY: Caller ensures `obj` responds to selector `(NSError **) -> BOOL`.
        unsafe {
            let f: extern "C" fn(Id, Sel, *mut Id) -> Bool =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, err_out)
        }
    }

    unsafe fn msg_send_2_id_id(obj: Id, s: Sel, a1: Id, a2: Id) -> Id {
        // SAFETY: Caller ensures `obj` responds to 2-arg selector returning `id`.
        unsafe {
            let f: extern "C" fn(Id, Sel, Id, Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1, a2)
        }
    }

    unsafe fn msg_send_2_void_id_u32(obj: Id, s: Sel, a1: Id, a2: u32) {
        // SAFETY: Caller ensures `obj` responds to `(id, uint32_t) -> void`.
        unsafe {
            let f: extern "C" fn(Id, Sel, Id, u32) = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1, a2);
        }
    }

    unsafe fn msg_send_3_disk_attach(
        obj: Id,
        s: Sel,
        url: Id,
        read_only: Bool,
        err: *mut Id,
    ) -> Id {
        // SAFETY: Matches `-[VZDiskImageStorageDeviceAttachment initWithURL:readOnly:error:]`.
        unsafe {
            let f: extern "C" fn(Id, Sel, Id, Bool, *mut Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, url, read_only, err)
        }
    }

    unsafe fn ns_string(value: &str) -> Result<Id, VzHelperError> {
        let cstr = CString::new(value).map_err(|err| {
            VzHelperError::invalid_config(format!("interior NUL in string: {err}"))
        })?;
        // SAFETY: `NSString stringWithUTF8String:` accepts a NUL-terminated UTF-8 pointer.
        unsafe {
            let ns_string_cls = cls(c"NSString")?;
            let f: extern "C" fn(Id, Sel, *const c_char) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            Ok(f(
                ns_string_cls,
                sel(c"stringWithUTF8String:"),
                cstr.as_ptr(),
            ))
        }
    }

    unsafe fn ns_file_url(path: &Path) -> Result<Id, VzHelperError> {
        let s = ns_string(&path.to_string_lossy())?;
        // SAFETY: `NSURL fileURLWithPath:` accepts a valid `NSString*`.
        unsafe {
            let ns_url_cls = cls(c"NSURL")?;
            Ok(msg_send_1_id(ns_url_cls, sel(c"fileURLWithPath:"), s))
        }
    }

    unsafe fn ns_error_description(err: Id) -> String {
        if err.is_null() {
            return "unknown Virtualization.framework error".to_owned();
        }
        // SAFETY: Calls `localizedDescription` and `UTF8String` on a valid `NSError*`.
        unsafe {
            let desc = msg_send_0_id(err, sel(c"localizedDescription"));
            if desc.is_null() {
                return "Virtualization.framework error (no description)".to_owned();
            }
            let f: extern "C" fn(Id, Sel) -> *const c_char =
                std::mem::transmute(objc_msgSend as *const ());
            let utf8 = f(desc, sel(c"UTF8String"));
            if utf8.is_null() {
                return "Virtualization.framework error".to_owned();
            }
            CStr::from_ptr(utf8).to_string_lossy().into_owned()
        }
    }

    unsafe fn ns_array_from_slice(items: &[Id]) -> Result<Id, VzHelperError> {
        // SAFETY: `NSArray arrayWithObjects:count:` reads `items.len()` valid Objective-C pointers.
        unsafe {
            let ns_array_cls = cls(c"NSArray")?;
            let f: extern "C" fn(Id, Sel, *const Id, usize) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            Ok(f(
                ns_array_cls,
                sel(c"arrayWithObjects:count:"),
                items.as_ptr(),
                items.len(),
            ))
        }
    }

    struct DispatchStartCtx {
        vm: Id,
        block: *mut CompletionBlock,
    }

    extern "C" fn dispatch_start_vm(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchStartCtx` on the caller stack during `dispatch_sync_f`.
        unsafe {
            let c = &*(ctx as *const DispatchStartCtx);
            msg_send_1_void_id(c.vm, sel(c"startWithCompletionHandler:"), c.block.cast());
        }
    }

    struct DispatchStopCtx {
        vm: Id,
        block: *mut CompletionBlock,
    }

    extern "C" fn dispatch_stop_vm(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchStopCtx` on the caller stack during `dispatch_sync_f`.
        unsafe {
            let c = &*(ctx as *const DispatchStopCtx);
            let mut err: Id = ptr::null_mut();
            let _ = msg_send_1_bool_err(c.vm, sel(c"requestStopWithError:"), &mut err);
            msg_send_1_void_id(c.vm, sel(c"stopWithCompletionHandler:"), c.block.cast());
        }
    }

    pub(super) async fn run_macos_vm(
        plan: VzMachinePlan,
        spec: VzHelperSpec,
        parent_watch: Option<ParentWatchHandle>,
    ) -> Result<(), VzHelperError> {
        let router = VsockBridgeRouter::new(spec.vsock_ports)?;
        let runtime_handle = tokio::runtime::Handle::current();

        // Keep console log file open for the duration of the VM when configured.
        let _console_file = if let Some(path) = &plan.console_log_path {
            Some(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(path)?,
            )
        } else {
            None
        };

        // Keep delegate contexts boxed and pinned for the lifetime of the VM.
        let mut delegate_contexts: Vec<Box<VsockDelegateContext>> =
            Vec::with_capacity(ALL_VSOCK_PORTS.len());

        // SAFETY: Constructs and validates Virtualization.framework Objective-C objects on macOS.
        let (vm, queue) = unsafe {
            let boot_cls = cls(c"VZLinuxBootLoader")?;
            let kernel_url = ns_file_url(&plan.kernel_image_path)?;
            let boot_alloc = msg_send_0_id(boot_cls, sel(c"alloc"));
            let boot_loader = msg_send_1_id(boot_alloc, sel(c"initWithKernelURL:"), kernel_url);
            if boot_loader.is_null() {
                return Err(VzHelperError::vm("failed creating VZLinuxBootLoader"));
            }
            let initrd_url = ns_file_url(&plan.initramfs_path)?;
            msg_send_1_void_id(boot_loader, sel(c"setInitialRamdiskURL:"), initrd_url);
            let cmdline = ns_string(&plan.boot_args)?;
            msg_send_1_void_id(boot_loader, sel(c"setCommandLine:"), cmdline);

            // Ordered block storage: /dev/vda (RO), /dev/vdb (RW), optional /dev/vdc (RO).
            let attach_cls = cls(c"VZDiskImageStorageDeviceAttachment")?;
            let blk_cls = cls(c"VZVirtioBlockDeviceConfiguration")?;
            let mut storage_objs = Vec::with_capacity(plan.storage_devices.len());
            for disk in &plan.storage_devices {
                let url = ns_file_url(&disk.host_path)?;
                let mut err: Id = ptr::null_mut();
                let alloc = msg_send_0_id(attach_cls, sel(c"alloc"));
                let attachment = msg_send_3_disk_attach(
                    alloc,
                    sel(c"initWithURL:readOnly:error:"),
                    url,
                    if disk.read_only { YES } else { NO },
                    &mut err,
                );
                if attachment.is_null() {
                    return Err(VzHelperError::vm(format!(
                        "failed attaching {} ('{}'): {}",
                        disk.guest_device,
                        disk.host_path.display(),
                        ns_error_description(err)
                    )));
                }
                let blk_alloc = msg_send_0_id(blk_cls, sel(c"alloc"));
                let blk_dev = msg_send_1_id(blk_alloc, sel(c"initWithAttachment:"), attachment);
                storage_objs.push(blk_dev);
            }
            let storage_array = ns_array_from_slice(&storage_objs)?;

            // Single VZVirtioSocketDeviceConfiguration for all 5 Guest->Host vsock ports.
            let sock_cls = cls(c"VZVirtioSocketDeviceConfiguration")?;
            let sock_dev = msg_send_0_id(msg_send_0_id(sock_cls, sel(c"alloc")), sel(c"init"));
            let socket_array = ns_array_from_slice(&[sock_dev])?;

            // Entropy device so guest crypto / CSPRNG never blocks at boot.
            let entropy_cls = cls(c"VZVirtioEntropyDeviceConfiguration")?;
            let entropy_dev =
                msg_send_0_id(msg_send_0_id(entropy_cls, sel(c"alloc")), sel(c"init"));
            let entropy_array = ns_array_from_slice(&[entropy_dev])?;

            // Explicitly empty networkDevices array: ZERO virtio-net interfaces!
            let empty_network_array = ns_array_from_slice(&[])?;

            let cfg_cls = cls(c"VZVirtualMachineConfiguration")?;
            let vm_cfg = msg_send_0_id(msg_send_0_id(cfg_cls, sel(c"alloc")), sel(c"init"));
            msg_send_1_void_id(vm_cfg, sel(c"setBootLoader:"), boot_loader);
            msg_send_1_void_usize(
                vm_cfg,
                sel(c"setCPUCount:"),
                usize::try_from(plan.cpu_count).unwrap_or(1),
            );
            msg_send_1_void_u64(vm_cfg, sel(c"setMemorySize:"), plan.memory_size_bytes);
            msg_send_1_void_id(vm_cfg, sel(c"setStorageDevices:"), storage_array);
            msg_send_1_void_id(vm_cfg, sel(c"setSocketDevices:"), socket_array);
            msg_send_1_void_id(vm_cfg, sel(c"setEntropyDevices:"), entropy_array);
            msg_send_1_void_id(vm_cfg, sel(c"setNetworkDevices:"), empty_network_array);

            // Optional virtio-console serial output to console.log
            if let Some(ref console_file) = _console_file {
                let ns_fh_cls = cls(c"NSFileHandle")?;
                let fh_alloc = msg_send_0_id(ns_fh_cls, sel(c"alloc"));
                let f: extern "C" fn(Id, Sel, libc::c_int, Bool) -> Id =
                    std::mem::transmute(objc_msgSend as *const ());
                let write_fh = f(
                    fh_alloc,
                    sel(c"initWithFileDescriptor:closeOnDealloc:"),
                    console_file.as_raw_fd(),
                    NO,
                );
                let serial_attach_cls = cls(c"VZFileHandleSerialPortAttachment")?;
                let serial_attach = msg_send_2_id_id(
                    msg_send_0_id(serial_attach_cls, sel(c"alloc")),
                    sel(c"initWithFileHandleForReading:fileHandleForWriting:"),
                    ptr::null_mut(),
                    write_fh,
                );
                let serial_port_cls = cls(c"VZVirtioConsoleDeviceSerialPortConfiguration")?;
                let serial_port =
                    msg_send_0_id(msg_send_0_id(serial_port_cls, sel(c"alloc")), sel(c"init"));
                msg_send_1_void_id(serial_port, sel(c"setAttachment:"), serial_attach);
                let serial_array = ns_array_from_slice(&[serial_port])?;
                msg_send_1_void_id(vm_cfg, sel(c"setSerialPorts:"), serial_array);
            }

            let mut validate_err: Id = ptr::null_mut();
            let valid = msg_send_1_bool_err(vm_cfg, sel(c"validateWithError:"), &mut validate_err);
            if valid == NO {
                return Err(VzHelperError::vm(format!(
                    "VZVirtualMachineConfiguration validation failed: {}",
                    ns_error_description(validate_err)
                )));
            }

            let queue = dispatch_queue_create(c"dev.micro-agents.vz-vm".as_ptr(), ptr::null());
            let vm_cls = cls(c"VZVirtualMachine")?;
            let vm_alloc = msg_send_0_id(vm_cls, sel(c"alloc"));
            let vm = msg_send_2_id_id(
                vm_alloc,
                sel(c"initWithConfiguration:queue:"),
                vm_cfg,
                queue,
            );
            if vm.is_null() {
                dispatch_release(queue);
                return Err(VzHelperError::vm("failed creating VZVirtualMachine"));
            }

            // Register VZVirtioSocketListener for all 5 canonical Guest->Host ports BEFORE start.
            let vm_sockets = msg_send_0_id(vm, sel(c"socketDevices"));
            let socket_count = msg_send_0_usize(vm_sockets, sel(c"count"));
            if socket_count == 0 {
                dispatch_release(queue);
                return Err(VzHelperError::vm(
                    "VZVirtualMachine exposed zero socketDevices",
                ));
            }
            let f_obj_at: extern "C" fn(Id, Sel, usize) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let virtio_sock = f_obj_at(vm_sockets, sel(c"objectAtIndex:"), 0);
            let listener_cls = cls(c"VZVirtioSocketListener")?;
            let del_cls = vsock_delegate_class();

            for port in ALL_VSOCK_PORTS {
                let mut ctx = Box::new(VsockDelegateContext {
                    port,
                    router: router.clone(),
                    runtime_handle: runtime_handle.clone(),
                });
                let ctx_ptr: *mut c_void = (&mut *ctx as *mut VsockDelegateContext).cast();
                let delegate = msg_send_0_id(msg_send_0_id(del_cls, sel(c"alloc")), sel(c"init"));
                object_setInstanceVariable(delegate, c"maCtx".as_ptr(), ctx_ptr);
                let listener =
                    msg_send_0_id(msg_send_0_id(listener_cls, sel(c"alloc")), sel(c"init"));
                msg_send_1_void_id(listener, sel(c"setDelegate:"), delegate);
                msg_send_2_void_id_u32(
                    virtio_sock,
                    sel(c"setSocketListener:forPort:"),
                    listener,
                    port,
                );
                delegate_contexts.push(ctx);
            }

            (vm, queue)
        };

        // Start VM on its serial dispatch queue and await completion handler.
        let (start_tx, start_rx) = oneshot::channel();
        let mut start_tx_slot = Some(start_tx);
        let mut start_block = CompletionBlock {
            isa: std::ptr::addr_of!(_NSConcreteStackBlock),
            flags: 0,
            reserved: 0,
            invoke: completion_invoke,
            descriptor: &COMPLETION_BLOCK_DESCRIPTOR,
            tx: &mut start_tx_slot,
        };
        let mut start_ctx = DispatchStartCtx {
            vm,
            block: &mut start_block,
        };
        // SAFETY: `dispatch_sync_f` executes `startWithCompletionHandler:` on the VM's serial queue.
        unsafe {
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(start_ctx).cast(),
                dispatch_start_vm,
            );
        }

        let start_result = start_rx
            .await
            .map_err(|_| VzHelperError::vm("VZVirtualMachine start completion dropped"))?;
        if let Err(err_msg) = start_result {
            // SAFETY: Releases the serial dispatch queue we created.
            unsafe {
                dispatch_release(queue);
            }
            return Err(VzHelperError::vm(format!(
                "VZVirtualMachine failed to start: {err_msg}"
            )));
        }

        // Wait until SIGTERM, SIGINT, parent-death pipe EOF / kqueue NOTE_EXIT, or guest halt.
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        let parent_fut = async move {
            match parent_watch {
                Some(handle) => handle.wait().await,
                None => std::future::pending().await,
            }
        };
        let poll_stopped = async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                // VZVirtualMachineState: 0=Stopped, 1=Running, 2=Paused, 3=Error, 4=Starting, 5=Pausing, 6=Resuming, 7=Stopping
                // SAFETY: Reading `state` integer property on live `VZVirtualMachine`.
                let state = unsafe { msg_send_0_usize(vm, sel(c"state")) };
                if state == 0 || state == 3 {
                    break;
                }
            }
        };

        tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!(sandbox_id = %plan.sandbox_id, "SIGTERM received; stopping VZVirtualMachine");
            }
            _ = sigint.recv() => {
                tracing::info!(sandbox_id = %plan.sandbox_id, "SIGINT received; stopping VZVirtualMachine");
            }
            reason = parent_fut => {
                tracing::warn!(sandbox_id = %plan.sandbox_id, %reason, "parent died; stopping VZVirtualMachine immediately");
            }
            () = poll_stopped => {
                tracing::info!(sandbox_id = %plan.sandbox_id, "VZVirtualMachine stopped");
            }
        }

        // Request clean stop + forced stop completion.
        let (stop_tx, stop_rx) = oneshot::channel();
        let mut stop_tx_slot = Some(stop_tx);
        let mut stop_block = CompletionBlock {
            isa: std::ptr::addr_of!(_NSConcreteStackBlock),
            flags: 0,
            reserved: 0,
            invoke: completion_invoke,
            descriptor: &COMPLETION_BLOCK_DESCRIPTOR,
            tx: &mut stop_tx_slot,
        };
        let mut stop_ctx = DispatchStopCtx {
            vm,
            block: &mut stop_block,
        };
        // SAFETY: `dispatch_sync_f` requests VM stop on the VM's serial dispatch queue.
        unsafe {
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(stop_ctx).cast(),
                dispatch_stop_vm,
            );
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(3), stop_rx).await;

        drop(delegate_contexts);
        // SAFETY: Releases the serial dispatch queue we created.
        unsafe {
            dispatch_release(queue);
        }
        Ok(())
    }
}
