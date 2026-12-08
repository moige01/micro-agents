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

/// Heap-allocated completion state shared between the Rust future and Objective-C completion blocks.
#[cfg(any(target_os = "macos", test))]
pub(crate) mod completion_state {
    use std::sync::{Arc, Mutex};

    use tokio::sync::oneshot;

    /// Thread-safe oneshot sender slot kept on the heap so late `ObjC` callbacks after timeout
    /// or future cancellation never dereference freed stack frames.
    pub(crate) type CompletionTxSlot = Mutex<Option<oneshot::Sender<Result<(), String>>>>;

    /// Allocates a heap-backed completion channel and its shared sender slot.
    pub(crate) fn channel() -> (Arc<CompletionTxSlot>, oneshot::Receiver<Result<(), String>>) {
        let (tx, rx) = oneshot::channel();
        (Arc::new(Mutex::new(Some(tx))), rx)
    }

    /// Delivers `result` to the awaiting receiver if still present; silently no-ops if dropped.
    pub(crate) fn complete(slot: &CompletionTxSlot, result: Result<(), String>) {
        if let Ok(mut guard) = slot.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(result);
        }
    }
}

/// Dedicated thread that polls `VZVirtualMachine.state` until the VM stops.
#[cfg(any(target_os = "macos", test))]
pub(crate) mod state_poller {
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use tokio::sync::oneshot;

    /// `VZVirtualMachineStateStopped`.
    const VM_STATE_STOPPED: usize = 0;
    /// `VZVirtualMachineStateError`.
    const VM_STATE_ERROR: usize = 3;

    /// Returns `true` for `VZVirtualMachineState` values after which the VM never runs again.
    pub(crate) fn is_terminal_vm_state(state: usize) -> bool {
        matches!(state, VM_STATE_STOPPED | VM_STATE_ERROR)
    }

    /// Owned polling thread; [`StatePoller::stop`] (or dropping it) joins the thread.
    ///
    /// A Tokio `spawn_blocking` task cannot be cancelled, so a read still in flight there could
    /// touch the VM after it was released. Joining an owned thread before release rules that out.
    pub(crate) struct StatePoller {
        stop_tx: Option<mpsc::Sender<()>>,
        thread: Option<JoinHandle<()>>,
    }

    impl StatePoller {
        /// Calls `read` every `interval` on a dedicated thread until it returns `true`, then
        /// completes the returned receiver.
        pub(crate) fn spawn<F>(interval: Duration, mut read: F) -> (Self, oneshot::Receiver<()>)
        where
            F: FnMut() -> bool + Send + 'static,
        {
            let (stop_tx, stop_rx) = mpsc::channel::<()>();
            let (done_tx, done_rx) = oneshot::channel();
            let thread = thread::spawn(move || {
                loop {
                    match stop_rx.recv_timeout(interval) {
                        Err(RecvTimeoutError::Timeout) => {}
                        Ok(()) | Err(RecvTimeoutError::Disconnected) => return,
                    }
                    if read() {
                        let _ = done_tx.send(());
                        return;
                    }
                }
            });
            (
                Self {
                    stop_tx: Some(stop_tx),
                    thread: Some(thread),
                },
                done_rx,
            )
        }

        /// Stops polling and joins the thread; once this returns, `read` is not running and
        /// never runs again.
        pub(crate) fn stop(mut self) {
            self.shutdown();
        }

        fn shutdown(&mut self) {
            drop(self.stop_tx.take());
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    impl Drop for StatePoller {
        fn drop(&mut self) {
            self.shutdown();
        }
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

    use super::VzMachinePlan;
    use super::completion_state::{self, CompletionTxSlot};
    use super::state_poller::{StatePoller, is_terminal_vm_state};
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

    /// Clang Block ABI flag indicating the descriptor includes `copy_helper` and `dispose_helper`.
    const BLOCK_HAS_COPY_DISPOSE: libc::c_int = 1 << 25;
    /// How often the poller thread reads `VZVirtualMachine.state` to notice a guest halt.
    const STATE_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(100);
    /// Time the guest gets to shut down after `requestStopWithError:` before a forced stop.
    const GRACEFUL_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
    /// Upper bound on waiting for `stopWithCompletionHandler:` to report back.
    const FORCED_STOP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

    #[repr(C)]
    struct ObjcSuper {
        receiver: Id,
        super_class: Class,
    }

    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "Virtualization", kind = "framework")]
    unsafe extern "C" {}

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
        fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> DispatchQueue;
        fn dispatch_sync_f(
            queue: DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
        fn dispatch_release(object: *mut c_void);
    }

    // Objective-C exceptions raised by a message send unwind through the caller, so every
    // `objc_msgSend` signature uses the "C-unwind" ABI: unwinding out of an "C" function is UB.
    #[link(name = "objc")]
    unsafe extern "C-unwind" {
        fn objc_msgSend();
        fn objc_msgSendSuper(super_info: *mut ObjcSuper, op: Sel);
    }

    #[repr(C)]
    struct BlockDescriptorWithCopyDispose {
        reserved: libc::c_ulong,
        size: libc::c_ulong,
        copy_helper: extern "C" fn(*mut c_void, *const c_void),
        dispose_helper: extern "C" fn(*mut c_void),
    }

    #[repr(C)]
    struct CompletionBlock {
        isa: *const c_void,
        flags: libc::c_int,
        reserved: libc::c_int,
        invoke: extern "C" fn(*mut CompletionBlock, Id),
        descriptor: *const BlockDescriptorWithCopyDispose,
        /// Raw `Arc<CompletionTxSlot>` pointer. On heap blocks created via `_Block_copy`, this
        /// represents an owned strong reference released in `completion_dispose`.
        state: *const CompletionTxSlot,
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _NSConcreteStackBlock: c_void;
        fn _Block_copy(block: *const c_void) -> *mut c_void;
        fn _Block_release(block: *const c_void);
    }

    extern "C" fn completion_copy(dst: *mut c_void, src: *const c_void) {
        // SAFETY: `_Block_copy` passes valid aligned `CompletionBlock` pointers for `dst` and `src`.
        unsafe {
            let src_blk = &*src.cast::<CompletionBlock>();
            let dst_blk = &mut *dst.cast::<CompletionBlock>();
            if !src_blk.state.is_null() {
                Arc::increment_strong_count(src_blk.state);
                dst_blk.state = src_blk.state;
            }
        }
    }

    extern "C" fn completion_dispose(block: *mut c_void) {
        // SAFETY: `_Block_release` invokes `dispose_helper` exactly once when the heap block's
        // retain count reaches zero; `state` holds the strong `Arc` ref acquired in `completion_copy`.
        unsafe {
            let blk = &mut *block.cast::<CompletionBlock>();
            if !blk.state.is_null() {
                let raw = blk.state;
                blk.state = ptr::null();
                drop(Arc::from_raw(raw));
            }
        }
    }

    static COMPLETION_BLOCK_DESCRIPTOR: BlockDescriptorWithCopyDispose =
        BlockDescriptorWithCopyDispose {
            reserved: 0,
            size: std::mem::size_of::<CompletionBlock>() as libc::c_ulong,
            copy_helper: completion_copy,
            dispose_helper: completion_dispose,
        };

    extern "C" fn completion_invoke(block: *mut CompletionBlock, ns_error: Id) {
        // SAFETY: `block` is a heap-copied Objective-C block owning a strong `Arc<CompletionTxSlot>`,
        // so `state` remains valid even if the awaiting Rust future timed out or was dropped.
        let state_ptr = unsafe { (*block).state };
        if state_ptr.is_null() {
            return;
        }
        // SAFETY: `state_ptr` points to a live `CompletionTxSlot` kept alive by the block's `Arc`.
        let slot = unsafe { &*state_ptr };
        let outcome = if ns_error.is_null() {
            Ok(())
        } else {
            // SAFETY: `ns_error` is a valid non-null `NSError*` passed by Apple's framework.
            Err(unsafe { ns_error_description(ns_error) })
        };
        completion_state::complete(slot, outcome);
    }

    /// Allocates an Objective-C heap block (`_NSConcreteMallocBlock`) owning its own strong `Arc`
    /// clone of `slot`. Caller must release the returned block pointer with `_Block_release` once
    /// passed to Objective-C.
    unsafe fn alloc_heap_completion_block(slot: &Arc<CompletionTxSlot>) -> *mut c_void {
        let stack_block = CompletionBlock {
            isa: std::ptr::addr_of!(_NSConcreteStackBlock),
            flags: BLOCK_HAS_COPY_DISPOSE,
            reserved: 0,
            invoke: completion_invoke,
            descriptor: &raw const COMPLETION_BLOCK_DESCRIPTOR,
            state: Arc::as_ptr(slot),
        };
        // SAFETY: `_Block_copy` copies `stack_block` to the heap and invokes `completion_copy`,
        // incrementing the `Arc` strong count so the heap block independently owns its state.
        unsafe { _Block_copy(std::ptr::addr_of!(stack_block).cast()) }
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
        // SAFETY: `maCtx` ivar is registered on `MaVsockListenerDelegate` and holds an owned
        // `*mut VsockDelegateContext` freed only in `delegate_dealloc`.
        unsafe { object_getInstanceVariable(self_obj, c"maCtx".as_ptr(), &raw mut ctx_ptr) };
        if ctx_ptr.is_null() {
            return NO;
        }
        // SAFETY: `ctx_ptr` remains valid for the entire lifetime of `self_obj` until `dealloc`.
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

    extern "C" fn delegate_dealloc(self_obj: Id, _cmd: Sel) {
        let mut ctx_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `dealloc` runs once after all Objective-C references to `self_obj` are gone.
        // Clearing and dropping the owned `Box<VsockDelegateContext>` here guarantees `maCtx`
        // can never outlive or be freed before the last callback on `self_obj`.
        unsafe {
            object_getInstanceVariable(self_obj, c"maCtx".as_ptr(), &raw mut ctx_ptr);
            object_setInstanceVariable(self_obj, c"maCtx".as_ptr(), ptr::null_mut());
            if !ctx_ptr.is_null() {
                drop(Box::from_raw(ctx_ptr.cast::<VsockDelegateContext>()));
            }
            let ns_object = objc_getClass(c"NSObject".as_ptr());
            let mut sup = ObjcSuper {
                receiver: self_obj,
                super_class: ns_object,
            };
            objc_msgSendSuper(&raw mut sup, sel(c"dealloc"));
        }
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
                class_addMethod(
                    cls,
                    sel(c"dealloc"),
                    delegate_dealloc as *const c_void,
                    c"v@:".as_ptr(),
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

    unsafe fn msg_send_0_void(obj: Id, s: Sel) {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `void`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel) = std::mem::transmute(objc_msgSend as *const ());
            f(obj, s);
        }
    }

    unsafe fn msg_send_0_id(obj: Id, s: Sel) -> Id {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `id`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s)
        }
    }

    unsafe fn msg_send_0_i32(obj: Id, s: Sel) -> libc::c_int {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `int`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel) -> libc::c_int =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s)
        }
    }

    unsafe fn msg_send_0_usize(obj: Id, s: Sel) -> usize {
        // SAFETY: Caller ensures `obj` responds to zero-arg selector returning `NSUInteger`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel) -> usize =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s)
        }
    }

    unsafe fn msg_send_1_id(obj: Id, s: Sel, a1: Id) -> Id {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector returning `id`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1)
        }
    }

    unsafe fn msg_send_1_void_id(obj: Id, s: Sel, a1: Id) {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector returning `void`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, Id) =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_1_void_usize(obj: Id, s: Sel, a1: usize) {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector taking `NSUInteger`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, usize) =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_1_void_u64(obj: Id, s: Sel, a1: u64) {
        // SAFETY: Caller ensures `obj` responds to 1-arg selector taking `uint64_t`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, u64) =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_1_bool_err(obj: Id, s: Sel, err_out: *mut Id) -> Bool {
        // SAFETY: Caller ensures `obj` responds to selector `(NSError **) -> BOOL`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, *mut Id) -> Bool =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, err_out)
        }
    }

    unsafe fn msg_send_2_id_id(obj: Id, s: Sel, a1: Id, a2: Id) -> Id {
        // SAFETY: Caller ensures `obj` responds to 2-arg selector returning `id`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, Id, Id) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1, a2)
        }
    }

    unsafe fn msg_send_1_void_u32(obj: Id, s: Sel, a1: u32) {
        // SAFETY: Caller ensures `obj` responds to `(uint32_t) -> void`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, u32) =
                std::mem::transmute(objc_msgSend as *const ());
            f(obj, s, a1);
        }
    }

    unsafe fn msg_send_2_void_id_u32(obj: Id, s: Sel, a1: Id, a2: u32) {
        // SAFETY: Caller ensures `obj` responds to `(id, uint32_t) -> void`.
        unsafe {
            let f: extern "C-unwind" fn(Id, Sel, Id, u32) =
                std::mem::transmute(objc_msgSend as *const ());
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
            let f: extern "C-unwind" fn(Id, Sel, Id, Bool, *mut Id) -> Id =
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
            let f: extern "C-unwind" fn(Id, Sel, *const c_char) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            Ok(f(
                ns_string_cls,
                sel(c"stringWithUTF8String:"),
                cstr.as_ptr(),
            ))
        }
    }

    unsafe fn ns_file_url(path: &Path) -> Result<Id, VzHelperError> {
        // SAFETY: `ns_string` and `NSURL fileURLWithPath:` accept valid UTF-8 and `NSString*`.
        unsafe {
            let s = ns_string(&path.to_string_lossy())?;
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
            let f: extern "C-unwind" fn(Id, Sel) -> *const c_char =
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
            let f: extern "C-unwind" fn(Id, Sel, *const Id, usize) -> Id =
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
        heap_block: *mut c_void,
    }

    extern "C" fn dispatch_start_vm(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchStartCtx` on the caller stack during `dispatch_sync_f`.
        unsafe {
            let c = &*(ctx as *const DispatchStartCtx);
            msg_send_1_void_id(c.vm, sel(c"startWithCompletionHandler:"), c.heap_block);
        }
    }

    struct DispatchStopCtx {
        vm: Id,
        heap_block: *mut c_void,
    }

    extern "C" fn dispatch_stop_vm(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchStopCtx` on the caller stack during `dispatch_sync_f`.
        unsafe {
            let c = &*(ctx as *const DispatchStopCtx);
            msg_send_1_void_id(c.vm, sel(c"stopWithCompletionHandler:"), c.heap_block);
        }
    }

    struct DispatchRequestStopCtx {
        vm: Id,
        accepted: bool,
    }

    extern "C" fn dispatch_request_stop_vm(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchRequestStopCtx` on the caller stack during
        // `dispatch_sync_f`, which runs this on the VM's serial queue.
        unsafe {
            let c = &mut *ctx.cast::<DispatchRequestStopCtx>();
            let mut err: Id = ptr::null_mut();
            c.accepted =
                msg_send_1_bool_err(c.vm, sel(c"requestStopWithError:"), &raw mut err) != NO;
        }
    }

    struct DispatchStateCtx {
        vm: Id,
        state: usize,
    }

    extern "C" fn dispatch_read_vm_state(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchStateCtx` on the caller stack during `dispatch_sync_f`.
        // Reading `-[VZVirtualMachine state]` on the VM's serial dispatch queue satisfies Apple's
        // Virtualization.framework thread-confinement contract.
        unsafe {
            let c = &mut *ctx.cast::<DispatchStateCtx>();
            c.state = msg_send_0_usize(c.vm, sel(c"state"));
        }
    }

    struct DispatchCleanupCtx {
        virtio_sock: Id,
        vm: Id,
    }

    extern "C" fn dispatch_detach_and_release_vm(ctx: *mut c_void) {
        // SAFETY: Runs on the VM's serial dispatch queue after stop has been requested, detaching
        // every VZVirtioSocketListener before releasing our owning VM reference. Any delegate still
        // retained by the framework owns its `VsockDelegateContext` until `delegate_dealloc`.
        unsafe {
            let c = &*(ctx as *const DispatchCleanupCtx);
            if !c.virtio_sock.is_null() {
                for port in ALL_VSOCK_PORTS {
                    msg_send_1_void_u32(c.virtio_sock, sel(c"removeSocketListenerForPort:"), port);
                }
            }
            if !c.vm.is_null() {
                msg_send_0_void(c.vm, sel(c"release"));
            }
        }
    }

    /// `VZVirtualMachine` and its serial queue, handed to the state-poller thread.
    #[derive(Clone, Copy)]
    struct VmOnQueue {
        vm: Id,
        queue: DispatchQueue,
    }

    // SAFETY: the pointers are only dereferenced by Virtualization.framework code run on `queue`
    // through `dispatch_sync_f`, which is the framework's thread-confinement rule; `run_macos_vm`
    // joins the poller thread before it releases either object.
    unsafe impl Send for VmOnQueue {}

    impl VmOnQueue {
        fn read_state(self) -> usize {
            let mut ctx = DispatchStateCtx {
                vm: self.vm,
                state: 0,
            };
            // SAFETY: `vm` and `queue` are still retained: the only caller is the `StatePoller`
            // thread, which `run_macos_vm` joins before `detach_listeners_and_release` releases
            // them. `ctx` outlives the synchronous dispatch.
            unsafe {
                dispatch_sync_f(
                    self.queue,
                    std::ptr::addr_of_mut!(ctx).cast(),
                    dispatch_read_vm_state,
                );
                ctx.state
            }
        }
    }

    /// Asks the guest to shut down; returns whether the framework accepted the request.
    fn request_stop(vm: Id, queue: DispatchQueue) -> bool {
        let mut ctx = DispatchRequestStopCtx {
            vm,
            accepted: false,
        };
        // SAFETY: `vm` and `queue` are retained until `detach_listeners_and_release`, which runs
        // after this returns; `ctx` outlives the synchronous dispatch.
        unsafe {
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(ctx).cast(),
                dispatch_request_stop_vm,
            );
            ctx.accepted
        }
    }

    fn dispatch_start_with_slot(vm: Id, queue: DispatchQueue, slot: &Arc<CompletionTxSlot>) {
        // SAFETY: Allocates an Objective-C heap block owning an `Arc` clone of `slot`,
        // dispatches `startWithCompletionHandler:` on the VM serial queue, then releases our ref.
        unsafe {
            let heap_block = alloc_heap_completion_block(slot);
            let mut start_ctx = DispatchStartCtx { vm, heap_block };
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(start_ctx).cast(),
                dispatch_start_vm,
            );
            _Block_release(heap_block);
        }
    }

    fn dispatch_stop_with_slot(vm: Id, queue: DispatchQueue, slot: &Arc<CompletionTxSlot>) {
        // SAFETY: Allocates an Objective-C heap block owning an `Arc` clone of `slot`,
        // dispatches `stopWithCompletionHandler:` on the VM serial queue, then releases our ref.
        unsafe {
            let heap_block = alloc_heap_completion_block(slot);
            let mut stop_ctx = DispatchStopCtx { vm, heap_block };
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(stop_ctx).cast(),
                dispatch_stop_vm,
            );
            _Block_release(heap_block);
        }
    }

    fn detach_listeners_and_release(virtio_sock: Id, vm: Id, queue: DispatchQueue) {
        let mut cleanup = DispatchCleanupCtx { virtio_sock, vm };
        // SAFETY: Synchronously clears all socket listeners and releases `vm` on the VM serial queue,
        // then releases our owned dispatch queue reference.
        unsafe {
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(cleanup).cast(),
                dispatch_detach_and_release_vm,
            );
            dispatch_release(queue);
        }
    }

    unsafe fn build_vm_configuration(
        plan: &VzMachinePlan,
        console_file: Option<&std::fs::File>,
    ) -> Result<Id, VzHelperError> {
        // SAFETY: Constructs and validates Virtualization.framework Objective-C configuration objects.
        unsafe {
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
                    &raw mut err,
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

            if let Some(file) = console_file {
                attach_serial_console(vm_cfg, file)?;
            }

            let mut validate_err: Id = ptr::null_mut();
            let valid =
                msg_send_1_bool_err(vm_cfg, sel(c"validateWithError:"), &raw mut validate_err);
            if valid == NO {
                return Err(VzHelperError::vm(format!(
                    "VZVirtualMachineConfiguration validation failed: {}",
                    ns_error_description(validate_err)
                )));
            }

            Ok(vm_cfg)
        }
    }

    unsafe fn attach_serial_console(
        vm_cfg: Id,
        console_file: &std::fs::File,
    ) -> Result<(), VzHelperError> {
        // SAFETY: Attaches an `NSFileHandle` backed by `console_file` to `vm_cfg`'s serial ports.
        unsafe {
            let ns_fh_cls = cls(c"NSFileHandle")?;
            let fh_alloc = msg_send_0_id(ns_fh_cls, sel(c"alloc"));
            let f: extern "C-unwind" fn(Id, Sel, libc::c_int, Bool) -> Id =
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
            Ok(())
        }
    }

    unsafe fn create_vm_with_vsock_listeners(
        vm_cfg: Id,
        router: &VsockBridgeRouter,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<(Id, Id, DispatchQueue), VzHelperError> {
        // SAFETY: Instantiates `VZVirtualMachine` on a serial dispatch queue and registers vsock listeners.
        unsafe {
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

            // Register VZVirtioSocketListener for all 5 canonical Guest->Host ports BEFORE start,
            // on the VM's queue like every other `VZVirtualMachine` access.
            let mut reg = DispatchRegisterCtx {
                vm,
                router,
                runtime_handle,
                result: Err(VzHelperError::vm("vsock listener registration did not run")),
            };
            dispatch_sync_f(
                queue,
                std::ptr::addr_of_mut!(reg).cast(),
                dispatch_register_listeners,
            );
            match reg.result {
                Ok(virtio_sock) => Ok((vm, virtio_sock, queue)),
                Err(err) => {
                    detach_listeners_and_release(ptr::null_mut(), vm, queue);
                    Err(err)
                }
            }
        }
    }

    struct DispatchRegisterCtx<'a> {
        vm: Id,
        router: &'a VsockBridgeRouter,
        runtime_handle: &'a tokio::runtime::Handle,
        result: Result<Id, VzHelperError>,
    }

    extern "C" fn dispatch_register_listeners(ctx: *mut c_void) {
        // SAFETY: `ctx` points to a valid `DispatchRegisterCtx` on the caller stack during
        // `dispatch_sync_f`, which runs this on the VM's serial queue.
        unsafe {
            let c = &mut *ctx.cast::<DispatchRegisterCtx<'_>>();
            c.result = register_vsock_listeners(c.vm, c.router, c.runtime_handle);
        }
    }

    /// Installs one `MaVsockListenerDelegate` per Guest-to-Host port; returns the socket device.
    ///
    /// # Safety
    ///
    /// Must run on the VM's serial queue with `vm` a live `VZVirtualMachine`.
    unsafe fn register_vsock_listeners(
        vm: Id,
        router: &VsockBridgeRouter,
        runtime_handle: &tokio::runtime::Handle,
    ) -> Result<Id, VzHelperError> {
        // SAFETY: the caller runs this on the VM's queue with a live `vm`; every message below
        // matches the documented Virtualization.framework selector signature.
        unsafe {
            let vm_sockets = msg_send_0_id(vm, sel(c"socketDevices"));
            let socket_count = msg_send_0_usize(vm_sockets, sel(c"count"));
            if socket_count == 0 {
                return Err(VzHelperError::vm(
                    "VZVirtualMachine exposed zero socketDevices",
                ));
            }
            let f_obj_at: extern "C-unwind" fn(Id, Sel, usize) -> Id =
                std::mem::transmute(objc_msgSend as *const ());
            let virtio_sock = f_obj_at(vm_sockets, sel(c"objectAtIndex:"), 0);
            let listener_cls = cls(c"VZVirtioSocketListener")?;
            let del_cls = vsock_delegate_class();

            for port in ALL_VSOCK_PORTS {
                let ctx = Box::new(VsockDelegateContext {
                    port,
                    router: router.clone(),
                    runtime_handle: runtime_handle.clone(),
                });
                // Transfer Box ownership to the Objective-C `MaVsockListenerDelegate` instance;
                // freed deterministically inside `delegate_dealloc` once all ObjC refs drop.
                let ctx_ptr: *mut c_void = Box::into_raw(ctx).cast();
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
                // `listener` retains `delegate` and `virtio_sock` retains `listener`; release our
                // `+1` alloc references so `delegate_dealloc` runs cleanly once detached.
                msg_send_0_void(delegate, sel(c"release"));
                msg_send_0_void(listener, sel(c"release"));
            }
            Ok(virtio_sock)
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
        let console_file = if let Some(path) = &plan.console_log_path {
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

        // SAFETY: Constructs and validates Virtualization.framework Objective-C objects on macOS.
        let (vm, virtio_sock, queue) = unsafe {
            let vm_cfg = build_vm_configuration(&plan, console_file.as_ref())?;
            create_vm_with_vsock_listeners(vm_cfg, &router, &runtime_handle)?
        };

        // Start VM on its serial dispatch queue with a heap-copied completion block.
        let (start_slot, start_rx) = completion_state::channel();
        dispatch_start_with_slot(vm, queue, &start_slot);

        let start_result = start_rx
            .await
            .map_err(|_closed| VzHelperError::vm("VZVirtualMachine start completion dropped"))?;
        if let Err(err_msg) = start_result {
            detach_listeners_and_release(virtio_sock, vm, queue);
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
        tokio::pin!(parent_fut);
        let vm_on_queue = VmOnQueue { vm, queue };
        let (poller, mut stopped) = StatePoller::spawn(STATE_POLL_INTERVAL, move || {
            is_terminal_vm_state(vm_on_queue.read_state())
        });

        let graceful = tokio::select! {
            _ = sigterm.recv() => {
                tracing::info!(sandbox_id = %plan.sandbox_id, "SIGTERM received; requesting guest shutdown");
                Some(true)
            }
            _ = sigint.recv() => {
                tracing::info!(sandbox_id = %plan.sandbox_id, "SIGINT received; requesting guest shutdown");
                Some(true)
            }
            reason = &mut parent_fut => {
                tracing::warn!(sandbox_id = %plan.sandbox_id, %reason, "parent died; stopping VZVirtualMachine immediately");
                Some(false)
            }
            _ = &mut stopped => {
                tracing::info!(sandbox_id = %plan.sandbox_id, "VZVirtualMachine stopped");
                None
            }
        };

        let needs_force = match graceful {
            None => false,
            Some(true) if request_stop(vm, queue) => {
                tokio::select! {
                    done = tokio::time::timeout(GRACEFUL_STOP_GRACE, &mut stopped) => done.is_err(),
                    reason = &mut parent_fut => {
                        tracing::warn!(sandbox_id = %plan.sandbox_id, %reason, "parent died during graceful stop; forcing");
                        true
                    }
                }
            }
            // Parent death, or the guest stop request was refused.
            Some(_) => true,
        };
        poller.stop();

        if needs_force {
            // A heap-copied completion block means returning after the timeout can never cause a
            // use-after-free if the framework invokes the handler later.
            let (stop_slot, stop_rx) = completion_state::channel();
            dispatch_stop_with_slot(vm, queue, &stop_slot);
            let _ = tokio::time::timeout(FORCED_STOP_TIMEOUT, stop_rx).await;
        }

        detach_listeners_and_release(virtio_sock, vm, queue);
        drop(console_file);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::completion_state;
    use super::state_poller::StatePoller;

    #[tokio::test]
    async fn poller_reports_when_the_vm_reaches_a_terminal_state() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let (poller, stopped) = StatePoller::spawn(Duration::from_millis(1), move || {
            seen.fetch_add(1, Ordering::SeqCst) + 1 >= 3
        });

        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("terminal state reported")
            .expect("poller keeps the sender until it reports");
        poller.stop();

        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn stopping_the_poller_waits_for_an_in_flight_read() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let (poller, _stopped) = StatePoller::spawn(Duration::from_millis(1), move || {
            seen.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(20));
            false
        });
        std::thread::sleep(Duration::from_millis(30));

        poller.stop();
        let after_stop = calls.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(60));

        assert_eq!(calls.load(Ordering::SeqCst), after_stop);
    }

    #[test]
    fn stopping_the_poller_does_not_wait_out_the_interval() {
        let (poller, _stopped) = StatePoller::spawn(Duration::from_secs(60), || false);

        let started = Instant::now();
        poller.stop();

        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn only_stopped_and_error_states_are_terminal() {
        use super::state_poller::is_terminal_vm_state;

        let terminal: Vec<usize> = (0..8).filter(|&s| is_terminal_vm_state(s)).collect();

        assert_eq!(terminal, vec![0, 3]);
    }

    #[tokio::test]
    async fn completion_state_late_callback_after_receiver_drop_is_safe() {
        let (slot, rx) = completion_state::channel();
        drop(rx);
        // Simulate Objective-C invoking completion handler after a timeout or cancelled future.
        completion_state::complete(&slot, Ok(()));
        completion_state::complete(&slot, Err("late error".to_owned()));
    }

    #[tokio::test]
    async fn completion_state_delivers_once_and_ignores_duplicate() {
        let (slot, rx) = completion_state::channel();
        completion_state::complete(&slot, Ok(()));
        completion_state::complete(&slot, Err("duplicate".to_owned()));
        assert_eq!(rx.await.expect("receiver gets first result"), Ok(()));
    }
}
