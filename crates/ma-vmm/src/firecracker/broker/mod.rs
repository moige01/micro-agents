//! Privilege-separated **Jail Broker** protocol, UID pool, `SCM_RIGHTS` transport, and server.

#[cfg(target_os = "linux")]
mod pinning;
mod protocol;
#[cfg(target_os = "linux")]
mod server;
#[cfg(unix)]
mod transport;
mod uid_pool;

#[cfg(target_os = "linux")]
pub use pinning::open_pinned_regular_file;
pub use protocol::{
    BrokerConfig, BrokerErrorKind, BrokerWireRequest, BrokerWireResponse, MAX_BROKER_FRAME_LEN,
    decode_broker_frame, encode_broker_frame, validate_broker_sandbox_id,
};
#[cfg(all(target_os = "linux", feature = "test-util"))]
pub use server::run_broker_loop_with_spawner;
#[cfg(target_os = "linux")]
pub use server::{
    JailBroker, JailBrokerServer, JailedSpawnRequest, JailedSpawnResponse, SocketJailBrokerClient,
    run_broker_loop,
};
#[cfg(unix)]
pub use transport::{create_unix_socketpair, recv_msg_with_fds, send_msg_with_fds};
pub use uid_pool::UidPool;
