//! Privilege-separated **Jail Broker** protocol, UID pool, `SCM_RIGHTS` transport, and server.

#[cfg(target_os = "linux")]
pub mod pinning;
pub mod protocol;
#[cfg(target_os = "linux")]
pub mod server;
#[cfg(unix)]
pub mod transport;
pub mod uid_pool;

#[cfg(target_os = "linux")]
pub use pinning::open_pinned_regular_file;
pub use protocol::{
    BrokerConfig, BrokerErrorKind, BrokerWireRequest, BrokerWireResponse, MAX_BROKER_FRAME_LEN,
    decode_broker_frame, encode_broker_frame, validate_broker_sandbox_id,
};
#[cfg(target_os = "linux")]
pub use server::{
    JailBroker, JailBrokerServer, JailedSpawnRequest, JailedSpawnResponse, SocketJailBrokerClient,
    run_broker_loop, run_broker_loop_with_spawner,
};
#[cfg(unix)]
pub use transport::{create_unix_socketpair, recv_msg_with_fds, send_msg_with_fds};
pub use uid_pool::UidPool;
