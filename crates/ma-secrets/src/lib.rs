//! Host-side Secret storage providers, Sentinel Tokens, and Credential Profile resolution.

pub mod master_key;
pub mod permissions;
pub mod profiles;
pub mod provider;
pub mod sentinel;

pub use master_key::MasterKey;
pub use profiles::{CredentialResolver, ResolvedProfile};
pub use provider::{EncryptedFileSecretProvider, EnvFileSecretProvider};
pub use sentinel::SentinelToken;
