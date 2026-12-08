//! Operator bearer-token config shared by the `ma-cli` daemon E2E tests.

use ma_cli::server::auth::hash_bearer_token;
use ma_core::config::{OperatorRole, OperatorTokenConfig};

/// Builds an operator token entry named `name` with `role` that accepts the bearer `raw`.
pub fn token_cfg(name: &str, role: OperatorRole, raw: &str) -> OperatorTokenConfig {
    OperatorTokenConfig {
        name: name.to_owned(),
        role,
        token_sha256: Some(hash_bearer_token(raw)),
        secret: None,
    }
}
