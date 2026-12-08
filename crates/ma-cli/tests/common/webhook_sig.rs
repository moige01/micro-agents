//! GitHub-style webhook signatures shared by the `ma-cli` webhook E2E tests.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// Signs `body` with `secret` as an `X-Hub-Signature-256` value (`sha256=<hex>`).
pub fn sign_hmac(secret: &[u8], body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}
