//! SEC-01 integration prototype. External security review is pending.
pub const SUITE: &str = "SPORA_LIBSIGNAL_0_108_V1";
mod client;
mod groups;
mod model;
mod provider;
mod signal;
mod vault;
pub use client::{Client, Prepared, Status};
pub mod transport;
pub use model::{Device, Invitation, InvitationBody, LocalMessage, Outgoing, SecureRoute};
#[cfg(test)]
mod crypto_tests;

mod retention;
mod storage;

/// Leave room for the supported clock difference at admission. Retries keep the original expiry.
pub(crate) fn outbound_expiry(now: i64) -> anyhow::Result<i64> {
    now.checked_add(spora_core::RETENTION_MS - 30_000)
        .ok_or_else(|| anyhow::anyhow!("outgoing expiry overflow"))
}

#[cfg(target_os = "android")]
mod android;

#[cfg(any(target_os = "android", test))]
mod mobile;
