//! Server side: one challenge per connection, one authorize per challenge.
use super::*;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Per shared VM. Refuse excess work rather than queueing sensitive inputs.
pub(super) struct Capacity {
    active: AtomicUsize,
    limit: NonZeroUsize,
}
impl Default for Capacity {
    fn default() -> Self {
        static LIMIT: std::sync::OnceLock<NonZeroUsize> = std::sync::OnceLock::new();
        let limit = *LIMIT
            .get_or_init(|| std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN));
        Self {
            active: AtomicUsize::new(0),
            limit,
        }
    }
}
pub(super) struct Slot<'a>(&'a AtomicUsize);
impl Capacity {
    pub(super) fn acquire(&self) -> Option<Slot<'_>> {
        self.active
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < self.limit.get()).then(|| n + 1)
            })
            .ok()?;
        Some(Slot(&self.active))
    }
}
impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One login attempt on one connection.
#[must_use]
pub struct PendingLogin<'a> {
    server: &'a Vm,
    session: Session,
    deadline: Instant,
    consumed: bool,
}

impl Vm {
    /// Maximum concurrent logins on this instance. Default: CPU count.
    pub fn set_login_limit(&mut self, limit: NonZeroUsize) {
        self.capacity.limit = limit;
    }

    /// Start a login for a new TLS connection. `exporter` is the connection's
    /// 32-byte TLS exporter value. Send `nonce()` to the client.
    pub fn challenge(&self, exporter: [u8; 32], ttl: Duration) -> Option<PendingLogin<'_>> {
        if ttl.is_zero() {
            return None;
        }
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).ok()?;
        Some(PendingLogin {
            server: self,
            session: Session { nonce, exporter },
            deadline: Instant::now().checked_add(ttl)?,
            consumed: false,
        })
    }
}

impl PendingLogin<'_> {
    /// Send this to the client.
    pub fn nonce(&self) -> [u8; 32] {
        self.session.nonce
    }

    /// Check what the client sent: the proof, the encrypted token and the
    /// machine hash. Verifies the proof, that it was made for this token,
    /// then opens the token and checks expiry and game id.
    /// Single use: any second call fails. Err is a `STATUS_*` code.
    pub fn authorize(
        &mut self,
        proof: &[u8],
        token: &[u8],
        machine_hash: &[u8],
    ) -> Result<Login, u32> {
        if std::mem::replace(&mut self.consumed, true) || self.timed_out() {
            return Err(STATUS_INVALID);
        }
        let vm = self.server;
        vm.trusted()?;
        let machine_hash: &[u8; MACHINE_HASH_SIZE] =
            machine_hash.try_into().map_err(|_| STATUS_INVALID)?;
        if proof.len() != PROOF_SIZE || !(1..=MAX_TOKEN).contains(&token.len()) {
            return Err(STATUS_INVALID);
        }
        let _slot = vm.capacity.acquire().ok_or(STATUS_BUSY)?;
        vm.check_with_token(proof, &self.session, token)
            .ok_or(STATUS_INVALID_SIGNATURE)?;
        if self.timed_out() {
            return Err(STATUS_INVALID);
        }
        let checked = vm
            .inspect_token(token, |m| {
                m[MACHINE_HASH as usize..][..MACHINE_HASH_SIZE].copy_from_slice(machine_hash)
            })
            .ok_or(STATUS_INVALID)?;
        checked.accept()?;
        if self.timed_out() {
            return Err(STATUS_INVALID);
        }
        Ok(Login {
            entitlements: checked.entitlements,
            user_hash: checked.user_hash,
        })
    }

    fn timed_out(&self) -> bool {
        Instant::now() >= self.deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capacity_is_released_on_drop() {
        let c = Capacity {
            active: AtomicUsize::new(0),
            limit: NonZeroUsize::MIN,
        };
        let slot = c.acquire().unwrap();
        assert!(c.acquire().is_none());
        drop(slot);
        assert!(c.acquire().is_some());
    }
}
