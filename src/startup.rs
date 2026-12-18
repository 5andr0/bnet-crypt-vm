//! Client side: open the cookie file once, prove per login.
use super::*;

// The literal hyphenated GUID without braces and a canonical unsigned decimal
// serial. No case changes, trimming or hex serials.
fn valid_device(guid: &str, serial: &str) -> bool {
    guid.len() == 36
        && guid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        && (1..=10).contains(&serial.len())
        && (serial.len() == 1 || !serial.starts_with('0'))
        && serial.bytes().all(|b| b.is_ascii_digit())
        && serial.parse::<u32>().is_ok()
}

/// A checked session for this game run. The signature stays in here and is
/// only ever used to make proofs.
#[must_use]
pub struct PreparedLogin<'a> {
    vm: &'a Vm,
    signature: Zeroizing<Vec<u8>>,
    token: Vec<u8>,
    token_digest: [u8; 28],
    machine_hash: [u8; MACHINE_HASH_SIZE],
    valid_until: u64,
    entitlements: u32,
}

impl PreparedLogin<'_> {
    /// Known flags: [`HD`], [`BETA`], [`ROTW_DLC`].
    pub fn entitlements(&self) -> u32 {
        self.entitlements
    }

    /// The encrypted token. Send it to the server.
    pub fn token(&self) -> &[u8] {
        &self.token
    }

    /// Hash of MachineGuid and volume serial. Send it to the server.
    pub fn machine_hash(&self) -> [u8; MACHINE_HASH_SIZE] {
        self.machine_hash
    }

    /// Answer one server challenge. Fails once the session has expired.
    pub fn prove(&self, nonce: [u8; 32], exporter: [u8; 32]) -> Option<[u8; PROOF_SIZE]> {
        let mut m = self.vm.memory();
        m[SIG as usize..][..256].copy_from_slice(&self.signature);
        m[PUBLIC + 1..PUBLIC + 29].copy_from_slice(&self.token_digest);
        put64(&mut m, VALID_UNTIL as usize, self.valid_until);
        put32(&mut m, RESUME as usize, 1);
        self.vm.finish(m, &Session { nonce, exporter }, None)
    }
}

impl Vm {
    /// Call once at game start with the cookie file bytes, the MachineGuid
    /// (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) and the volume serial as a
    /// decimal string. Checks signature, expiry and game id. Err is a
    /// `STATUS_*` code.
    pub fn prepare_cookie(
        &self,
        file: &[u8],
        machine_guid: &str,
        volume_serial: &str,
    ) -> Result<PreparedLogin<'_>, u32> {
        self.prepare(machine_guid, volume_serial, || self.checked_cookie(file))
    }

    pub(super) fn prepare(
        &self,
        machine_guid: &str,
        volume_serial: &str,
        select: impl FnOnce() -> Result<Zeroizing<Vec<u8>>, u32>,
    ) -> Result<PreparedLogin<'_>, u32> {
        self.trusted()?;
        if !valid_device(machine_guid, volume_serial) {
            return Err(STATUS_INVALID);
        }
        let _slot = self.capacity.acquire().ok_or(STATUS_BUSY)?;
        let state = select()?;
        let len = get32(&state, TOKEN_LEN as usize) as usize;
        let token = state[TOKEN as usize..CTX as usize]
            .get(..len)
            .ok_or(STATUS_INVALID)?;
        let token_digest = state[PUBLIC + 1..PUBLIC + 29]
            .try_into()
            .map_err(|_| STATUS_INVALID)?;
        let checked = self
            .inspect_token(token, |m| {
                m[DEVICE_ID as usize..][..36].copy_from_slice(machine_guid.as_bytes());
                m[DEVICE_SERIAL as usize..][..volume_serial.len()]
                    .copy_from_slice(volume_serial.as_bytes());
                put32(m, SERIAL_LEN as usize, volume_serial.len() as u32);
                put32(m, LOCAL_INPUT as usize, 1);
            })
            .ok_or(STATUS_INVALID)?;
        checked.accept()?;
        Ok(PreparedLogin {
            vm: self,
            signature: Zeroizing::new(state[SIG as usize..][..256].to_vec()),
            token: token.to_vec(),
            token_digest,
            machine_hash: checked.machine_hash,
            valid_until: checked.valid_until,
            entitlements: checked.entitlements,
        })
    }
}
