#![forbid(unsafe_code)]
//! Bounded integer programs. No host imports, guest pointers or mutable code.
//!
//! Client: [`Vm::prepare_cookie`] once, then [`PreparedLogin::prove`] per login.
//! Server: [`Vm::challenge`], then [`PendingLogin::authorize`].
pub mod isa;
use isa::*;
use zeroize::Zeroizing;

const _: () = {
    assert!(usize::BITS >= 32);
    assert!(SIG + 256 <= TOKEN && TOKEN as usize + MAX_TOKEN <= CTX as usize);
    assert!(CTX as usize + 4 + LABEL.len() + 64 <= SEED as usize);
    assert!(SEED + 32 <= TOKEN_LEN);
    assert!(PROOF as usize + PROOF_SIZE <= PASSWORD as usize);
    assert!(PASSWORD_LEN + 4 <= STATUS && STATUS + 4 <= BITMASK);
    assert!(BITMASK + 4 <= USERHASH && USERHASH + 32 <= CARRY);
    assert!(CARRY + 4 <= BORROW && BORROW as usize + 4 <= MEMORY);
};

mod seal;
mod server;
mod startup;
pub use server::PendingLogin;
pub use startup::PreparedLogin;
#[cfg(feature = "lab")]
pub use session::Session;

pub const MEMORY: usize = 32768;
/// Largest cookie file accepted by [`Vm::prepare_cookie`].
pub const MAX_COOKIE: usize = 1024 * 1024;
/// Largest token accepted by [`PendingLogin::authorize`].
pub const MAX_TOKEN: usize = 4096;
pub const PROOF_SIZE: usize = 4125;
pub const MACHINE_HASH_SIZE: usize = 20;
pub const IMAGE: &[u8] = include_bytes!("../assets/ownership.wvm");
const PUBLIC: usize = PROOF as usize;
// Fixed protocol label bound into every proof next to nonce and exporter.
const LABEL: &[u8] = b"bnet-crypt-vm/login/v1";

/// Entitlement flags. Higher bits are unknown and always zero.
pub const HD: u32 = 1;
pub const BETA: u32 = 2;
pub const ROTW_DLC: u32 = 4;
const KNOWN_FLAGS: u32 = HD | BETA | ROTW_DLC;

pub const STATUS_OK: u32 = 0;
/// The file has no record for the game.
pub const STATUS_NO_ENTRY: u32 = 1;
/// No valid signature in the file, or the proof did not verify.
pub const STATUS_INVALID_SIGNATURE: u32 = 2;
/// The session has expired.
pub const STATUS_EXPIRED: u32 = 3;
/// The session belongs to another game.
pub const STATUS_WRONG_GAME_ID: u32 = 4;
/// The token could not be opened with this machine hash.
pub const STATUS_DECRYPT_FAILED: u32 = 5;
/// Malformed input, reused or timed-out challenge, or untrusted image.
pub const STATUS_INVALID: u32 = 6;
/// All login slots are in use. Retry later.
pub const STATUS_BUSY: u32 = 7;

/// Result of a successful [`PendingLogin::authorize`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Login {
    /// Known flags: [`HD`], [`BETA`], [`ROTW_DLC`].
    pub entitlements: u32,
    /// Persistent per-account id. Same account, same value.
    pub user_hash: [u8; 32],
}

mod session {
    /// Challenge values bound into one proof.
    #[derive(Clone, Copy)]
    pub struct Session {
        pub nonce: [u8; 32],
        pub exporter: [u8; 32],
    }
}
#[cfg(not(feature = "lab"))]
use session::Session;

// Output of one token-stage run. The decrypted scratch memory is dropped
// inside inspect_token; only these bounded values survive.
struct TokenInspection {
    status: u32,
    entitlements: u32,
    user_hash: [u8; 32],
    machine_hash: [u8; MACHINE_HASH_SIZE],
    valid_until: u64,
}

impl TokenInspection {
    fn accept(&self) -> Result<(), u32> {
        if self.status != STATUS_OK {
            Err(self.status)
        } else if self.user_hash == [0; 32] {
            Err(STATUS_INVALID)
        } else {
            Ok(())
        }
    }
}

pub struct Vm {
    // No writable view of the decoded program escapes construction.
    program: Zeroizing<Vec<u8>>,
    code_offset: usize,
    entry: [usize; 5],
    trusted_login: bool,
    capacity: server::Capacity,
    // Overridable wall clock (unix seconds) for the GETTIME opcode. None samples
    // the host at run time; a fixed value makes expiry checks deterministic in tests.
    now: Option<u64>,
}

#[cfg(not(target_arch = "wasm32"))]
fn host_unix_seconds() -> Option<u64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}
#[cfg(target_arch = "wasm32")]
fn host_unix_seconds() -> Option<u64> {
    None
}

impl Vm {
    /// Load the program bundled in this crate.
    pub fn embedded() -> Option<Self> {
        Self::load(IMAGE)
    }

    /// Open an image. Logins only work with the bundled image.
    pub fn load(image: &[u8]) -> Option<Self> {
        let mut vm = Self::decode(seal::open(image, loader::DOMAIN)?)?;
        vm.trusted_login = image == IMAGE;
        Some(vm)
    }

    #[cfg(feature = "lab")]
    pub fn synthetic(image: &[u8]) -> Option<Self> {
        let mut vm = Self::decode(seal::open(image, LAB)?)?;
        vm.trusted_login = true;
        Some(vm)
    }

    fn decode(program: Zeroizing<Vec<u8>>) -> Option<Self> {
        let header = program.get(..HEADER)?;
        if &header[..8] != MAGIC {
            return None;
        }
        let field = |i| u16::from_le_bytes([header[i], header[i + 1]]) as usize;
        let code_offset = HEADER + field(8);
        let (code, tail) = program.get(code_offset..)?.as_chunks::<8>();
        let entry = [field(10), field(12), field(14), field(16), field(18)];
        if code_offset > HEADER + SIG as usize
            || !tail.is_empty()
            || entry.iter().any(|&i| i >= code.len())
        {
            return None;
        }
        Some(Self {
            program,
            code_offset,
            entry,
            trusted_login: false,
            capacity: server::Capacity::default(),
            now: None,
        })
    }
    /// Pin the clock seen by the GETTIME opcode (unix seconds). Test/lab only.
    #[cfg(any(test, feature = "lab"))]
    pub fn set_clock(&mut self, unix_seconds: u64) {
        self.now = Some(unix_seconds);
    }
    fn trusted(&self) -> Result<(), u32> {
        if self.trusted_login {
            Ok(())
        } else {
            Err(STATUS_INVALID)
        }
    }
    fn memory(&self) -> Zeroizing<Vec<u8>> {
        let mut m = Zeroizing::new(vec![0; MEMORY]);
        let data = &self.program[HEADER..self.code_offset];
        m[..data.len()].copy_from_slice(data);
        m
    }
    fn execute(&self, op: usize, m: &mut [u8]) -> Option<()> {
        self.run(op, m, &[])
    }
    fn run(&self, op: usize, m: &mut [u8], input: &[u8]) -> Option<()> {
        if input.len() > MAX_COOKIE || m.len() != MEMORY {
            return None;
        }
        let mut machine = Machine {
            m,
            input,
            code: self.program[self.code_offset..].as_chunks::<8>().0,
            // The token stage has a separate work budget.
            // Raw-file requests add fuel proportional to the bounded input for
            // field scans and multiple candidate gates.
            fuel: if op == 4 || cfg!(feature = "lab") && op == 0 {
                24_000_000
            } else {
                8_000_000 + 64 * input.len() as u32
            },
            now: self.now,
        };
        // A loop break is not a successful top-level return.
        (!machine.block(*self.entry.get(op)?, 0, 0)?).then_some(())
    }
    // Select the first usable record. The state keeps the signature private.
    fn checked_cookie(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, u32> {
        if !(1..=MAX_COOKIE).contains(&bytes.len()) {
            return Err(STATUS_INVALID);
        }
        let mut m = self.memory();
        put32(&mut m, INPUT_LEN as usize, bytes.len() as u32);
        put32(&mut m, STATUS as usize, u32::MAX);
        match (self.run(3, &mut m, bytes), get32(&m, STATUS as usize)) {
            (Some(()), STATUS_OK) => Ok(m),
            (None, code @ (STATUS_NO_ENTRY | STATUS_INVALID_SIGNATURE)) => Err(code),
            _ => Err(STATUS_INVALID),
        }
    }
    fn finish(
        &self,
        mut m: Zeroizing<Vec<u8>>,
        ctx: &Session,
        seed: Option<[u8; 32]>,
    ) -> Option<[u8; PROOF_SIZE]> {
        session(&mut m, ctx);
        let dst = &mut m[SEED as usize..][..32];
        match seed {
            None => getrandom::fill(dst).ok()?,
            Some(bytes) => dst.copy_from_slice(&bytes),
        }
        self.execute(1, &mut m)?;
        m[PUBLIC..][..PROOF_SIZE].try_into().ok()
    }
    // Verify the proof for this session. A non-empty token must also be the
    // token the proof was made for.
    fn check_with_token(&self, proof: &[u8], ctx: &Session, token: &[u8]) -> Option<()> {
        if proof.len() != PROOF_SIZE || proof[0] != 2 || token.len() > MAX_TOKEN {
            return None;
        }
        let mut m = self.memory();
        m[PUBLIC..][..PROOF_SIZE].copy_from_slice(proof);
        m[TOKEN as usize..][..token.len()].copy_from_slice(token);
        put32(&mut m, TOKEN_LEN as usize, token.len() as u32);
        session(&mut m, ctx);
        self.execute(2, &mut m)
    }
    // Run the token stage in fresh memory. Signature and proof state never
    // enter it; the passphrase and plaintext never leave it.
    fn inspect_token(&self, token: &[u8], input: impl FnOnce(&mut [u8])) -> Option<TokenInspection> {
        if !(1..=MAX_TOKEN).contains(&token.len()) {
            return None;
        }
        let mut m = self.memory();
        m[TOKEN as usize..][..token.len()].copy_from_slice(token);
        put32(&mut m, TOKEN_LEN as usize, token.len() as u32);
        input(&mut m);
        put32(&mut m, STATUS as usize, u32::MAX);
        self.execute(4, &mut m)?;
        let status = get32(&m, STATUS as usize);
        if !matches!(
            status,
            STATUS_OK | STATUS_EXPIRED | STATUS_WRONG_GAME_ID | STATUS_DECRYPT_FAILED
        ) {
            return None;
        }
        Some(TokenInspection {
            status,
            entitlements: get32(&m, BITMASK as usize) & KNOWN_FLAGS,
            user_hash: m[USERHASH as usize..][..32].try_into().ok()?,
            machine_hash: m[MACHINE_HASH as usize..][..MACHINE_HASH_SIZE].try_into().ok()?,
            valid_until: get64(&m, VALID_UNTIL as usize),
        })
    }
}

/// Diagnostics for private test suites. Not part of the login API.
#[cfg(feature = "lab")]
impl Vm {
    fn checked_parts(&self, token: &[u8], sig: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if sig.len() != 256 || !(1..=MAX_TOKEN).contains(&token.len()) {
            return None;
        }
        let mut m = self.memory();
        m[SIG as usize..][..256].copy_from_slice(sig);
        m[TOKEN as usize..][..token.len()].copy_from_slice(token);
        put32(&mut m, TOKEN_LEN as usize, token.len() as u32);
        self.execute(0, &mut m)?;
        Some(m)
    }
    pub fn check_signature(&self, token: &[u8], sig: &[u8]) -> bool {
        self.checked_parts(token, sig).is_some()
    }
    pub fn check_cookie_signature(&self, bytes: &[u8]) -> bool {
        self.checked_cookie(bytes).is_ok()
    }
    pub fn prove(&self, token: &[u8], sig: &[u8], ctx: &Session) -> Option<[u8; PROOF_SIZE]> {
        self.finish(self.checked_parts(token, sig)?, ctx, None)
    }
    pub fn prove_cookie(&self, bytes: &[u8], ctx: &Session) -> Option<[u8; PROOF_SIZE]> {
        self.finish(self.checked_cookie(bytes).ok()?, ctx, None)
    }
    pub fn test_proof(
        image: &[u8],
        token: &[u8],
        sig: &[u8],
        ctx: &Session,
        seed: [u8; 32],
    ) -> Option<[u8; PROOF_SIZE]> {
        let vm = Self::synthetic(image)?;
        vm.finish(vm.checked_parts(token, sig)?, ctx, Some(seed))
    }
    /// Proof only: returns the proven token digest.
    pub fn verify(&self, proof: &[u8], ctx: &Session) -> Option<[u8; 28]> {
        self.check_with_token(proof, ctx, &[])?;
        proof[1..29].try_into().ok()
    }
    /// Client startup from separate token and signature.
    pub fn prepare_parts(
        &self,
        token: &[u8],
        sig: &[u8],
        machine_guid: &str,
        volume_serial: &str,
    ) -> Result<PreparedLogin<'_>, u32> {
        self.prepare(machine_guid, volume_serial, || {
            self.checked_parts(token, sig).ok_or(STATUS_INVALID_SIGNATURE)
        })
    }
}

// Length-prefixed label, nonce and exporter. Hashed by the proof program.
fn session(m: &mut [u8], ctx: &Session) {
    let p = CTX as usize;
    let n = LABEL.len();
    put32(m, p, n as u32);
    m[p + 4..][..n].copy_from_slice(LABEL);
    m[p + 4 + n..][..32].copy_from_slice(&ctx.nonce);
    m[p + 36 + n..][..32].copy_from_slice(&ctx.exporter);
    put32(m, CTX_LEN as usize, (n + 68) as u32);
}

fn get32(m: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(m[i..][..4].try_into().unwrap())
}
fn get64(m: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(m[i..][..8].try_into().unwrap())
}
fn put32(m: &mut [u8], i: usize, x: u32) {
    m[i..][..4].copy_from_slice(&x.to_le_bytes())
}
fn put64(m: &mut [u8], i: usize, x: u64) {
    m[i..][..8].copy_from_slice(&x.to_le_bytes())
}

struct Machine<'a> {
    m: &'a mut [u8],
    input: &'a [u8],
    code: &'a [[u8; 8]],
    fuel: u32,
    now: Option<u64>,
}
impl Machine<'_> {
    // Every call targets an earlier block. No branches to a computed PC.
    fn block(&mut self, start: usize, index: usize, depth: u8) -> Option<bool> {
        if depth >= 16 || index > MEMORY || self.m.len() != MEMORY {
            return None;
        }
        for &instruction in self.code.get(start..)? {
            let [op, aux, ..] = instruction;
            self.fuel = self.fuel.checked_sub(1)?;
            let (d, a, b) = resolve(instruction, index)?;
            let m = &mut *self.m;
            let n = aux as usize;
            if matches!(op, SUB | CMOV | EQ | NONZERO | XOR_VEC | MUL_ACC) {
                self.fuel = self.fuel.checked_sub(n as u32)?;
            }
            // One compression does ~n rounds of several lane operations each.
            // The key-stretch pass issues tens of thousands of these.
            if op == MIX64 {
                self.fuel = self.fuel.checked_sub(4 * n as u32)?;
            }
            match op {
                END => return Some(false),
                REQUIRE => {
                    if get32(m, d) == 0 {
                        return None;
                    }
                }
                BREAK_IF => {
                    if get32(m, d) != 0 {
                        return Some(true);
                    }
                }
                // A scan must consume the entire bounded interval. A successful
                // iteration advances its cursor, even for an empty payload.
                SCAN => {
                    let mut pos = get32(m, a);
                    let limit = get32(m, b);
                    if d >= start || pos > limit || limit as usize > self.input.len() {
                        return None;
                    }
                    while pos < limit {
                        if self.block(d, 0, depth + 1)? {
                            return None;
                        }
                        let next = get32(self.m, a);
                        if next <= pos || next > limit {
                            return None;
                        }
                        pos = next;
                    }
                }
                READ_VAR | READ_LOCAL => {
                    let mut pos = get32(m, a) as usize;
                    let source = if op == READ_VAR { self.input } else { &m[..] };
                    let bounded = source.get(..get32(m, b) as usize)?;
                    let mut value = 0u64;
                    for shift in (0..64).step_by(7) {
                        let byte = *bounded.get(pos)?;
                        pos += 1;
                        if shift == 63 && byte > 1 {
                            return None;
                        }
                        value |= u64::from(byte & 127) << shift;
                        if byte & 128 == 0 {
                            break;
                        }
                    }
                    put64(m, d, value);
                    put32(m, a, pos as u32);
                }
                READ_INPUT => {
                    let pos = get32(m, a) as usize;
                    let len = get32(m, b) as usize;
                    let bytes = self.input.get(pos..)?.get(..len)?;
                    self.fuel = self.fuel.checked_sub(len.div_ceil(64) as u32)?;
                    m.get_mut(d..)?.get_mut(..len)?.copy_from_slice(bytes);
                }
                EQ32 => put32(m, d, u32::from(get32(m, a) == get32(m, b))),
                LE32 => put32(m, d, u32::from(get32(m, a) <= get32(m, b))),
                ADD_CHECKED => put32(m, d, get32(m, a).checked_add(get32(m, b))?),
                REPEAT | REPEAT_VAR => {
                    let count = if op == REPEAT {
                        a
                    } else {
                        get32(m, a) as usize
                    };
                    // An optional smaller bound can constrain a variable repeat.
                    if d >= start || count > 128 || (op == REPEAT_VAR && b != 0 && count > b) {
                        return None;
                    }
                    for i in 0..count {
                        if self.block(d, i * if n == 0 { 256 } else { n }, depth + 1)? {
                            break;
                        }
                    }
                }
                COPY | REV | FILL => {
                    self.fuel = self.fuel.checked_sub(b.div_ceil(64) as u32)?;
                    if op == FILL {
                        m[d..][..b].fill(aux)
                    } else {
                        m.copy_within(a..a + b, d);
                        if op == REV {
                            m[d..][..b].reverse()
                        }
                    }
                }
                COPY_VAR => {
                    let len = get32(m, b) as usize;
                    if len > m.len().checked_sub(a.max(d))? {
                        return None;
                    }
                    self.fuel = self.fuel.checked_sub(len.div_ceil(64) as u32)?;
                    m.copy_within(a..a + len, d)
                }
                PUT => {
                    let off = get32(m, b) as usize;
                    if off > m.len().checked_sub(d + n)? {
                        return None;
                    }
                    self.fuel = self.fuel.checked_sub(n.div_ceil(64) as u32)?;
                    m.copy_within(a..a + n, d + off)
                }
                GATHER => {
                    let off = get32(m, b) as usize;
                    if off > m.len().checked_sub(a + n)? {
                        return None;
                    }
                    self.fuel = self.fuel.checked_sub(n.div_ceil(64) as u32)?;
                    m.copy_within(a + off..a + off + n, d)
                }
                SET => put32(m, d, a as u32),
                ADD => put32(m, d, get32(m, a).wrapping_add(get32(m, b))),
                XOR => put32(m, d, get32(m, a) ^ get32(m, b)),
                AND => put32(m, d, get32(m, a) & get32(m, b)),
                SHR => put32(m, d, get32(m, a).checked_shr(b as u32)?),
                SHL => put32(m, d, get32(m, a).checked_shl(b as u32)?),
                ROR => put32(m, d, get32(m, a).rotate_right(b as u32)),
                MUL64 => put64(m, d, get64(m, a).wrapping_mul(get64(m, b))),
                SUB64 => put64(m, d, get64(m, a).wrapping_sub(get64(m, b))),
                ADD64 => put64(m, d, get64(m, a).wrapping_add(get64(m, b))),
                AND64 => put64(m, d, get64(m, a) & get64(m, b)),
                ROR64 => put64(m, d, get64(m, a).rotate_right(b as u32)),
                SHR64 => put64(m, d, get64(m, a).checked_shr(b as u32)?),
                GETTIME => {
                    let now = match self.now {
                        Some(v) => v,
                        None => host_unix_seconds()?,
                    };
                    self.now = Some(now);
                    put64(m, d, now);
                }
                SUB => {
                    let mut borrow = 0;
                    for j in (0..n * 8).step_by(8) {
                        let w = (get64(m, a + j) as u128)
                            .wrapping_sub(get64(m, b + j) as u128 + borrow);
                        put64(m, d + j, w as u64);
                        borrow = w >> 127;
                    }
                    put32(m, BORROW as usize, borrow as u32);
                }
                MUL_ACC => {
                    // Add scalar * vector to a sliding (n+1)-word accumulator.
                    // Carry from the previous row enters at the high word.
                    let scalar = get64(m, b) as u128;
                    let mut carry = 0;
                    for j in (0..n * 8).step_by(8) {
                        let w = scalar * get64(m, a + j) as u128 + get64(m, d + j) as u128 + carry;
                        put64(m, d + j, w as u64);
                        carry = w >> 64;
                    }
                    let h = d + n * 8;
                    let sum = get64(m, h) as u128 + carry + get32(m, CARRY as usize) as u128;
                    put64(m, h, sum as u64);
                    put32(m, CARRY as usize, (sum >> 64) as u32);
                }
                CMOV => {
                    let mask = 0u64.wrapping_sub((get32(m, b) & 1) as u64);
                    for j in (0..n * 8).step_by(8) {
                        put64(
                            m,
                            d + j,
                            (get64(m, d + j) & !mask) | (get64(m, a + j) & mask),
                        );
                    }
                }
                EQ | NONZERO => {
                    let mut diff = 0;
                    for j in 0..n * 8 {
                        diff |= m[a + j] ^ if op == EQ { m[b + j] } else { 0 }
                    }
                    put32(m, d, u32::from((diff == 0) == (op == EQ)));
                }
                XOR_VEC => {
                    for j in (0..n * 8).step_by(8) {
                        put64(m, d + j, get64(m, a + j) ^ get64(m, b + j))
                    }
                }
                // A rolling window keeps temporary storage independent of round count.
                MIX64 => {
                    if !(16..=128).contains(&n) {
                        return None;
                    }
                    let mut sched = Zeroizing::new([0u64; 16]);
                    for (t, word) in sched.iter_mut().enumerate() {
                        *word = get64(m, a + t * 8);
                    }
                    let rot = b + n * 8;
                    let r = |i: usize| m[rot + i] as u32;
                    let (lo0, lo1, lo2) = (r(0), r(1), r(2));
                    let (up0, up1, up2) = (r(3), r(4), r(5));
                    let (e0a, e0b, e0s) = (r(6), r(7), r(8));
                    let (e1a, e1b, e1s) = (r(9), r(10), r(11));
                    let mut v = Zeroizing::new([0u64; 8]);
                    for (i, word) in v.iter_mut().enumerate() {
                        *word = get64(m, d + i * 8);
                    }
                    let [
                        mut va,
                        mut vb,
                        mut vc,
                        mut vd,
                        mut ve,
                        mut vf,
                        mut vg,
                        mut vh,
                    ] = *v;
                    for t in 0..n {
                        if t >= 16 {
                            let x = sched[(t - 15) & 15];
                            let m0 = x.rotate_right(e0a) ^ x.rotate_right(e0b) ^ (x >> (e0s & 63));
                            let y = sched[(t - 2) & 15];
                            let m1 = y.rotate_right(e1a) ^ y.rotate_right(e1b) ^ (y >> (e1s & 63));
                            sched[t & 15] = sched[t & 15]
                                .wrapping_add(m0)
                                .wrapping_add(sched[(t - 7) & 15])
                                .wrapping_add(m1);
                        }
                        let k = get64(m, b + t * 8);
                        let upper =
                            ve.rotate_right(up0) ^ ve.rotate_right(up1) ^ ve.rotate_right(up2);
                        let ch = (ve & vf) ^ (!ve & vg);
                        let t1 = vh
                            .wrapping_add(upper)
                            .wrapping_add(ch)
                            .wrapping_add(k)
                            .wrapping_add(sched[t & 15]);
                        let lower =
                            va.rotate_right(lo0) ^ va.rotate_right(lo1) ^ va.rotate_right(lo2);
                        let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
                        let t2 = lower.wrapping_add(maj);
                        vh = vg;
                        vg = vf;
                        vf = ve;
                        ve = vd.wrapping_add(t1);
                        vd = vc;
                        vc = vb;
                        vb = va;
                        va = t1.wrapping_add(t2);
                    }
                    for (i, add) in [va, vb, vc, vd, ve, vf, vg, vh].into_iter().enumerate() {
                        put64(m, d + i * 8, v[i].wrapping_add(add));
                    }
                }
                _ => return None,
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_depth_and_cycles_fail_closed() {
        let mut m = [0; MEMORY];
        let mut machine = Machine {
            m: &mut m,
            input: &[],
            code: &[[END; 8], [REPEAT, 1, 1, 0, 1, 0, 0, 0]],
            fuel: 1,
            now: Some(0),
        };
        assert_eq!(machine.block(0, 0, 16), None);
        assert_eq!(machine.block(1, 0, 0), None);
        assert_eq!(machine.block(0, 0, 0), None);
    }
}

#[cfg(test)]
mod isolation_tests;
