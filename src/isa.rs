//! Shared with the offline assembler. Addresses are byte offsets, bit 15
//! adds the innermost repeat index times its stride.
pub const INDEX: u16 = 0x8000;
pub const SIG: u16 = 2048;
pub const TOKEN: u16 = 2304;
pub const CTX: u16 = 6400;
pub const SEED: u16 = 10564;
pub const TOKEN_LEN: u16 = 10596;
pub const CTX_LEN: u16 = 10600;
pub const RESUME: u16 = 10604;
pub const PROOF: u16 = 10624;
// Wide-arithmetic carry/borrow registers. Kept in the high scratch band that is
// free during both boot (above the loader keystream) and every runtime pass, so
// the decoded-program window below can grow without colliding with them.
pub const CARRY: u16 = 32752;
pub const BORROW: u16 = 32756;
pub const INPUT_LEN: u16 = 10612;
pub const MAGIC: &[u8; 8] = b"WVM3\0\0\0\0";
pub const HEADER: usize = 20;

// In the fresh token stage, the unused session area holds the machine inputs.
// These fields never enter the proof stage. With LOCAL_INPUT set the program
// derives MACHINE_HASH from the two strings; otherwise the host supplies it.
pub const DEVICE_ID: u16 = CTX;
pub const DEVICE_SERIAL: u16 = DEVICE_ID + 36;
pub const SERIAL_LEN: u16 = DEVICE_SERIAL + 12;
pub const LOCAL_INPUT: u16 = SERIAL_LEN + 4;
pub const MACHINE_HASH: u16 = LOCAL_INPUT + 4; // 20 bytes
const _: () = assert!(MACHINE_HASH + 20 <= SEED);
pub const PASSWORD: u16 = 27000;
pub const PASSWORD_LEN: u16 = 27256;
pub const STATUS: u16 = 29096;
pub const BITMASK: u16 = 29100;
pub const USERHASH: u16 = 29104; // 32 bytes
pub const VALID_UNTIL: u16 = 29144; // 8 bytes, local prepared login only
const _: () = {
    assert!(CTX_LEN + 4 <= RESUME && RESUME + 4 <= INPUT_LEN);
    assert!(USERHASH + 32 <= VALID_UNTIL && VALID_UNTIL + 8 <= CARRY);
};

macro_rules! opcodes {
    ($($name:ident),*) => {
        #[repr(u8)]
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        enum Op { $($name),* }
        $(pub const $name:u8=Op::$name as u8;)*
        #[cfg(test)]
        pub(crate) const ALL_OPS: &[u8] = &[$($name),*];
    }
}
opcodes!(
    END,
    REPEAT,
    REPEAT_VAR,
    BREAK_IF,
    REQUIRE,
    COPY,
    COPY_VAR,
    PUT,
    FILL,
    REV,
    SET,
    ADD,
    XOR,
    AND,
    SHR,
    SHL,
    ROR,
    MUL64,
    SUB64,
    SUB,
    MUL_ACC,
    CMOV,
    EQ,
    NONZERO,
    XOR_VEC,
    SCAN,
    READ_VAR,
    READ_INPUT,
    EQ32,
    LE32,
    ADD_CHECKED,
    // 64-bit lane helpers for the wide hash, and a host clock sample.
    ADD64,
    AND64,
    ROR64,
    SHR64,
    GETTIME,
    // Parameterized wide-word mixing with a bounded round count.
    MIX64,
    // Indirect load: copy aux bytes from a source whose offset is held in a
    // register (the mirror of PUT's indirect store). Plain data movement.
    GATHER,
    // Like READ_VAR, with the cursor and limit relative to guest scratch.
    READ_LOCAL
);

pub const LAB: &[u8] = b"bnet-crypt-vm/synthetic/v3";

/// Fixed input layout for the built-in loader. Only the decoded program
/// region is ever handed to the main interpreter.
pub mod loader {
    pub const PREFIX: usize = 1420;
    pub const NONCE: u16 = 1056;
    pub const TAG: u16 = 1080;
    pub const AUTH_LEN: u16 = 1096;
    pub const SIZE: u16 = 1100;
    pub const BLOCKS: u16 = 1104;
    pub const PROGRAM: u16 = 2048;
    pub const MAX_SIZE: usize = 16 * 1024;
    pub const MAX_IMAGE: usize = PREFIX + 24 + MAX_SIZE + 16;
    pub const DOMAIN: &[u8] = b"bnet-crypt-vm/ownership/v3";
}

/// Resolve indexed offsets and check every fixed span. The runtime checks
/// data-dependent spans separately after it reads the relevant registers.
#[inline(always)]
pub fn resolve(instruction: [u8; 8], index: usize) -> Option<(usize, usize, usize)> {
    if index > crate::MEMORY {
        return None;
    }
    let [op, aux, d0, d1, a0, a1, b0, b1] = instruction;
    let addr = |lo, hi| {
        let v = u16::from_le_bytes([lo, hi]);
        usize::from(v & !INDEX) + if v & INDEX == 0 { 0 } else { index }
    };
    let (d, a, b) = (addr(d0, d1), addr(a0, a1), addr(b0, b1));
    let n = aux as usize;
    // Widths include any register used for an indirect read. Variable
    // lengths are checked again after reading the register. Resolved
    // offsets are <= 32767 + MEMORY and static spans <= 65535.
    let w = n * 8;
    let (dst, src, rhs) = match op {
        END | REPEAT => (0, 0, 0),
        REQUIRE | BREAK_IF | SET => (4, 0, 0),
        REPEAT_VAR => (0, 4, 0),
        SCAN | READ_INPUT => (0, 4, 4),
        READ_VAR | READ_LOCAL => (8, 4, 4),
        COPY | REV => (b, b, 0),
        FILL => (b, 0, 0),
        COPY_VAR => (0, 0, 4),
        PUT | GATHER => (n, n, 4),
        SHR | SHL | ROR => (4, 4, 0),
        ROR64 | SHR64 => (8, 8, 0),
        GETTIME => (8, 0, 0),
        // d: 8-word state (in/out). a: 16-word input block. b: n round
        // constants (8 bytes each) followed by 12 single-byte rotation
        // and shift amounts.
        MIX64 => (64, 128, w + 12),
        ADD | XOR | AND | EQ32 | LE32 | ADD_CHECKED => (4, 4, 4),
        MUL64 | SUB64 | ADD64 | AND64 => (8, 8, 8),
        MUL_ACC => (w + 8, w, 8),
        SUB | XOR_VEC => (w, w, w),
        CMOV => (w, w, 4),
        EQ => (4, w, w),
        NONZERO => (4, w, 0),
        _ => return None,
    };
    if d + dst > crate::MEMORY || a + src > crate::MEMORY || b + rhs > crate::MEMORY {
        return None;
    }

    Some((d, a, b))
}
