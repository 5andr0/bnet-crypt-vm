//! Boot from a fixed, crate-owned interpreter program. Never accept a bootstrap,
//! address or size from a peer. No code bytes are executable native memory.
use super::{Vm, isa::loader::*, put32};
use zeroize::Zeroizing;

// The loader decrypts the program into m[PROGRAM..PROGRAM+MAX_SIZE]. That window
// must stay below the lowest scratch the boot stage still needs up there: its
// keystream block (STATE/STREAM, ~21900). CARRY/BORROW now live even
// higher, in the top band, so they no longer bound this; 20480 keeps a margin.
const _: () = {
    assert!(MAX_SIZE.div_ceil(128) <= 128);
    assert!(PROGRAM as usize + MAX_SIZE.next_multiple_of(128) <= 20480);
};

pub fn open(image: &[u8], domain: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    // Use the immutable prefix bundled with this crate for all loads.
    let boot_bytes = super::IMAGE.get(..PREFIX)?;
    let envelope = image.strip_prefix(boot_bytes)?;
    let (nonce, body) = envelope.split_first_chunk::<24>()?;
    let (data, tag) = body.split_last_chunk::<16>()?;
    if data.is_empty() || data.len() > MAX_SIZE || domain.len() > 32 || domain.len() <= 16 {
        return None;
    }
    // Build the input frame without exposing writable host memory.
    let mut input = vec![0; 32 + data.len().next_multiple_of(16) + 16];
    input[..domain.len()].copy_from_slice(domain);
    input[32..][..data.len()].copy_from_slice(data);
    let footer = input.len() - 16;
    input[footer..][..8].copy_from_slice(&(domain.len() as u64).to_le_bytes());
    input[footer + 8..].copy_from_slice(&(data.len() as u64).to_le_bytes());
    let boot = Vm::decode(Zeroizing::new(boot_bytes.to_vec()))?;
    let mut m = boot.memory();
    m[NONCE as usize..][..24].copy_from_slice(nonce);
    m[TAG as usize..][..16].copy_from_slice(tag);
    put32(&mut m, AUTH_LEN as usize, input.len() as u32);
    put32(&mut m, SIZE as usize, data.len() as u32);
    put32(&mut m, BLOCKS as usize, data.len().div_ceil(64) as u32);
    boot.run(0, &mut m, &input)?;
    Some(Zeroizing::new(m[PROGRAM as usize..][..data.len()].to_vec()))
}
