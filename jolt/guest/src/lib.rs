#![cfg_attr(feature = "guest", no_std)]
extern crate alloc;

use ed25519_dalek::{Signature, VerifyingKey};
use jolt_inlines_sha2::Sha256;

const RECORD: usize = 200;
const SIGNED: usize = 136;
const STATE: usize = 168;

const IMAGE_ID: core::ops::Range<usize> = 0..32;
const ID: core::ops::Range<usize> = 32..64;
const SEQ: core::ops::Range<usize> = 64..72;
const CUR: core::ops::Range<usize> = 72..104;
const NEXT: core::ops::Range<usize> = 104..136;
const LAST_HASH: core::ops::Range<usize> = 136..168;

const R_ID: core::ops::Range<usize> = 0..32;
const R_SEQ: core::ops::Range<usize> = 32..40;
const R_CUR: core::ops::Range<usize> = 40..72;
const R_NEXT: core::ops::Range<usize> = 72..104;
const R_PRIOR: core::ops::Range<usize> = 104..136;
const R_SIG: core::ops::Range<usize> = 136..200;

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data)
}

fn validate(chain: &[u8], image_id: [u8; 32]) -> Result<[u8; STATE], &'static str> {
    if chain.is_empty() || chain.len() % RECORD != 0 {
        return Err("bad chain length");
    }
    let n = chain.len() / RECORD;
    let id: [u8; 32] = chain[R_ID].try_into().unwrap();
    let mut prev_hash = [0u8; 32];
    let mut prev_next = [0u8; 32];

    for j in 0..n {
        let seq = j as u64;
        let r = &chain[j * RECORD..(j + 1) * RECORD];
        let record_seq = u64::from_le_bytes(r[R_SEQ].try_into().unwrap());
        if record_seq != seq || r[R_ID] != id {
            return Err("bad sequence or identifier");
        }
        let cur: &[u8; 32] = r[R_CUR].try_into().unwrap();
        let next: &[u8; 32] = r[R_NEXT].try_into().unwrap();
        let prior: &[u8; 32] = r[R_PRIOR].try_into().unwrap();

        if seq == 0 {
            if *prior != [0u8; 32] || cur != &id {
                return Err("bad inception");
            }
        } else if *prior != prev_hash || sha256(cur) != prev_next {
            return Err("bad hash link or pre-rotation commitment");
        }

        let vk = VerifyingKey::from_bytes(cur).map_err(|_| "bad public key")?;
        let sig = Signature::from_bytes(r[R_SIG].try_into().unwrap());
        vk.verify_strict(&r[..SIGNED], &sig)
            .map_err(|_| "bad signature")?;

        prev_hash = sha256(r);
        prev_next = *next;
    }

    let last = &chain[(n - 1) * RECORD..n * RECORD];
    let mut out = [0u8; STATE];
    out[IMAGE_ID].copy_from_slice(&image_id);
    out[ID].copy_from_slice(&id);
    out[SEQ].copy_from_slice(&(n as u64 - 1).to_le_bytes());
    out[CUR].copy_from_slice(&last[R_CUR]);
    out[NEXT].copy_from_slice(&last[R_NEXT]);
    out[LAST_HASH].copy_from_slice(&prev_hash);
    Ok(out)
}

// max_trace_length is fixed at guest compile time. One event needs ~762k cycles,
// so 2^22 covers up to ~5 events in one proof. Raise it and rebuild for longer
// chains.
#[jolt::provable(heap_size = 1048576, stack_size = 1048576, max_trace_length = 4194304)]
fn validate_chain(chain: &[u8], image_id: [u8; 32]) -> alloc::vec::Vec<u8> {
    validate(chain, image_id).expect("invalid KEL").to_vec()
}
