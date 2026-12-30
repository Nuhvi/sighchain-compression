use ed25519_dalek::{Signature, VerifyingKey};
use risc0_zkvm::{guest::env, Digest};
use sha2::{Digest as _, Sha256};

const RECORD: usize = 200;
const SIGNED: usize = 136;
const STATE: usize = 168;

const IMAGE_ID: std::ops::Range<usize> = 0..32;
const ID: std::ops::Range<usize> = 32..64;
const SEQ: std::ops::Range<usize> = 64..72;
const CUR: std::ops::Range<usize> = 72..104;
const NEXT: std::ops::Range<usize> = 104..136;
const LAST_HASH: std::ops::Range<usize> = 136..168;

const R_ID: std::ops::Range<usize> = 0..32;
const R_SEQ: std::ops::Range<usize> = 32..40;
const R_CUR: std::ops::Range<usize> = 40..72;
const R_NEXT: std::ops::Range<usize> = 72..104;
const R_PRIOR: std::ops::Range<usize> = 104..136;
const R_SIG: std::ops::Range<usize> = 136..200;

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Validate a contiguous slice of events.
///
/// With no `prev_journal`, the chain must start at sequence 0 (a one-shot proof
/// over a single event or a compressed history). With a `prev_journal`, the
/// chain must start at the next sequence number and the guest verifies the
/// previous proof as a RISC Zero assumption before continuing from its state.
fn validate(
    chain: &[u8],
    prev_journal: &[u8],
    image_id: [u8; 32],
) -> Result<[u8; STATE], &'static str> {
    if chain.is_empty() || chain.len() % RECORD != 0 {
        return Err("bad chain length");
    }
    let n = chain.len() / RECORD;

    let (id, start_seq, mut prev_hash, mut prev_next) = if prev_journal.is_empty() {
        let first = &chain[..RECORD];
        let id: [u8; 32] = first[R_ID].try_into().unwrap();
        (id, 0u64, [0u8; 32], [0u8; 32])
    } else {
        if prev_journal.len() != STATE {
            return Err("bad previous journal length");
        }
        if prev_journal[IMAGE_ID] != image_id {
            return Err("previous proof image id mismatch");
        }

        // Bind the previous state to a valid receipt from this same guest.
        env::verify(Digest::from(image_id), prev_journal).unwrap();

        let id: [u8; 32] = prev_journal[ID].try_into().unwrap();
        let seq = u64::from_le_bytes(prev_journal[SEQ].try_into().unwrap()) + 1;
        let prev_hash: [u8; 32] = prev_journal[LAST_HASH].try_into().unwrap();
        let prev_next: [u8; 32] = prev_journal[NEXT].try_into().unwrap();
        (id, seq, prev_hash, prev_next)
    };

    for j in 0..n {
        let seq = start_seq + j as u64;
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
    out[SEQ].copy_from_slice(&(start_seq + n as u64 - 1).to_le_bytes());
    out[CUR].copy_from_slice(&last[R_CUR]);
    out[NEXT].copy_from_slice(&last[R_NEXT]);
    out[LAST_HASH].copy_from_slice(&prev_hash);
    Ok(out)
}

fn main() {
    let chain: Vec<u8> = env::read();
    let prev_journal: Vec<u8> = env::read();
    let image_id: [u8; 32] = env::read();
    let out = validate(&chain, &prev_journal, image_id).expect("invalid KEL");
    env::commit_slice(&out);
}
