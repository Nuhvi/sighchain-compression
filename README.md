# Sigchain compression

Benchmark proving and verifying **one sigchain independently** with RISC Zero:
`single` (one event), `compress` (whole history at once), and `extend` (one
event at a time). Receipts default to the small **Groth16** wrapper; verifiers
are benchmarked for one proof at a time and many independent sigchains. No
multi-sigchain aggregate proofs.

The chain is KERI-shaped: single-controller Ed25519 key rotations with
pre-rotation commitments and a hash link to the prior event (not full KERL).

## Proving time by sigchain length

Apple M1, 8 GB RAM, CPU-only, succinct STARK proof (`--mode succinct`).
Times are the STARK core; Groth16 adds a per-proof wrapper step (not measured
here because Docker is unavailable). `~` rows are extrapolated from measured
~170 s/segment and the segment counts below.

| events | chain | one-shot `compress` | incremental `extend` |
|---:|---:|---:|---:|
| 1 | 200 B | **357 s measured** | step 0: **357 s measured** |
| 2 | 400 B | ~510 s (508 s composite measured) | ~N × per-step extension |
| 4 | 800 B | ~14 min | ~N × ~6–8 min |
| 16 | 3.2 KB | ~45 min | ~2 h |
| 64 | 12.8 KB | ~3 h | ~7–8 h |
| 128 | 25.6 KB | ~6 h | ~15 h |

One-shot proving costs ~956k guest cycles and ~1 segment per event. Incremental
extension costs ~1.0M guest cycles and 2 segments per event, plus a recursion
resolve per step; it is for keeping a proof current, not compressing long
history cheaply.

## Records and state

Event record (200 B):

```
id[32] | seq[8] | current_key[32] | next_key_hash[32] | prior_event_hash[32] | sig[64]
```

Validation checks inception, pre-rotation commitment, prior-record SHA-256, and
Ed25519 signature. The guest commits a 168 B journal:

```
guest_image_id[32] | identifier[32] | seq[8] | current_key[32] | next_key_hash[32] | last_event_hash[32]
```

`extend` passes one event plus the previous journal to the guest; the guest
calls `env::verify(KERI_GUEST_ID, prev_journal)` so the previous proof becomes
a RISC Zero assumption instead of replaying history. RISC Zero resolves
assumptions from succinct/composite receipts, not Groth16, so `--mode groth16`
keeps a succinct continuation and wraps each new proof for verifiers.

## Run

```sh
export PATH="$HOME/.risc0/bin:$PATH"

cargo run --release -- native --n 128
RISC0_DEV_MODE=1 cargo run --release -- single --mode groth16   # fake receipt, fast
RISC0_DEV_MODE=1 cargo run --release -- compress --n 128 --mode groth16
RISC0_DEV_MODE=1 cargo run --release -- extend --n 16 --mode groth16
RISC0_DEV_MODE=0 cargo run --release -- extend --n 2 --mode succinct
RISC0_DEV_MODE=0 cargo run --release -- compress --n 16 --mode groth16  # needs Docker
RISC0_DEV_MODE=0 cargo run --release -- verify-many --sigchains 64 --n 1 \
  --mode groth16 --reuse-proof
```

`verify-many` verifies K independent proofs (no batching: K × per-proof cost).
`--reuse-proof` proves one real receipt and reuses it for verifier throughput.

## Measured details

Native verify: ~0.09 ms/event (1 event 0.17 ms; 128 events ~7 ms; 16k events
1.66 s). Dev-mode `compress`: 975,923 cycles/2 segments at N=1, 15,304,443/16 at
N=16, 61,244,545/64 at N=64, 122,266,537/127 at N=128.

Real succinct 1-event receipt: **357 s prove, 12.8 ms verify, 223,562 bytes**.
Old composite 2-event run: 508 s prove, 43.7 ms verify, 772,554 bytes. Groth16
seal is a few hundred bytes (wrapper time untested without Docker).
