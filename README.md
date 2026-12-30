# Sigchain compression

Benchmark proving and verifying one KERI-shaped sigchain (single-controller
Ed25519 key rotations with pre-rotation commitments and a hash link to the
prior event; not full KERL) with **RISC Zero** (root) and **Jolt** ([`jolt/`](jolt/)).

`--n` is the number of **events** in one sigchain (200 B each, so chain bytes =
`200 * n`). `--sigchains` is the number of independent chains for `verify-many`.

## Comparison (Apple M1, 8 GB RAM, CPU-only, 1 event)

| | RISC Zero (`--mode succinct`) | Jolt (default Dory) |
|---|---:|---:|
| Prove | 357 s | 13.2 s |
| Verify (native median) | 12.8 ms | 53.1 ms |
| Proof size | 223,562 B | 89,608 B |
| Guest cycles / trace | ~956k user cycles | 759,796 |
| Incremental `extend` | yes (assumptions) | no |
| Status | audited, production | alpha, unaudited, non-ZK by default |

Jolt is ~25x faster to prove with a 2.5x smaller proof; RISC Zero verifies
~4.4x faster. Jolt numbers use the `build-fast` host profile (guest always
built `--release`). Both run the same guest logic; Jolt uses
`jolt-inlines-sha2` for SHA-256 and plain RV64 code for Ed25519.

## RISC Zero

```sh
export PATH="$HOME/.risc0/bin:$PATH"
rzup install rust   # guest toolchain, if needed

cargo run --release -- help
cargo run --release -- native --n 128                            # validation only, NO proof
RISC0_DEV_MODE=1 cargo run --release -- single --mode groth16    # fake receipt, fast
cargo run --release -- single --mode succinct                    # real proof: 357 s
cargo run --release -- extend --n 2 --mode succinct
cargo run --release -- verify-many --sigchains 64 --n 1 --mode groth16 --reuse-proof
```

Workloads: `native` (native validation, no proof), `single`, `compress` (whole
chain in one proof), `extend` (one event at a time via RISC Zero assumptions),
`verify-many`. Modes: `groth16` (default, needs Docker), `succinct`,
`composite`. Native validation ~0.04–0.09 ms/event. One-shot proving costs
~956k guest cycles and ~1 segment/event (~170 s/segment on this M1).

## Jolt

Standalone project in [`jolt/`](jolt/), pinned to Jolt `main` rev `74452229`
(Dec 25 2026). Install the matching CLI once, then run from `jolt/`:

```sh
cargo install --git https://github.com/a16z/jolt \
  --rev 74452229dc7aca119fa2346aee58b1cd64b4b321 \
  --profile build-fast --locked jolt

cd jolt
cargo run --profile build-fast -- help
cargo run --profile build-fast -- compress --n 1                 # real prove + verify
cargo run --profile build-fast -- native --n 128
cargo run --profile build-fast -- compress --n 4 --analyze       # trace length only
cargo run --profile build-fast -- verify-many --sigchains 64 --n 1 --reuse-proof
```

Uses Rust 1.99.1 + `riscv64imac-unknown-none-elf` (auto-installed by rustup via
`jolt/rust-toolchain.toml`). Supports `native`, `single`, `compress`,
`verify-many`; there are no proof modes and no `extend` yet.
`max_trace_length` is fixed at 2^22 in `jolt/guest/src/lib.rs` (~5 events);
raise it and rebuild for longer chains. Peak RSS for 1 event: ~850 MB.

## Records and state

Event record (200 B):

```
id[32] | seq[8] | current_key[32] | next_key_hash[32] | prior_event_hash[32] | sig[64]
```

Both guests validate inception, pre-rotation commitment, prior-record SHA-256,
and Ed25519 signature, and return a 168 B state:

```
image_id[32] | identifier[32] | seq[8] | current_key[32] | next_key_hash[32] | last_event_hash[32]
```

RISC Zero's `extend` passes one event plus the previous state and calls
`env::verify(KERI_GUEST_ID, prev_state)` so the prior proof becomes an
assumption instead of replaying history. RISC Zero resolves assumptions from
succinct/composite receipts, not Groth16, so `--mode groth16` keeps a succinct
continuation and wraps each new proof for verifiers. Jolt's assumptions/
recursion are not wired up here.
