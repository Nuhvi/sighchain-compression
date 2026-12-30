use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use methods::{KERI_GUEST_ELF, KERI_GUEST_ID};
use risc0_zkvm::{default_prover, Digest, ExecutorEnv, InnerReceipt, ProverOpts, Receipt};
use sha2::{Digest as _, Sha256};
use std::time::{Duration, Instant};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Groth16,
    Succinct,
    Composite,
}

impl Mode {
    fn parse(s: &str) -> Self {
        match s {
            "groth16" => Self::Groth16,
            "succinct" => Self::Succinct,
            "composite" => Self::Composite,
            _ => panic!("mode must be groth16, succinct, or composite"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Groth16 => "groth16",
            Self::Succinct => "succinct",
            Self::Composite => "composite",
        }
    }

    fn opts(self) -> ProverOpts {
        match self {
            Self::Groth16 => ProverOpts::groth16(),
            Self::Succinct => ProverOpts::succinct(),
            Self::Composite => ProverOpts::composite(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Workload {
    Native,
    Single,
    Compress,
    Extend,
    VerifyMany,
}

impl Workload {
    fn parse(s: &str) -> Self {
        match s {
            "native" => Self::Native,
            "single" => Self::Single,
            "compress" => Self::Compress,
            "extend" => Self::Extend,
            "verify-many" => Self::VerifyMany,
            _ => panic!(
                "workload must be native, single, compress, extend, or verify-many (got {s})"
            ),
        }
    }
}

struct Args {
    workload: Workload,
    n: usize,
    sigchains: usize,
    mode: Mode,
    no_proof: bool,
    rounds: usize,
    reuse_proof: bool,
}

const HELP: &str = "\
Sigchain compression benchmark (RISC Zero)

USAGE:
  cargo run --release -- <WORKLOAD> [OPTIONS]
  cargo run --release -- help

WORKLOADS:
  native        Native validation only (no proof)
  single        Prove one event (same as `compress --n 1`)
  compress      Prove a whole sigchain in one shot (default)
  extend        Prove one event at a time with RISC Zero assumption chaining
  verify-many   Prove --sigchains independent chains, benchmark verification

OPTIONS:
  --n, --events <N>  Number of events in one sigchain (200 B each). Default 4;
                     default 1 for single and verify-many. chain bytes = 200 * N.
  --sigchains <K>    Number of independent sigchains for verify-many (default 1)
  --mode <M>         Proof mode: groth16 (default), succinct, composite
  --rounds <R>       Verification timing rounds (default 10)
  --reuse-proof      verify-many: prove one chain and reuse its proof
  --no-proof         Skip proving (native timing / no receipt)
  -h, --help, help   Show this help

EXAMPLES:
  cargo run --release -- native --n 128
  RISC0_DEV_MODE=1 cargo run --release -- single --mode groth16
  RISC0_DEV_MODE=1 cargo run --release -- compress --n 128 --mode groth16
  cargo run --release -- extend --n 2 --mode succinct
  cargo run --release -- verify-many --sigchains 64 --n 1 --mode groth16 --reuse-proof

PREREQUISITES:
  RISC Zero guest toolchain: install rzup, then run `rzup install rust`.
    curl -L https://risczero.com/install | bash
    export PATH=\"$HOME/.risc0/bin:$PATH\"
  Groth16 receipts need Docker.
  Jolt version of this benchmark: `cd jolt && cargo run --profile build-fast -- help`
";

fn print_help() {
    print!("{HELP}");
}

fn parse_args() -> Args {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 1
        || args
            .iter()
            .skip(1)
            .any(|a| matches!(a.as_str(), "help" | "-h" | "--help"))
    {
        print_help();
        std::process::exit(0);
    }
    let mut workload = None;
    let mut n = None;
    let mut sigchains = 1usize;
    let mut mode = Mode::Groth16;
    let mut no_proof = false;
    let mut rounds = 10usize;
    let mut reuse_proof = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "native" | "single" | "compress" | "extend" | "verify-many" if workload.is_none() => {
                workload = Some(Workload::parse(&args[i]));
            }
            "--workload" => {
                i += 1;
                workload = Some(Workload::parse(&args[i]));
            }
            "--n" | "--events" => {
                i += 1;
                n = Some(args[i].parse().unwrap());
            }
            "--sigchains" => {
                i += 1;
                sigchains = args[i].parse().unwrap();
            }
            "--mode" => {
                i += 1;
                mode = Mode::parse(&args[i]);
            }
            "--rounds" => {
                i += 1;
                rounds = args[i].parse().unwrap();
            }
            "--no-proof" => no_proof = true,
            "--reuse-proof" => reuse_proof = true,
            other => panic!("unknown arg {other} (try `help`)"),
        }
        i += 1;
    }

    let workload = workload.unwrap_or(if no_proof {
        Workload::Native
    } else {
        Workload::Compress
    });
    let mut n = n.unwrap_or(match workload {
        Workload::Single | Workload::VerifyMany => 1,
        Workload::Native | Workload::Compress | Workload::Extend => 4,
    });
    if workload == Workload::Single {
        assert_eq!(n, 1, "--workload single always proves exactly one event");
        n = 1;
    }
    assert!(n > 0, "--n must be positive");
    assert!(sigchains > 0, "--sigchains must be positive");
    assert!(rounds > 0, "--rounds must be positive");

    Args {
        workload,
        n,
        sigchains,
        mode,
        no_proof,
        rounds,
        reuse_proof,
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn image_id_bytes() -> [u8; 32] {
    Digest::from(KERI_GUEST_ID).into()
}

fn key(chain_id: usize, i: usize) -> SigningKey {
    let seed = sha256(format!("keri-zk-demo-key-{chain_id}-{i}").as_bytes());
    SigningKey::from_bytes(&seed)
}

fn build_chain(chain_id: usize, n: usize) -> Vec<u8> {
    let keys: Vec<SigningKey> = (0..=n).map(|i| key(chain_id, i)).collect();
    let id = keys[0].verifying_key().to_bytes();
    let mut chain = Vec::with_capacity(n * RECORD);
    let mut prev_hash = [0u8; 32];

    for i in 0..n {
        let mut r = [0u8; RECORD];
        r[R_ID].copy_from_slice(&id);
        r[R_SEQ].copy_from_slice(&(i as u64).to_le_bytes());
        r[R_CUR].copy_from_slice(&keys[i].verifying_key().to_bytes());
        r[R_NEXT].copy_from_slice(&sha256(&keys[i + 1].verifying_key().to_bytes()));
        r[R_PRIOR].copy_from_slice(&prev_hash);
        let sig = keys[i].sign(&r[..SIGNED]);
        r[R_SIG].copy_from_slice(&sig.to_bytes());
        prev_hash = sha256(&r);
        chain.extend_from_slice(&r);
    }
    chain
}

fn native_validate(chain: &[u8], image_id: [u8; 32]) -> [u8; STATE] {
    let n = chain.len() / RECORD;
    assert!(n > 0 && chain.len() % RECORD == 0);
    let id: [u8; 32] = chain[R_ID].try_into().unwrap();
    let mut prev_hash = [0u8; 32];
    let mut prev_next = [0u8; 32];
    for i in 0..n {
        let r = &chain[i * RECORD..(i + 1) * RECORD];
        assert_eq!(u64::from_le_bytes(r[R_SEQ].try_into().unwrap()), i as u64);
        assert_eq!(r[R_ID], id);
        let cur: &[u8; 32] = r[R_CUR].try_into().unwrap();
        let next: &[u8; 32] = r[R_NEXT].try_into().unwrap();
        let prior: &[u8; 32] = r[R_PRIOR].try_into().unwrap();
        if i == 0 {
            assert_eq!(*prior, [0u8; 32]);
            assert_eq!(cur, &id);
        } else {
            assert_eq!(*prior, prev_hash);
            assert_eq!(sha256(cur), prev_next);
        }
        let vk = VerifyingKey::from_bytes(cur).unwrap();
        let sig = Signature::from_bytes(r[R_SIG].try_into().unwrap());
        vk.verify_strict(&r[..SIGNED], &sig).unwrap();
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
    out
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn bench_native(chain: &[u8], image_id: [u8; 32]) -> Duration {
    let native = native_validate(chain, image_id);
    median(
        (0..50)
            .map(|_| {
                let t = Instant::now();
                let out = native_validate(std::hint::black_box(chain), image_id);
                assert_eq!(out, native);
                t.elapsed()
            })
            .collect(),
    )
}

fn prove(
    prover: &std::rc::Rc<dyn risc0_zkvm::Prover>,
    chain: &[u8],
    prev_journal: &[u8],
    prev_receipt: Option<&Receipt>,
    opts: &ProverOpts,
) -> risc0_zkvm::ProveInfo {
    let image_id = image_id_bytes();
    let mut builder = ExecutorEnv::builder();
    builder.write(&chain.to_vec()).unwrap();
    builder.write(&prev_journal.to_vec()).unwrap();
    builder.write(&image_id).unwrap();
    if let Some(receipt) = prev_receipt {
        builder.add_assumption(receipt.clone());
    }
    let env = builder.build().unwrap();
    prover
        .prove_with_opts(env, KERI_GUEST_ELF, opts)
        .expect("proving failed")
}

fn verify_time(receipt: &Receipt, rounds: usize) -> Duration {
    median(
        (0..rounds)
            .map(|_| {
                let t = Instant::now();
                receipt.verify(KERI_GUEST_ID).unwrap();
                t.elapsed()
            })
            .collect(),
    )
}

fn receipt_kind(receipt: &Receipt) -> &'static str {
    match &receipt.inner {
        InnerReceipt::Composite(_) => "composite",
        InnerReceipt::Succinct(_) => "succinct",
        InnerReceipt::Groth16(_) => "groth16",
        InnerReceipt::Fake(_) => "fake",
        _ => "other",
    }
}

fn serialized_len(receipt: &Receipt) -> usize {
    bincode::serialize(receipt).expect("serialize receipt").len()
}

fn run_single_or_compress(args: &Args, prover: &std::rc::Rc<dyn risc0_zkvm::Prover>) {
    let chain = build_chain(0, args.n);
    let image_id = image_id_bytes();
    let native = native_validate(&chain, image_id);
    let native_time = bench_native(&chain, image_id);
    let workload = if args.n == 1 { "single" } else { "compress" };
    if args.no_proof {
        println!(
            "workload={} events={} chain_bytes={} native_verify_ms={:.3}",
            workload,
            args.n,
            chain.len(),
            native_time.as_secs_f64() * 1e3
        );
        return;
    }

    let t = Instant::now();
    let info = prove(prover, &chain, &[], None, &args.mode.opts());
    let prove_time = t.elapsed();
    let receipt = info.receipt;
    assert_eq!(
        receipt.journal.bytes.as_slice(),
        native.as_slice(),
        "guest output mismatch"
    );
    receipt.verify(KERI_GUEST_ID).expect("receipt verify failed");
    let proof_bytes = serialized_len(&receipt);
    let verify_time = verify_time(&receipt, 20);
    println!(
        "workload={} mode={} events={} chain_bytes={} native_verify_ms={:.3} receipt={} prove_s={:.3} verify_ms={:.3} proof_bytes={} guest_cycles={} segments={}",
        workload,
        args.mode.as_str(),
        args.n,
        chain.len(),
        native_time.as_secs_f64() * 1e3,
        receipt_kind(&receipt),
        prove_time.as_secs_f64(),
        verify_time.as_secs_f64() * 1e3,
        proof_bytes,
        info.stats.user_cycles,
        info.stats.segments
    );
}

fn run_extend(args: &Args, prover: &std::rc::Rc<dyn risc0_zkvm::Prover>) {
    let chain = build_chain(0, args.n);
    let image_id = image_id_bytes();
    let native_time = bench_native(&chain, image_id);
    println!(
        "workload=extend mode={} events={} chain_bytes={} native_verify_ms={:.3}",
        args.mode.as_str(),
        args.n,
        chain.len(),
        native_time.as_secs_f64() * 1e3
    );
    if args.no_proof {
        return;
    }

    let mut prev_journal: Vec<u8> = Vec::new();
    let mut continuation: Option<Receipt> = None;
    let mut total_prove = Duration::ZERO;
    let mut total_wrap = Duration::ZERO;
    let mut last_receipt: Option<Receipt> = None;

    for i in 0..args.n {
        let event = &chain[i * RECORD..(i + 1) * RECORD];
        let expected = native_validate(&chain[..(i + 1) * RECORD], image_id);

        // Extension always keeps a succinct (or composite) continuation receipt
        // because RISC Zero resolves assumptions from those, not Groth16.
        let step_opts = match args.mode {
            Mode::Composite => ProverOpts::composite(),
            Mode::Groth16 | Mode::Succinct => ProverOpts::succinct(),
        };
        let t = Instant::now();
        let info = prove(prover, event, &prev_journal, continuation.as_ref(), &step_opts);
        let prove_time = t.elapsed();
        total_prove += prove_time;

        let next_continuation = info.receipt.clone();
        let (proof_receipt, wrap_time) = match args.mode {
            Mode::Composite | Mode::Succinct => (next_continuation.clone(), Duration::ZERO),
            Mode::Groth16 => {
                let t = Instant::now();
                let receipt = prover
                    .compress(&ProverOpts::groth16(), &next_continuation)
                    .expect("groth16 wrapper failed");
                (receipt, t.elapsed())
            }
        };
        total_wrap += wrap_time;

        assert_eq!(
            proof_receipt.journal.bytes.as_slice(),
            expected.as_slice(),
            "guest output mismatch at step {i}"
        );
        proof_receipt
            .verify(KERI_GUEST_ID)
            .expect("receipt verify failed");
        let verify_time = verify_time(&proof_receipt, 20);
        let proof_bytes = serialized_len(&proof_receipt);
        let step_total = prove_time + wrap_time;

        println!(
            "extend_step={} seq={} mode={} receipt={} prove_s={:.3} wrap_s={:.3} step_s={:.3} verify_ms={:.3} proof_bytes={} guest_cycles={} segments={}",
            i,
            i,
            args.mode.as_str(),
            receipt_kind(&proof_receipt),
            prove_time.as_secs_f64(),
            wrap_time.as_secs_f64(),
            step_total.as_secs_f64(),
            verify_time.as_secs_f64() * 1e3,
            proof_bytes,
            info.stats.user_cycles,
            info.stats.segments
        );

        prev_journal = proof_receipt.journal.bytes.clone();
        continuation = Some(next_continuation);
        last_receipt = Some(proof_receipt);
    }

    let last_receipt = last_receipt.unwrap();
    let final_verify = verify_time(&last_receipt, 20);
    let total = total_prove + total_wrap;
    println!(
        "extend_summary events={} mode={} receipt={} total_prove_s={:.3} total_wrap_s={:.3} total_s={:.3} avg_step_s={:.3} final_verify_ms={:.3} final_proof_bytes={}",
        args.n,
        args.mode.as_str(),
        receipt_kind(&last_receipt),
        total_prove.as_secs_f64(),
        total_wrap.as_secs_f64(),
        total.as_secs_f64(),
        total.as_secs_f64() / args.n as f64,
        final_verify.as_secs_f64() * 1e3,
        serialized_len(&last_receipt)
    );
}

fn run_verify_many(args: &Args, prover: &std::rc::Rc<dyn risc0_zkvm::Prover>) {
    let image_id = image_id_bytes();
    if args.no_proof {
        println!(
            "workload=verify-many mode={} sigchains={} events_per_chain={} total_events={}",
            args.mode.as_str(),
            args.sigchains,
            args.n,
            args.sigchains * args.n
        );
        return;
    }
    let unique_chains = if args.reuse_proof { 1 } else { args.sigchains };
    eprintln!(
        "proving {} unique sigchain(s) and benchmarking {} verifications of {} events each...",
        unique_chains, args.sigchains, args.n
    );

    let mut unique_receipts = Vec::with_capacity(unique_chains);
    let mut prove_total = Duration::ZERO;
    let mut cycles = 0u64;
    let mut segments = 0usize;
    let mut total_proof_bytes = 0usize;

    for chain_id in 0..unique_chains {
        let chain = build_chain(chain_id, args.n);
        let native = native_validate(&chain, image_id);
        let t = Instant::now();
        let info = prove(prover, &chain, &[], None, &args.mode.opts());
        prove_total += t.elapsed();
        let receipt = info.receipt;
        assert_eq!(receipt.journal.bytes.as_slice(), native.as_slice());
        receipt.verify(KERI_GUEST_ID).expect("receipt verify failed");
        cycles += info.stats.user_cycles;
        segments += info.stats.segments;
        total_proof_bytes += serialized_len(&receipt);
        unique_receipts.push(receipt);
    }

    let receipts: Vec<Receipt> = (0..args.sigchains)
        .map(|i| unique_receipts[i % unique_chains].clone())
        .collect();

    let verify_one = verify_time(&receipts[0], 50);
    let verify_all_rounds: Vec<Duration> = (0..args.rounds)
        .map(|_| {
            let t = Instant::now();
            for receipt in &receipts {
                receipt.verify(KERI_GUEST_ID).unwrap();
            }
            t.elapsed()
        })
        .collect();
    let verify_all = median(verify_all_rounds);

    println!(
        "workload=verify-many mode={} sigchains={} unique_proofs={} events_per_chain={} receipt={} prove_total_s={:.3} prove_per_sigchain_s={:.3} verify_one_ms={:.3} verify_all_ms={:.3} verify_per_sigchain_ms={:.3} proof_bytes_avg={} proof_bytes_total={} guest_cycles_total={} segments_total={}",
        args.mode.as_str(),
        args.sigchains,
        unique_chains,
        args.n,
        receipt_kind(&receipts[0]),
        prove_total.as_secs_f64(),
        prove_total.as_secs_f64() / unique_chains as f64,
        verify_one.as_secs_f64() * 1e3,
        verify_all.as_secs_f64() * 1e3,
        verify_all.as_secs_f64() * 1e3 / args.sigchains as f64,
        total_proof_bytes / unique_chains,
        total_proof_bytes * args.sigchains / unique_chains,
        cycles,
        segments
    );
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    let args = parse_args();
    let chain = build_chain(0, args.n);
    let image_id = image_id_bytes();

    if args.workload == Workload::Native {
        let native_time = bench_native(&chain, image_id);
        println!(
            "workload=native events={} chain_bytes={} native_verify_ms={:.3} native_verify_per_event_ms={:.3}",
            args.n,
            chain.len(),
            native_time.as_secs_f64() * 1e3,
            native_time.as_secs_f64() * 1e3 / args.n as f64
        );
        return;
    }

    if args.no_proof && matches!(args.workload, Workload::Single | Workload::Compress) {
        let native_time = bench_native(&chain, image_id);
        println!(
            "workload={} events={} chain_bytes={} native_verify_ms={:.3}",
            if args.n == 1 { "single" } else { "compress" },
            args.n,
            chain.len(),
            native_time.as_secs_f64() * 1e3
        );
        return;
    }

    let prover = default_prover();
    match args.workload {
        Workload::Native => unreachable!(),
        Workload::Single | Workload::Compress => run_single_or_compress(&args, &prover),
        Workload::Extend => run_extend(&args, &prover),
        Workload::VerifyMany => run_verify_many(&args, &prover),
    }
}
