use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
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
enum Workload {
    Native,
    Single,
    Compress,
    VerifyMany,
}

impl Workload {
    fn parse(s: &str) -> Self {
        match s {
            "native" => Self::Native,
            "single" => Self::Single,
            "compress" => Self::Compress,
            "verify-many" => Self::VerifyMany,
            _ => panic!("workload must be native, single, compress, or verify-many (got {s})"),
        }
    }
}

struct Args {
    workload: Workload,
    n: usize,
    sigchains: usize,
    rounds: usize,
    reuse_proof: bool,
    analyze: bool,
}

const HELP: &str = "\
Sigchain compression benchmark (Jolt)

USAGE:
  cargo run --profile build-fast -- <WORKLOAD> [OPTIONS]
  cargo run --profile build-fast -- help

WORKLOADS:
  native        Native validation only (no proof)
  single        Prove one event (same as `compress --n 1`)
  compress      Prove a whole sigchain in one shot (default)
  verify-many   Prove --sigchains independent chains, benchmark verification

OPTIONS:
  --n, --events <N>  Number of events in one sigchain (200 B each). Default 4;
                     default 1 for single and verify-many. chain bytes = 200 * N.
  --sigchains <K>    Number of independent sigchains for verify-many (default 1)
  --rounds <R>       Verification timing rounds (default 10)
  --reuse-proof      verify-many: prove one chain and reuse its proof
  --analyze          Compile + run the emulator, print trace_len, do not prove
  --no-proof         Alias for --analyze
  -h, --help, help   Show this help

EXAMPLES:
  cargo run --profile build-fast -- native --n 128
  cargo run --profile build-fast -- compress --n 1
  cargo run --profile build-fast -- compress --n 4 --analyze
  cargo run --profile build-fast -- verify-many --sigchains 64 --n 1 --reuse-proof

NOTES:
  Jolt is alpha and unaudited; the default Dory proof is not zero-knowledge.
  There are no --mode wrappers and no `extend` workload here (no Jolt
  assumptions/recursion wired up yet).
  max_trace_length is fixed in guest/src/lib.rs at compile time (currently 2^22,
  enough for up to ~5 events; one event is ~762k cycles). Raise it and rebuild
  for longer chains; --analyze prints the trace length you need to fit.
  RISC Zero version of this benchmark lives at the repository root.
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
    let mut rounds = 10usize;
    let mut reuse_proof = false;
    let mut analyze = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "native" | "single" | "compress" | "verify-many" if workload.is_none() => {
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
            "--rounds" => {
                i += 1;
                rounds = args[i].parse().unwrap();
            }
            "--reuse-proof" => reuse_proof = true,
            "--analyze" | "--no-proof" => analyze = true,
            other => panic!("unknown arg {other} (try `help`)"),
        }
        i += 1;
    }

    let workload = workload.unwrap_or(Workload::Compress);
    let mut n = n.unwrap_or(match workload {
        Workload::Single | Workload::VerifyMany => 1,
        Workload::Native | Workload::Compress => 4,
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
        rounds,
        reuse_proof,
        analyze,
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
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

struct Prover {
    program: jolt_sdk::host::Program,
    prover_preprocessing: jolt_sdk::JoltProverPreprocessing,
    compile_s: f64,
    preprocess_s: f64,
}

impl Prover {
    fn new() -> Self {
        let target_dir = "/tmp/jolt-guest-targets-sigchain";
        let t = Instant::now();
        let mut program = guest::compile_validate_chain(target_dir);
        let compile_s = t.elapsed().as_secs_f64();

        let t = Instant::now();
        let shared = guest::preprocess_shared_validate_chain(&mut program).unwrap();
        let prover_preprocessing = guest::preprocess_prover_validate_chain(shared);
        let preprocess_s = t.elapsed().as_secs_f64();

        eprintln!("compile_s={compile_s:.2} preprocess_s={preprocess_s:.2}");
        Self {
            program,
            prover_preprocessing,
            compile_s,
            preprocess_s,
        }
    }
}

fn proof_bytes(proof: &impl serde::Serialize) -> usize {
    let path = "/tmp/sigchain_jolt_proof.bin";
    jolt_sdk::serialize_and_print_size("Proof", path, proof).expect("serialize proof");
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) as usize
}

fn run_single_or_compress(args: &Args, prover: Prover) {
    let chain = build_chain(0, args.n);
    let image_id = [0x42u8; 32];
    let expected = native_validate(&chain, image_id);
    let workload = if args.n == 1 { "single" } else { "compress" };

    let summary = guest::analyze_validate_chain(&chain, image_id);
    let trace_len = summary.trace.len();

    if args.analyze {
        println!(
            "workload={} events={} chain_bytes={} trace_len={}",
            workload,
            args.n,
            chain.len(),
            trace_len
        );
        return;
    }

    let verifier_preprocessing =
        guest::verifier_preprocessing_from_prover_validate_chain(&prover.prover_preprocessing);
    let prove = guest::build_prover_validate_chain(prover.program, prover.prover_preprocessing);
    let verify = guest::build_verifier_validate_chain(verifier_preprocessing);

    let t = Instant::now();
    let (output, proof, io_device) = prove(&chain, image_id);
    let prove_time = t.elapsed();
    assert_eq!(
        output.as_slice(),
        expected.as_slice(),
        "guest output mismatch"
    );

    verify(&chain, image_id, output.clone(), io_device.panic, proof.clone())
        .expect("proof verification failed");
    let proof_bytes = proof_bytes(&proof);
    let verify_time = median(
        (0..20)
            .map(|_| {
                let t = Instant::now();
                verify(&chain, image_id, output.clone(), io_device.panic, proof.clone())
                    .expect("proof verification failed");
                t.elapsed()
            })
            .collect(),
    );

    println!(
        "workload={} events={} chain_bytes={} trace_len={} compile_s={:.2} preprocess_s={:.2} prove_s={:.3} verify_ms={:.3} proof_bytes={}",
        workload,
        args.n,
        chain.len(),
        trace_len,
        prover.compile_s,
        prover.preprocess_s,
        prove_time.as_secs_f64(),
        verify_time.as_secs_f64() * 1e3,
        proof_bytes
    );
}

fn run_verify_many(args: &Args, prover: Prover) {
    let image_id = [0x42u8; 32];
    let unique_chains = if args.reuse_proof { 1 } else { args.sigchains };
    eprintln!(
        "proving {} unique sigchain(s) and benchmarking {} verifications of {} events each...",
        unique_chains, args.sigchains, args.n
    );

    let verifier_preprocessing =
        guest::verifier_preprocessing_from_prover_validate_chain(&prover.prover_preprocessing);
    let prove = guest::build_prover_validate_chain(prover.program, prover.prover_preprocessing);
    let verify = guest::build_verifier_validate_chain(verifier_preprocessing);

    let mut unique = Vec::with_capacity(unique_chains);
    let mut prove_total = Duration::ZERO;
    let mut total_proof_bytes = 0usize;
    for chain_id in 0..unique_chains {
        let chain = build_chain(chain_id, args.n);
        let expected = native_validate(&chain, image_id);
        let t = Instant::now();
        let (output, proof, io_device) = prove(&chain, image_id);
        prove_total += t.elapsed();
        assert_eq!(
            output.as_slice(),
            expected.as_slice(),
            "guest output mismatch"
        );
        verify(
            &chain,
            image_id,
            output.clone(),
            io_device.panic,
            proof.clone(),
        )
        .expect("proof verification failed");
        total_proof_bytes += proof_bytes(&proof);
        unique.push((chain, output, io_device.panic, proof));
    }

    let verify_one_time = median(
        (0..50)
            .map(|_| {
                let (chain, output, panic, proof) = &unique[0];
                let t = Instant::now();
                verify(chain, image_id, output.clone(), *panic, proof.clone())
                    .expect("proof verification failed");
                t.elapsed()
            })
            .collect(),
    );

    let verify_all_rounds: Vec<Duration> = (0..args.rounds)
        .map(|_| {
            let t = Instant::now();
            for i in 0..args.sigchains {
                let (chain, output, panic, proof) = &unique[i % unique_chains];
                verify(chain, image_id, output.clone(), *panic, proof.clone())
                    .expect("proof verification failed");
            }
            t.elapsed()
        })
        .collect();
    let verify_all = median(verify_all_rounds);

    println!(
        "workload=verify-many sigchains={} unique_proofs={} events_per_chain={} prove_total_s={:.3} prove_per_sigchain_s={:.3} verify_one_ms={:.3} verify_all_ms={:.3} verify_per_sigchain_ms={:.3} proof_bytes_avg={} proof_bytes_total={}",
        args.sigchains,
        unique_chains,
        args.n,
        prove_total.as_secs_f64(),
        prove_total.as_secs_f64() / unique_chains as f64,
        verify_one_time.as_secs_f64() * 1e3,
        verify_all.as_secs_f64() * 1e3,
        verify_all.as_secs_f64() * 1e3 / args.sigchains as f64,
        total_proof_bytes / unique_chains,
        total_proof_bytes * args.sigchains / unique_chains,
    );
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::filter::EnvFilter::from_default_env())
        .init();

    let args = parse_args();
    let image_id = [0x42u8; 32];

    if args.workload == Workload::Native {
        let chain = build_chain(0, args.n);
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

    let prover = Prover::new();
    match args.workload {
        Workload::Native => unreachable!(),
        Workload::Single | Workload::Compress => run_single_or_compress(&args, prover),
        Workload::VerifyMany => run_verify_many(&args, prover),
    }
}
