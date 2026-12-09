use clap::{Parser, Subcommand};
use eyre::{bail, eyre, Result};
use prover_pipeline::ProverBackend;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

mod batches;
mod guest;
mod proof_format;
mod prove;
mod prove_dir;
mod public_output;
mod range;
mod range_dir;
mod service;
mod shared_dir;
mod vk;

use guest::{Guest, GuestFiles};
use prove::{BlockProver, ProverSettings, MAX_PROVABLE_CYCLES};
use vk::VerificationKey;

/// Default path to the airbender guest binary, relative to the project root.
const DEFAULT_GUEST_BIN: &str = "prover/guest_airbender/build/z6m_guest";

/// Default maximum cycles for the simulator. Proving clamps it to MAX_PROVABLE_CYCLES.
const DEFAULT_CYCLES: usize = 5_000_000_000;

#[derive(Parser, Debug)]
#[command(
    name = "z6m_prover_airbender",
    about = "Zilkworm prover on Airbender (zksync-airbender v3): RISC-V simulator, prover and verifier"
)]
struct Args {
    #[arg(long, action = clap::ArgAction::SetTrue, conflicts_with = "command")]
    test_service: bool,

    /// Run as a continuous proving service (polls RPC for new blocks)
    #[arg(long, action = clap::ArgAction::SetTrue, conflicts_with = "command")]
    service: bool,

    /// Root data directory containing a blocks/ subdirectory
    #[arg(long, default_value = "temp")]
    data_dir: PathBuf,

    #[arg(long)]
    start_block: Option<u64>,

    #[arg(long)]
    end_block: Option<u64>,

    /// Custom path for the execution log output (only used in --test-service mode)
    #[arg(long)]
    execution_log_file: Option<PathBuf>,

    /// Path to the guest binary (without .bin/.text extension)
    #[arg(long)]
    guest_bin: Option<PathBuf>,

    /// Maximum simulator cycles. Proving takes at most 1,073,741,822 (the prover's limit).
    #[arg(long, default_value_t = DEFAULT_CYCLES)]
    cycles: usize,

    /// CPU threads replaying the guest's execution into circuit traces while proving (the
    /// GPU backend's default is 8).
    #[arg(long, global = true, env = "Z6M_REPLAY_THREADS")]
    replay_threads: Option<usize>,

    /// RPC URL for fetching blocks (required for --service)
    #[arg(long)]
    rpc_url: Option<String>,

    /// WebSocket URL for newHeads push notifications (optional; the
    /// fetcher polls the RPC URL when unset)
    #[arg(long)]
    ws_url: Option<String>,

    /// Prove on the GPU in service mode (required with --prove-every)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    gpu: bool,

    /// Prove every N-th block (service mode)
    #[arg(long)]
    prove_every: Option<u64>,

    /// Execute (without proof) every N-th block (service mode)
    #[arg(long)]
    execute_every: Option<u64>,

    /// Post to ethproofs every N-th block (service mode)
    #[arg(long)]
    post_every: Option<u64>,

    /// Output directory for proofs (service mode)
    #[arg(long, default_value = "proofs")]
    output_dir: PathBuf,

    /// Save all RPC responses (service mode)
    #[arg(long, action = clap::ArgAction::SetTrue)]
    save_all_responses: bool,

    /// Seconds one attempt at fetching a block (the block, its RLP and its execution witness)
    /// may take before it counts as failed (service mode)
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    fetch_timeout: u64,

    /// Once at the chain tip, the most blocks the service may fall behind before it skips
    /// ahead to the tip; 0 never skips (service mode)
    #[arg(long, default_value_t = 10)]
    max_lag: u64,

    /// Ethproofs API endpoint URL
    #[arg(long, env = "ETHPROOFS_ENDPOINT")]
    ethproofs_endpoint: Option<String>,

    /// Ethproofs API bearer token
    #[arg(long, env = "ETHPROOFS_TOKEN")]
    ethproofs_token: Option<String>,

    /// Ethproofs cluster ID
    #[arg(long, env = "ETHPROOFS_CLUSTER_ID")]
    ethproofs_cluster_id: Option<u64>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Execute a block on the simulator, without proving
    Execute {
        /// Block number (used to locate the input file in data_dir)
        #[arg(long, default_value_t = 0)]
        block_number: u64,

        /// Direct path to the input file (MFBD flat witness bundle)
        #[arg(long)]
        file_name: Option<PathBuf>,

        /// Data directory override
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Input file is an EEST JSON test fixture (not an MFBD bundle)
        #[arg(long, action = clap::ArgAction::SetTrue)]
        is_test: bool,

        /// Generate a flamegraph SVG at this path (slower)
        #[arg(long)]
        flamegraph: Option<PathBuf>,
    },

    /// Write the guest's verification key (EVKEY001 v2), against which `verify` and the
    /// Ethproofs verifier check proofs
    Vk {
        /// Output file
        #[arg(long, default_value = "vk.bin")]
        output: PathBuf,
    },

    /// Prove a block to the final unified recursion layer and write proof.bin (gzip EPROOF01 v2)
    Prove {
        /// Block number (used to locate the input file in data_dir)
        #[arg(long, default_value_t = 0)]
        block_number: u64,

        /// Direct path to the input file (MFBD flat witness bundle)
        #[arg(long)]
        file_name: Option<PathBuf>,

        /// Data directory override
        #[arg(long)]
        data_dir: Option<PathBuf>,

        /// Input file is an EEST JSON test fixture (not an MFBD bundle)
        #[arg(long, action = clap::ArgAction::SetTrue)]
        is_test: bool,

        /// Proving backend; the CPU one is very slow and needs about 96 GB of RAM
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,

        /// Same as --backend gpu
        #[arg(long, hide = true, action = clap::ArgAction::SetTrue, conflicts_with = "backend")]
        gpu: bool,

        /// Output directory for proof.bin
        #[arg(long, default_value = "proofs")]
        output_dir: PathBuf,
    },

    /// Benchmark: prove the same block repeatedly with a persistent prover
    Bench {
        /// Path to an MFBD input file
        #[arg(long)]
        file_name: PathBuf,

        /// Number of proving iterations
        #[arg(long, default_value_t = 5)]
        iterations: u32,

        /// Proving backend
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,
    },

    /// Verify a proof file against a verification key and the block it must cover
    Verify {
        /// Path to proof.bin (gzip EPROOF01 v2)
        #[arg(long)]
        proof: PathBuf,

        /// Path to the guest's verification key (from `vk`)
        #[arg(long)]
        vk: PathBuf,

        /// Input the proof must cover (MFBD file): the proof's public output must equal the
        /// hash of its last valid block. A proof binds its block only through that output.
        #[arg(long, required_unless_present = "block_hash")]
        file_name: Option<PathBuf>,

        /// Hash of the block the proof must cover, when its input is not at hand
        #[arg(long, conflicts_with = "file_name")]
        block_hash: Option<alloy_primitives::B256>,
    },

    /// Run the rollup guest program on a multi-block MFBD in the simulator and print its
    /// statement: the v1 public values and their keccak256, the guest's output
    ExecuteRange {
        /// MFBD envelope with one bundle per block
        #[arg(long)]
        file_name: PathBuf,

        /// Most blocks the range may hold
        #[arg(long, default_value_t = range::DEFAULT_MAX_BLOCKS)]
        max_blocks: u64,

        /// Write the statement as JSON here
        #[arg(long)]
        out_json: Option<PathBuf>,
    },

    /// Prove a range (the rollup guest program on a multi-block MFBD) through base, recursion
    /// and compression to the L1 wrap; writes the artifact, public_values.bin and
    /// statement.json. `airbender_l1_calldata` turns an l1 artifact into verifier calldata
    ProveRange {
        /// MFBD envelope with one bundle per block
        #[arg(long)]
        file_name: PathBuf,

        /// Most blocks the range may hold
        #[arg(long, default_value_t = range::DEFAULT_MAX_BLOCKS)]
        max_blocks: u64,

        /// Last stage to prove
        #[arg(long, value_enum, default_value = "l1")]
        target: prover_pipeline::ProofTarget,

        /// Continue this artifact (an earlier stage of the same input) instead of proving from
        /// the base layer
        #[arg(long)]
        resume: Option<PathBuf>,

        /// Proving backend
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,

        /// Output directory
        #[arg(long, default_value = "range")]
        output_dir: PathBuf,

        /// Prover worker threads (default: every core)
        #[arg(long)]
        worker_threads: Option<usize>,
    },

    /// Prove two contiguous batches of a range to the final unified layer, aggregate them and
    /// wrap once for L1; writes the artifact, the range's public_values.bin, mid.bin, statement.json
    /// and, with --calldata-bin, calldata.hex (mid || wrap calldata)
    ProveBatches {
        /// MFBD envelope of the first batch
        #[arg(long)]
        first: PathBuf,

        /// MFBD envelope of the second batch, starting after the first one's last block
        #[arg(long)]
        second: PathBuf,

        /// Most blocks one batch may hold
        #[arg(long, default_value_t = range::DEFAULT_MAX_BLOCKS)]
        max_blocks: u64,

        /// `airbender_l1_calldata`, run on the L1 artifact for calldata.hex
        #[arg(long)]
        calldata_bin: Option<PathBuf>,

        /// Proving backend
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,

        /// Output directory
        #[arg(long, default_value = "batches")]
        output_dir: PathBuf,

        /// Prover worker threads (default: every core)
        #[arg(long)]
        worker_threads: Option<usize>,
    },

    /// Print the program key (L1 auxInput) of aggregated range proofs of the guest program
    AggregatedKey,

    /// Resident range prover over a spool directory: setup once, then each `<job>.range` dropped
    /// into --in-dir is proved to the L1 wrap into <out-dir>/<job>/, one JSON event per job;
    /// `<job>.batch` inputs stop at the final unified layer and a `<job>.prev` sidecar makes a
    /// range job the second batch, aggregated with the named batch job
    ProveRangeDir {
        /// Directory the range inputs (<job>.range: MFBD envelope or EEZ1 batch) are renamed into
        #[arg(long)]
        in_dir: PathBuf,

        /// Artifacts, statement.json, calldata.hex and result.json per job, and events.jsonl
        #[arg(long)]
        out_dir: PathBuf,

        /// Most blocks a range may hold
        #[arg(long, default_value_t = range::DEFAULT_MAX_BLOCKS)]
        max_blocks: u64,

        /// `airbender_l1_calldata`, run on each L1 artifact for calldata.hex
        #[arg(long)]
        calldata_bin: Option<PathBuf>,

        /// GPU label in the events (the CUDA_VISIBLE_DEVICES the prover runs with)
        #[arg(long, env = "CUDA_VISIBLE_DEVICES", default_value = "all")]
        gpu_label: String,

        /// Job directories to keep in --out-dir; 0 keeps all
        #[arg(long, default_value_t = 16)]
        keep: usize,

        /// Proving backend
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,

        /// Prover worker threads (default: every core)
        #[arg(long)]
        worker_threads: Option<usize>,
    },

    /// One resident prover for block and range inputs
    ProveSharedDir {
        /// The rollup guest program (path without .bin/.text) of range proofs
        #[arg(long)]
        range_guest: PathBuf,

        /// Directory both kinds of input are renamed into
        #[arg(long)]
        in_dir: PathBuf,

        /// <block>/proof.bin, <job>/ range artifacts, result.json and events.jsonl
        #[arg(long)]
        out_dir: PathBuf,

        /// Verification key (from `vk`) of the block guest every block proof is checked against
        #[arg(long)]
        vk: PathBuf,

        /// Most blocks a range may hold
        #[arg(long, default_value_t = range::DEFAULT_MAX_BLOCKS)]
        max_blocks: u64,

        /// `airbender_l1_calldata`, run on each L1 artifact for calldata.hex
        #[arg(long)]
        calldata_bin: Option<PathBuf>,

        /// GPU label in the events (the CUDA_VISIBLE_DEVICES the prover runs with)
        #[arg(long, env = "CUDA_VISIBLE_DEVICES", default_value = "all")]
        gpu_label: String,

        /// Range job directories to keep in --out-dir; 0 keeps all
        #[arg(long, default_value_t = 16)]
        keep: usize,

        /// Block directories to keep in --out-dir; 0 keeps all
        #[arg(long, default_value_t = 0)]
        keep_proofs: usize,

        /// Unrolled recursion layers of block proofs; unset, the pipeline picks them by cost
        #[arg(long)]
        block_unrolled_layers: Option<usize>,

        /// Proving backend
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,

        /// Prover worker threads (default: every core)
        #[arg(long)]
        worker_threads: Option<usize>,
    },

    /// Resident prover over a spool directory: proves and verifies each `*.mfbd` dropped into
    /// --in-dir, writing <out-dir>/<block>/proof.bin and one JSON event per block
    ProveDir {
        /// Directory the witnesses (flatWitnessBundle<N>.mfbd) are renamed into
        #[arg(long)]
        in_dir: PathBuf,

        /// Proofs, result.json per block and events.jsonl
        #[arg(long)]
        out_dir: PathBuf,

        /// Verification key (from `vk`) every proof is checked against
        #[arg(long)]
        vk: PathBuf,

        /// GPU label in the events (the CUDA_VISIBLE_DEVICES the prover runs with)
        #[arg(long, env = "CUDA_VISIBLE_DEVICES", default_value = "all")]
        gpu_label: String,

        /// Prove the highest waiting block first; older ones are backfilled when idle
        #[arg(long, action = clap::ArgAction::SetTrue)]
        newest_first: bool,

        /// With --newest-first, the most older blocks kept waiting; the oldest beyond it are
        /// dropped with skipped events
        #[arg(long, default_value_t = 400)]
        max_backlog: usize,

        /// Block directories to keep in --out-dir; 0 keeps all
        #[arg(long, default_value_t = 0)]
        keep_proofs: usize,

        /// Exit once no witness is waiting (a batch, or one block)
        #[arg(long, action = clap::ArgAction::SetTrue)]
        exit_when_empty: bool,

        /// Proving backend
        #[arg(long, value_enum, default_value = "gpu")]
        backend: ProverBackend,
    },
}

#[derive(Clone, Debug, Serialize)]
struct ExecutionLog {
    block_number: u64,
    /// The input's gas used, once the guest's public output has matched the input; 0 when the
    /// guest did not finish successfully.
    gas_used: u64,
    /// The block hash the guest committed (checked against the input), if it finished successfully.
    block_hash: Option<alloy_primitives::B256>,
    cycle_count: u64,
    exec_time_secs: f64,
    freq_cycles_per_sec: u64,
    reached_end: bool,
    /// The run parked at the guest's exit point (finish_success). Every other way the guest
    /// stops (finish_error, fatal(), abort, the trap handler) is also a self-loop, which the
    /// VM reports as reached_end too.
    succeeded: bool,
    final_pc: u32,
    input_path: PathBuf,
}

/// Build the oracle data the guest reads from CSR 0x7C0.
///
/// Protocol:
///   word 0: num_bytes (u32, little-endian byte count)
///   words 1..N: input bytes packed into u32 words (LE, zero-padded tail)
// Mirrors zilk_core/core/types_zz/flat_bundle.hpp.
const INPUT_MAGIC_EJSN: u32 = 0x4E534A45; // "EJSN"
const INPUT_VERSION_EJSN: u32 = 1;

pub(crate) fn build_oracle(input_file: &Path, is_test: bool) -> Result<Vec<u32>> {
    let bytes = fs::read(input_file)
        .map_err(|e| eyre!("failed to read input file '{}': {}", input_file.display(), e))?;

    // The guest dispatches on the envelope's leading 4-byte magic (MFBD/EJSN).
    // MFBD files are already enveloped on disk by the flat-bundle converter;
    // EEST JSON test fixtures are minified and wrapped in an EJSN envelope here.
    let bytes = if is_test {
        let value: serde_json::Value = serde_json::from_str(
            std::str::from_utf8(&bytes).map_err(|e| eyre!("invalid UTF-8 in test file: {}", e))?,
        )
        .map_err(|e| eyre!("invalid JSON in test file: {}", e))?;
        let minified =
            serde_json::to_vec(&value).map_err(|e| eyre!("JSON re-serialize failed: {}", e))?;
        let mut envelope = Vec::with_capacity(8 + minified.len());
        envelope.extend_from_slice(&INPUT_MAGIC_EJSN.to_le_bytes());
        envelope.extend_from_slice(&INPUT_VERSION_EJSN.to_le_bytes());
        envelope.extend_from_slice(&minified);
        envelope
    } else {
        bytes
    };

    let num_bytes = bytes.len() as u32;
    let num_words = (bytes.len() + 3) / 4;
    // +1 capacity: byte count + data words
    let mut oracle = Vec::with_capacity(1 + num_words);
    oracle.push(num_bytes);
    for chunk in bytes.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        oracle.push(u32::from_le_bytes(word));
    }
    Ok(oracle)
}

/// Resolve the input file path from the CLI arguments.
fn resolve_input_path(
    block_number: u64,
    file_name: Option<PathBuf>,
    data_dir: &Path,
) -> Result<PathBuf> {
    if let Some(path) = file_name {
        return Ok(path);
    }
    if block_number == 0 {
        bail!("either --file-name or a nonzero --block-number is required");
    }
    let block_dir = data_dir.join("blocks").join(block_number.to_string());
    let mfbd = block_dir.join(format!("flatWitnessBundle{}.mfbd", block_number));
    if mfbd.exists() {
        return Ok(mfbd);
    }
    // Legacy pre-MFBD layout.
    Ok(block_dir.join(format!("unifiedBlockAndStateRlp{}.bin", block_number)))
}

/// The guest's files: --guest-bin, or the default build output under the project root.
fn guest_files(cli_override: Option<&Path>) -> Result<GuestFiles> {
    let base = cli_override.unwrap_or(Path::new(DEFAULT_GUEST_BIN));
    let files = GuestFiles::at(base).map_err(|e| {
        if cli_override.is_none() {
            eyre!("{e}; pass --guest-bin or run from the project root")
        } else {
            e
        }
    })?;
    println!("Guest binary base: {}", files.bin.with_extension("").display());
    Ok(files)
}

fn format_timestamp() -> String {
    chrono::Utc::now()
        .format("%Y-%m-%dT%H:%M:%S%.6fZ")
        .to_string()
}

/// Run the simulator on a single block and return the execution log.
fn execute_block(
    guest: &Guest,
    input_path: &Path,
    block_number: u64,
    max_cycles: usize,
    is_test: bool,
    flamegraph_path: Option<&Path>,
) -> Result<ExecutionLog> {
    if !input_path.exists() {
        bail!(
            "input file for block {} not found at {}",
            block_number,
            input_path.display()
        );
    }

    let oracle = build_oracle(input_path, is_test)?;
    let run = guest.run(oracle, max_cycles, flamegraph_path)?;
    let succeeded = run.succeeded(guest.exit_pc);

    // A successful run parks in the exit sequence's self-loop with its public output in a0..a7;
    // a failed one parks in finish_error's loop and commits nothing. The gas used is the input's,
    // which the guest checks against the header; it is no longer read from the output registers.
    let expected = if succeeded {
        let expected = public_output::expected_for_file(input_path, is_test)?;
        public_output::check(&expected.block_hash, &run.output)?;
        Some(expected)
    } else {
        None
    };

    Ok(ExecutionLog {
        block_number,
        gas_used: expected.map_or(0, |e| e.gas_used),
        block_hash: expected.map(|e| e.block_hash),
        cycle_count: run.cycles,
        exec_time_secs: run.elapsed.as_secs_f64(),
        freq_cycles_per_sec: run.cycles_per_sec(),
        reached_end: run.reached_end,
        succeeded,
        final_pc: run.final_pc,
        input_path: input_path.to_path_buf(),
    })
}

fn persist_execution_log(log_file: &Path, log: &ExecutionLog) -> Result<()> {
    if let Some(parent) = log_file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file)?;
    let timestamp = format_timestamp();
    writeln!(
        &mut file,
        "{} block={} gas_used={} cycles={} time={:.2}s freq={} reached_end={} ok={}  input={}",
        timestamp,
        log.block_number,
        log.gas_used,
        log.cycle_count,
        log.exec_time_secs,
        log.freq_cycles_per_sec,
        log.reached_end,
        log.succeeded,
        log.input_path.display(),
    )?;
    Ok(())
}

/// Extract block number from an input file name like "flatWitnessBundle24522000.mfbd".
fn block_number_from_filename(path: &Path) -> u64 {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    // Try to extract the trailing digits from the stem.
    let digits: String = stem.chars().rev().take_while(|c| c.is_ascii_digit()).collect();
    let digits: String = digits.chars().rev().collect();
    digits.parse().unwrap_or(0)
}

fn run_test_service(
    start_block: u64,
    end_block: u64,
    data_dir: &Path,
    guest: &Guest,
    max_cycles: usize,
    execution_log_file: Option<&Path>,
) -> Result<()> {
    let log_file = execution_log_file
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| data_dir.join("executionLogs.log"));

    println!(
        "[{}] airbender test-service: blocks {}..{}, data_dir={}, log={}",
        format_timestamp(),
        start_block,
        end_block,
        data_dir.display(),
        log_file.display(),
    );

    for block_number in start_block..=end_block {
        let input_path = resolve_input_path(block_number, None, data_dir)?;
        if !input_path.exists() {
            eprintln!(
                "[{}] SKIP block {} — file not found: {}",
                format_timestamp(),
                block_number,
                input_path.display()
            );
            continue;
        }
        println!(
            "[{}] Executing block {}",
            format_timestamp(),
            block_number
        );
        match execute_block(guest, &input_path, block_number, max_cycles, false, None) {
            Ok(log) => {
                println!(
                    "[{}] block={} gas_used={} cycles={} time={:.2}s freq={:.2}GHz reached_end={} ok={} block_hash={}",
                    format_timestamp(),
                    log.block_number,
                    log.gas_used,
                    log.cycle_count,
                    log.exec_time_secs,
                    log.freq_cycles_per_sec as f64 / 1e9,
                    log.reached_end,
                    log.succeeded,
                    log.block_hash.map_or("none".to_string(), |h| h.to_string()),
                );
                if let Err(e) = persist_execution_log(&log_file, &log) {
                    eprintln!("warning: failed to write log: {}", e);
                }
            }
            Err(e) => {
                eprintln!(
                    "[{}] ERROR block {}: {}",
                    format_timestamp(),
                    block_number,
                    e
                );
            }
        }
    }
    Ok(())
}

/// Where the prover loads the recursion verifier programs from, for the logs.
fn fsv_dir_note() -> String {
    match std::env::var("FSV_DIR") {
        Ok(dir) => format!("FSV_DIR={dir}"),
        Err(_) => "FSV_DIR unset: tools/gkr_verifier of the zksync-airbender checkout the prover was built from".to_string(),
    }
}

/// Unrolled recursion layers above the base proof: unset, the pipeline picks 0, 1 or more by
/// the base proof's size, and each depth wraps to a different L1 auxInput (program key).
const UNROLLED_LAYERS_VAR: &str = "RECURSION_UNROLLED_LAYERS";

fn range_unrolled_layers() -> Result<usize> {
    match std::env::var(UNROLLED_LAYERS_VAR) {
        Ok(v) => v.parse().map_err(|_| eyre!("{UNROLLED_LAYERS_VAR}={v} is not a number")),
        Err(_) => Ok(0),
    }
}

fn main() -> Result<()> {
    // Range proofs pin depth 0: one program key for every range size.
    let range_command = std::env::args().any(|a| a == "prove-range" || a == "prove-range-dir" || a == "prove-batches");
    if range_command && std::env::var_os(UNROLLED_LAYERS_VAR).is_none() {
        std::env::set_var(UNROLLED_LAYERS_VAR, "0");
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run())
}

async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();

    // ── Service mode ────────────────────────────────────────────────────
    if args.service {
        let guest = guest_files(args.guest_bin.as_deref())?;
        let rpc_url = args
            .rpc_url
            .ok_or_else(|| eyre!("--service requires --rpc-url"))?;

        let ethproofs = match (
            args.ethproofs_endpoint,
            args.ethproofs_token,
            args.ethproofs_cluster_id,
        ) {
            (Some(endpoint), Some(token), Some(cluster_id)) => {
                Some(z6m_common::EthProofsConfig {
                    endpoint,
                    token,
                    cluster_id,
                })
            }
            _ => None,
        };

        let svc_config = service::ServiceConfig {
            start_block: args.start_block,
            end_block: args.end_block,
            prove_every: args.prove_every,
            execute_every: args.execute_every,
            post_every: args.post_every,
            rpc_url,
            ws_url: args.ws_url.clone(),
            save_all_responses: args.save_all_responses,
            data_dir: args.data_dir.clone(),
            output_dir: args.output_dir,
            guest,
            max_cycles: args.cycles,
            replay_threads: args.replay_threads,
            gpu: args.gpu,
            ethproofs,
            fetch_timeout: std::time::Duration::from_secs(args.fetch_timeout),
            max_lag: args.max_lag,
        };

        let svc = tokio::task::block_in_place(|| service::AirbenderService::new(svc_config))?;
        return svc.run().await;
    }

    // ── Test-service mode (batch execution from disk) ───────────────────
    if args.test_service {
        let start = args
            .start_block
            .ok_or_else(|| eyre!("--test-service requires --start-block"))?;
        let end = args
            .end_block
            .ok_or_else(|| eyre!("--test-service requires --end-block"))?;
        let guest = Guest::load(guest_files(args.guest_bin.as_deref())?)?;
        return run_test_service(
            start,
            end,
            &args.data_dir,
            &guest,
            args.cycles,
            args.execution_log_file.as_deref(),
        );
    }

    match args.command {
        Some(Command::Execute {
            block_number,
            file_name,
            data_dir,
            is_test,
            flamegraph,
        }) => {
            let guest = Guest::load(guest_files(args.guest_bin.as_deref())?)?;
            let data_dir = data_dir.unwrap_or_else(|| args.data_dir.clone());
            let input_path = resolve_input_path(block_number, file_name, &data_dir)?;
            let block_num = if block_number > 0 {
                block_number
            } else {
                block_number_from_filename(&input_path)
            };

            let log = execute_block(
                &guest,
                &input_path,
                block_num,
                args.cycles,
                is_test,
                flamegraph.as_deref(),
            )?;

            let log_file = data_dir.join("executionLogs.log");
            persist_execution_log(&log_file, &log)?;

            if !log.succeeded {
                bail!(
                    "block {} did not finish successfully: final_pc=0x{:08x} reached_end={} cycles={}",
                    log.block_number,
                    log.final_pc,
                    log.reached_end,
                    log.cycle_count,
                );
            }
            println!(
                "Executed block {} (gas_used={}, cycles={}, time={:.2}s, freq={:.2} GHz, reached_end={})",
                log.block_number,
                log.gas_used,
                log.cycle_count,
                log.exec_time_secs,
                log.freq_cycles_per_sec as f64 / 1e9,
                log.reached_end,
            );
            match log.block_hash {
                Some(hash) => println!("Public output: block hash {} (matches the input)", hash),
                None => println!("Public output: none (the guest did not finish successfully)"),
            }
            if log.cycle_count > MAX_PROVABLE_CYCLES as u64 {
                println!(
                    "warning: {} cycles exceed the {} the prover takes; this input cannot be proved",
                    log.cycle_count, MAX_PROVABLE_CYCLES
                );
            }
        }

        Some(Command::ExecuteRange {
            file_name,
            max_blocks,
            out_json,
        }) => {
            let guest = Guest::load(guest_files(args.guest_bin.as_deref())?)?;
            let st = range::execute_range(&guest, &file_name, args.cycles, max_blocks)?;
            println!(
                "Executed range: {} blocks, {} cycles\npublic values: 0x{}\nkeccak256 (output): {}",
                st.blocks.map_or("EEZ1 batch, no".to_string(), |b| b.to_string()),
                st.cycles,
                alloy_primitives::hex::encode(&st.public_values),
                st.digest
            );
            if st.cycles > MAX_PROVABLE_CYCLES as u64 {
                println!(
                    "warning: {} cycles exceed the {} the prover takes; this range cannot be proved",
                    st.cycles, MAX_PROVABLE_CYCLES
                );
            }
            if let Some(path) = out_json {
                let json = serde_json::json!({
                    "blocks": st.blocks,
                    "cycles": st.cycles,
                    "publicValues": alloy_primitives::hex::encode_prefixed(&st.public_values),
                    "publicValuesKeccak": st.digest,
                });
                fs::write(path, serde_json::to_string_pretty(&json)? + "\n")?;
            }
        }

        Some(Command::ProveRange {
            file_name,
            max_blocks,
            target,
            resume,
            backend,
            output_dir,
            worker_threads,
        }) => {
            if backend == ProverBackend::Gpu && !cfg!(feature = "gpu") {
                bail!("this prover was built without the gpu feature: no GPU backend (--backend cpu)");
            }
            let files = guest_files(args.guest_bin.as_deref())?;
            let guest = Guest::load(files.clone())?;
            let st = range::execute_range(&guest, &file_name, args.cycles, max_blocks)?;
            println!(
                "Range of {} blocks executed ({} cycles), public values keccak {}; {}",
                st.blocks.map_or("EEZ1 batch, no".to_string(), |b| b.to_string()),
                st.cycles,
                st.digest,
                fsv_dir_note()
            );
            let settings = range::RangeProveSettings {
                files: &files,
                backend,
                target,
                cycles_bound: args.cycles.min(MAX_PROVABLE_CYCLES) as u32,
                replay_threads: args.replay_threads,
                worker_threads,
            };
            let report = tokio::task::block_in_place(|| {
                range::prove_range(&settings, &file_name, &st, resume.as_deref(), &output_dir)
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
        }

        Some(Command::ProveBatches {
            first,
            second,
            max_blocks,
            calldata_bin,
            backend,
            output_dir,
            worker_threads,
        }) => {
            if backend == ProverBackend::Gpu && !cfg!(feature = "gpu") {
                bail!("this prover was built without the gpu feature: no GPU backend (--backend cpu)");
            }
            let files = guest_files(args.guest_bin.as_deref())?;
            let settings = range::RangeProveSettings {
                files: &files,
                backend,
                target: prover_pipeline::ProofTarget::L1,
                cycles_bound: args.cycles.min(MAX_PROVABLE_CYCLES) as u32,
                replay_threads: args.replay_threads,
                worker_threads,
            };
            let config = range_dir::Config {
                in_dir: output_dir.join("in"),
                out_dir: output_dir.clone(),
                gpu: "cli".to_string(),
                max_blocks,
                max_cycles: args.cycles,
                calldata_bin,
                keep: 0,
                poll: std::time::Duration::from_millis(100),
                range_unrolled_layers: range_unrolled_layers()?,
            };
            let events = tokio::task::block_in_place(|| range_dir::prove_pair(&config, &files, &settings, &first, &second))?;
            for e in &events {
                println!("{e}");
            }
            if events.iter().any(|e| e["event"] != "proof") {
                bail!("a batch or the aggregation failed (events above)");
            }
        }

        Some(Command::AggregatedKey) => {
            let files = guest_files(args.guest_bin.as_deref())?;
            let key = tokio::task::block_in_place(|| batches::aggregated_key(&files))?;
            println!("{key}");
        }

        Some(Command::Vk { output }) => {
            let guest = guest_files(args.guest_bin.as_deref())?;
            println!(
                "[{}] Computing the verification key ({})",
                format_timestamp(),
                fsv_dir_note()
            );
            let started = Instant::now();
            let key = tokio::task::block_in_place(|| VerificationKey::compute(&guest))?;
            if let Some(parent) = output.parent().filter(|p| !p.as_os_str().is_empty()) {
                fs::create_dir_all(parent)?;
            }
            fs::write(&output, key.encode()?)
                .map_err(|e| eyre!("failed to write {}: {e}", output.display()))?;
            println!(
                "[{}] Wrote the verification key to {} in {:.1}s",
                format_timestamp(),
                output.display(),
                started.elapsed().as_secs_f64()
            );
            println!("  app.bin keccak256  0x{}", hex(&key.app_bin_keccak));
            println!("  app.text keccak256 0x{}", hex(&key.app_text_keccak));
            for (layers, hash) in ["0", "1", ">=2"].iter().zip(&key.expected_chain_hashes) {
                println!("  chain hash ({layers:>3} unrolled layers) {}", hex_words(hash));
            }
        }

        Some(Command::Prove {
            block_number,
            file_name,
            data_dir,
            is_test,
            backend,
            gpu,
            output_dir,
        }) => {
            vk::check_recursion_environment()?;
            let backend = if gpu { ProverBackend::Gpu } else { backend };
            let guest = Guest::load(guest_files(args.guest_bin.as_deref())?)?;
            let data_dir = data_dir.unwrap_or_else(|| args.data_dir.clone());
            let input_path = resolve_input_path(block_number, file_name, &data_dir)?;
            let block_num = if block_number > 0 {
                block_number
            } else {
                block_number_from_filename(&input_path)
            };
            let settings = ProverSettings::new(
                guest.files.clone(),
                backend,
                args.cycles,
                args.replay_threads,
            )?;

            // The prover proves whatever the run did, wherever it stopped: a run that parked in
            // finish_error, or ran into the cycle bound, would yield a proof that commits no
            // block. Run it on the simulator first, as the service's preflight does.
            let preflight = execute_block(
                &guest,
                &input_path,
                block_num,
                settings.cycles_bound as usize,
                is_test,
                None,
            )?;
            // The simulator bounds its steps, the prover the timestamp, which a delegation call
            // advances by more than one cycle: check the cycle count as well.
            if !preflight.succeeded || preflight.cycle_count >= settings.cycles_bound as u64 {
                bail!(
                    "preflight: block {} did not finish successfully within {} cycles (final_pc=0x{:08x} reached_end={} cycles={}); not proving",
                    block_num,
                    settings.cycles_bound,
                    preflight.final_pc,
                    preflight.reached_end,
                    preflight.cycle_count,
                );
            }
            println!(
                "[{}] Preflight ok: block {} gas_used={} cycles={}",
                format_timestamp(),
                block_num,
                preflight.gas_used,
                preflight.cycle_count,
            );
            let expected = public_output::expected_for_file(&input_path, is_test)?;

            println!(
                "[{}] Proving block {} ({:?} backend, input={}, {})",
                format_timestamp(),
                block_num,
                backend,
                input_path.display(),
                fsv_dir_note(),
            );
            let wall_start = Instant::now();
            let proved = tokio::task::block_in_place(|| -> Result<_> {
                let mut prover = BlockProver::new(settings)?;
                prover.prove(build_oracle(&input_path, is_test)?)
            })?;
            prove::check_output(&expected, &proved.output())?;
            println!("Proof commits block hash {} (matches the input)", expected.block_hash);

            let proof_file = proof_format::proof_file_bytes(&proved.artifact)?;
            fs::create_dir_all(&output_dir)?;
            let proof_path = output_dir.join("proof.bin");
            fs::write(&proof_path, &proof_file)
                .map_err(|e| eyre!("failed to write {}: {e}", proof_path.display()))?;
            println!(
                "[{}] Proved block {} in {:.2}s (proving {:.2}s, cycles={}, proofs={}); wrote {} ({} bytes)",
                format_timestamp(),
                block_num,
                wall_start.elapsed().as_secs_f64(),
                proved.elapsed.as_secs_f64(),
                proved.program_cycles(),
                proved.proof_count(),
                proof_path.display(),
                proof_file.len(),
            );
        }

        Some(Command::Bench {
            file_name,
            iterations,
            backend,
        }) => {
            vk::check_recursion_environment()?;
            let guest = guest_files(args.guest_bin.as_deref())?;
            let settings = ProverSettings::new(guest, backend, args.cycles, args.replay_threads)?;
            let expected = public_output::expected_for_file(&file_name, false)?;
            let oracle = build_oracle(&file_name, false)?;
            tokio::task::block_in_place(|| -> Result<()> {
                let t = Instant::now();
                let mut prover = BlockProver::new(settings)?;
                println!("BENCH {:?} prover init in {:.2?}", backend, t.elapsed());

                let mut times = Vec::new();
                for i in 0..iterations {
                    let t = Instant::now();
                    match prover.prove(oracle.clone()) {
                        Ok(proved) => {
                            let ms = t.elapsed().as_millis();
                            prove::check_output(&expected, &proved.output())?;
                            times.push(ms);
                            println!(
                                "BENCH iter={} cycles={} proofs={} time_ms={}",
                                i,
                                proved.program_cycles(),
                                proved.proof_count(),
                                ms
                            );
                        }
                        Err(err) => println!("BENCH iter={} FAILED: {err}", i),
                    }
                }
                times.sort();
                println!(
                    "BENCH done iters={} ok={} min={}ms median={}ms max={}ms",
                    iterations,
                    times.len(),
                    times.first().unwrap_or(&0),
                    times.get(times.len() / 2).unwrap_or(&0),
                    times.last().unwrap_or(&0)
                );
                Ok(())
            })?;
        }

        Some(Command::Verify {
            proof,
            vk,
            file_name,
            block_hash,
        }) => {
            let key = VerificationKey::decode(
                &fs::read(&vk).map_err(|e| eyre!("failed to read {}: {e}", vk.display()))?,
            )?;
            let proof_file =
                fs::read(&proof).map_err(|e| eyre!("failed to read {}: {e}", proof.display()))?;

            let started = Instant::now();
            let output =
                tokio::task::block_in_place(|| vk::verify_proof_file(&proof_file, &key))
                    .map_err(|e| eyre!("VERIFIER REJECTED the proof: {e}"))?;
            println!("Verifier accepted in {:.2?}", started.elapsed());
            println!("verifier output[0..8]  = {:08x?}", &output[..8]);
            println!("verifier output[8..16] = {:08x?}", &output[8..]);
            // output[0..8] are the guest's x10..x17 (its own output), output[8..16] the
            // recursion chain over the end parameters: the setups, which include the guest
            // binary, and the final PC. Only the latter binds the proof to this guest.
            println!("CHAIN BINDING OK: output[8..16] is a chain hash of the key");

            // output[0..8] is the guest's public output: the hash of the last block the run
            // validated. The proof binds its block only through it.
            let expected = match (file_name, block_hash) {
                (Some(path), _) => public_output::expected_for_file(&path, false)?.block_hash,
                (None, Some(hash)) => hash,
                (None, None) => unreachable!("clap requires --file-name or --block-hash"),
            };
            public_output::check(&expected, &output[..8].try_into().unwrap())?;
            println!("PUBLIC OUTPUT OK: output[0..8] commits block hash {}", expected);
        }

        Some(Command::ProveRangeDir {
            in_dir,
            out_dir,
            max_blocks,
            calldata_bin,
            gpu_label,
            keep,
            backend,
            worker_threads,
        }) => {
            if backend == ProverBackend::Gpu && !cfg!(feature = "gpu") {
                bail!("this prover was built without the gpu feature: no GPU backend (--backend cpu)");
            }
            let files = guest_files(args.guest_bin.as_deref())?;
            let settings = range::RangeProveSettings {
                files: &files,
                backend,
                target: prover_pipeline::ProofTarget::L1,
                cycles_bound: args.cycles.min(MAX_PROVABLE_CYCLES) as u32,
                replay_threads: args.replay_threads,
                worker_threads,
            };
            let config = range_dir::Config {
                in_dir,
                out_dir,
                gpu: gpu_label,
                max_blocks,
                max_cycles: args.cycles,
                calldata_bin,
                keep,
                poll: std::time::Duration::from_millis(100),
                range_unrolled_layers: range_unrolled_layers()?,
            };
            tokio::task::block_in_place(|| range_dir::run(config, files.clone(), &settings))?;
        }

        Some(Command::ProveSharedDir {
            range_guest,
            in_dir,
            out_dir,
            vk,
            max_blocks,
            calldata_bin,
            gpu_label,
            keep,
            keep_proofs,
            block_unrolled_layers,
            backend,
            worker_threads,
        }) => {
            if backend == ProverBackend::Gpu && !cfg!(feature = "gpu") {
                bail!("this prover was built without the gpu feature: no GPU backend (--backend cpu)");
            }
            let block = guest_files(args.guest_bin.as_deref())?;
            let range = guest_files(Some(&range_guest))?;
            let range_unrolled_layers = range_unrolled_layers()?;
            let config = shared_dir::Config {
                in_dir,
                out_dir,
                vk,
                gpu: gpu_label,
                max_blocks,
                max_cycles: args.cycles,
                calldata_bin,
                keep,
                keep_proofs,
                poll: std::time::Duration::from_millis(100),
                block_unrolled_layers,
                range_unrolled_layers,
            };
            let settings = shared_dir::Settings {
                backend,
                cycles_bound: args.cycles.min(MAX_PROVABLE_CYCLES) as u32,
                replay_threads: args.replay_threads,
                worker_threads,
            };
            tokio::task::block_in_place(|| shared_dir::run(config, block, range, settings))?;
        }

        Some(Command::ProveDir {
            in_dir,
            out_dir,
            vk,
            gpu_label,
            newest_first,
            max_backlog,
            keep_proofs,
            exit_when_empty,
            backend,
        }) => {
            vk::check_recursion_environment()?;
            let guest = Guest::load(guest_files(args.guest_bin.as_deref())?)?;
            let settings =
                ProverSettings::new(guest.files.clone(), backend, args.cycles, args.replay_threads)?;
            let config = prove_dir::Config {
                in_dir,
                out_dir,
                vk,
                gpu: gpu_label,
                newest_first,
                max_backlog,
                keep_proofs,
                poll: std::time::Duration::from_millis(200),
                exit_when_empty,
            };
            tokio::task::block_in_place(|| prove_dir::run(config, guest, settings))?;
        }

        None => {
            bail!("no command provided; pass --test-service or a subcommand (e.g. execute, prove)");
        }
    }

    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_words(words: &[u32]) -> String {
    words.iter().map(|w| format!("{w:08x}")).collect::<Vec<_>>().join(" ")
}
