//! `prove-dir`: a resident prover over a spool directory. Witnesses (`*.mfbd`) dropped into the
//! input directory are preflighted, proved, verified against the key, and reported as one JSON
//! line each in `<out>/events.jsonl`; the proof goes to `<out>/<block>/proof.bin` with the same
//! line in `<out>/<block>/result.json`.
//!
//! Writers drop a witness atomically (write elsewhere or as `*.part`, then rename). With
//! `--newest-first` the prover always takes the highest block waiting, so the tip's lag stays
//! low while older blocks are backfilled in idle time; past `--max-backlog` waiting blocks the
//! oldest are dropped with a `skipped` event.

use crate::guest::Guest;
use crate::prove::{self, BlockProver, ProvedBlock, ProverSettings};
use crate::vk::{self, VerificationKey};
use crate::{block_number_from_filename, build_oracle, execute_block, format_timestamp};
use crate::{proof_format, public_output};
use alloy_primitives::B256;
use eyre::{eyre, Result};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};
use tracing::{error, info, warn};

pub const PROVER_NAME: &str = "zilkworm-airbender";

/// Set by SIGTERM/SIGINT: finish the current block, flush its event, exit.
static STOP: AtomicBool = AtomicBool::new(false);

pub struct Config {
    pub in_dir: PathBuf,
    pub out_dir: PathBuf,
    pub vk: PathBuf,
    pub gpu: String,
    pub newest_first: bool,
    pub max_backlog: usize,
    pub keep_proofs: usize,
    pub poll: Duration,
    pub exit_when_empty: bool,
}

/// A finished block on its way to the verifier thread, which writes every event.
pub(crate) enum Job {
    Proved {
        event: Value,
        block: u64,
        hash: B256,
        proof: Vec<u8>,
    },
    Done {
        event: Value,
    },
}

pub fn run(config: Config, guest: Guest, settings: ProverSettings) -> Result<()> {
    fs::create_dir_all(&config.in_dir)?;
    fs::create_dir_all(&config.out_dir)?;
    let key = VerificationKey::decode(
        &fs::read(&config.vk).map_err(|e| eyre!("failed to read {}: {e}", config.vk.display()))?,
    )?;

    let (jobs, job_rx) = mpsc::channel::<Job>();
    let out_dir = config.out_dir.clone();
    let keep_proofs = config.keep_proofs;
    let writer = std::thread::Builder::new()
        .name("prove-dir verifier".to_string())
        .spawn(move || {
            while let Ok(job) = job_rx.recv() {
                finish(job, &key, &out_dir, keep_proofs);
            }
        })?;

    let handle = tokio::runtime::Handle::current();
    handle.spawn(async {
        if let Ok(mut term) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            STOP.store(true, Ordering::SeqCst);
        }
    });

    let started = Instant::now();
    let mut prover = BlockProver::new(settings.clone())?;
    info!("prove-dir: prover ready in {:.1}s, watching {}", started.elapsed().as_secs_f64(), config.in_dir.display());

    while !STOP.load(Ordering::SeqCst) {
        let mut pending = pending_inputs(&config.in_dir)?;
        let Some((block, path)) = (if config.newest_first { pending.pop() } else { pending.first().cloned() }) else {
            if config.exit_when_empty {
                break;
            }
            std::thread::sleep(config.poll);
            continue;
        };
        if config.newest_first {
            let excess = pending.len().saturating_sub(config.max_backlog);
            for (older, older_path) in pending.into_iter().take(excess) {
                let event = base_event(&config, older, "skipped");
                jobs.send(Job::Done { event }).map_err(|_| eyre!("the verifier thread ended"))?;
                fs::remove_file(&older_path)?;
            }
        }
        let job = prove_one(&config, &guest, settings.cycles_bound, &mut |oracle| prover.prove(oracle), block, &path);
        jobs.send(job).map_err(|_| eyre!("the verifier thread ended"))?;
        fs::remove_file(&path)?;
        if writer.is_finished() {
            return Err(eyre!("the verifier thread ended"));
        }
    }
    drop(jobs);
    writer.join().map_err(|_| eyre!("the verifier thread panicked"))
}

/// Verifies a proved block against the key, then writes its event (and prunes old proofs).
pub(crate) fn finish(job: Job, key: &VerificationKey, out_dir: &Path, keep_proofs: usize) {
    let (mut event, block) = match job {
        Job::Done { event } => (event, None),
        Job::Proved { mut event, block, hash, proof } => {
            let started = Instant::now();
            let verdict = vk::verify_proof_file(&proof, key)
                .and_then(|output| public_output::check(&hash, &output[..8].try_into().unwrap()));
            event["timings"]["verifyMs"] = json!(started.elapsed().as_millis() as u64);
            event["verified"] = json!(verdict.is_ok());
            if let Err(err) = verdict {
                event["error"] = json!(format!("verify: {err}"));
            }
            (event, Some(block))
        }
    };
    event["ts"] = json!(format_timestamp());
    if let Err(err) = write_event(out_dir, block, &event) {
        error!("writing the event failed: {err}");
    }
    if let Some(block) = block.filter(|_| keep_proofs > 0) {
        prune(out_dir, keep_proofs, block);
    }
}

pub(crate) fn prove_one(
    config: &Config,
    guest: &Guest,
    cycles_bound: u32,
    prove: &mut dyn FnMut(Vec<u32>) -> Result<ProvedBlock>,
    block: u64,
    path: &Path,
) -> Job {
    let mut event = base_event(config, block, "failed");
    let queue_ms = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map_or(0, |d| d.as_millis() as u64);
    event["timings"]["queueMs"] = json!(queue_ms);
    let started = Instant::now();
    let fail = |mut event: Value, stage: &str, err: String| {
        warn!("block {block}: {stage} failed: {err}");
        event["error"] = json!(format!("{stage}: {err}"));
        Job::Done { event }
    };

    let t = Instant::now();
    let preflight = match execute_block(guest, path, block, cycles_bound as usize, false, None) {
        Ok(log) => log,
        Err(err) => return fail(event, "preflight", err.to_string()),
    };
    event["timings"]["preflightMs"] = json!(t.elapsed().as_millis() as u64);
    event["cycles"] = json!(preflight.cycle_count);
    if !preflight.succeeded || preflight.cycle_count >= cycles_bound as u64 {
        let err = format!(
            "did not finish within {} cycles (final_pc=0x{:08x}, cycles={})",
            cycles_bound, preflight.final_pc, preflight.cycle_count
        );
        return fail(event, "preflight", err);
    }
    event["gasUsed"] = json!(preflight.gas_used);
    let Some(hash) = preflight.block_hash else {
        return fail(event, "preflight", "no block hash".to_string());
    };
    event["hash"] = json!(hash.to_string());

    let proved = match build_oracle(path, false).and_then(|oracle| prove(oracle)) {
        Ok(proved) => proved,
        Err(err) => return fail(event, "prove", err.to_string()),
    };
    event["timings"]["proveMs"] = json!(proved.elapsed.as_millis() as u64);
    event["cycles"] = json!(proved.program_cycles());
    event["proofs"] = json!(proved.proof_count());
    if let Err(err) = prove::check_output(&public_output::Expected { block_hash: hash, gas_used: 0 }, &proved.output()) {
        return fail(event, "output", err.to_string());
    }
    let proof = match proof_format::proof_file_bytes(&proved.artifact) {
        Ok(bytes) => bytes,
        Err(err) => return fail(event, "encode", err.to_string()),
    };
    let dir = config.out_dir.join(block.to_string());
    if let Err(err) = fs::create_dir_all(&dir).and_then(|_| fs::write(dir.join("proof.bin"), &proof)) {
        return fail(event, "write", err.to_string());
    }
    event["event"] = json!("proof");
    event["proofBytes"] = json!(proof.len());
    event["timings"]["totalMs"] = json!(started.elapsed().as_millis() as u64);
    Job::Proved { event, block, hash, proof }
}

fn base_event(config: &Config, block: u64, kind: &str) -> Value {
    json!({
        "prover": PROVER_NAME,
        "event": kind,
        "block": block,
        "hash": Value::Null,
        "gasUsed": Value::Null,
        "cycles": Value::Null,
        "proofs": Value::Null,
        "timings": {},
        "proofBytes": Value::Null,
        "gpu": config.gpu,
        "verified": false,
        "real": true,
        "startedAt": format_timestamp(),
    })
}

/// Waiting inputs, by block number.
pub(crate) fn pending_inputs(dir: &Path) -> Result<Vec<(u64, PathBuf)>> {
    let mut inputs: Vec<(u64, PathBuf)> = fs::read_dir(dir)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| {
            path.extension().is_some_and(|e| e == "mfbd")
                && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("flatWitnessBundle"))
        })
        .map(|path| (block_number_from_filename(&path), path))
        .collect();
    inputs.sort();
    Ok(inputs)
}

fn write_event(out_dir: &Path, block: Option<u64>, event: &Value) -> Result<()> {
    let line = serde_json::to_string(event)?;
    let mut file = OpenOptions::new().create(true).append(true).open(out_dir.join("events.jsonl"))?;
    writeln!(file, "{line}")?;
    println!("{line}");
    if let Some(block) = block {
        fs::write(out_dir.join(block.to_string()).join("result.json"), &line)?;
    }
    Ok(())
}

/// Keeps the newest `keep` block directories, and `current`.
fn prune(out_dir: &Path, keep: usize, current: u64) {
    let Ok(entries) = fs::read_dir(out_dir) else { return };
    let mut blocks: Vec<u64> = entries
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    blocks.sort_unstable();
    for block in blocks.iter().take(blocks.len().saturating_sub(keep)).filter(|b| **b != current) {
        let _ = fs::remove_dir_all(out_dir.join(block.to_string()));
    }
}
