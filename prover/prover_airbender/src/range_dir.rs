//! `prove-range-dir`: a resident range prover over a spool directory. The setup of the rollup
//! guest program and of every recursion, compression and L1 wrap stage is built once; each
//! `<job>.range` input (an MFBD envelope or an EEZ1 batch) dropped into the input directory is
//! executed in the simulator while the GPU proves it to the L1 wrap. The artifact, the public
//! values, statement.json and, with `--calldata-bin`, the wrap verifier's calldata go to
//! `<out>/<job>/`; one JSON line per job goes to `<out>/events.jsonl` and `<out>/<job>/result.json`.
//!
//! Writers drop an input atomically (write elsewhere or as `.<name>.part`, then rename).

use crate::format_timestamp;
use crate::guest::{Guest, GuestFiles};
use crate::range::{self, RangeProveSettings, RangeStatement};
use eyre::{bail, eyre, Result};
use prover_pipeline::ProofArtifact;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tracing::{info, warn};

pub const PROVER_NAME: &str = "zilkworm-airbender";

/// Proves the guest's input words to the L1 wrap.
pub(crate) type ProveFn<'a> = dyn FnMut(Vec<u32>) -> Result<ProofArtifact, String> + 'a;

/// Set by SIGTERM/SIGINT: finish the current job, flush its event, exit.
static STOP: AtomicBool = AtomicBool::new(false);

pub struct Config {
    pub in_dir: PathBuf,
    pub out_dir: PathBuf,
    pub gpu: String,
    pub max_blocks: u64,
    pub max_cycles: usize,
    pub calldata_bin: Option<PathBuf>,
    pub keep: usize,
    pub poll: Duration,
}

pub fn run(config: Config, files: GuestFiles, settings: &RangeProveSettings<'_>) -> Result<()> {
    fs::create_dir_all(&config.in_dir)?;
    fs::create_dir_all(&config.out_dir)?;
    if let Some(bin) = &config.calldata_bin {
        if !bin.is_file() {
            bail!("--calldata-bin {} is not a file", bin.display());
        }
    }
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
    let mut prover = range::prover(settings)?;
    let mut setup_ms = Some(started.elapsed().as_millis() as u64);
    info!(
        "prove-range-dir: prover ready in {:.1}s, watching {}",
        started.elapsed().as_secs_f64(),
        config.in_dir.display()
    );
    write_event(&config.out_dir, None, &json!({"prover": PROVER_NAME, "event": "ready", "setupMs": setup_ms, "gpu": config.gpu, "ts": format_timestamp()}))?;

    while !STOP.load(Ordering::SeqCst) {
        let Some((job, path)) = pending_inputs(&config.in_dir)?.into_iter().next() else {
            std::thread::sleep(config.poll);
            continue;
        };
        let mut event = prove_one(&config, &files, &mut |oracle| prover.prove_words(0, oracle), &job, &path);
        if let Some(ms) = setup_ms.take() {
            event["setupMs"] = json!(ms);
        }
        event["ts"] = json!(format_timestamp());
        let _ = fs::remove_file(&path);
        write_event(&config.out_dir, Some(&job), &event)?;
        if config.keep > 0 {
            prune(&config.out_dir, config.keep, &job);
        }
    }
    Ok(())
}

/// Proves `<job>.range` with `prove` (base layer to the L1 wrap) and returns its event.
pub(crate) fn prove_one(config: &Config, files: &GuestFiles, prove: &mut ProveFn<'_>, job: &str, path: &Path) -> Value {
    let mut event = json!({
        "prover": PROVER_NAME,
        "event": "failed",
        "job": job,
        "blocks": Value::Null,
        "cycles": Value::Null,
        "timings": {},
        "gpu": config.gpu,
        "real": true,
        "startedAt": format_timestamp(),
    });
    let queue_ms = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .map_or(0, |d| d.as_millis() as u64);
    event["timings"]["queueMs"] = json!(queue_ms);
    let started = Instant::now();
    match prove_job(config, files, prove, job, path, &mut event) {
        Ok(()) => event["event"] = json!("proof"),
        Err(err) => {
            warn!("range job {job} failed: {err:#}");
            event["error"] = json!(format!("{err:#}"));
        }
    }
    event["timings"]["totalMs"] = json!(started.elapsed().as_millis() as u64);
    event
}

fn prove_job(
    config: &Config,
    files: &GuestFiles,
    prove: &mut ProveFn<'_>,
    job: &str,
    path: &Path,
    event: &mut Value,
) -> Result<()> {
    let oracle = crate::build_oracle(path, false)?;
    let dir = config.out_dir.join(job);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    // The simulator run gives the public values; it overlaps the GPU proof.
    let (statement, proved): (Result<(RangeStatement, u64)>, Result<_>) = std::thread::scope(|s| {
        let exec = s.spawn(|| -> Result<(RangeStatement, u64)> {
            let t = Instant::now();
            let guest = Guest::load(files.clone())?;
            let st = range::execute_range(&guest, path, config.max_cycles, config.max_blocks)?;
            Ok((st, t.elapsed().as_millis() as u64))
        });
        let t = Instant::now();
        let proved = prove(oracle)
            .map(|a| (a, t.elapsed().as_millis() as u64))
            .map_err(|e| eyre!("prove: {e}"));
        let statement = exec.join().unwrap_or_else(|_| Err(eyre!("the simulator thread panicked")));
        (statement, proved)
    });
    let (statement, execute_ms) = statement.map_err(|e| eyre!("execute: {e:#}"))?;
    event["timings"]["executeMs"] = json!(execute_ms);
    event["blocks"] = json!(statement.blocks);
    event["cycles"] = json!(statement.cycles);
    let (artifact, prove_ms) = proved?;
    event["timings"]["proveMs"] = json!(prove_ms);
    let t = &artifact.timings_ms;
    event["timings"]["baseMs"] = json!(t.base_ms);
    event["timings"]["recursionMs"] = json!(t.unrolled_recursion_ms.iter().chain(&t.unified_recursion_ms).sum::<u64>());
    event["timings"]["compressionMs"] = json!(t.compression_ms.iter().sum::<u64>());
    event["timings"]["l1WrapMs"] = json!(t.l1_wrap_ms);
    let report = range::finish_range(&artifact, &statement, prove_ms, &dir)?;
    event["cycles"] = json!(report.program_cycles);
    event["publicValues"] = json!(report.public_values);
    event["publicValuesKeccak"] = json!(report.public_values_keccak);
    event["publicInput"] = json!(report.public_input);
    event["auxInput"] = json!(report.aux_input);
    event["artifact"] = json!(report.artifact);
    event["artifactBytes"] = json!(fs::metadata(dir.join(&report.artifact))?.len());
    if let Some(bin) = &config.calldata_bin {
        let t = Instant::now();
        let out = Command::new(bin).arg(dir.join(&report.artifact)).arg(&dir).output()?;
        if !out.status.success() {
            bail!(
                "calldata: {} exited {}: {}",
                bin.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("")
            );
        }
        event["timings"]["calldataMs"] = json!(t.elapsed().as_millis() as u64);
        let hex = fs::read_to_string(dir.join("calldata.hex"))?;
        event["calldataBytes"] = json!(hex.trim().len() / 2);
    }
    Ok(())
}

/// Waiting `<job>.range` inputs, oldest first.
pub(crate) fn pending_inputs(dir: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut inputs: Vec<(SystemTime, String, PathBuf)> = fs::read_dir(dir)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.extension().is_some_and(|e| e == "range"))
        .filter_map(|path| {
            let job = path.file_stem()?.to_str()?.to_string();
            if job.is_empty() || job.starts_with('.') || !job.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                return None;
            }
            let modified = fs::metadata(&path).and_then(|m| m.modified()).ok()?;
            Some((modified, job, path))
        })
        .collect();
    inputs.sort();
    Ok(inputs.into_iter().map(|(_, job, path)| (job, path)).collect())
}

pub(crate) fn write_event(out_dir: &Path, job: Option<&str>, event: &Value) -> Result<()> {
    let line = serde_json::to_string(event)?;
    if let Some(job) = job {
        fs::create_dir_all(out_dir.join(job))?;
        fs::write(out_dir.join(job).join("result.json"), &line)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(out_dir.join("events.jsonl"))?;
    writeln!(file, "{line}")?;
    println!("{line}");
    Ok(())
}

/// Keeps the newest `keep` job directories, and `current`; block directories (numbers) are not jobs.
pub(crate) fn prune(out_dir: &Path, keep: usize, current: &str) {
    let Ok(entries) = fs::read_dir(out_dir) else { return };
    let mut dirs: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir() && e.file_name() != current)
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.parse::<u64>().is_err()))
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    dirs.sort();
    for (_, dir) in dirs.iter().take((dirs.len() + 1).saturating_sub(keep)) {
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z6m_range_dir_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn pending_inputs_take_named_range_files_oldest_first() {
        let d = scratch("pending");
        fs::write(d.join("b2.range"), b"x").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        fs::write(d.join("a1.range"), b"x").unwrap();
        fs::write(d.join(".a1.range.part"), b"x").unwrap();
        fs::write(d.join("c3.mfbd"), b"x").unwrap();
        fs::write(d.join("bad name.range"), b"x").unwrap();
        let jobs: Vec<String> = pending_inputs(&d).unwrap().into_iter().map(|(j, _)| j).collect();
        assert_eq!(jobs, vec!["b2".to_string(), "a1".to_string()]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn prune_keeps_the_newest_and_the_current_job() {
        let d = scratch("prune");
        for j in ["j1", "j2", "j3", "j4"] {
            fs::create_dir_all(d.join(j)).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
        fs::create_dir_all(d.join("49673400")).unwrap();
        prune(&d, 2, "j1");
        assert!(d.join("j1").is_dir());
        assert!(d.join("j4").is_dir());
        assert!(d.join("49673400").is_dir());
        assert!(!d.join("j2").exists() && !d.join("j3").exists());
        let _ = fs::remove_dir_all(&d);
    }
}
