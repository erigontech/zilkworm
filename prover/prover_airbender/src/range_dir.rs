//! `prove-range-dir`: a resident range prover over a spool directory. The setup of the rollup
//! guest program and of every recursion, compression and L1 wrap stage is built once; each
//! `<job>.range` input (an MFBD envelope or an EEZ1 batch) dropped into the input directory is
//! executed in the simulator while the GPU proves it to the L1 wrap. The artifact, the public
//! values, statement.json and, with `--calldata-bin`, the wrap verifier's calldata go to
//! `<out>/<job>/`; one JSON line per job goes to `<out>/events.jsonl` and `<out>/<job>/result.json`.
//!
//! Writers drop an input atomically (write elsewhere or as `.<name>.part`, then rename).

use crate::batches::{self, RangeSession};
use crate::format_timestamp;
use crate::guest::{Guest, GuestFiles};
use crate::range::{self, RangeProveSettings, RangeStatement};
use alloy_primitives::keccak256;
use eyre::{bail, ensure, eyre, Result};
use prover_pipeline::{ProofArtifact, ProofTarget};
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tracing::{info, warn};

pub const PROVER_NAME: &str = "zilkworm-airbender";

/// Artifact a batch job leaves for the range job that aggregates it.
const BATCH_ARTIFACT: &str = "range.recursion-unified.json.zlib";

/// Set by SIGTERM/SIGINT: finish the current job, flush its event, exit.
static STOP: AtomicBool = AtomicBool::new(false);

/// `<job>.range`: a range to the L1 wrap; with a `<job>.prev` sidecar naming a batch job, the
/// range's second batch, aggregated with that batch. `<job>.batch`: a batch to the final unified layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Range,
    Batch,
}

pub struct Config {
    pub in_dir: PathBuf,
    pub out_dir: PathBuf,
    pub gpu: String,
    pub max_blocks: u64,
    pub max_cycles: usize,
    pub calldata_bin: Option<PathBuf>,
    pub keep: usize,
    pub poll: Duration,
    /// Unrolled recursion layers of single range proofs: they fix that L1 wrap's program key.
    pub range_unrolled_layers: usize,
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
    let mut session = batches::Session::new(settings)?;
    let mut setup_ms = Some(started.elapsed().as_millis() as u64);
    info!(
        "prove-range-dir: prover ready in {:.1}s, watching {}",
        started.elapsed().as_secs_f64(),
        config.in_dir.display()
    );
    write_event(&config.out_dir, None, &json!({"prover": PROVER_NAME, "event": "ready", "setupMs": setup_ms, "gpu": config.gpu, "batches": true, "ts": format_timestamp()}))?;

    while !STOP.load(Ordering::SeqCst) {
        let Some((job, path, kind)) = pending_inputs(&config.in_dir)?.into_iter().next() else {
            std::thread::sleep(config.poll);
            continue;
        };
        let mut event = prove_one(&config, &files, &mut session, &job, &path, kind);
        if let Some(ms) = setup_ms.take() {
            event["setupMs"] = json!(ms);
        }
        event["ts"] = json!(format_timestamp());
        finish_input(&config, &job, &path);
        write_event(&config.out_dir, Some(&job), &event)?;
        if config.keep > 0 {
            prune(&config.out_dir, config.keep, &job);
        }
    }
    Ok(())
}

/// Proves `first` as batch job `b1`, then `second` as range job `r2` aggregated with it.
pub fn prove_pair(
    config: &Config,
    files: &GuestFiles,
    settings: &RangeProveSettings<'_>,
    first: &Path,
    second: &Path,
) -> Result<Vec<Value>> {
    fs::create_dir_all(&config.in_dir)?;
    let started = Instant::now();
    let mut session = batches::Session::new(settings)?;
    info!("prove-batches: prover ready in {:.1}s", started.elapsed().as_secs_f64());
    let one = prove_one(config, files, &mut session, "b1", first, Kind::Batch);
    write_event(&config.out_dir, Some("b1"), &one)?;
    fs::write(config.in_dir.join("r2.prev"), "b1")?;
    let two = prove_one(config, files, &mut session, "r2", second, Kind::Range);
    let _ = fs::remove_file(config.in_dir.join("r2.prev"));
    write_event(&config.out_dir, Some("r2"), &two)?;
    Ok(vec![one, two])
}

/// Removes a proved input and its sidecar.
pub(crate) fn finish_input(config: &Config, job: &str, path: &Path) {
    let _ = fs::remove_file(path);
    let _ = fs::remove_file(config.in_dir.join(format!("{job}.prev")));
}

/// Proves one input of `kind` and returns its event.
pub(crate) fn prove_one(
    config: &Config,
    files: &GuestFiles,
    session: &mut dyn RangeSession,
    job: &str,
    path: &Path,
    kind: Kind,
) -> Value {
    let mut event = json!({
        "prover": PROVER_NAME,
        "event": "failed",
        "job": job,
        "kind": match kind { Kind::Range => "range", Kind::Batch => "batch" },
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
    let dir = config.out_dir.join(job);
    let _ = fs::remove_dir_all(&dir);
    let res = fs::create_dir_all(&dir).map_err(eyre::Report::from).and_then(|()| match kind {
        Kind::Batch => prove_batch(config, files, session, path, &dir, &mut event),
        Kind::Range => match read_prev(config, job)? {
            Some(prev) => prove_second_batch(config, files, session, path, &prev, &dir, &mut event),
            None => prove_range(config, files, session, path, &dir, &mut event),
        },
    });
    match res {
        Ok(()) => event["event"] = json!("proof"),
        Err(err) => {
            warn!("{} job {job} failed: {err:#}", event["kind"].as_str().unwrap_or(""));
            event["error"] = json!(format!("{err:#}"));
        }
    }
    event["timings"]["totalMs"] = json!(started.elapsed().as_millis() as u64);
    event
}

/// The batch job named by `<job>.prev`, if any.
fn read_prev(config: &Config, job: &str) -> Result<Option<String>> {
    let path = config.in_dir.join(format!("{job}.prev"));
    let Ok(text) = fs::read_to_string(&path) else { return Ok(None) };
    let prev = text.trim().to_string();
    if !valid_job(&prev) || prev == job {
        bail!("{} does not name another job", path.display());
    }
    Ok(Some(prev))
}

fn valid_job(job: &str) -> bool {
    !job.is_empty() && !job.starts_with('.') && job.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Runs the guest in the simulator for the statement while the GPU proves the input to `target`.
fn execute_and_prove(
    config: &Config,
    files: &GuestFiles,
    session: &mut dyn RangeSession,
    path: &Path,
    target: ProofTarget,
    layers: Option<usize>,
    event: &mut Value,
) -> Result<(RangeStatement, ProofArtifact, u64)> {
    let oracle = crate::build_oracle(path, false)?;
    let (statement, proved): (Result<(RangeStatement, u64)>, Result<_>) = std::thread::scope(|s| {
        let exec = s.spawn(|| -> Result<(RangeStatement, u64)> {
            let t = Instant::now();
            let guest = Guest::load(files.clone())?;
            let st = range::execute_range(&guest, path, config.max_cycles, config.max_blocks)?;
            Ok((st, t.elapsed().as_millis() as u64))
        });
        let t = Instant::now();
        let proved = session
            .prove(oracle, target, layers)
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
    let t = &artifact.timings_ms;
    event["timings"]["baseMs"] = json!(t.base_ms);
    event["timings"]["recursionMs"] = json!(t.unrolled_recursion_ms.iter().chain(&t.unified_recursion_ms).sum::<u64>());
    Ok((statement, artifact, prove_ms))
}

/// One range, base layer to the L1 wrap.
fn prove_range(
    config: &Config,
    files: &GuestFiles,
    session: &mut dyn RangeSession,
    path: &Path,
    dir: &Path,
    event: &mut Value,
) -> Result<()> {
    let layers = Some(config.range_unrolled_layers);
    let (statement, artifact, prove_ms) = execute_and_prove(config, files, session, path, ProofTarget::L1, layers, event)?;
    event["timings"]["proveMs"] = json!(prove_ms);
    wrap_timings(&artifact, event);
    let report = range::finish_range(&artifact, &statement, prove_ms, dir)?;
    report_fields(event, &report, dir)?;
    calldata(config, dir, event)
}

/// One batch to the final unified layer; its artifact waits in `dir` for the aggregating job.
fn prove_batch(
    config: &Config,
    files: &GuestFiles,
    session: &mut dyn RangeSession,
    path: &Path,
    dir: &Path,
    event: &mut Value,
) -> Result<()> {
    let (statement, artifact, prove_ms) =
        execute_and_prove(config, files, session, path, ProofTarget::RecursionUnified, None, event)?;
    event["timings"]["proveMs"] = json!(prove_ms);
    let report = range::finish_range(&artifact, &statement, prove_ms, dir)?;
    report_fields(event, &report, dir)
}

/// The range's second batch: proved to the final unified layer, aggregated with batch `prev`,
/// wrapped for L1.
fn prove_second_batch(
    config: &Config,
    files: &GuestFiles,
    session: &mut dyn RangeSession,
    path: &Path,
    prev: &str,
    dir: &Path,
    event: &mut Value,
) -> Result<()> {
    let prev_dir = config.out_dir.join(prev);
    let prev_event: Value = serde_json::from_str(
        &fs::read_to_string(prev_dir.join("result.json")).map_err(|e| eyre!("batch job {prev}: {e}"))?,
    )?;
    ensure!(
        prev_event["event"] == "proof" && prev_event["kind"] == "batch",
        "batch job {prev} has no batch proof"
    );
    let prev_artifact = range::read_artifact(&prev_dir.join(BATCH_ARTIFACT))?;
    let prev_values = fs::read(prev_dir.join("public_values.bin"))?;
    let first = RangeStatement {
        digest: keccak256(&prev_values),
        public_values: prev_values,
        blocks: prev_event["blocks"].as_u64(),
        cycles: prev_artifact.program_cycles,
    };
    ensure!(proof_output(&prev_artifact) == first.digest, "batch job {prev}'s proof does not commit its public values");
    event["prev"] = json!(prev);
    event["batchProveMs"] = prev_event["timings"]["proveMs"].clone();

    let (second, artifact, batch_ms) =
        execute_and_prove(config, files, session, path, ProofTarget::RecursionUnified, None, event)?;
    ensure!(proof_output(&artifact) == second.digest, "the batch proof does not commit its public values");
    batches::combine_frames(&first.public_values, &second.public_values)?;
    let t = Instant::now();
    let aggregated = session.aggregate(&[prev_artifact, artifact]).map_err(|e| eyre!("aggregate: {e}"))?;
    let aggregate_ms = t.elapsed().as_millis() as u64;
    let prove_ms = batch_ms + aggregate_ms;
    event["timings"]["proveMs"] = json!(prove_ms);
    event["timings"]["batchMs"] = json!(batch_ms);
    event["timings"]["aggregationMs"] = json!(aggregated.timings_ms.unified_recursion_ms.iter().sum::<u64>());
    wrap_timings(&aggregated, event);
    let report = batches::finish_aggregated(&aggregated, [&first, &second], prove_ms, dir)?;
    report_fields(event, &report.range, dir)?;
    event["blocks"] = json!(report.range.blocks);
    event["batchBlocks"] = json!(report.batch_blocks);
    event["batchPublicValuesKeccak"] = json!(report.batch_public_values_keccak);
    event["batchPublicValues"] = json!([
        alloy_primitives::hex::encode_prefixed(&first.public_values),
        alloy_primitives::hex::encode_prefixed(&second.public_values)
    ]);
    event["mid"] = json!(report.mid);
    calldata(config, dir, event)?;
    if config.calldata_bin.is_some() {
        let mid: [u8; batches::MID_BYTES] = fs::read(dir.join("mid.bin"))?.try_into().map_err(|_| eyre!("bad mid.bin"))?;
        event["calldataBytes"] = json!(batches::prefix_calldata(dir, &mid)?);
    }
    Ok(())
}

fn proof_output(artifact: &ProofArtifact) -> alloy_primitives::B256 {
    range::output_bytes(&std::array::from_fn(|i| artifact.proof.register_final_values[10 + i].value))
}

fn wrap_timings(artifact: &ProofArtifact, event: &mut Value) {
    let t = &artifact.timings_ms;
    event["timings"]["compressionMs"] = json!(t.compression_ms.iter().sum::<u64>());
    event["timings"]["l1WrapMs"] = json!(t.l1_wrap_ms);
}

fn report_fields(event: &mut Value, report: &range::RangeReport, dir: &Path) -> Result<()> {
    event["cycles"] = json!(report.program_cycles);
    event["publicValues"] = json!(report.public_values);
    event["publicValuesKeccak"] = json!(report.public_values_keccak);
    event["publicInput"] = json!(report.public_input);
    event["auxInput"] = json!(report.aux_input);
    event["artifact"] = json!(report.artifact);
    event["artifactBytes"] = json!(fs::metadata(dir.join(&report.artifact))?.len());
    Ok(())
}

/// With --calldata-bin, the wrap verifier's calldata of the L1 artifact in `dir`.
fn calldata(config: &Config, dir: &Path, event: &mut Value) -> Result<()> {
    let Some(bin) = &config.calldata_bin else { return Ok(()) };
    let artifact = dir.join(event["artifact"].as_str().unwrap_or_default());
    let t = Instant::now();
    let out = Command::new(bin).arg(&artifact).arg(dir).output()?;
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
    event["calldataBytes"] = json!(hex.trim().trim_start_matches("0x").len() / 2);
    Ok(())
}

/// Waiting `<job>.range` and `<job>.batch` inputs, oldest first.
pub(crate) fn pending_inputs(dir: &Path) -> Result<Vec<(String, PathBuf, Kind)>> {
    let mut inputs: Vec<(SystemTime, String, PathBuf, Kind)> = fs::read_dir(dir)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter_map(|path| {
            let kind = match path.extension()?.to_str()? {
                "range" => Kind::Range,
                "batch" => Kind::Batch,
                _ => return None,
            };
            let job = path.file_stem()?.to_str()?.to_string();
            if !valid_job(&job) {
                return None;
            }
            let modified = fs::metadata(&path).and_then(|m| m.modified()).ok()?;
            Some((modified, job, path, kind))
        })
        .collect();
    inputs.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    Ok(inputs.into_iter().map(|(_, job, path, kind)| (job, path, kind)).collect())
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
        fs::write(d.join("a1.prev"), b"b0").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        fs::write(d.join("b0.batch"), b"x").unwrap();
        let jobs: Vec<(String, Kind)> = pending_inputs(&d).unwrap().into_iter().map(|(j, _, k)| (j, k)).collect();
        assert_eq!(
            jobs,
            vec![("b2".to_string(), Kind::Range), ("a1".to_string(), Kind::Range), ("b0".to_string(), Kind::Batch)]
        );
        let _ = fs::remove_dir_all(&d);
    }

    fn config(d: &Path) -> Config {
        Config {
            in_dir: d.to_path_buf(),
            out_dir: d.join("out"),
            gpu: "0".into(),
            max_blocks: 10,
            max_cycles: 1,
            calldata_bin: None,
            keep: 0,
            poll: Duration::from_millis(1),
            range_unrolled_layers: 0,
        }
    }

    #[test]
    fn the_prev_sidecar_names_another_job() {
        let d = scratch("prev");
        let c = config(&d);
        assert_eq!(read_prev(&c, "r2").unwrap(), None);
        fs::write(d.join("r2.prev"), "b1\n").unwrap();
        assert_eq!(read_prev(&c, "r2").unwrap(), Some("b1".to_string()));
        fs::write(d.join("r2.prev"), "r2").unwrap();
        assert!(read_prev(&c, "r2").is_err());
        fs::write(d.join("r2.prev"), "../x").unwrap();
        assert!(read_prev(&c, "r2").is_err());
        fs::write(d.join("r2.range"), b"x").unwrap();
        finish_input(&c, "r2", &d.join("r2.range"));
        assert!(!d.join("r2.prev").exists() && !d.join("r2.range").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_second_batch_without_its_first_fails() {
        let d = scratch("noprev");
        let c = config(&d);
        fs::create_dir_all(&c.out_dir).unwrap();
        fs::write(d.join("r2.prev"), "b1").unwrap();
        fs::write(d.join("r2.range"), b"x").unwrap();
        let files = GuestFiles { bin: d.join("g.bin"), text: d.join("g.text"), elf: d.join("g") };
        let mut session = NoSession;
        let e = prove_one(&c, &files, &mut session, "r2", &d.join("r2.range"), Kind::Range);
        assert_eq!(e["event"], "failed");
        assert!(e["error"].as_str().unwrap().contains("batch job b1"), "{e}");
        let _ = fs::remove_dir_all(&d);
    }

    struct NoSession;

    impl RangeSession for NoSession {
        fn prove(&mut self, _: Vec<u32>, _: ProofTarget, _: Option<usize>) -> Result<ProofArtifact, String> {
            Err("no prover".into())
        }

        fn aggregate(&mut self, _: &[ProofArtifact]) -> Result<ProofArtifact, String> {
            Err("no prover".into())
        }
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
