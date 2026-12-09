//! One resident prover for block and range proofs.

use crate::batches::RangeSession;
use crate::guest::{Guest, GuestFiles};
use crate::prove::ProvedBlock;
use crate::vk::{self, VerificationKey};
use crate::{format_timestamp, prove_dir, range_dir};
use eyre::{bail, eyre, Result};
use prover_pipeline::{ProofArtifact, ProverBackend};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};
use tracing::info;

/// Set by SIGTERM/SIGINT: finish the current input, flush its event, exit.
static STOP: AtomicBool = AtomicBool::new(false);

/// Stack of the proving thread (the pipeline runs the recursion verifiers natively).
const PROVER_STACK_SIZE: usize = 1 << 30;

pub struct Config {
    pub in_dir: PathBuf,
    pub out_dir: PathBuf,
    pub vk: PathBuf,
    pub gpu: String,
    pub max_blocks: u64,
    pub max_cycles: usize,
    pub calldata_bin: Option<PathBuf>,
    pub keep: usize,
    pub keep_proofs: usize,
    pub poll: Duration,
    /// Unrolled recursion layers of block proofs; `None` picks them by verifier cost.
    pub block_unrolled_layers: Option<usize>,
    /// Unrolled recursion layers of range proofs: they fix the L1 wrap's program key.
    pub range_unrolled_layers: usize,
}

#[cfg_attr(not(z6m_airbender_patched), allow(dead_code))]
pub struct Settings {
    pub backend: ProverBackend,
    pub cycles_bound: u32,
    pub replay_threads: Option<usize>,
    pub worker_threads: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Input {
    Block(u64),
    Range(String, range_dir::Kind),
}

/// Waiting inputs of both kinds, oldest first (block number, then job name, on equal times).
pub(crate) fn pending_inputs(dir: &Path) -> Result<Vec<(Input, PathBuf)>> {
    let mtime = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    let mut all: Vec<(SystemTime, u8, Input, PathBuf)> = Vec::new();
    for (block, path) in prove_dir::pending_inputs(dir)? {
        if let Some(t) = mtime(&path) {
            all.push((t, 0, Input::Block(block), path));
        }
    }
    for (job, path, kind) in range_dir::pending_inputs(dir)? {
        if let Some(t) = mtime(&path) {
            all.push((t, 1, Input::Range(job, kind), path));
        }
    }
    all.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)).then_with(|| match (&a.2, &b.2) {
        (Input::Block(x), Input::Block(y)) => x.cmp(y),
        (Input::Range(x, _), Input::Range(y, _)) => x.cmp(y),
        _ => std::cmp::Ordering::Equal,
    }));
    Ok(all.into_iter().map(|(_, _, input, path)| (input, path)).collect())
}

pub fn run(config: Config, block: GuestFiles, range: GuestFiles, settings: Settings) -> Result<()> {
    fs::create_dir_all(&config.in_dir)?;
    fs::create_dir_all(&config.out_dir)?;
    if let Some(bin) = &config.calldata_bin {
        if !bin.is_file() {
            bail!("--calldata-bin {} is not a file", bin.display());
        }
    }
    vk::check_recursion_environment()?;
    let key = VerificationKey::decode(
        &fs::read(&config.vk).map_err(|e| eyre!("failed to read {}: {e}", config.vk.display()))?,
    )?;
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
    // A panic ends this thread and the process; the service restarts it on the next input.
    std::thread::Builder::new()
        .name("airbender-shared".to_string())
        .stack_size(PROVER_STACK_SIZE)
        .spawn(move || serve(&config, &key, block, range, &settings))?
        .join()
        .map_err(|p| eyre!("the prover panicked: {}", crate::guest::panic_message(p.as_ref())))?
}

fn serve(config: &Config, key: &VerificationKey, block: GuestFiles, range: GuestFiles, settings: &Settings) -> Result<()> {
    let started = Instant::now();
    let block_guest = Guest::load(block.clone())?;
    let mut session = session::Session::new(&block, &range, settings)?;
    let mut setup_ms = Some(started.elapsed().as_millis() as u64);
    info!(
        "prove-shared-dir: prover ready in {:.1}s, watching {}",
        started.elapsed().as_secs_f64(),
        config.in_dir.display()
    );
    range_dir::write_event(
        &config.out_dir,
        None,
        &json!({"prover": range_dir::PROVER_NAME, "event": "ready", "setupMs": setup_ms, "gpu": config.gpu,
                "programs": ["block", "range"], "ts": format_timestamp()}),
    )?;
    let block_config = prove_dir::Config {
        in_dir: config.in_dir.clone(),
        out_dir: config.out_dir.clone(),
        vk: config.vk.clone(),
        gpu: config.gpu.clone(),
        newest_first: false,
        max_backlog: 0,
        keep_proofs: config.keep_proofs,
        poll: config.poll,
        exit_when_empty: false,
    };
    let range_config = range_dir::Config {
        in_dir: config.in_dir.clone(),
        out_dir: config.out_dir.clone(),
        gpu: config.gpu.clone(),
        max_blocks: config.max_blocks,
        max_cycles: config.max_cycles,
        calldata_bin: config.calldata_bin.clone(),
        keep: config.keep,
        poll: config.poll,
        range_unrolled_layers: config.range_unrolled_layers,
    };
    let mut batch_id = 0u64;
    while !STOP.load(Ordering::SeqCst) {
        let Some((input, path)) = pending_inputs(&config.in_dir)?.into_iter().next() else {
            std::thread::sleep(config.poll);
            continue;
        };
        batch_id += 1;
        match input {
            Input::Range(job, kind) => {
                let mut event = range_dir::prove_one(&range_config, &range, &mut session, &job, &path, kind);
                if let Some(ms) = setup_ms.take() {
                    event["setupMs"] = json!(ms);
                }
                event["ts"] = json!(format_timestamp());
                range_dir::finish_input(&range_config, &job, &path);
                range_dir::write_event(&config.out_dir, Some(&job), &event)?;
                if config.keep > 0 {
                    range_dir::prune(&config.out_dir, config.keep, &job);
                }
            }
            Input::Block(n) => {
                let layers = config.block_unrolled_layers;
                let job = prove_dir::prove_one(
                    &block_config,
                    &block_guest,
                    settings.cycles_bound,
                    &mut |oracle| {
                        let t = Instant::now();
                        session
                            .prove_block(layers, batch_id, oracle)
                            .map(|artifact| ProvedBlock { artifact, elapsed: t.elapsed() })
                            .map_err(|e| eyre!("proving failed: {e}"))
                    },
                    n,
                    &path,
                );
                setup_ms = None;
                let _ = fs::remove_file(&path);
                prove_dir::finish(job, key, &config.out_dir, config.keep_proofs);
            }
        }
    }
    Ok(())
}

#[cfg(z6m_airbender_patched)]
mod session {
    use super::*;
    use crate::vk::SOUNDNESS_MODE;
    use prover_pipeline::{ProgramProver, ProgramProverConfig, ProgramSource, ProofTarget, MAX_EXECUTION_CYCLES};

    /// One `ProgramProver` with both guests registered on its backend.
    pub struct Session {
        prover: ProgramProver,
        block: ProgramSource,
        range: ProgramSource,
        batch_id: u64,
    }

    impl Session {
        pub fn new(block: &GuestFiles, range: &GuestFiles, s: &Settings) -> Result<Self> {
            crate::prove::require_patched_build().map_err(|e| eyre!(e))?;
            let block = ProgramSource::legacy_binaries(&block.bin, &block.text);
            let range = ProgramSource::legacy_binaries(&range.bin, &range.text);
            let prover = ProgramProver::with_programs(
                range.clone(),
                vec![block.clone()],
                ProgramProverConfig {
                    soundness_mode: SOUNDNESS_MODE,
                    target: ProofTarget::L1,
                    backend: s.backend,
                    cycles_bound: Some(s.cycles_bound.min(MAX_EXECUTION_CYCLES as u32)),
                    replay_threads: s.replay_threads,
                    worker_threads: s.worker_threads,
                    aggregation: true,
                    ..ProgramProverConfig::default()
                },
            )
            .map_err(|e| eyre!("failed to build the prover: {e}"))?;
            Ok(Self { prover, block, range, batch_id: 0 })
        }

        /// Block proofs stop at the unified recursion layer.
        pub fn prove_block(&mut self, layers: Option<usize>, batch_id: u64, words: Vec<u32>) -> Result<ProofArtifact, String> {
            let block = self.block.clone();
            self.prover.prove_program_words(&block, ProofTarget::RecursionUnified, layers, batch_id, words)
        }
    }

    impl RangeSession for Session {
        fn prove(&mut self, words: Vec<u32>, target: ProofTarget, layers: Option<usize>) -> Result<ProofArtifact, String> {
            self.batch_id += 1;
            let range = self.range.clone();
            self.prover.prove_program_words(&range, target, layers, self.batch_id, words)
        }

        fn aggregate(&mut self, parts: &[ProofArtifact], frames: &[[u32; crate::batches::FRAME_WORDS]]) -> Result<ProofArtifact, String> {
            self.prover.aggregate(parts, frames)
        }
    }
}

#[cfg(not(z6m_airbender_patched))]
mod session {
    use super::*;

    pub struct Session;

    impl Session {
        pub fn new(_: &GuestFiles, _: &GuestFiles, _: &Settings) -> Result<Self> {
            Err(eyre!("prove-shared-dir needs the patched pipeline: build with ./cargo_44g.sh"))
        }

        pub fn prove_block(&mut self, _: Option<usize>, _: u64, _: Vec<u32>) -> Result<ProofArtifact, String> {
            Err("unpatched build".to_string())
        }
    }

    impl RangeSession for Session {
        fn prove(&mut self, _: Vec<u32>, _: prover_pipeline::ProofTarget, _: Option<usize>) -> Result<ProofArtifact, String> {
            Err("unpatched build".to_string())
        }

        fn aggregate(&mut self, _: &[ProofArtifact], _: &[[u32; crate::batches::FRAME_WORDS]]) -> Result<ProofArtifact, String> {
            Err("unpatched build".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("z6m_shared_dir_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn touch(d: &Path, name: &str) {
        fs::write(d.join(name), b"x").unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }

    #[test]
    fn inputs_of_both_kinds_come_in_arrival_order() {
        let d = scratch("order");
        touch(&d, "flatWitnessBundle20.mfbd");
        touch(&d, "r1.range");
        touch(&d, "flatWitnessBundle10.mfbd");
        touch(&d, ".r2.range.part");
        touch(&d, "notes.txt");
        let got: Vec<Input> = pending_inputs(&d).unwrap().into_iter().map(|(i, _)| i).collect();
        assert_eq!(got, vec![Input::Block(20), Input::Range("r1".into(), range_dir::Kind::Range), Input::Block(10)]);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_empty_spool_has_no_input() {
        let d = scratch("empty");
        assert!(pending_inputs(&d).unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_unpatched_build_refuses_to_serve() {
        if cfg!(z6m_airbender_patched) {
            return;
        }
        let files = GuestFiles { bin: "a.bin".into(), text: "a.text".into(), elf: "a".into() };
        let s = Settings { backend: ProverBackend::Cpu, cycles_bound: 1, replay_threads: None, worker_threads: None };
        assert!(session::Session::new(&files, &files, &s).is_err());
    }
}
