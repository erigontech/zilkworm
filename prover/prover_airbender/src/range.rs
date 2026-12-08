//! Range proofs: the rollup guest program on a multi-block MFBD, proved through compression to the
//! L1 wrap.
//!
//! The rollup guest program commits keccak256 of the 256-byte v1 public values as its eight output
//! words and prints the values themselves as a `[rollup] public values: <hex>` UART line. The host
//! takes them from that line and accepts them only if their hash is the committed output.

use crate::build_oracle;
use crate::guest::{Guest, GuestFiles};
use crate::vk::SOUNDNESS_MODE;
use alloy_primitives::{hex, keccak256, B256};
use eyre::{bail, ensure, eyre, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use prover::gkr::prover::OperationMode;
use prover_pipeline::{
    ProgramProver, ProgramProverConfig, ProgramSource, ProofArtifact, ProofTarget, ProverBackend,
    MAX_EXECUTION_CYCLES,
};
use serde::Serialize;
use std::fs;
use std::io::{BufReader, BufWriter, Write};
use std::path::Path;
use std::time::Instant;

/// Size of the v1 public-values stream (docs/rollup/public_inputs.md).
pub const PUBLIC_VALUES_SIZE: usize = 256;

/// Blocks a range bundle may hold here; the guest program takes up to 64.
pub const DEFAULT_MAX_BLOCKS: u64 = 10;

const PUBLIC_VALUES_PREFIX: &str = "[rollup] public values: ";
const INPUT_MAGIC_MFBD: u32 = 0x4442_464D;
const INPUT_MAGIC_EEZ1: u32 = 0x315A_4545;

/// What the rollup guest program committed for one input.
#[derive(Clone, Debug)]
pub struct RangeStatement {
    pub public_values: Vec<u8>,
    /// keccak256 of the public values: the guest's output words, as bytes.
    pub digest: B256,
    /// Blocks of an MFBD range; `None` for an EEZ1 batch.
    pub blocks: Option<u64>,
    pub cycles: u64,
}

/// Bundles (blocks) in an MFBD envelope; `None` for an EEZ1 batch.
pub fn bundle_count(envelope: &[u8]) -> Result<Option<u64>> {
    ensure!(envelope.len() >= 16, "input is shorter than an envelope header");
    match u32::from_le_bytes(envelope[0..4].try_into().unwrap()) {
        INPUT_MAGIC_MFBD => Ok(Some(u64::from_le_bytes(envelope[8..16].try_into().unwrap()))),
        INPUT_MAGIC_EEZ1 => Ok(None),
        _ => bail!("input is neither an MFBD nor an EEZ1 envelope"),
    }
}

/// Runs the rollup guest program on `input` in the simulator and returns its statement.
pub fn execute_range(
    guest: &Guest,
    input: &Path,
    max_cycles: usize,
    max_blocks: u64,
) -> Result<RangeStatement> {
    let blocks = bundle_count(&fs::read(input)?)?;
    if let Some(blocks) = blocks {
        ensure!(
            (1..=max_blocks).contains(&blocks),
            "the range holds {blocks} blocks; 1 to {max_blocks} are allowed (--max-blocks)"
        );
    }
    let run = guest.run(build_oracle(input, false)?, max_cycles, None)?;
    if !run.succeeded(guest.exit_pc) {
        bail!(
            "the rollup guest program did not finish successfully: final_pc=0x{:08x} reached_end={} cycles={}",
            run.final_pc,
            run.reached_end,
            run.cycles
        );
    }
    let public_values = public_values_from_messages(&run.messages)?;
    let digest = keccak256(&public_values);
    ensure!(
        digest == output_bytes(&run.output),
        "the printed public values hash to {digest}, the committed output is {}",
        output_bytes(&run.output)
    );
    Ok(RangeStatement {
        public_values,
        digest,
        blocks,
        cycles: run.cycles,
    })
}

/// The output words as the bytes the wrap verifier reports: each word little-endian, in order.
pub fn output_bytes(words: &[u32; 8]) -> B256 {
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    B256::from(out)
}

fn public_values_from_messages(messages: &[String]) -> Result<Vec<u8>> {
    let mut lines = messages
        .iter()
        .filter_map(|m| m.strip_prefix(PUBLIC_VALUES_PREFIX));
    let line = lines
        .next()
        .ok_or_else(|| eyre!("the guest printed no public values: not the rollup guest program?"))?;
    ensure!(lines.next().is_none(), "the guest printed public values twice");
    let bytes = hex::decode(line.trim()).map_err(|e| eyre!("bad public values hex: {e}"))?;
    ensure!(
        bytes.len() == PUBLIC_VALUES_SIZE,
        "public values are {} bytes, expected {PUBLIC_VALUES_SIZE}",
        bytes.len()
    );
    Ok(bytes)
}

/// The wrap's (publicInput, auxInput): registers x10..x17 and x18..x25 as LE bytes.
pub fn wrap_statement(mode: &OperationMode) -> Result<(B256, B256)> {
    let OperationMode::SingleChunk {
        register_final_state,
        ..
    } = mode
    else {
        bail!("the L1 bundle is not a single-chunk proof");
    };
    let regs = |first: usize| {
        output_bytes(&std::array::from_fn(|i| {
            register_final_state[first + i].value
        }))
    };
    Ok((regs(10), regs(18)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RangeReport {
    pub target: String,
    pub soundness_mode: String,
    pub blocks: Option<u64>,
    pub program_cycles: u64,
    pub public_values: String,
    pub public_values_keccak: B256,
    /// x10..x17 of the wrap proof; equals publicValuesKeccak.
    pub public_input: Option<B256>,
    /// x18..x25 of the wrap proof: the recursion chain hash, the leg's program key.
    pub aux_input: Option<B256>,
    pub chain_hash: String,
    pub prove_ms: u64,
    pub timings_ms: serde_json::Value,
    pub artifact: String,
}

pub struct RangeProveSettings<'a> {
    pub files: &'a GuestFiles,
    pub backend: ProverBackend,
    pub target: ProofTarget,
    pub cycles_bound: u32,
    pub replay_threads: Option<usize>,
    /// Prover worker threads; `None` uses every core.
    pub worker_threads: Option<usize>,
}

pub fn prover(settings: &RangeProveSettings<'_>) -> Result<ProgramProver> {
    crate::prove::require_patched_build().map_err(|e| eyre!(e))?;
    ProgramProver::new(
        ProgramSource::legacy_binaries(&settings.files.bin, &settings.files.text),
        ProgramProverConfig {
            soundness_mode: SOUNDNESS_MODE,
            target: settings.target,
            backend: settings.backend,
            cycles_bound: Some(settings.cycles_bound.min(MAX_EXECUTION_CYCLES as u32)),
            replay_threads: settings.replay_threads,
            worker_threads: settings.worker_threads,
            ..ProgramProverConfig::default()
        },
    )
    .map_err(|e| eyre!("failed to build the prover: {e}"))
}

/// Proves `input` (already executed into `statement`) to `settings.target`, or continues
/// `resume` (an artifact of an earlier stage) to it, and writes the artifact and the report.
pub fn prove_range(
    settings: &RangeProveSettings<'_>,
    input: &Path,
    statement: &RangeStatement,
    resume: Option<&Path>,
    out_dir: &Path,
) -> Result<RangeReport> {
    let mut prover = prover(settings)?;
    let started = Instant::now();
    let artifact = match resume {
        Some(path) => prover
            .continue_artifact(read_artifact(path)?)
            .map_err(|e| eyre!("continuing the artifact failed: {e}"))?,
        None => prover
            .prove_words(0, build_oracle(input, false)?)
            .map_err(|e| eyre!("proving failed: {e}"))?,
    };
    finish_range(&artifact, statement, started.elapsed().as_millis() as u64, out_dir)
}

/// Checks the proof's statement against `statement`, writes the artifact, public_values.bin
/// and statement.json to `out_dir`.
pub fn finish_range(
    artifact: &ProofArtifact,
    statement: &RangeStatement,
    prove_ms: u64,
    out_dir: &Path,
) -> Result<RangeReport> {
    fs::create_dir_all(out_dir)?;
    let (public_input, aux_input) = match &artifact.l1 {
        Some(l1) => {
            let (pi, aux) = wrap_statement(&l1.operation_mode)?;
            ensure!(
                pi == statement.digest,
                "the wrap proof's public input {pi} is not keccak256 of the public values {}",
                statement.digest
            );
            ensure!(
                aux == output_bytes(&artifact.chain_hash),
                "the wrap proof's aux input {aux} is not the recursion chain hash {} of the guest program",
                output_bytes(&artifact.chain_hash)
            );
            (Some(pi), Some(aux))
        }
        None => {
            let out = std::array::from_fn(|i| artifact.proof.register_final_values[10 + i].value);
            ensure!(
                output_bytes(&out) == statement.digest,
                "the proof's output {} is not keccak256 of the public values {}",
                output_bytes(&out),
                statement.digest
            );
            (None, None)
        }
    };

    let name = format!("range.{}.json.zlib", target_name(artifact.target));
    write_artifact(artifact, &out_dir.join(&name))?;
    fs::write(out_dir.join("public_values.bin"), &statement.public_values)?;
    let report = RangeReport {
        target: target_name(artifact.target).to_string(),
        soundness_mode: format!("{:?}", artifact.soundness_mode),
        blocks: statement.blocks,
        program_cycles: artifact.program_cycles,
        public_values: hex::encode_prefixed(&statement.public_values),
        public_values_keccak: statement.digest,
        public_input,
        aux_input,
        chain_hash: format!("{:08x?}", artifact.chain_hash),
        prove_ms,
        timings_ms: serde_json::to_value(&artifact.timings_ms)?,
        artifact: name,
    };
    fs::write(
        out_dir.join("statement.json"),
        serde_json::to_string_pretty(&report)? + "\n",
    )?;
    Ok(report)
}

pub fn target_name(target: ProofTarget) -> &'static str {
    match target {
        ProofTarget::Base => "base",
        ProofTarget::RecursionUnrolled => "recursion-unrolled",
        ProofTarget::RecursionUnified => "recursion-unified",
        ProofTarget::Compression => "compression",
        ProofTarget::L1 => "l1",
    }
}

/// zlib-compressed JSON, the encoding upstream's CLI gives `.zlib` artifacts.
pub fn write_artifact(artifact: &ProofArtifact, path: &Path) -> Result<()> {
    let mut encoder = ZlibEncoder::new(
        BufWriter::new(fs::File::create(path)?),
        flate2::Compression::default(),
    );
    serde_json::to_writer(&mut encoder, artifact)?;
    encoder.finish()?.flush()?;
    Ok(())
}

pub fn read_artifact(path: &Path) -> Result<ProofArtifact> {
    let file = BufReader::new(fs::File::open(path)?);
    let artifact = if path.extension().is_some_and(|e| e == "zlib") {
        serde_json::from_reader(ZlibDecoder::new(file))?
    } else {
        serde_json::from_reader(file)?
    };
    Ok(artifact)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_bytes_are_le_words() {
        let words = [0x0403_0201, 0, 0, 0, 0, 0, 0, 0x2020_1f1e];
        let b = output_bytes(&words);
        assert_eq!(&b[..4], &[1, 2, 3, 4]);
        assert_eq!(&b[28..], &[0x1e, 0x1f, 0x20, 0x20]);
    }

    #[test]
    fn public_values_line_is_parsed_once() {
        let line = format!("{PUBLIC_VALUES_PREFIX}{}", "ab".repeat(256));
        let msgs = vec!["x".to_string(), line.clone()];
        assert_eq!(public_values_from_messages(&msgs).unwrap(), vec![0xab; 256]);
        assert!(public_values_from_messages(&msgs[..1]).is_err());
        assert!(public_values_from_messages(&[line.clone(), line]).is_err());
        let short = vec![format!("{PUBLIC_VALUES_PREFIX}abcd")];
        assert!(public_values_from_messages(&short).is_err());
    }

    #[test]
    fn bundle_count_reads_the_mfbd_header() {
        let mut env = vec![0u8; 16];
        env[0..4].copy_from_slice(&INPUT_MAGIC_MFBD.to_le_bytes());
        env[8..16].copy_from_slice(&10u64.to_le_bytes());
        assert_eq!(bundle_count(&env).unwrap(), Some(10));
        env[0..4].copy_from_slice(b"EEZ1");
        assert_eq!(bundle_count(&env).unwrap(), None);
        env[0] = 0;
        assert!(bundle_count(&env).is_err());
    }
}
