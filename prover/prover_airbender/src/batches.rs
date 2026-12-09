//! Batch proofs of a range: each batch is proved to the final unified layer as its blocks arrive,
//! then the aggregation program (`patches/airbender_aggregation.patch` with
//! `patches/airbender_frame_join.patch`) joins the two batches and the join is wrapped once for L1.
//!
//! The aggregation program reads both batches' 256-byte public values, checks each against its
//! proof's output and that batch 1 ends where batch 2 starts, and commits keccak256 of the range's
//! public values: the statement a single proof of the whole range makes.

use crate::range::{self, RangeStatement, PUBLIC_VALUES_SIZE};
use alloy_primitives::{hex, keccak256, B256};
use eyre::{ensure, eyre, Result};
use prover_pipeline::{ProofArtifact, ProofTarget};
use serde::Serialize;
use std::fs;
use std::path::Path;

/// Schema and chain id: equal in every frame of one chain.
const HEAD: std::ops::Range<usize> = 0..12;
const ANCHOR: std::ops::Range<usize> = 12..84;
const TERMINAL: std::ops::Range<usize> = 84..156;
/// `public_values_v1` schema of a Gnosis state transition.
const SCHEMA: u32 = 0x474E_5631;
/// Words of one public values frame.
pub const FRAME_WORDS: usize = PUBLIC_VALUES_SIZE / 4;

/// The range's public values joined from two contiguous batches; the same checks as the
/// aggregation program, run before proving it.
pub fn join_frames(first: &[u8], second: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        first.len() == PUBLIC_VALUES_SIZE && second.len() == PUBLIC_VALUES_SIZE,
        "batch public values must be {PUBLIC_VALUES_SIZE} bytes"
    );
    ensure!(first[..4] == SCHEMA.to_le_bytes(), "batch 1 is not a Gnosis state transition");
    ensure!(first[HEAD] == second[HEAD], "the batches differ in schema or chain id");
    ensure!(
        first[TERMINAL.end..].iter().chain(&second[TERMINAL.end..]).all(|b| *b == 0),
        "batch public values have non-zero padding"
    );
    ensure!(
        first[TERMINAL] == second[ANCHOR],
        "the batches are not contiguous: batch 1 ends at block {}, batch 2 starts after block {}",
        number(&first[TERMINAL]),
        number(&second[ANCHOR])
    );
    let mut range = vec![0u8; PUBLIC_VALUES_SIZE];
    range[..TERMINAL.start].copy_from_slice(&first[..TERMINAL.start]);
    range[TERMINAL].copy_from_slice(&second[TERMINAL]);
    Ok(range)
}

/// Public values as the aggregation program's input words.
pub fn frame_words(public_values: &[u8]) -> Result<[u32; FRAME_WORDS]> {
    ensure!(public_values.len() == PUBLIC_VALUES_SIZE, "public values must be {PUBLIC_VALUES_SIZE} bytes");
    Ok(std::array::from_fn(|i| u32::from_le_bytes(public_values[4 * i..4 * i + 4].try_into().unwrap())))
}

fn number(triple: &[u8]) -> u64 {
    u64::from_le_bytes(triple[..8].try_into().unwrap())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregatedReport {
    #[serde(flatten)]
    pub range: range::RangeReport,
    /// keccak256 of each batch's public values, in order.
    pub batch_public_values_keccak: Vec<B256>,
    pub batch_blocks: Vec<Option<u64>>,
}

/// Checks the aggregated L1 proof against both batch statements and writes the artifact, the
/// range's public_values.bin and statement.json to `out_dir`.
pub fn finish_aggregated(
    artifact: &ProofArtifact,
    batches: [&RangeStatement; 2],
    prove_ms: u64,
    out_dir: &Path,
) -> Result<AggregatedReport> {
    let public_values = join_frames(&batches[0].public_values, &batches[1].public_values)?;
    let expected = keccak256(&public_values);
    let digests = [batches[0].digest, batches[1].digest];
    let l1 = artifact.l1.as_ref().ok_or_else(|| eyre!("the aggregated artifact has no L1 wrap"))?;
    let (pi, aux) = range::wrap_statement(&l1.operation_mode)?;
    ensure!(pi == expected, "the wrap proof's public input {pi} is not keccak256 of the range's public values {expected}");
    ensure!(
        aux == range::output_bytes(&artifact.chain_hash),
        "the wrap proof's aux input {aux} is not the aggregated recursion chain hash {}",
        range::output_bytes(&artifact.chain_hash)
    );
    let (claimed, frames) = claimed_batches(artifact)?;
    ensure!(
        claimed.iter().map(range::output_bytes).eq(digests)
            && frames.iter().map(Vec::as_slice).eq([batches[0].public_values.as_slice(), batches[1].public_values.as_slice()]),
        "the aggregation claim lists other batches than the two given"
    );

    fs::create_dir_all(out_dir)?;
    let name = format!("range.{}.json.zlib", range::target_name(artifact.target));
    range::write_artifact(artifact, &out_dir.join(&name))?;
    fs::write(out_dir.join("public_values.bin"), &public_values)?;
    let blocks = match (batches[0].blocks, batches[1].blocks) {
        (Some(a), Some(b)) => Some(a + b),
        _ => None,
    };
    let report = AggregatedReport {
        range: range::RangeReport {
            target: range::target_name(artifact.target).to_string(),
            soundness_mode: format!("{:?}", artifact.soundness_mode),
            blocks,
            program_cycles: artifact.program_cycles,
            public_values: hex::encode_prefixed(&public_values),
            public_values_keccak: expected,
            public_input: Some(pi),
            aux_input: Some(aux),
            chain_hash: format!("{:08x?}", artifact.chain_hash),
            prove_ms,
            timings_ms: serde_json::to_value(&artifact.timings_ms)?,
            artifact: name,
        },
        batch_public_values_keccak: digests.to_vec(),
        batch_blocks: vec![batches[0].blocks, batches[1].blocks],
    };
    fs::write(out_dir.join("statement.json"), serde_json::to_string_pretty(&report)? + "\n")?;
    Ok(report)
}

/// The claim's batch outputs and frames (as bytes).
#[cfg(z6m_airbender_patched)]
fn claimed_batches(artifact: &ProofArtifact) -> Result<(Vec<[u32; 8]>, Vec<Vec<u8>>)> {
    let claim = artifact.aggregation.as_ref().ok_or_else(|| eyre!("the artifact is not an aggregation"))?;
    let frames = claim.frames.iter().map(|f| f.iter().flat_map(|w| w.to_le_bytes()).collect()).collect();
    Ok((claim.public_inputs.clone(), frames))
}

#[cfg(not(z6m_airbender_patched))]
fn claimed_batches(_: &ProofArtifact) -> Result<(Vec<[u32; 8]>, Vec<Vec<u8>>)> {
    Err(eyre!("aggregation needs the patched pipeline: build with ./cargo_44g.sh"))
}

/// A proving session of the rollup guest program: proofs to any stage up to the session's
/// target, and aggregation of final unified-layer proofs.
pub trait RangeSession {
    fn prove(&mut self, words: Vec<u32>, target: ProofTarget, layers: Option<usize>) -> Result<ProofArtifact, String>;
    fn aggregate(&mut self, parts: &[ProofArtifact], frames: &[[u32; FRAME_WORDS]]) -> Result<ProofArtifact, String>;
}

#[cfg(z6m_airbender_patched)]
mod session {
    use super::*;
    use crate::range::RangeProveSettings;
    use crate::vk::SOUNDNESS_MODE;
    use prover_pipeline::{ProgramProver, ProgramProverConfig, ProgramSource, MAX_EXECUTION_CYCLES};

    pub struct Session {
        prover: ProgramProver,
        source: ProgramSource,
        batch_id: u64,
    }

    impl Session {
        pub fn new(s: &RangeProveSettings<'_>) -> Result<Self> {
            crate::prove::require_patched_build().map_err(|e| eyre!(e))?;
            let source = ProgramSource::legacy_binaries(&s.files.bin, &s.files.text);
            let prover = ProgramProver::new(
                source.clone(),
                ProgramProverConfig {
                    soundness_mode: SOUNDNESS_MODE,
                    target: s.target,
                    backend: s.backend,
                    cycles_bound: Some(s.cycles_bound.min(MAX_EXECUTION_CYCLES as u32)),
                    replay_threads: s.replay_threads,
                    worker_threads: s.worker_threads,
                    aggregation: s.target >= ProofTarget::RecursionUnified,
                    ..ProgramProverConfig::default()
                },
            )
            .map_err(|e| eyre!("failed to build the prover: {e}"))?;
            Ok(Self { prover, source, batch_id: 0 })
        }
    }

    impl RangeSession for Session {
        fn prove(&mut self, words: Vec<u32>, target: ProofTarget, layers: Option<usize>) -> Result<ProofArtifact, String> {
            self.batch_id += 1;
            let source = self.source.clone();
            self.prover.prove_program_words(&source, target, layers, self.batch_id, words)
        }

        fn aggregate(&mut self, parts: &[ProofArtifact], frames: &[[u32; FRAME_WORDS]]) -> Result<ProofArtifact, String> {
            self.prover.aggregate(parts, frames)
        }
    }

    /// The program key of aggregated range proofs: x18..x25 of their L1 wrap.
    pub fn aggregated_key(files: &crate::guest::GuestFiles) -> Result<B256> {
        let source = ProgramSource::legacy_binaries(&files.bin, &files.text);
        let hashes = prover_pipeline::l1_verification_chain_hashes_in_mode(&source, SOUNDNESS_MODE)
            .map_err(|e| eyre!("chain hashes: {e}"))?;
        Ok(range::output_bytes(&hashes.aggregated))
    }
}

#[cfg(not(z6m_airbender_patched))]
mod session {
    use super::*;
    use crate::range::RangeProveSettings;

    pub struct Session;

    impl Session {
        pub fn new(_: &RangeProveSettings<'_>) -> Result<Self> {
            Err(eyre!("batch proofs need the patched pipeline: build with ./cargo_44g.sh"))
        }
    }

    impl RangeSession for Session {
        fn prove(&mut self, _: Vec<u32>, _: ProofTarget, _: Option<usize>) -> Result<ProofArtifact, String> {
            Err("unpatched build".to_string())
        }

        fn aggregate(&mut self, _: &[ProofArtifact], _: &[[u32; FRAME_WORDS]]) -> Result<ProofArtifact, String> {
            Err("unpatched build".to_string())
        }
    }

    pub fn aggregated_key(_: &crate::guest::GuestFiles) -> Result<B256> {
        Err(eyre!("the aggregated key needs the patched pipeline: build with ./cargo_44g.sh"))
    }
}

pub use session::{aggregated_key, Session};

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(chain: u64, anchor: u64, terminal: u64) -> Vec<u8> {
        let mut f = vec![0u8; PUBLIC_VALUES_SIZE];
        f[0..4].copy_from_slice(&0x474E_5631u32.to_le_bytes());
        f[4..12].copy_from_slice(&chain.to_le_bytes());
        for (at, n) in [(ANCHOR.start, anchor), (TERMINAL.start, terminal)] {
            f[at..at + 8].copy_from_slice(&n.to_le_bytes());
            f[at + 8..at + 40].fill(n as u8);
            f[at + 40..at + 72].fill(!(n as u8));
        }
        f
    }

    #[test]
    fn contiguous_batches_give_the_range() {
        assert_eq!(join_frames(&frame(100, 10, 15), &frame(100, 15, 20)).unwrap(), frame(100, 10, 20));
    }

    #[test]
    fn non_contiguous_batches_are_rejected() {
        let err = join_frames(&frame(100, 10, 15), &frame(100, 16, 20)).unwrap_err();
        assert!(err.to_string().contains("not contiguous"), "{err}");
        let mut second = frame(100, 15, 20);
        second[ANCHOR.start + 8] ^= 1;
        assert!(join_frames(&frame(100, 10, 15), &second).is_err());
    }

    #[test]
    fn swapped_batches_are_rejected() {
        assert!(join_frames(&frame(100, 15, 20), &frame(100, 10, 15)).is_err());
    }

    #[test]
    fn other_chain_schema_and_padding_are_rejected() {
        assert!(join_frames(&frame(100, 10, 15), &frame(10200, 15, 20)).is_err());
        let mut second = frame(100, 15, 20);
        second[255] = 1;
        assert!(join_frames(&frame(100, 10, 15), &second).is_err());
        assert!(join_frames(&frame(100, 10, 15)[..255], &frame(100, 15, 20)).is_err());
        let (mut a, mut b) = (frame(100, 10, 15), frame(100, 15, 20));
        a[..4].copy_from_slice(&0x455A_5631u32.to_le_bytes());
        b[..4].copy_from_slice(&0x455A_5631u32.to_le_bytes());
        assert!(join_frames(&a, &b).unwrap_err().to_string().contains("not a Gnosis"));
    }

    #[test]
    fn frame_words_are_little_endian_slots() {
        let w = frame_words(&frame(100, 10, 15)).unwrap();
        assert_eq!((w[0], w[1], w[3]), (SCHEMA, 100, 10));
        assert!(frame_words(&[0u8; 255]).is_err());
    }
}
