//! Batch proofs of a range: each batch is proved to the final unified layer as its blocks arrive,
//! then two batches are aggregated (upstream PR #586, `patches/airbender_aggregation.patch`) and
//! wrapped once for L1.
//!
//! The aggregated proof's public input is `keccak256(d1 || d2)`, where `di` is keccak256 of batch
//! i's 256-byte public values. Batch 1 runs from the range's anchor to the mid block, batch 2 from
//! the mid block to the range's terminal, so both batch statements follow from the range's public
//! values and the 72-byte mid triple. The proof the L1 adapter takes is `mid || wrap calldata`.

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
/// Block number (8, LE), block hash, state root.
pub const MID_BYTES: usize = 72;

/// The range statement of two contiguous batches, and the mid triple between them.
pub fn combine_frames(first: &[u8], second: &[u8]) -> Result<(Vec<u8>, [u8; MID_BYTES])> {
    ensure!(
        first.len() == PUBLIC_VALUES_SIZE && second.len() == PUBLIC_VALUES_SIZE,
        "batch public values must be {PUBLIC_VALUES_SIZE} bytes"
    );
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
    Ok((range, first[TERMINAL].try_into().unwrap()))
}

/// The two batch statements a range splits into at `mid`.
pub fn split_frame(range: &[u8], mid: &[u8; MID_BYTES]) -> Result<(Vec<u8>, Vec<u8>)> {
    ensure!(range.len() == PUBLIC_VALUES_SIZE, "range public values must be {PUBLIC_VALUES_SIZE} bytes");
    let (mut first, mut second) = (range.to_vec(), range.to_vec());
    first[TERMINAL].copy_from_slice(mid);
    second[ANCHOR].copy_from_slice(mid);
    Ok((first, second))
}

/// What the aggregation layer commits for batches with these public-values digests.
pub fn aggregated_digest(digests: &[B256]) -> B256 {
    keccak256(digests.iter().flat_map(|d| d.0).collect::<Vec<u8>>())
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
    pub mid: String,
}

/// Checks the aggregated L1 proof against both batch statements and writes the artifact, the
/// range's public_values.bin, mid.bin and statement.json to `out_dir`.
pub fn finish_aggregated(
    artifact: &ProofArtifact,
    batches: [&RangeStatement; 2],
    prove_ms: u64,
    out_dir: &Path,
) -> Result<AggregatedReport> {
    let (public_values, mid) = combine_frames(&batches[0].public_values, &batches[1].public_values)?;
    let digests = [batches[0].digest, batches[1].digest];
    let expected = aggregated_digest(&digests);
    let l1 = artifact.l1.as_ref().ok_or_else(|| eyre!("the aggregated artifact has no L1 wrap"))?;
    let (pi, aux) = range::wrap_statement(&l1.operation_mode)?;
    ensure!(pi == expected, "the wrap proof's public input {pi} is not keccak256 of the batch digests {expected}");
    ensure!(
        aux == range::output_bytes(&artifact.chain_hash),
        "the wrap proof's aux input {aux} is not the aggregated recursion chain hash {}",
        range::output_bytes(&artifact.chain_hash)
    );
    ensure!(
        claimed_batches(artifact)?.iter().map(range::output_bytes).eq(digests),
        "the aggregation claim lists other batches than the two given"
    );

    fs::create_dir_all(out_dir)?;
    let name = format!("range.{}.json.zlib", range::target_name(artifact.target));
    range::write_artifact(artifact, &out_dir.join(&name))?;
    fs::write(out_dir.join("public_values.bin"), &public_values)?;
    fs::write(out_dir.join("mid.bin"), mid)?;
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
            public_values_keccak: keccak256(&public_values),
            public_input: Some(pi),
            aux_input: Some(aux),
            chain_hash: format!("{:08x?}", artifact.chain_hash),
            prove_ms,
            timings_ms: serde_json::to_value(&artifact.timings_ms)?,
            artifact: name,
        },
        batch_public_values_keccak: digests.to_vec(),
        batch_blocks: vec![batches[0].blocks, batches[1].blocks],
        mid: hex::encode_prefixed(mid),
    };
    fs::write(out_dir.join("statement.json"), serde_json::to_string_pretty(&report)? + "\n")?;
    Ok(report)
}

#[cfg(z6m_airbender_patched)]
fn claimed_batches(artifact: &ProofArtifact) -> Result<Vec<[u32; 8]>> {
    let claim = artifact.aggregation.as_ref().ok_or_else(|| eyre!("the artifact is not an aggregation"))?;
    Ok(claim.public_inputs.clone())
}

#[cfg(not(z6m_airbender_patched))]
fn claimed_batches(_: &ProofArtifact) -> Result<Vec<[u32; 8]>> {
    Err(eyre!("aggregation needs the patched pipeline: build with ./cargo_44g.sh"))
}

/// Rewrites `<dir>/calldata.hex` (the wrap verifier's calldata) as the adapter's proof
/// `mid || calldata`; the wrap calldata stays in wrap_calldata.hex.
pub fn prefix_calldata(dir: &Path, mid: &[u8; MID_BYTES]) -> Result<usize> {
    let wrap = fs::read_to_string(dir.join("calldata.hex"))?;
    let wrap = wrap.trim().trim_start_matches("0x");
    fs::write(dir.join("wrap_calldata.hex"), format!("0x{wrap}\n"))?;
    let proof = format!("0x{}{wrap}", hex::encode(mid));
    fs::write(dir.join("calldata.hex"), format!("{proof}\n"))?;
    Ok(proof.len() / 2 - 1)
}

/// A proving session of the rollup guest program: proofs to any stage up to the session's
/// target, and aggregation of final unified-layer proofs.
pub trait RangeSession {
    fn prove(&mut self, words: Vec<u32>, target: ProofTarget, layers: Option<usize>) -> Result<ProofArtifact, String>;
    fn aggregate(&mut self, parts: &[ProofArtifact]) -> Result<ProofArtifact, String>;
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

        fn aggregate(&mut self, parts: &[ProofArtifact]) -> Result<ProofArtifact, String> {
            self.prover.aggregate(parts)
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

        fn aggregate(&mut self, _: &[ProofArtifact]) -> Result<ProofArtifact, String> {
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
        let (range, mid) = combine_frames(&frame(100, 10, 15), &frame(100, 15, 20)).unwrap();
        assert_eq!(range, frame(100, 10, 20));
        assert_eq!(number(&mid), 15);
        let (a, b) = split_frame(&range, &mid).unwrap();
        assert_eq!((a, b), (frame(100, 10, 15), frame(100, 15, 20)));
    }

    #[test]
    fn non_contiguous_batches_are_rejected() {
        let err = combine_frames(&frame(100, 10, 15), &frame(100, 16, 20)).unwrap_err();
        assert!(err.to_string().contains("not contiguous"), "{err}");
        let mut second = frame(100, 15, 20);
        second[ANCHOR.start + 8] ^= 1;
        assert!(combine_frames(&frame(100, 10, 15), &second).is_err());
    }

    #[test]
    fn swapped_batches_are_rejected() {
        assert!(combine_frames(&frame(100, 15, 20), &frame(100, 10, 15)).is_err());
    }

    #[test]
    fn other_chain_and_padding_are_rejected() {
        assert!(combine_frames(&frame(100, 10, 15), &frame(10200, 15, 20)).is_err());
        let mut second = frame(100, 15, 20);
        second[255] = 1;
        assert!(combine_frames(&frame(100, 10, 15), &second).is_err());
        assert!(combine_frames(&frame(100, 10, 15)[..255], &frame(100, 15, 20)).is_err());
    }

    #[test]
    fn aggregated_digest_is_keccak_of_the_concatenation() {
        let (a, b) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mut cat = [1u8; 64];
        cat[32..].fill(2);
        assert_eq!(aggregated_digest(&[a, b]), keccak256(cat));
        assert_ne!(aggregated_digest(&[a, b]), aggregated_digest(&[b, a]));
    }

    #[test]
    fn calldata_gets_the_mid_prefix() {
        let d = std::env::temp_dir().join(format!("z6m_batches_cd_{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("calldata.hex"), "0xabcd\n").unwrap();
        let mid = [7u8; MID_BYTES];
        assert_eq!(prefix_calldata(&d, &mid).unwrap(), MID_BYTES + 2);
        assert_eq!(fs::read_to_string(d.join("calldata.hex")).unwrap().trim(), format!("0x{}abcd", "07".repeat(MID_BYTES)));
        assert_eq!(fs::read_to_string(d.join("wrap_calldata.hex")).unwrap().trim(), "0xabcd");
        let _ = fs::remove_dir_all(&d);
    }
}
