//! Calldata of the Airbender L1 wrap verifier (zksync-airbender verifier_evm, PR #609 split) for an
//! `l1` proof artifact.
//!
//! `airbender_l1_calldata <artifact.json[.zlib]> <out-dir>` writes `calldata.hex` (the raw
//! transaction data, as upstream's `single_tx_calldata.hex`) and `verified_mark.hex` (the 64 bytes
//! the verifier returns: publicInput then auxInput), and prints both statement words.

use eyre::{ensure, eyre, Result};
use prover::definitions::SoundnessMode;
use prover::gkr::prover::{GKRProof, OperationMode};
use prover::gkr::prover_config::example_configs::l1_wrap;
use prover::gkr::prover_config::naive_same_size_schedule;
use prover::merkle_trees::keccak256_for_everything_tree::Keccak256MerkleTreeWithCap;
use std::io::Read;
use std::path::Path;
use verifier_evm::encoding::{encode_single_tx, FormatParams};

/// Setup-tree level the generated verifier pins (`setup.json` "level").
const SETUP_FRONTIER_LEVEL: usize = 9;
const MODE: SoundnessMode = SoundnessMode::PessimisticConjecture;

type Proof = GKRProof<prover::field::Proth120, prover::field::Proth120, Keccak256MerkleTreeWithCap>;

#[derive(serde::Deserialize)]
struct Bundle {
    proof: Proof,
    operation_mode: OperationMode,
}

#[derive(serde::Deserialize)]
struct Artifact {
    soundness_mode: SoundnessMode,
    l1: Option<Bundle>,
}

fn read_artifact(path: &Path) -> Result<Artifact> {
    let bytes = std::fs::read(path)?;
    let json = if path.extension().is_some_and(|e| e == "zlib") {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(&bytes[..]).read_to_end(&mut out)?;
        out
    } else {
        bytes
    };
    Ok(serde_json::from_slice(&json)?)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    ensure!(
        args.len() == 3,
        "usage: airbender_l1_calldata <artifact.json[.zlib]> <out-dir>"
    );
    let artifact = read_artifact(Path::new(&args[1]))?;
    ensure!(
        artifact.soundness_mode == MODE,
        "the artifact is in {:?}; the verifier is generated for {MODE:?}",
        artifact.soundness_mode
    );
    let bundle = artifact
        .l1
        .ok_or_else(|| eyre!("the artifact has no l1 bundle: prove to --target l1"))?;

    let circuit = unified_reduced_machine_proth120_2_21::l1_wrap::circuit_artifact();
    let mut config = l1_wrap::packed_prover_config_in_mode(MODE);
    // The verifier reads monomial sumcheck rounds.
    config.same_size_sumcheck_schedule = naive_same_size_schedule();
    let calldata = encode_single_tx(
        &circuit,
        &bundle.proof,
        &bundle.operation_mode,
        &config,
        &FormatParams {
            setup_frontier_level: SETUP_FRONTIER_LEVEL,
        },
    );
    let mark = verifier_evm::verified_mark(&bundle.operation_mode);

    let out = Path::new(&args[2]);
    std::fs::create_dir_all(out)?;
    std::fs::write(out.join("calldata.hex"), hex::encode(&calldata.bytes))?;
    std::fs::write(out.join("verified_mark.hex"), hex::encode(mark.to_bytes()))?;
    println!("calldata bytes: {}", calldata.bytes.len());
    println!("publicInput: 0x{}", hex::encode(mark.public_input));
    println!("auxInput: 0x{}", hex::encode(mark.aux_input));
    Ok(())
}
