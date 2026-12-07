// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

//! `inspect`: one JSON line for a ZisK 1.4 STARK (flat u64 words) or SNARK (`ZISKPLNK`) file.

use eyre::{bail, eyre, Result};
use std::path::Path;

const KEY_LIMBS: usize = 4;
const SLOTS: usize = 64;
const FLAG_FREE: usize = KEY_LIMBS + SLOTS;
const GOLDILOCKS: u64 = 0xffff_ffff_0000_0001;
const SEED_TAG: u64 = u64::from_le_bytes(*b"ZISKSEED");
const SNARK_MAGIC: &[u8; 8] = b"ZISKPLNK";
const HASH_TAGS: [&str; 3] = ["poseidon1", "poseidon2", "blake3"];

/// bytes32 of 4 u64 limbs: big-endian per limb, limb 0 first.
pub fn limbs_to_bytes32(limbs: &[u64]) -> Result<[u8; 32]> {
    if limbs.len() != KEY_LIMBS {
        bail!("key has {} limbs, expected {KEY_LIMBS}", limbs.len());
    }
    let mut out = [0u8; 32];
    for (chunk, limb) in out.chunks_exact_mut(8).zip(limbs) {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    Ok(out)
}

pub fn bytes32_hex(limbs: &[u64]) -> Result<String> {
    Ok(format!("0x{}", hex::encode(limbs_to_bytes32(limbs)?)))
}

#[derive(Debug, PartialEq, Eq)]
pub struct Inspected {
    pub kind: &'static str,
    pub program_vk: [u64; KEY_LIMBS],
    pub root_c: [u64; KEY_LIMBS],
    pub slots: [u32; SLOTS],
    pub hash: &'static str,
}

/// `[program VK x4][64 slots]` -> keys and u32 slots.
fn split_flag_free(publics: &[u64]) -> Result<([u64; KEY_LIMBS], [u32; SLOTS])> {
    if publics.len() != FLAG_FREE {
        bail!("{} program publics, expected {FLAG_FREE}", publics.len());
    }
    let vk: [u64; KEY_LIMBS] = publics[..KEY_LIMBS].try_into().unwrap();
    let mut slots = [0u32; SLOTS];
    for (i, (s, &w)) in slots.iter_mut().zip(&publics[KEY_LIMBS..]).enumerate() {
        *s = u32::try_from(w).map_err(|_| eyre!("public slot {i} exceeds 32 bits"))?;
    }
    Ok((vk, slots))
}

pub fn parse_stark(bytes: &[u8]) -> Result<Inspected> {
    if bytes.len() % 8 != 0 {
        bail!("{} bytes is not a whole number of u64 words", bytes.len());
    }
    let words: Vec<u64> = bytes
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect();
    let flat = match words.as_slice() {
        [flat @ .., _, _, _, _, SEED_TAG] => flat,
        [.., SEED_TAG] => bail!("seed trailer is truncated"),
        w => w,
    };
    if flat.len() < 2 + KEY_LIMBS + 1 {
        bail!("file ends before the proof does");
    }
    let (body, tail) = flat.split_at(flat.len() - KEY_LIMBS - 1);
    let tag = tail[KEY_LIMBS];
    let hash = usize::try_from(tag)
        .ok()
        .and_then(|t| HASH_TAGS.get(t).copied())
        .ok_or_else(|| eyre!("unknown hash family tag {tag}"))?;
    let root_c: [u64; KEY_LIMBS] = tail[..KEY_LIMBS].try_into().unwrap();
    let minimal = match body[0] {
        0 => false,
        1 => true,
        v => bail!("minimal marker {v} is not 0 or 1"),
    };
    let n = if minimal { FLAG_FREE } else { FLAG_FREE + 1 };
    if body[1] != n as u64 {
        bail!("n_publics is {}, expected {n}", body[1]);
    }
    if body.len() <= 2 + n {
        bail!("file ends before the proof does");
    }
    let publics = &body[2..2 + n];
    if let Some(i) = publics.iter().position(|&w| w >= GOLDILOCKS) {
        bail!("public {i} is not a canonical Goldilocks element");
    }
    let (kind, flag_free) = if minimal {
        ("minimal", publics)
    } else {
        match publics[0] {
            1 => ("vadcop_final", &publics[1..]),
            0 => ("recurser", &publics[1..]),
            v => bail!("block-proof flag {v} is not 0 or 1"),
        }
    };
    let (program_vk, slots) = split_flag_free(flag_free)?;
    Ok(Inspected {
        kind,
        program_vk,
        root_c,
        slots,
        hash,
    })
}

/// Minimal reader of bincode's standard config (varint integers).
struct Bincode<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Bincode<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).filter(|&e| e <= self.d.len());
        let end = end.ok_or_else(|| eyre!("SNARK proof is truncated at byte {}", self.p))?;
        let s = &self.d[self.p..end];
        self.p = end;
        Ok(s)
    }
    fn varint(&mut self) -> Result<u64> {
        let b = self.take(1)?[0];
        let n = match b {
            0..=250 => return Ok(b as u64),
            251 => 2,
            252 => 4,
            253 => 8,
            _ => bail!(
                "SNARK proof has an unsupported varint tag {b} at byte {}",
                self.p - 1
            ),
        };
        let mut v = [0u8; 8];
        v[..n].copy_from_slice(self.take(n)?);
        Ok(u64::from_le_bytes(v))
    }
    fn len(&mut self) -> Result<usize> {
        let n = self.varint()?;
        usize::try_from(n)
            .ok()
            .filter(|&n| n <= self.d.len() - self.p)
            .ok_or_else(|| eyre!("SNARK proof length {n} runs past the file"))
    }
    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.len()?;
        self.take(n)
    }
    fn vec_u64(&mut self) -> Result<Vec<u64>> {
        let n = self.len()?;
        (0..n).map(|_| self.varint()).collect()
    }
}

pub fn parse_snark(bytes: &[u8]) -> Result<Inspected> {
    let rest = bytes
        .strip_prefix(SNARK_MAGIC)
        .ok_or_else(|| eyre!("not a SNARK file: no ZISKPLNK magic"))?;
    let mut r = Bincode { d: rest, p: 0 };
    let kind = match r.varint()? {
        0 => bail!("a SNARK file must hold a SNARK proof; this one holds a Vadcop body"),
        1 => "plonk",
        2 => "pilfflonk",
        v => bail!("unknown proof body variant {v}"),
    };
    r.bytes()?;
    if kind == "plonk" {
        // PlonkVkBlob is not decoded; 1.4 releases no PLONK key.
        bail!("PLONK SNARK files are not supported; ZisK 1.4 wraps with pilfflonk");
    }
    std::str::from_utf8(r.bytes()?).map_err(|_| eyre!("pilfflonk vkey JSON is not UTF-8"))?;
    r.bytes()?;
    let publics_full = r.vec_u64()?;
    let rootc = r.vec_u64()?;
    let root_c: [u64; KEY_LIMBS] = rootc
        .as_slice()
        .try_into()
        .map_err(|_| eyre!("rootc has {} limbs, expected {KEY_LIMBS}", rootc.len()))?;
    let vk_words = r.vec_u64()?;
    let hash_mode = r.varint()?;
    let hash = match hash_mode {
        0 => "poseidon1",
        1 => "poseidon2",
        2 => "blake3",
        v => bail!("unknown hash mode {v}"),
    };
    if vk_words.as_slice() != publics_full.get(..KEY_LIMBS).unwrap_or(&[]) {
        bail!("program_vk differs from the one the publics commit to");
    }
    match r.d.len() - r.p {
        0 => {}
        1 if r.d[r.p] == 0 => {}
        33 if r.d[r.p] == 1 => {}
        n => bail!("{n} unexpected trailing bytes after the SNARK proof"),
    }
    if let Some(i) = publics_full.iter().position(|&w| w >= GOLDILOCKS) {
        bail!("public {i} is not a canonical Goldilocks element");
    }
    let (program_vk, slots) = split_flag_free(&publics_full)?;
    Ok(Inspected {
        kind,
        program_vk,
        root_c,
        slots,
        hash,
    })
}

pub fn parse(bytes: &[u8]) -> Result<Inspected> {
    if bytes.starts_with(SNARK_MAGIC) {
        parse_snark(bytes)
    } else {
        parse_stark(bytes)
    }
}

pub fn to_json(got: &Inspected, proof_bytes: u64) -> Result<String> {
    let stream: Vec<u8> = got.slots.iter().flat_map(|s| s.to_le_bytes()).collect();
    Ok(serde_json::json!({
        "kind": got.kind,
        "programVk": bytes32_hex(&got.program_vk)?,
        "rootC": bytes32_hex(&got.root_c)?,
        "publics": format!("0x{}", hex::encode(stream)),
        "proofBytes": proof_bytes,
        "hash": got.hash,
    })
    .to_string())
}

pub fn inspect_json(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path).map_err(|e| eyre!("cannot read {}: {e}", path.display()))?;
    let got = parse(&bytes).map_err(|e| eyre!("bad proof {}: {e}", path.display()))?;
    eprintln!(
        "inspect: {} {} proof, {} bytes",
        got.hash,
        got.kind,
        bytes.len()
    );
    to_json(&got, bytes.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const BLAKE3_ROOT_C: &str =
        "0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d";
    const PROGRAM_VK: &str = "0x3a2b72d7132979c1911c5e9263599f3a6451cab1f09e11d66fe4964777b33e83";
    const FOLD_VK: &str = "0x4b33d3a609f831a420c676f9f83890b9b63e632b10aa62e22116494b2f2c5ec8";

    fn le(words: &[u64]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn stark(flag: Option<u64>, slot0: u64, seed: bool) -> Vec<u8> {
        let mut w = vec![u64::from(flag.is_none())];
        let mut publics: Vec<u64> = flag.into_iter().collect();
        publics.extend([1, 2, 3, 0x0a0b_0c0d_0e0f_1011]);
        let mut slots = vec![0u64; SLOTS];
        slots[0] = slot0;
        slots[63] = 0xdead_beef;
        publics.extend(slots);
        w.push(publics.len() as u64);
        w.extend(publics);
        w.extend([42, 43, 44]);
        w.extend([7, 8, 9, 0x1112_1314_1516_1718, 2]);
        if seed {
            w.extend([5, 6, 7, 8, SEED_TAG]);
        }
        le(&w)
    }

    fn check_synthetic(got: &Inspected, kind: &str) {
        let json: serde_json::Value = serde_json::from_str(&to_json(got, 1).unwrap()).unwrap();
        assert_eq!(json["kind"], kind);
        assert_eq!(json["hash"], got.hash);
        assert_eq!(
            json["programVk"],
            "0x0000000000000001000000000000000200000000000000030a0b0c0d0e0f1011"
        );
        assert_eq!(
            json["rootC"],
            "0x0000000000000007000000000000000800000000000000091112131415161718"
        );
        let publics = json["publics"].as_str().unwrap();
        assert_eq!(publics.len(), 2 + 512);
        assert!(publics.starts_with("0x44332211"));
        assert!(publics.ends_with("efbeadde"));
        assert_eq!(got.hash, "blake3");
    }

    #[test]
    fn stark_kinds() {
        check_synthetic(
            &parse(&stark(Some(1), 0x1122_3344, true)).unwrap(),
            "vadcop_final",
        );
        check_synthetic(
            &parse(&stark(Some(1), 0x1122_3344, false)).unwrap(),
            "vadcop_final",
        );
        check_synthetic(
            &parse(&stark(Some(0), 0x1122_3344, false)).unwrap(),
            "recurser",
        );
        check_synthetic(&parse(&stark(None, 0x1122_3344, false)).unwrap(), "minimal");
    }

    #[test]
    fn stark_rejects() {
        let err = |b: &[u8]| parse(b).unwrap_err().to_string();
        assert!(err(&stark(Some(1), (1 << 32) | 5, true)).contains("slot 0 exceeds 32 bits"));
        assert!(err(&stark(Some(2), 1, true)).contains("block-proof flag 2"));
        let good = stark(Some(1), 1, true);
        assert!(err(&good[..good.len() - 3]).contains("whole number"));
        assert!(err(&good[..good.len() - 16]).contains("hash family tag"));
        assert!(err(&le(&[SEED_TAG])).contains("seed trailer"));
        let mut bad = good.clone();
        bad[0] = 3;
        assert!(err(&bad).contains("minimal marker"));
        let mut bad = good.clone();
        bad[8] = 70;
        assert!(err(&bad).contains("n_publics"));
        assert!(err(&le(&[0, 69, 0, 0, 0, 0, 2])).contains("ends before"));
    }

    fn varint(out: &mut Vec<u8>, v: u64) {
        if v < 251 {
            out.push(v as u8);
        } else if v <= u16::MAX as u64 {
            out.push(251);
            out.extend((v as u16).to_le_bytes());
        } else if v <= u32::MAX as u64 {
            out.push(252);
            out.extend((v as u32).to_le_bytes());
        } else {
            out.push(253);
            out.extend(v.to_le_bytes());
        }
    }

    fn snark(variant: u64, slot0: u64, tail: &[u8]) -> Vec<u8> {
        let mut b = SNARK_MAGIC.to_vec();
        varint(&mut b, variant);
        varint(&mut b, 3);
        b.extend([1, 2, 3]);
        varint(&mut b, 2);
        b.extend(b"{}");
        varint(&mut b, 0);
        let mut full = vec![1u64, 2, 3, 0x0a0b_0c0d_0e0f_1011, slot0];
        full.resize(FLAG_FREE - 1, 0);
        full.push(0xdead_beef);
        varint(&mut b, full.len() as u64);
        full.iter().for_each(|&w| varint(&mut b, w));
        varint(&mut b, 4);
        [7u64, 8, 9, 0x1112_1314_1516_1718]
            .iter()
            .for_each(|&w| varint(&mut b, w));
        varint(&mut b, 4);
        full[..4].iter().for_each(|&w| varint(&mut b, w));
        varint(&mut b, 2);
        b.extend(tail);
        b
    }

    #[test]
    fn snark_round_trip() {
        for tail in [
            &[][..],
            &[0][..],
            &[[1u8].as_slice(), &[9u8; 32]].concat()[..],
        ] {
            check_synthetic(&parse(&snark(2, 0x1122_3344, tail)).unwrap(), "pilfflonk");
        }
        let err = |b: &[u8]| parse(b).unwrap_err().to_string();
        assert!(err(&snark(0, 1, &[])).contains("Vadcop body"));
        assert!(err(&snark(1, 1, &[])).contains("PLONK"));
        assert!(err(&snark(2, 1 << 33, &[])).contains("exceeds 32 bits"));
        assert!(err(&snark(2, 1, &[7, 7])).contains("trailing"));
        let good = snark(2, 1, &[]);
        assert!(err(&good[..good.len() - 1]).contains("truncated"));
        assert!(err(&good[..30]).contains("runs past"));
    }

    #[test]
    fn limb_order() {
        let hex = bytes32_hex(&[1, 2, 3, 0x0102030405060708]).unwrap();
        assert_eq!(
            hex,
            "0x0000000000000001000000000000000200000000000000030102030405060708"
        );
        assert!(bytes32_hex(&[1, 2, 3]).is_err());
    }

    // Bypasses the harness capture so CI logs show it.
    macro_rules! skipped {
        ($($t:tt)*) => {{
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "SKIPPED: {}", format!($($t)*));
        }};
    }

    /// Real 1.4 box artifacts, from env `Z6M_ZISK14_ARTIFACTS`.
    fn artifacts() -> Option<PathBuf> {
        let Some(dir) = std::env::var_os("Z6M_ZISK14_ARTIFACTS").map(PathBuf::from) else {
            skipped!("set Z6M_ZISK14_ARTIFACTS to a dir of ZisK 1.4 proofs");
            return None;
        };
        if dir.is_dir() {
            Some(dir)
        } else {
            skipped!("Z6M_ZISK14_ARTIFACTS {} is not a directory", dir.display());
            None
        }
    }

    fn inspect_file(path: &Path) -> serde_json::Value {
        serde_json::from_str(&inspect_json(path).unwrap()).unwrap()
    }

    fn export_stream(path: &Path) -> (serde_json::Value, String) {
        let j: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let pv = hex::decode(j["publicValues"].as_str().unwrap().trim_start_matches("0x")).unwrap();
        assert_eq!(pv.len(), 512);
        let s: Vec<u8> = pv.chunks_exact(8).flat_map(|c| c[..4].to_vec()).collect();
        (j, format!("0x{}", hex::encode(s)))
    }

    /// Every `*.proof` / `*.snark` parses; block proof, fold and SNARK agree with their sidecars.
    #[test]
    fn real_artifacts() {
        let Some(dir) = artifacts() else { return };
        let mut seen = 0;
        for e in std::fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            let Some(stem) = name.strip_suffix(".proof").or(name.strip_suffix(".snark")) else {
                continue;
            };
            let json = inspect_file(&path);
            seen += 1;
            assert_eq!(
                json["proofBytes"],
                std::fs::metadata(&path).unwrap().len(),
                "{name}"
            );
            assert_eq!(json["hash"], "blake3", "{name}");
            let kind = json["kind"].as_str().unwrap();
            match kind {
                "vadcop_final" => assert_eq!(json["rootC"], BLAKE3_ROOT_C, "{name}"),
                "recurser" => assert_eq!(json["programVk"], json["rootC"], "{name}"),
                // SNARK of a block proof or of a fold
                _ => assert!(
                    json["rootC"] == BLAKE3_ROOT_C || json["rootC"] == json["programVk"],
                    "{name}"
                ),
            }
            assert_eq!(name.ends_with(".snark"), kind == "pilfflonk", "{name}");
            let publics_bin = dir.join(format!("{stem}.publics.bin"));
            if publics_bin.exists() {
                let want = format!("0x{}", hex::encode(std::fs::read(&publics_bin).unwrap()));
                assert_eq!(json["publics"], want, "{name}");
            }
            let export = dir.join(format!("{stem}.export.json"));
            if export.exists() {
                let (j, stream) = export_stream(&export);
                assert_eq!(json["programVk"], j["programVK"], "{name}");
                assert_eq!(json["rootC"], j["rootCVadcopFinal"], "{name}");
                assert_eq!(json["publics"], stream, "{name}");
            }
            if name.starts_with("block_") {
                assert_eq!(kind, "vadcop_final");
                assert_eq!(json["programVk"], PROGRAM_VK, "{name}");
            }
            if name.starts_with("fold_") {
                assert!(kind == "recurser" || kind == "pilfflonk", "{name}");
                assert_eq!(json["programVk"], FOLD_VK, "{name}");
            }
            let rec = dir.join("recurser_aggregator.verkey.bin");
            if kind == "recurser" && rec.exists() {
                let b = std::fs::read(&rec).unwrap();
                let limbs: Vec<u64> = b
                    .chunks_exact(8)
                    .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                    .collect();
                assert_eq!(json["programVk"], bytes32_hex(&limbs).unwrap(), "{name}");
            }
        }
        eprintln!("real_artifacts: {seen} files in {}", dir.display());
        assert!(seen > 0, "no .proof or .snark in {}", dir.display());
    }

    /// One flipped byte in a real block proof: a publics word changes or the file is refused.
    #[test]
    fn real_block_proof_tamper() {
        let Some(dir) = artifacts() else { return };
        let Some(block_proof) = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| {
                parse(&std::fs::read(p).unwrap_or_default())
                    .map(|g| g.kind == "vadcop_final")
                    .unwrap_or(false)
            })
        else {
            skipped!("no block proof in {}", dir.display());
            return;
        };
        let bytes = std::fs::read(&block_proof).unwrap();
        let base = parse(&bytes).unwrap();
        let mut bad = bytes.clone();
        bad[8 * 7] ^= 1;
        assert_ne!(parse(&bad).unwrap().slots, base.slots);
        let mut bad = bytes.clone();
        bad[8 * 7 + 4] = 1;
        assert!(parse(&bad).is_err());
        assert!(parse(&bytes[..bytes.len() - 8]).is_err());
    }

    /// The upstream fixture fetched by contracts/script/fetch_deps.sh, if present.
    #[test]
    fn upstream_pilfflonk_fixture() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../contracts/lib/zisk-contracts/test/blake3_pilfflonk.bin");
        if !path.exists() {
            skipped!(
                "{} missing (contracts/script/fetch_deps.sh)",
                path.display()
            );
            return;
        }
        let got = parse(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(got.kind, "pilfflonk");
        assert_eq!(got.hash, "blake3");
    }
}
