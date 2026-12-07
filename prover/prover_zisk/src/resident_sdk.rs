// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

//! `resident` runner over the ZisK 1.4 SDK `EmbeddedClient` (feature `resident`).

use crate::resident::{ready_line, serve, take_stdio, Done, Job, SetupVk};
use eyre::{eyre, Result, WrapErr};
use std::io::{BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;
use zisk_sdk::*;

pub struct ResidentArgs {
    pub elf: PathBuf,
    pub extra_elfs: Vec<PathBuf>,
    pub proving_key: PathBuf,
    pub proving_key_snark: PathBuf,
    pub aggregation_toml: Option<PathBuf>,
    pub gpu: bool,
}

// SDK calls return anyhow errors.
fn sdk<T, E: std::fmt::Display>(r: std::result::Result<T, E>) -> Result<T> {
    r.map_err(|e| eyre!("{e:#}"))
}

fn recurser(toml: &Path) -> Result<Recurser> {
    let path = toml
        .canonicalize()
        .wrap_err_with(|| format!("{}", toml.display()))?;
    let programs = path
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| eyre!("aggregation TOML must sit under <programs>/aggregations"))?;
    let elf_map = guest_elf_map(programs, true).ok();
    let (def, _) = sdk(resolve_aggregation(&path, elf_map.as_deref()))?;
    let mut b = AggregationProgramBuilder::new(
        CircomCircuit::from_source(
            format!("{}-aggregate_publics", def.name),
            def.aggregate_publics_body.clone(),
        ),
        def.n_publics_agg,
    )
    .free_inputs(def.n_free);
    let guests: Vec<GuestProgram> = sdk(def
        .programs
        .iter()
        .map(|p| GuestProgram::from_uri(&p.elf_path))
        .collect::<std::result::Result<_, _>>())?;
    if !guests.is_empty() {
        let refs: Vec<&GuestProgram> = guests.iter().collect();
        b = b.programs(&refs);
    }
    Ok(b.build()?)
}

fn read_limbs(file: &Path) -> Result<[u64; 4]> {
    let text = std::fs::read_to_string(file).wrap_err_with(|| format!("{}", file.display()))?;
    let v: Vec<u64> = serde_json::from_str(&text)
        .map_err(|e| eyre!("{} is not a JSON array of u64: {e}", file.display()))?;
    v.try_into()
        .map_err(|_| eyre!("{} must hold 4 limbs", file.display()))
}

/// Blocking: call off any tokio runtime thread.
pub fn run(a: ResidentArgs) -> Result<()> {
    let t0 = Instant::now();
    let (input, proto) = take_stdio()?;
    let mut proto = BufWriter::new(proto);
    let mut builder = ProverClient::embedded()
        .snark(SnarkProtocol::Pilfflonk)
        .proving_key(a.proving_key.clone())
        .proving_key_snark(a.proving_key_snark.clone());
    if a.gpu {
        builder = builder.gpu();
    }
    let client = builder.build()?;
    let program = sdk(GuestProgram::from_uri(a.elf.to_string_lossy().as_ref()))?;
    client.setup(&program).emulator_only().run_sync()?;
    // Extra programs share the keys.
    let mut extra = Vec::new();
    let main_elf = a.elf.canonicalize().wrap_err_with(|| format!("{}", a.elf.display()))?;
    for e in &a.extra_elfs {
        // The block ELF is already set up.
        if e.canonicalize().ok().as_ref() == Some(&main_elf) {
            continue;
        }
        let p = sdk(GuestProgram::from_uri(e.to_string_lossy().as_ref()))?;
        client.setup(&p).emulator_only().run_sync()?;
        extra.push((e.canonicalize().wrap_err_with(|| format!("{}", e.display()))?, p));
    }
    let agg = a.aggregation_toml.as_deref().map(recurser).transpose()?;
    if let Some(r) = &agg {
        client.setup(r).run_sync()?;
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    writeln!(proto, "{}", ready_line(t0.elapsed().as_millis()))?;
    proto.flush()?;
    serve(BufReader::new(input), &mut proto, |job| -> Result<Done> {
        match job {
            Job::Leaf { input, out, elf } => {
                let prog = match elf {
                    None => &program,
                    Some(e) => {
                        let want = e.canonicalize().wrap_err_with(|| format!("{}", e.display()))?;
                        if want == a.elf.canonicalize()? {
                            &program
                        } else {
                            &extra
                                .iter()
                                .find(|(p, _)| *p == want)
                                .ok_or_else(|| eyre!("{} is not set up (--elf or --extra-elf)", e.display()))?
                                .1
                        }
                    }
                };
                let r = client
                    .prove(prog, ZiskStdin::from_file(input)?)
                    .run_sync()?;
                sdk(r.save_proof(out))?;
                sdk(r.verify())?;
                Ok(Done {
                    prove_ms: Some(r.get_proving_time() as u64),
                    steps: Some(r.get_execution_steps() as u64),
                })
            }
            Job::Fold { a, b, out } => {
                let r = agg
                    .as_ref()
                    .ok_or_else(|| eyre!("fold needs --aggregation-toml"))?;
                let (pa, pb) = (Proof::load(a)?, Proof::load(b)?);
                let t = Instant::now();
                let res = rt.block_on(async {
                    client
                        .aggregate_proofs(
                            r,
                            pa.with_free_inputs(vec![]),
                            pb.with_free_inputs(vec![]),
                        )
                        .run()?
                        .await
                })?;
                sdk(res.save_proof(out))?;
                Ok(Done {
                    prove_ms: Some(t.elapsed().as_millis() as u64),
                    steps: None,
                })
            }
            Job::Wrap { input, out } => {
                let p = Proof::load(input)?;
                let t = Instant::now();
                let res = client.wrap_proof(&p, ProofKind::Snark).run_sync()?;
                sdk(res.save_proof(out))?;
                Ok(Done {
                    prove_ms: Some(t.elapsed().as_millis() as u64),
                    steps: None,
                })
            }
            Job::Verify {
                proof,
                setup_vk,
                pilfflonk_vk,
            } => {
                let p = Proof::load(proof)?;
                let limbs = match setup_vk {
                    None => None,
                    Some(SetupVk::Limbs(l)) => Some(*l),
                    Some(SetupVk::File(f)) => Some(read_limbs(f)?),
                };
                let vkey = pilfflonk_vk
                    .as_deref()
                    .map(|f| {
                        std::fs::read_to_string(f).wrap_err_with(|| format!("{}", f.display()))
                    })
                    .transpose()?;
                match (&limbs, vkey.as_deref()) {
                    (None, None) => p.verify()?,
                    (None, Some(k)) => p.with_pilfflonk_vkey(k).verify()?,
                    (Some(l), None) => p.with_setup_vk(l).verify()?,
                    (Some(l), Some(k)) => p.with_setup_vk(l).with_pilfflonk_vkey(k).verify()?,
                }
                Ok(Done::default())
            }
        }
    })?;
    eprintln!(
        "resident: stdin closed after {} ms",
        t0.elapsed().as_millis()
    );
    Ok(())
}
