# Airbender patch series

Base: `matter-labs/zksync-airbender` `1132405b5db980a30dca0bbbeb79d3c365b1d835` (squash merge of PR #609 on `av_gkr_compiler`, tree `fc30e3a910d0593a45afcb9ff4d53dcc92c77033`, identical to the former pin `7c1e2691`). `cargo_44g.sh` and `rebuild_aggregation_elf.sh` apply the patches in the order below with `git apply`.

## Series

| # | Patch | Applies on | Source | Changes the statement proved | Size |
|---|---|---|---|---|---|
| 1 | `airbender_preset_44g.patch` | base | ours: 44 GiB arena preset from `gpu_memory_sweep` | No (GPU memory policy, same keys) | 91 lines |
| 2 | `airbender_worker_stack.patch` | base | ours: `REQUIRED_STACK_SIZE` 8 to 256 MiB | No | 11 lines |
| 3 | `airbender_no_word_fusion.patch` | base | ours: JIT `MAX_GROUP_SIZE` 4 to 1 | No (the circuits constrain the trace) | 12 lines |
| 4 | `airbender_aggregation.patch` | base | upstream PR #586 (head `4e8ed3ab`, base `84e2c89d`), closed unmerged by its author on 2026-12-09 ("to be moved in zksync-os"); 7 commits rebased onto the pin, two guest ELFs rebuilt | Yes: adds the aggregation program (`FsvProgram::AggregationLayer`) | 13,212 lines, 91% two ELFs |
| 5 | `airbender_frame_join.patch` | 4 | ours, on top of #586: the Gnosis frame join (GNV1 schema, chain id, terminal of batch 1 equals anchor of batch 2, zero tail, output is keccak of the range frame); ELFs rebuilt | Yes: it is the statement of the joined Airbender range proof | 1,802 lines, 56% ELF delta |
| 6 | `airbender_shared_programs.patch` | 5 | ours: `with_programs`, `prove_program_words(.., layers, ..)` in `prover_pipeline` | No (prover side) | 204 lines |

Patches 1 to 3 touch disjoint files from 4 to 6; patch 6 must come after 5. Patches 4 and 5 carry the guest program of the joined proof, so the verification keys (`aggregated-key`) depend on them. Patches 1 to 3 and 6 do not.

## Regenerate on a new base

| Step | Command or action |
|---|---|
| 1. Check the base | `git apply --check` each patch in order on a checkout of the new base. Upstream moved 7 commits in two days after #609, mostly in `prover_pipeline`, where patches 4 and 6 live; #613 and #616 change the L1 chain hashes, so every program key changes on a bump |
| 2. Patches 1 to 3 | Re-apply by hand if the context moved; regenerate with `git diff --abbrev=8`. Re-measure the 44 GiB preset with `gpu_memory_sweep` if circuits changed |
| 3. Patch 4 | `git fetch https://github.com/matter-labs/zksync-airbender.git refs/pull/586/head`, `git cherry-pick` its 7 commits onto the new base, resolve conflicts. Rebuild both aggregation ELFs: `tools/gkr_verifier/dump_bin.sh --variant caches` with Rust 1.99.1 (`rust-src`, `llvm-tools`, target `riscv32i-unknown-none-elf`), fsv programs `fsv_aggregation_layer_sec_100_pessimistic_conjecture` and `_ethproofs_soundcalc`. The same build reproduces upstream's committed unified recursion ELF byte for byte, which is the check that the toolchain is right |
| 4. Patch 5 | Apply on top of 4, resolve, rebuild the two ELFs the same way. `rebuild_aggregation_elf.sh` does the build and compares the result with the committed ELFs byte for byte. Run the 16 `aggregation` unit tests of `full_statement_verifier` |
| 5. Patch 6 | Apply on top of 5; if hunks need offsets, regenerate: apply, then `git diff --abbrev=8 > patches/airbender_shared_programs.patch`. Confirm with `git apply --check -v` that no hunk reports an offset |
| 6. Export | Per patch: commit it on a branch of the new base, then `git format-patch --stdout -1 --abbrev=8` or `git diff --abbrev=8 <parent>`. Keep one patch per concern, in the order above |
| 7. Keys | `z6m_prover_airbender --guest-bin <dir>/z6m_guest.bin aggregated-key` with the new tree; update `fsv.sha256`, the tracker config, the on-chain program key and `docs/rollup/two_of_two.md`. The deployed adapter pins the old key |
| 8. Pin | Change `rev` in `Cargo.toml` (both prover crates), `Cargo.lock`, `docker/z6m.Dockerfile`; the `cargo_44g.sh` marker follows the patch hashes and the rev |

## Open decision

Upstream closed #586 and moved aggregation out of the prover (#613). Staying on the pin keeps all six patches valid unchanged; moving needs steps 1 to 7 and changes every key.
