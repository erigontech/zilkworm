# Keyed hash for the ZisK guest's unordered containers

The ZisK guest hashed `evmc::address` by its last 4 bytes and `evmc::bytes32` by its last 8 bytes. libstdc++ buckets by `hash mod prime`, so keys that agree on those bytes share a bucket at every table size. One Chiado transaction filling transient storage with such keys costs about 7.5 N^2 steps and exceeds ZisK's 2^36 step cap, so the block cannot be proven and the rollup halts. `Z6M_KEYED_HASH` replaces both hashes with a keyed universal family seeded from the block header.

## Z6M_KEYED_HASH is a ZisK-only CMake option

| Item | Value |
|---|---|
| CMake option | `Z6M_KEYED_HASH`, default OFF, in `prover/guest_zisk/CMakeLists.txt`; adds the compile definition `Z6M_KEYED_HASH` |
| Rollup pin | `cmake/z6m_rollup.cmake` forces it ON in the cache inside `if(Z6M_ROLLUP)`; an explicit `-DZ6M_KEYED_HASH=OFF` fails configure, as for `USE_HASH_KEY` |
| Make variable | `make z6m_guest_zisk Z6M_KEYED_HASH=ON` (use `ZISK_BUILD_DIR=<dir>` to keep the default ELF) |
| Code | `third_party/evmone/evmc/include/evmc/keyed_hash.hpp` (pure functions), the `ZISK` branches of `std::hash` in `evmc.hpp`, `zilk_core/core/common_zz/keyed_hash_seed.hpp` (seed hook) |
| Scope | Only `#if defined(ZISK) && defined(Z6M_KEYED_HASH)`. Host, SP1 and Airbender are unchanged. With the option OFF the ZisK ELF is byte-identical |

## The hash is Lemire-Kaser MULTILINEAR over 32-bit chunks

| Item | Value |
|---|---|
| Function | `h(x) = (m0 + sum_i m_i * x_i mod 2^64) >> 32`, `x_i` the 32-bit chunks of the key (8 for bytes32, 5 for address), `m_i` independent uniform 64-bit words |
| Source | Lemire and Kaser, "Strongly universal string hashing is fast", 2014 (MULTILINEAR, Dietzfelbinger multiply-shift) |
| Pair law | For distinct equal-length keys x, y the pair (h(x), h(y)) is uniform on [0, 2^32)^2. Reason: pick i with x_i != y_i, delta = y_i - x_i = 2^k * odd with k < 32; D = m_i * delta mod 2^64 has uniform bits 32..63 independent of its low 32 bits, and the low half of m0 makes the carry into the high half independent of D |
| Collision bound | Pr[h(x) = h(y)] = 2^-32. For any bucket count p, Pr[h(x) mod p = h(y) mod p] <= 1/p + p/2^66 (residue classes of [0, 2^32) hold floor or ceil of 2^32/p values) |
| Expected cost | For any key set fixed before the key is drawn and load factor <= 1, expected colliding pairs over n inserts <= n + n^2 * 2^-33 (the p/2^66 term is below 2^-32 for p < 2^34) (about 1.2e5 for n = 120k against 7.2e9 pairs before) |
| Tail | Pairwise independence gives Markov only. See the grinding row below |

## A plain 64-bit multilinear collapses to 32 buckets

| Construction | Failure |
|---|---|
| `sum a_i * x_i mod 2^64` over 64-bit limbs, then `mod p` | Bit k of `a * x mod 2^64` depends only on bits 0..k of x. Keys that differ only in the top 5 bits of each limb give sums that differ by `2^59 * (sum a_i d_i mod 32)`: at most 32 distinct values for every key `a`. 2^20 attacker keys land in at most 32 buckets. `keyed_hash_test.cpp` asserts this |
| Chunks narrower than keys (this design) | A 32-bit chunk times a 64-bit key reaches bits 0..63, and the output is the high half, so every chunk bit influences it |

## The seed is derived from the proven header

| Item | Value |
|---|---|
| Material | Header RLP of the first block of the first bundle (its keccak256 is the block hash). If the first block is not a clean header list, the whole block RLP; with no block, the empty string. For SIB and EJSN inputs (non-rollup builds only), the envelope |
| Key words | `m[0..8]` are the first 72 bytes of `keccak256("z6m.keyed_hash.v1" \|\| keccak256(material) \|\| counter)` for counter 0..2 |
| Set | Once per run, in `load_flat_bundle` after the blocks are parsed and before the `FlatBundle` (and so `DirectState`) is constructed |
| Why the EVM cannot predict it | The header commits to the state root, receipts root, gas used and transaction root, all of which depend on the executed keys |
| Failure | The hook always runs before any container is filled, so the key is never unset. The fallback seeds (whole block RLP, or empty) exist only for inputs that are rejected anyway: a block 0 whose header is not a clean list fails `rlp::decode(Block)` (`state_transition.cpp:178`), so a rollup run cannot succeed on a fallback seed |
| Prover-supplied | None. Not a compile-time constant. Not readable by the EVM |

## No address or bytes32 container is filled before the seed

| Point | Containers keyed by address or bytes32 |
|---|---|
| `main`, `StateTransition` ctor, `run`, `run_mfbd`, header parse in `load_flat_bundle` | None. Parsing fills vectors only; `genesis.cpp` `code_map` and the evmone code caches are not touched on this path |
| Static initialisers | None keyed by address or bytes32 (`unordered_map` keyed by string in `test::kNetworkConfig`) |
| `FlatBundle` and `DirectState` constructor and everything after | Built after the seed |

A run of the guest built with a trap on any hash call while the key is zero completed 200/200 mainnet and 200/200 Chiado blocks.

## The committed output does not depend on container order

| Site | Why order does not matter |
|---|---|
| `third_party/evmone/test/state/state.cpp:383` `State::build_diff` over `m_modified` | The diff is applied account by account by `DirectState::apply_state_diff` (`direct_state.cpp:1157`); entries touch distinct addresses and slots |
| `state.cpp:389,440` loops over `Account::storage` | Per-slot output, applied per distinct key |
| `direct_state.cpp:1134` `state_root_hash` over `created_accounts_` | Writes into a `std::map` keyed by account hash |
| `direct_state.cpp:1088-1095` `account_storage_root` | Fills `std::map` |
| `root_checker.cpp:152,191` over `created_accounts_` | Entries are sorted by address hash at `:214` before the trie walk |
| `root_checker.cpp:395,546,717` over `recovered_slots_` and `overflow_slots_` | Counts, or updates sorted by key hash at `:565` and `:730` |
| `root_checker.cpp:829,839,887,919` over the change journals and `created_accounts_` | Per-address independent writes, or leaves sorted at `:952` |
| `direct_state.cpp:1288` over `headers_` | Picks the highest number; ties need two ancestors of equal height, which the witness check does not exclude. The outcome is a function of the input and the seed is a function of the input, so no prover freedom is added |
| `processor.cpp:449` | Host tracing only |
| `third_party/evmone/test/state/bal.cpp:121,127` over `m_accounts` and `storage_writes` | Accounts, slot changes and reads are sorted at `:129`, `:136`, `:144` before use; Amsterdam only |

## The option costs about 1.5% steps

ziskemu 1.3.2, option ON against OFF, public values equal on every block. Not re-measured on 1.4.0-alpha (its step cap is still 2^36, `book/developer/limits.md@v1.4.0-alpha:19`).

| Corpus | Blocks | Steps OFF | Steps ON | Delta | Worst block |
|---|---|---|---|---|---|
| Chiado 24294600..24294799 (`-DZ6M_CHAIN=chiado`, non-rollup) | 200 | 102,062,620 | 103,585,836 | +1.49% | 24294768, +2.82% |
| Mainnet `corpus_v_port1` (default chain) | 200 | 10,163,556,610 | 10,305,219,761 | +1.39% | 24493143, +2.15% |

| Block | Steps | Cost units | Hash calls | Cost units per call |
|---|---|---|---|---|
| Mainnet 24491136 | +1.29% | +0.97% | 35,185 | 3,481 |
| Mainnet 24493143 | +2.15% | +1.65% | 44,230 | 3,651 |
| Chiado 24294768 | +2.82% | +1.04% | 1,497 | 3,400 |
| Chiado 24294700 (empty) | +1.47% | +0.30% | 238 | 4,750 |
| L2 control `ctl8000` (8000 non-colliding TSTOREs) | +8.00% | +5.95% | n/a | n/a |

| Item | Value |
|---|---|
| Steps per hash call | 28 to 30 averaged over a block (mainnet: 141.7M steps over 4.96M calls) |
| Node cache | `operator()` is declared `noexcept(false)` under the option so libstdc++ stores the code in each node: rehash and chain walks stop recomputing it. Chiado total +1.49% with it, +2.41% without. Cost: 8 bytes per node |
| Dense honest hashing | A block that is mostly map inserts pays up to 8% steps (the control row) |

## The option cuts the collision attack by a factor of 239

L2's inputs (`L2/scratch/attack/<name>/in.bin`, default guest, steps until the guest halts):

| Input | Steps OFF | Steps ON |
|---|---|---|
| ts2000 | 30,920,986 | 1,047,146 |
| ts4000 | 121,757,609 | 2,008,990 |
| ts8000 | 483,434,271 | 3,947,186 |
| ts16000 | 1,927,025,336 | 8,057,471 |
| ctl8000 (no collisions) | 3,270,392 | 3,531,968 |
| top5_8000 (keys differ only in the top 5 bits of each 64-bit limb) | 20,675,505 | 8,768,440 |

ts16000 drops by a factor of 239; ts8000 ON (3.95M) is close to the control (3.53M). The top-bits row is the pattern that defeats a plain mod 2^64 multilinear; under the old hash it collapses to 32 buckets. It has no matched control: its loop builds keys in the EVM, which explains most of the 8.77M ON steps. All six runs halt with the same post-execution account-walk error, OFF and ON alike, so execution is complete and the steps compare.

## A block producer or builder can grind the seed

A transaction sender cannot grind the seed. A block producer or builder that controls `extraData`, the fee recipient and transaction order can try many seeds (a header hash costs about 1 microsecond) against a key set it chose. Pairwise independence bounds the expected cost, not the tail.

| Fact | Value |
|---|---|
| What was measured | One key family only: single-chunk arithmetic progression keys, `h = (c + j*m) >> 32`, final bucket count only |
| n = 512, p = 521, 8.4M seeds | P[max chain >= 64] = 1.0e-5, >= 128 is 9.5e-7, >= 256 (n/2) is 2.4e-7 (2 hits, about 2^22 seeds) |
| n = 2048, p = 2053, 4.2M seeds | P[max chain >= 128] = 1.7e-6; no hit at n/8 (256) or above |
| Not measured | Anything near n = 1e5, and the 8-chunk bytes32 structure |
| Reading | The tail falls polynomially in the chain length. No extrapolation to the cost of a blow-up at n = 1e5 is claimed |
| Mitigation 1 | Stretch the seed with R keccak iterations: grinding cost times R, honest cost R keccak-f |
| Mitigation 2 | Move the attackable maps to a worst-case O(log n) structure |

## Reversing the option changes the ELF and the VK

Build with `Z6M_KEYED_HASH=OFF` outside the rollup, or delete the `set(Z6M_KEYED_HASH ON ...)` line and the explicit-OFF check in `cmake/z6m_rollup.cmake`. The ELF and its VK change with the option; the ZisK program VK pinned on L1 must be updated whenever the option flips.

## Other guest hashers stay unkeyed and are not attackable

| Hasher | Container | Why it is not attackable |
|---|---|---|
| `std::hash<uint64_t>` (identity) | `DirectState::created_code_` (`direct_state.hpp:241`), keyed by the first 8 bytes of the keccak of created code | The attacker does not choose the key, only grinds it at about one keccak per bucket hit. Creates per block are bounded by gas: about 530 at Chiado's 17M gas limit and 32,000 gas per CREATE, so chains stay under about 530 and the cost under about 2.8e5 comparisons |
| `NodeHash` (first 8 bytes of a node hash) | `witness::NodeMap` | Compiled only into host tools (converter, node, EEST converter), never into the guest |
| `std::hash<std::string>` | `test::kNetworkConfig` and the trace maps | Keys are compile-time chain names, or host tracing only |
