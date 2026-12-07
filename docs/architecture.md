# Architecture

Z6M (Zilkworm) is a modular ZKEVM that proves Ethereum block execution inside a RISC-V zkVM. RISC-V is a free, open-source
Instruction Set Architecture (ISA) based on RISC principles, standardized by [RISC-V International](https://riscv.org/).

The architecture has three main layers: a **Rust prover host** that orchestrates proof generation, a **RISC-V guest program**
that runs inside the zkVM, and a **C++ EVM core** that performs the actual block execution.

(NOTE:  MULTI-BLOCK ONLY SUPPORTS EEST FULL-STATE MPT re-calculation with `silkworm::Hashbuildier` at the moment)

![Z6M Architecture Diagram](architecture.svg)

## Components

### Prover Host (Rust)

The host process runs natively (e.g. on x86_64 or ARM). It fetches block data and witness from an Ethereum full node, encodes it, and submits it to the SP1 prover.

| Module | Role |
|--------|------|
| **Fetcher** | Calls `eth_getBlockByNumber`, `debug_getRawBlock`, and `debug_executionWitness` via JSON-RPC to retrieve block data and state witness. |
| **RLP Methods** | Encodes block headers and pre-state into a unified RLP binary that the guest can consume. |
| **Service** | Orchestrates fetch → execute → prove → verify workflow. Manages SP1 prover client lifecycle. |
| **EthProofs Client** | Posts completed proofs to the ethproofs aggregation service. |

### Guest Program (RISC-V ELF)

Compiled to a RISC-V target (rv64im or rv32im). This is the program whose execution is proven by the zkVM.

| Module | Role                                                                                 |
|--------|--------------------------------------------------------------------------------------|
| **Guest Main** | Entry point in Rust. Reads SP1 stdin, calls into C++ via bridge.                     |
| **Precompiles** | Replaces expensive crypto precompiles with SP1 syscalls (accelerated in the prover). |

### Zilk Core (C++ static library)

A fork of Silkworm's core, compiled both natively (for testing) and cross-compiled to RISC-V (for the guest).

| Module | Path | Role |
|--------|------|------|
| **Execution** | `zilk_core/core/execution/` | EVM interpreter integration, transaction processor, precompile dispatch. |
| **State** | `zilk_core/core/state/` | `IntraBlockState` for in-block state transitions; `InMemoryState` for the full state tree. |
| **Protocol** | `zilk_core/core/protocol/` | Consensus rule sets, block validation, intrinsic gas calculation. |
| **Trie** | `zilk_core/core/trie/` | Merkle Patricia Trie hash builder and prefix set for state root computation. |
| **RLP** | `zilk_core/core/rlp/` | Recursive Length Prefix encode/decode for all Ethereum types. |
| **Types** | `zilk_core/core/types/` | Core data types: Block, Transaction, Account, Receipt, Withdrawal, etc. |

### Third-Party Libraries

| Library | Path | Role |
|---------|------|------|
| **zEVMOne** | `third_party/evmone/` | EVM bytecode interpreter (fork of evmone with ZK-friendly modifications). |
| **intx** | `third_party/evmone/third_party/intx/` | Header-only 256-bit integer arithmetic (vendored inside the evmone submodule). |
| **blst** | (fetched at build time) | BLS12-381 cryptographic operations for the BLS precompile. |
| **nlohmann/json** | (fetched at build time) | JSON parsing for test fixtures and configuration. |

### SP1 Hypercube SDK

| Component | Role |
|-----------|------|
| **sp1-sdk** | Host-side prover client. Manages ELF loading, stdin/stdout, proof requests. |
| **sp1-core-executor** | RISC-V interpreter that executes the guest ELF and records the execution trace. |
| **sp1-prover** | Converts the execution trace into a cryptographic proof (compressed, Groth16, or PLONK). |

### CLI / Dev Tools

| Tool | Path | Role |
|------|------|------|
| **state_transition** | `zilk_core/dev/cli/` | Native CLI that runs EEST blockchain test fixtures or unified RLP block files through zilk_core without the zkVM. Used for development and testing. |
| **qemu_runner** | `qemu_runner/` | Runs the RISC-V guest ELF under QEMU (rv32im or rv64im) for debugging without the full prover. |

## Data Flow

1. **Fetch**: The prover host calls Geth/Reth JSON-RPC to retrieve the target block, its parent, and the execution witness (state trie nodes + bytecodes needed for execution).
2. **Encode**: Block and pre-state are RLP-encoded into a single binary blob and written to SP1's stdin.
3. **Execute**: The SP1 executor runs the guest ELF. The guest decodes the input, calls into zilk_core via FFI, and the C++ EVM executes every transaction in the block.
4. **Prove**: The SP1 prover converts the execution trace into a succinct proof.
5. **Verify**: The proof can be verified on-chain or off-chain using the SP1 verifying key.

## Input Format

Canonical byte layout fed as input to every Zilkworm STF runner (native, QEMU rv32/rv64,
SP1 hypercube, and others). The first 4 bytes provide the magic identifier as follows

| Magic    | Meaning |
|----------|---------|
| `MFBD`   | FlatBundle envelope: `<u32 "MFBD"><u32 ver><u64 N>` followed by N FlatBundle blobs (each 8-aligned). |
| `EJSN`   | EEST JSON envelope: `<u32 "EJSN"><u32 ver>` followed by raw EEST `blockchain_test` JSON. |
| `URLP`, `SFBD`, `STBD` | Reserved for UnifiedRLP, SingleFlatBundle, SingleTransactionBundle (no code path yet). |

For the full FlatBundle / MFBD byte layout, see
[`docs/flat_witness_bundle.md`](flat_witness_bundle.md)

### Transport variants

The envelope bytes are identical across runners; only the surrounding transport differs.

| Runner             | Transport |
|--------------------|-----------|
| SP1 hypercube      | Envelope on SP1 stdin. |
| ZisK               | Envelope as one `[u64 len][envelope][pad8]` stdin record (`ZiskStdin::from_bytes`), copied into guest RAM. |
| Native `.mfbd`     | MFBD envelope in the file. |
| Native `.json`     | EEST JSON file; the native runner wraps it with an `EJSN` header before invoking StateTransition. |
| QEMU               | Envelope passed verbatim through the `stdin_payload.bin` file input |

### Public output

The SP1 hypercube guest writes a fixed 112-byte output to public values:

| Offset | Size | Field             | Notes |
|--------|------|-------------------|-------|
| 0      | 8    | `gas_used`        | u64 LE; cumulative across bundles, or a sentinel (below). |
| 8      | 32   | `pre_state_root`  | parent state root the proof starts from i.e. the validation anchor. |
| 40     | 32   | `post_state_root` | state root of the (last) proven block. |
| 72     | 32   | `block_hash`      | hash of the (last) proven block. |
| 104    | 8    | `chain_id`        | u64 LE. |

`gas_used` stays at offset 0 so existing readers are unaffected; it carries a sentinel on the
failure/empty paths:

| Sentinel       | Value          | Meaning |
|----------------|----------------|---------|
| `kRunFailure`  | `UINT64_MAX`   | Failed. |
| `kRunSkipped`  | `UINT64_MAX-1` | Skipped. |

The ZisK guest commits the same 112 bytes to public output slots 0–27 (u32 LE), i.e. bytes
0–111 of `ziskemu -o`; `z6m_prover_zisk` reads them back the same way.
The ZisK guest accepts MFBD and EJSN inputs only; an SIB or unknown magic yields the FAIL sentinel.
A FAIL (`gas_used` = 2^64-1) or SKIP (2^64-2) run still halts successfully, so a verifier must reject
publics with `gas_used` >= 2^64-2. The rollup build below does not have this problem.

#### Rollup public output (ZisK, `Z6M_ROLLUP=ON`)

The rollup build commits the 256-byte v1 stream (64 u32 LE slots, fields in
[rollup/public_inputs.md](rollup/public_inputs.md)) from `zilk_core/dev/public_values_v1.hpp`.

| Run outcome | Output slots |
|---|---|
| Success (`!st.failed()` and `Result::success`) | One `zisk_commit_public` call: schema `0x474E5631`, chainId (from the chain config the input names), anchor triple from the parent header, terminal triple from the executed block, slots 39..63 zero |
| Success on an `EEZ1` input | One `zisk_commit_public` call: schema `0x455A5631`, the EEZ `publicInputsHash` in slots 39..46, every other slot zero ([rollup/eez_guest.md](rollup/eez_guest.md)) |
| Failed, skipped or rejected input | No commit: all 64 slots stay zero |

`zisk_commit_public` is the only writer of the output region. The native runner prints the same stream
on its `Public Values:` line (512 hex chars, all zeros on failure). `zisk_execute.py --v1` compares them.

The roots, block hash, and chain ID bind the proof to a concrete state transition. The SP1 hypercube host currently parses and logs them.

The Airbender guest's public output is 32 bytes, the output registers a0..a7: the `block_hash` above
(the hash of the last validated block), its bytes in order as little-endian words, or zero when the run
validated no block: an EJSN success, or an MFBD whose every block is flagged expected-invalid (a skipped
run ends at `finish_error` and commits nothing). The hash binds that block's chain: StateTransition reads a
bundle's pre-state root from the header that its first block's parent hash names (headers are stored
under their own hash), requires every later block of the bundle to extend the one validated before it,
and checks each header's state root and gas used against the execution. The bundles of an envelope are
independent chains (the EEST conversions pack one test per bundle), so with several bundles the output
covers the last validated block's bundle only. `z6m_prover_airbender` derives the expected value from
the input (keccak256 of the last valid block's RLP header) and fails on a mismatch in `execute`,
`prove`, `verify`, `--test-service` and `--service`.

