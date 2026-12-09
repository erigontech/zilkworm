# eez_prover: `prove.v1.Prover/ProveStream` server with a fake backend

A C++ gRPC server for the EEZ Composer-to-prover streaming contract
(`crates/eez-control-rpc/SPEC.md` in eez-rollup0). It is a standalone CMake project and is not part
of the default z6m build. The proving backend is an interface (`src/backend.hpp`); the shipped
backend (`src/fake_backend.*`) computes nothing: it answers Finalize from an oracle table and
returns a dummy proof.

## What it implements

Baseline sequential flow, one stream-local session per stream: `Begin -> Ready`, `Block -> Validated`,
`Finalize -> Proof` (stream then closes). Pipelined frames are read and answered in order.

Checked without execution: block number and parent hash extend the validated tip by exactly one;
`hash == keccak256(header)`, header parent/number agree with the declared ones, block RLP has no
trailing bytes; the witness's last ancestor header is the parent and its state root equals the
validated state root (anchor state root for the first block); `post_state_root` is taken from the
header. Exact duplicates are idempotent; contradictions and gaps are rejected without moving the
prefix. Per-session quotas (`--max-request-blocks/-bytes/-witness-items`) and the gRPC receive limit
(`--max-message-bytes`) give RESOURCE_EXHAUSTED. Replies are capped at 64 KiB.

Resume (first frame, epoch 0, fences the old attachment with ABORTED), Rewind (anchor or validated
ancestor, advances the epoch), Cancel (retires the session, closes the stream) and subrange Finalize
(promotes the selected predecessor to anchor) follow SPEC section 4. Sessions outlive their stream
(`--max-sessions`, default 64, oldest detached evicted). Unknown operations return `Rejected(UNIMPLEMENTED)`
without changing progress. With the fake backend, live posting context and blob-only settlement are also
UNIMPLEMENTED, and a blob carrier with calldata is FAILED_PRECONDITION, which is what the Rollup0 vectors expect.
The real backend settles blobs and live batches (below).

## Limits

| Flag | Default | Basis |
|---|---|---|
| `--max-request-blocks` | 64 | guest block cap |
| `--max-request-bytes` | 512 MiB | unproved suffix; 64 blocks at about 8 MiB, no Rollup0 mainnet-size witness exists yet, devnet blocks are about 15 KiB |
| `--max-request-witness-items` | 2,000,000 | about 30k trie nodes, codes and keys per block |
| `--max-message-bytes` | 64 MiB | one block's witness with headroom (was 256 MiB) |

Quota counters are kept incrementally and rebuilt on Rewind and Finalize. Sessions keep only each block's RLP hash,
not its RLP; the real backend drops stored blocks at or below a promoted anchor.

## Getting grpc without sudo

No system grpc++. The user's conan cache already holds static grpc 1.67.1 and protobuf 5.27.0
(built with gcc 11, libstdc++11), resolved offline:

    conan install rollup/eez_prover -pr:h=rollup/eez_prover/conan_profile -pr:b=rollup/eez_prover/conan_profile \
          --no-remote -of $BUILD
    cmake -S rollup/eez_prover -B $BUILD/b -G Ninja -DCMAKE_TOOLCHAIN_FILE=$BUILD/conan_toolchain.cmake \
          -DCMAKE_BUILD_TYPE=Release
    cmake --build $BUILD/b -j6 && $BUILD/b/eez_prover_tests

`conan_profile` pins gcc 11 / Release only to match the cached package ids; the code itself is built
with the local compiler. The same conanfile works with the conancenter remote (public packages,
user-space conan home) if the cache is empty. protoc and `grpc_cpp_plugin` come from the conan packages,
never from `/usr/bin/protoc` (3.21).

`proto/prove.proto` is a verbatim copy from eez-rollup0 4c20a5bb (see `proto/SOURCE.md`; the checkout has no
LICENSE file, the workspace declares MIT).

## Conformance

The reference client is Rust (tonic), so replaying the vectors needs cargo. `tools/replayer.Cargo.toml` plus
a copy of the eez-rollup0 `eez-control-rpc` crate (src, build.rs, proto, examples, conformance) form a
standalone replayer; `tools/replayer.patch` replaces the ECDSA recovery check in `conformance/replay.rs`
with the digest equality check. The oracle table is generated from the vectors:

    protoc -I proto --python_out=$PB2 proto/prove.proto
    tools/make_oracle.py $PB2 $ORACLE conformance/rollup0-transcripts.json conformance/rollup0-limits-transcripts.json
    SERVER=... REPLAYER_DIR=... VECTORS=<replayer>/conformance ORACLE=$ORACLE WORK=... tools/run_conformance.sh

`run_conformance.sh` starts a fresh server per case with the case's limit arguments. The fake backend
rejects Finalize requests it has no oracle row for: a calldata size no oracle batch has is
INVALID_ARGUMENT, any other mismatch is FAILED_PRECONDITION. Real ABI checks belong to the real backend.

## Real backend

`--backend real` (default when no `--oracle`) stores each block with its witness and, on Finalize, builds the EEZ1
envelope for the range with `eez_input`, runs the rollup guest program in `ziskemu`, and checks the result against the settlement.

| Step at Finalize | Refusal |
|---|---|
| `abi_calldata` decodes as `postAndVerifyBatch` of the signer profile: entries `[anchor, outbound*, inbound*]`, canonical re-encoding, rules 1 to 10 (`src/settlement.cpp`) | INVALID_ARGUMENT malformed, FAILED_PRECONDITION other shape |
| First `currentRoot` and last `newRoot` equal the session parent and the selected terminal | FAILED_PRECONDITION |
| Blobs: empty `callData`, `blobIndices == [0..n)`, physical blobs equal the guest packing (`eez_input --blob-in`) | FAILED_PRECONDITION; blob size or count INVALID_ARGUMENT |
| Live: `blockNumber == uint64.max` with `posting_context` (`target_timestamp` is the terminal L2 timestamp), timeless with none | FAILED_PRECONDITION |
| Guest runs, `P` (derived vkey) equals the digest recomputed from the decoded entries, the versioned hashes and the live customData, so the posted callData is what the guest re-encodes | FAILED_PRECONDITION |
| Returned digest is the settlement digest under the configured vkey: `--raw-vkey` word, else the derived vkey (= `P`) | |
| Proof bytes come from the producer for that digest | producer status |

Blocks are not executed at Block time: `post_state_root` is the header root and the guest re-checks everything.

| Flag (env `EEZ_PROVER_<FLAG>`) | Meaning |
|---|---|
| `--backend fake\|real` | default `fake` with `--oracle`, else `real` |
| `--eez-input BIN`, `--elf ELF`, `--chain-config FILE` | host envelope tool, rollup guest program ELF, L2 `chain-config.json` |
| `--l1-chain-id N`, `--registry 0x..` | bound into the derived vkey; the registry is the postBatch target |
| `--ziskemu CMD` | default `ziskemu` |
| `--raw-vkey 0x..` | fold this vkey word (devnet signer: `0x000..attester`); unset: derived vkey |
| `--work-dir DIR`, `--keep-work` | scratch per Finalize (default `.`) |
| `--proof-producer mock\|zisk-resident\|airbender\|zisk-airbender` | default `mock` |
| `--mock-program-vk`, `--mock-root-c` | 0x hex or `keccak:text`; defaults `keccak:zilkworm-eez-guest`, `keccak:rootc` (as `ZilkwormProofSystem.t.sol`) |
| `--prover-url http://127.0.0.1:PORT` | `zisk-resident` only: a `z6m_prove_server` whose guest program is `--elf` (loopback, usually the SSH tunnel); the sha256 of `--elf` is sent as `elfSha256` |
| `--zisk-prove-timeout-s N` | `zisk-resident`: give up on the job after N seconds (default 120) |
| `--program-vk 0x..` | `zisk-resident`, `zisk-airbender`: required. Rejects a proof whose program VK differs; not allowed with `--raw-vkey` |
| `--airbender-guest BIN` | `airbender`, `zisk-airbender`: the Airbender rollup guest program `.bin`; its sha256 is sent as `elfSha256` |
| `--airbender-program-vk 0x..` | `airbender`, `zisk-airbender`: required. The L1 wrap's `auxInput` (`0x46414bf7...d05a` for b7afee01) |
| `--airbender-prove-timeout-s N` | Give up on the Airbender job after N seconds (default 180) |
| `--zisk-proof-system 0x..`, `--airbender-proof-system 0x..` | `zisk-airbender`: required. Which proof the server returns to a request, read from the settlement's proof system |

The `mock` proof is the 768-byte word the `MockZiskVerifier` accepts. `zisk-resident` posts `input.zin` to `POST /v1/program`,
long-polls the job and reads its result. It checks the 6,752-byte proof and the 512-byte public values against the EEZ frame of the emulator hash
(schema `0x455A5631` in slot 0, hash in slots 39..46), writes `OUT.proof.hex`, `OUT.pv.hex` and `OUT.vk.hex` beside the input and logs
`resident_ms` (post to result) with the server's stage timers (`queue_ms`, `gpuLock_ms`, `start_ms`, `prove_ms`, `wrap_ms`, `export_ms`).
Each Finalize logs `input_bytes`, `emu_steps`, `emu_ms` to stderr.

With `--events-file PATH` (or `EEZ_PROVER_EVENTS_FILE`) the server also appends one JSON object per line for the dashboard's tracker (`gnoproofs/README.md`, "EEZ batch records"). Past `--events-max-bytes` (8 MiB) the file moves to `PATH.1`, so at most two files exist.

| `event` | Fields |
|---|---|
| `start` | `listen`, `backend`, `producer`, `rollupId`, `l1ChainId`, `registry`, `proofSystems[]` (`name`, `address`, `programKey`) |
| `proof` | `leg` (`zisk` or `airbender`), `from`, `to`, `p`, `ms`, `postMs`, `proofBytes`, `job`, the prove server's stage times as `<stage>Ms`, `gpu` |
| `finalize` | `ok`; on success `from`, `to`, `p`, `terminalHash`, `proofSystem`, `inputBytes`, `emuSteps`, `emuMs`, `ms`; on a producer failure `code`, `error` |

Every line starts with a UTC `ts`.

`airbender` posts the EEZ1 envelope (the `.zin` without its ZisK frame) to `POST /v1/program?prover=airbender` and checks
the 256-byte public values against the EEZ frame, `publicInput` against their `keccak256`, the program key, and that the
calldata fits the Composer's 65,280-byte SNARK cap (a real proof is 64,726 bytes). `zisk-airbender` is the 2 of 2 server:
the Composer asks each quorum member with a copy of the batch naming that member's proof system only, so one server
listed twice in `EEZ_PROVERS` serves both. The first Finalize of a batch starts the ZisK and the Airbender job in parallel;
each request returns the proof of the proof system its settlement names, a repeat is served from the started job, and a
retry after a failure proves again. Design and numbers: `docs/rollup/eez_two_of_two.md`.

Tests: `real_backend_test.cpp` always checks the settlement decoder and mock proof; the window tests run with
`EEZ_TEST_EEZ_INPUT`, `EEZ_TEST_ZISKEMU`, `EEZ_TEST_ELF` (devnet window 211-216, `zilk_core/dev/eez/testdata`).
