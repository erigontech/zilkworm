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
(`--max-sessions`, default 64, oldest detached evicted). Unknown operations, live posting context and
blob-only settlement return `Rejected(UNIMPLEMENTED)` without changing progress. A blob carrier with
calldata is FAILED_PRECONDITION, which is what the Rollup0 vectors expect.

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
user-space `~/.conan2`) if the cache is empty. protoc and `grpc_cpp_plugin` come from the conan packages,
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

Implement `ProvingBackend::open_session` / `SessionBackend::add_block` (witness hand-off, recompute and
return the post state root) / `finalize` (settlement calldata decode, public inputs hash, proof). See
`src/backend.hpp`.
