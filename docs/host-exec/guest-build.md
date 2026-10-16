# The guest build: what it compiles, how to check it, what the speed loop did to it

The zkVM guest (`prover/guest_hypercube`) compiles the same libraries as the node,
without `HOST_EXEC`. The flag is the project's safety property (`impl/14-build-and-ci.md`
14.1): host-only machinery must be provably invisible to the guest, and the proof the
design asks for (14.3) is that the guest ELF is byte-identical before and after a
HOST_EXEC change. That proof needs the RISC-V toolchain, which this machine does not
have, so the speed loop (iterations 19-33) never ran it, and checked fences with a
syntax-only compile of the touched files. `check-guest-build.sh` is the part of the
check that does not need the toolchain; the rest of this note is what it found and what
it says about the guest program and its verification key.

## What the guest compiles

`prover/guest_hypercube/CMakeLists.txt` builds six files of its own (`sp1_entrypoint.S`,
`sp1_runtime.cpp`, `main.cpp`, `atomic_stubs.c`, `memcpy.cpp`, `memmove.cpp`: RISC-V
assembly and SP1 ecalls) and links four libraries:

| library | sources | TUs |
|---|---|---|
| `silkworm_core` | `zilk_core/core/**` except `types_zz/`, `cli/`, `*_test.cpp`, `*_benchmark.cpp` | 45 |
| `silkworm_types_zz` | `zilk_core/core/types_zz/**` (the MFBD loader, `flat_bundle.cpp`) | 3 |
| `silkworm_dev` | `zilk_core/dev/**` except `cli/` (`state_transition.cpp`, `root_checker.cpp`) | 2 |
| `evmone` | the explicit list in `third_party/CMakeLists.txt`, including `test/state` | 30 |

plus blst. `check-guest-build.sh --list` prints the inventory; it equals the 80 compile
commands of a configured build. `main()` calls `StateTransition(envelope).run()`, which
dispatches on the input's magic at run time (EJSN or MFBD) and has no `#if`, so
`--gc-sections` can drop neither input path.

## The check

```
bash docs/host-exec/check-guest-build.sh [-j N] [--kept 'regex'] [--out DIR]
```

It compiles every one of those translation units to an object without `HOST_EXEC`
(project warnings as errors, plus the guest toolchain's `-fno-exceptions -fno-rtti
-fno-threadsafe-statics`), archives them as CMake does, and links a stand-in for the
guest's `main` twice: with `--gc-sections` as the guest links, and without, as the
default configuration's `zilkworm.tests` links. About a minute at `-j2` from scratch,
seconds after a change. It needs the dependencies CMake fetches (it finds them in an
existing build directory; see `--help`), never writes to the tree, and takes an overlay
directory so an edited copy can be checked before it replaces anything.

What it does not cover: `#ifdef SP1` branches (inline RISC-V assembly), the guest's own
six files, and RISC-V code generation. `make guest-build` (the Makefile's `dual-build`
gate for a HOST_EXEC change runs it) and CI's unit-tests job build the same configuration
with CMake; they would also have caught what is below, but only on a fresh configure and,
in CI, only for a push or pull request to `main`/`master`: nothing runs them by itself on
a local branch.

### What it found at fc679159

1. **The guest and default configurations do not compile.** `root_checker.cpp:324,339`
   set `RootCheckResult::storage_ms` and `account_ms`, which `root_checker.hpp:54-61`
   declares only under `#ifdef HOST_EXEC`. It came in with `f0c72f14` (2026-10-15
   07:09), before the review's base `8e0d9ef2`, so `make z6m_guest` has failed since.
   Fencing the two timers and their `steady_clock::now()` locals with `#ifdef HOST_EXEC`
   keeps the guest as it was.
2. **The fence of `fc679159` leaves the guest unlinkable.** The `#endif // HOST_EXEC` at
   `processor.cpp:408` closes after `ExecutionProcessor::available_gas()` and
   `apply_state_diff()`, which `execute_block` and `execute_transaction` still call:
   `undefined reference` to both (4 references). It compiled in the host build and in the
   syntax-only check, which is why it shipped.

With both repaired in an overlay: 80 of 80 compile, both links succeed.

## Does the guest program change?

Yes. The verification key is a function of the guest ELF, and the ELF contains every
function reachable from `main` after `--gc-sections`.

**The two files the question named.** The gc'd link of the stand-in
(`--kept 'mphf_builder|flat_bundle'`; x86-64, `-O1`, so sizes are indicative only):

| member | pulled in by | kept after gc |
|---|---|---|
| `mphf_builder.cpp.o` | `genesis.cpp.o`: `MphfBuilder<32>::add`, from `read_genesis_allocation` (the EJSN path) | 38 sections, 37.6 KB, among them the new `chd_solve` and `sort_by_key_stable` and `MphfBuilder<32>::finalize` and `<20>::finalize` |
| `flat_bundle.cpp.o` | `state_transition.cpp.o`: `load_flat_bundle` (the MFBD path) | 10 sections, 12.1 KB |

So the rewritten MPHF builder runs in the guest for EJSN inputs (genesis allocation and
`build_blob_from_accounts`), with a different allocation and instruction profile from the
builder it replaced. And the loader fix of iteration 22 changes what the guest accepts:
each ancestor is now decoded as a whole header RLP and the bundle is rejected if one does
not decode, where before a failed decode was ignored and the ancestor became a default
header (which is why no parent was found by hash and every replay of a witness the node
produced failed with `kUnknownParent`). The loader change is intended; the MPHF rewrite
was written for the node.

**All of the guest.** Compiling the merge base (`8e0d9ef2`, evmone `152ce4d0`) and
`fc679159` (both with the two repairs above, same flags, `-ffile-prefix-map` so paths do
not differ) and comparing the 80 objects: 71 are byte-identical, so their RISC-V code is
unchanged. Nine differ, and all nine survive the gc'd link:

| translation unit | object, base -> HEAD | why |
|---|---|---|
| `types_zz/flat_bundle.cpp` | 46,280 -> 46,600 | `load_flat_bundle` decodes ancestors (intended) |
| `common_zz/mphf_builder.cpp` | 62,440 -> 72,472 | the iteration 27 rewrite |
| `chain/genesis.cpp`, `state_zz/direct_state_builder.cpp` | -816, -856 | inline code of `mphf_builder.hpp` |
| `execution/processor.cpp` | 51,120 -> 51,224 | host-only members of evmone's `TransactionReceipt` not fenced |
| `evmone/test/state/state.cpp`, `host.cpp`, `system_contracts.cpp` | +480, +616, +176 | the same members, and `Host` recording balance reads |
| `evmone/lib/evmone/instructions_calls.cpp` | 22,824 -> 22,848 | the value checks of CALL and CREATE wrapped in a lambda with a scope object that is a no-op in guests |

`blockchain.cpp`, whose changes are fenced, is identical: the fence works where it was
closed in the right place. The last three rows (five of the nine units) are what the
commit message of `fc679159` and `processor.cpp:27` call "the guest build is unchanged";
they are not, and they are the part that could be avoided. The first three rows (four
units) are changes of intent or of the node's own library. Whether to keep the old MPHF
builder for the guest (host-only new builder, a separate target) is a decision about
cycles, which have not been measured: the new code keeps sorted record arrays and a
displacement table of up to 8 MB.

**What to do.** If the key may change: rebuild the guest, re-derive and re-register the
key, and measure cycles for one EJSN and one MFBD input before and after. If it must not
change: fence the evmone and processor changes (the last three rows), build the new MPHF
builder only with `HOST_EXEC`, and accept that `flat_bundle.cpp` alone changes (the
loader fix cannot be fenced: the guest needs it).

### Checking it

With the RISC-V toolchain (`riscv-none-elf-g++`, see `prover/guest_hypercube/Instructions.md`):

```
make z6m_guest && sha256sum prover/guest_hypercube/build/z6m_guest.elf   # at the merge base
make z6m_guest && sha256sum prover/guest_hypercube/build/z6m_guest.elf   # at HEAD
make ere-bin                                                             # ELF and verification key
```

Without it, the same statement is available a level up: identical objects mean identical
guest code. The comparison above is, with `W`, `OVB` and `OVH` scratch directories and
`BASE` the merge base (run from the checkout):

```
git archive $BASE zilk_core third_party/CMakeLists.txt prover/guest_hypercube/CMakeLists.txt \
    prover/guest_hypercube/src/main.cpp | tar -x -C $W
mkdir -p $W/third_party/evmone
git -C third_party/evmone archive $(git ls-tree $BASE third_party/evmone | awk '{print $3}') \
    lib test include | tar -x -C $W/third_party/evmone
ln -s $PWD/third_party/intx $W/third_party/intx
ln -s $PWD/third_party/evmone/evmc $W/third_party/evmone/evmc
export Z6M_DEPS=$PWD/build-host     # $W has no configured build directory of its own
# $OVB/zilk_core/dev/root_checker.cpp: the base's file with repair 1 above (the base does not
# compile in the guest configuration either). $OVH: HEAD's root_checker.cpp and
# core/execution/processor.cpp with repairs 1 and 2; once those are committed, drop
# Z6M_OVERLAY and the $OVH map from the second run.
Z6M_ROOT=$W Z6M_OVERLAY=$OVB \
    GUEST_CHECK_FLAGS="-ffile-prefix-map=$W=/z6m -ffile-prefix-map=$OVB=/z6m" \
    bash docs/host-exec/check-guest-build.sh --out /tmp/gc-base
Z6M_OVERLAY=$OVH \
    GUEST_CHECK_FLAGS="-ffile-prefix-map=$PWD=/z6m -ffile-prefix-map=$OVH=/z6m" \
    bash docs/host-exec/check-guest-build.sh --out /tmp/gc-head
# a unit taken from an overlay is in obj-overlay/, not obj/: look in both
for o in $(cd /tmp/gc-head && find obj obj-overlay -name '*.o' | sed 's|^obj[^/]*/||' | sort -u); do
  a=/tmp/gc-base/obj/$o; [ -f /tmp/gc-base/obj-overlay/$o ] && a=/tmp/gc-base/obj-overlay/$o
  b=/tmp/gc-head/obj/$o; [ -f /tmp/gc-head/obj-overlay/$o ] && b=/tmp/gc-head/obj-overlay/$o
  cmp -s $a $b || echo "differs: $o"
done
```

At fc679159 that prints the nine units of the table above. Run it, and the script itself,
before a HOST_EXEC change is pushed, and treat any "differs" outside a file the change
meant to touch as a missing fence.
