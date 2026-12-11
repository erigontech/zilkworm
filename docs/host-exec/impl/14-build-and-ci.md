# 14 — Build, flag discipline, CI

`CMakeLists.txt`, `cmake/`, `third_party/libmdbx/` · affects everything

The flag is the project's main safety property: `HOST_EXEC` must be provably invisible to the
guest. This unit is how that is enforced mechanically rather than by review.

## 14.1 CMake

```cmake
option(ZILK_HOST_EXEC "Build the host-execution / witness-generator node path" OFF)
option(ZILK_NODE      "Build the z6m_node binary"                              OFF)

if(ZILK_HOST_EXEC)
  target_compile_definitions(silkworm_core   PUBLIC HOST_EXEC)
  target_compile_definitions(silkworm_dev    PUBLIC HOST_EXEC)
endif()
if(ZILK_NODE)
  if(NOT ZILK_HOST_EXEC)
    message(FATAL_ERROR "ZILK_NODE requires ZILK_HOST_EXEC")
  endif()
  add_subdirectory(zilk_core/node)
endif()
```

**Define it for the whole tree, not per target.** `HOST_EXEC` changes the layout of
`DirectState` (§03 adds members), so every translation unit that sees the header must agree. A
mixed build is an ODR violation and manifests as heap corruption, not a link error.

This was tried the per-target way first and it failed immediately:

```cmake
# WRONG -- an enumeration you must remember to extend
target_compile_definitions(silkworm_core PUBLIC HOST_EXEC)
target_compile_definitions(silkworm_dev  PUBLIC HOST_EXEC)
```

`silkworm_types_zz` was missed. It is a separate library, and `FlatBundle`
(`types_zz/flat_bundle.hpp`) holds a `DirectState` **by value** — so `load_flat_bundle`
constructed and destroyed a 6-members-smaller object than the one `silkworm_core` executed
against. The symptom was a SIGSEGV inside `~DirectState` destroying `overflow_slots_`, with a
garbage hashtable node pointer, ~200 frames from the actual cause.

```cmake
# RIGHT -- directory scope, before add_subdirectory(zilk_core)
if(ZILK_HOST_EXEC)
  add_compile_definitions(HOST_EXEC)
endif()
```

**Host node instruction set.** `Z6M_HOST_MARCH` (CMake cache string, readable by other
targets) selects `-march` for the whole `ZILK_HOST_EXEC` build:

| value | flag | needs |
|---|---|---|
| `v3` (default) | `-march=x86-64-v3` | AVX2/BMI2/FMA; with mcl BN254 (port1 default): ecPairing -4%, ecMul flat, ~1-2% per proof tx, keccak flat (`harness/lessons/local-march-v3.md`) |
| `v4` | `-march=x86-64-v4` | AVX-512F/BW/CD/DQ/VL; a build choice, never the default image |
| `native` | `-march=native` | whatever the build machine has; not checkable at startup |
| `OFF` | none | portable |

`z6m_node` and `z6m_import` check the CPU at startup (`zilk_core/node/host_cpu.cpp`, compiled
at the baseline): below the built level they print the missing features and the rebuild flag
and exit 1 instead of SIGILL. `native` has no compiled level and is never refused.
The shipped host binaries **need at least an x86-64-v3 CPU** (both node machines qualify;
node A has no AVX-512, so v3 is the default). Guest/zkVM and non-x86 builds never get the flag.
`-DZ6M_HOST_MARCH=v4` on a non-AVX-512 CPU now exits 1 with that message.

**The link-time backstop.** `zilk_core/core/common/host_exec.hpp`:

```cpp
namespace zilkworm::abi {
    template <bool HostExec> struct BuildConfig { static const char tag; };
    inline const char* build_tag() noexcept { return &BuildConfig<kHostExecBuild>::tag; }
}
```

`host_exec.cpp` defines the specialization for **its own** configuration only, so a guest-built
`libsilkworm_core.a` exports `BuildConfig<false>::tag` and a host-built one exports
`BuildConfig<true>::tag`. Verified in both directions:

```
$ nm -C build/zilk_core/core/libsilkworm_core.a      | grep BuildConfig
0000000000000000 R zilkworm::abi::BuildConfig<false>::tag
$ nm -C build-host/zilk_core/core/libsilkworm_core.a | grep BuildConfig
0000000000000000 R zilkworm::abi::BuildConfig<true>::tag
```

The guard only fires if something **ODR-uses** it, which is why it stayed silent through the
bug above. `flat_bundle.cpp` and `state_transition.cpp` now each carry:

```cpp
namespace { [[maybe_unused]] const char* const kAbiGuard = ::zilkworm::abi::build_tag(); }
```

Reproducing the original mismatch against the fixed tree now gives a link error instead of
corruption:

```
$ g++ -c <types_zz include flags, no -DHOST_EXEC> flat_bundle.cpp -o fb_wrong.o
$ g++ fb_wrong.o build-host/.../libsilkworm_core.a
undefined reference to `zilkworm::abi::BuildConfig<false>::tag'
```

Add the same two-line guard to any new library that includes `direct_state.hpp`.

The guest, QEMU and prover builds never set either option and must not need to know they exist.

## 14.2 Vendoring libmdbx

`third_party/libmdbx` as a submodule pinned to a release tag, built via `add_subdirectory` with:

```cmake
set(MDBX_BUILD_TOOLS OFF)  set(MDBX_BUILD_SHARED_LIBRARY OFF)
set(MDBX_INSTALL_STATIC ON) set(MDBX_ENABLE_TESTS OFF)
```

Linked only into `zilk_core/node`. **Nothing under `core/` or `dev/` may link or include it** —
§0.7's layering rule. Enforce with a CI grep (§14.4) rather than trusting the include graph.

mdbx needs `-Wno-...` for a couple of its own warnings under the project's strict settings;
isolate that to its target, never project-wide.

## 14.3 The guest-invariance check

The load-bearing test. Design §12 R1.

```bash
make z6m_guest && sha256sum prover/guest_hypercube/build/z6m_guest.elf > /tmp/before
git stash / apply the HOST_EXEC branch
make z6m_guest && sha256sum ... > /tmp/after
diff /tmp/before /tmp/after      # must be identical
```

In CI, the practical form is: build the guest ELF at the merge base and at HEAD and compare
hashes. Any change to the guest ELF from a HOST_EXEC-labelled PR fails the build and requires an
explicit `guest-elf-change` label plus a justification in the PR body.

This catches the failure mode that no other test can: a `#ifdef` in the wrong place, a member
added outside a guard, an include that pulls host code into a guest translation unit.

## 14.4 CI matrix

| Job | Config | Runs |
|---|---|---|
| `guest` | default, no flags | EEST corpus, `zilkworm.tests`, guest ELF hash check |
| `host-debug` | `ZILK_HOST_EXEC=ON ZILK_NODE=ON`, Debug + ASAN + UBSAN | unit tests, integration tests |
| `host-release` | both ON, Release | the differential suites (units 03 §3.10, 05 §5.6, 07 §7.7) |
| `layering` | — | `grep -rn "node/" zilk_core/core zilk_core/dev` must find only forward declarations; `grep -rn "mdbx" zilk_core/core zilk_core/dev` must find nothing |
| `both-builds` | — | assert `ZILK_HOST_EXEC=ON` and `OFF` both compile every target that exists in each |

ASAN on `host-debug` is what catches unit 03's `reset_for_block` forgetting a container and unit
04's use-after-free on `encode_line`'s static buffer — the two most likely memory bugs in the
project.

## 14.5 Make targets

Implemented:

```make
make layering      # tools/lint/check_layering.sh — no node/ includes, no mdbx,
                   # no sockets under zilk_core/core or zilk_core/dev
make guest-tests   # default config: build + run zilkworm.tests
make host-tests    # ZILK_HOST_EXEC=ON: build + run zilkworm.tests
make dual-build    # the gate: layering + both configurations green
```

`make dual-build` is the gate for any change to units 03–05.

Still to add once they exist: `z6m_node`, `node-tests`, `host-differential`,
`snapshot-roundtrip`.

## 14.6 Rollout

Every unit lands behind the flag with the flag **off in the default build**, so `main` is always
shippable and the guest is never at risk. Turn `ZILK_HOST_EXEC=ON` on in CI from unit 01 onward
so the second build path never rots. Turn `ZILK_NODE=ON` on from unit 08.
