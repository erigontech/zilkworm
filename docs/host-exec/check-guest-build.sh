#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
#
# Does the code the zkVM guest compiles still build and LINK without HOST_EXEC?
#
#   bash docs/host-exec/check-guest-build.sh [-j N] [-O LEVEL] [--out DIR] [--kept REGEX]
#                                            [--list] [--no-link] [--clean]
#
# HOST_EXEC fences keep the node's machinery out of the guest (impl/14 section
# 14.1). A fence that closes one definition too late compiles fine in the host
# build and in a syntax-only check of the guest configuration, and fails only at
# link time: fc679159 fenced ExecutionProcessor::available_gas() and
# apply_state_diff() out of every non-HOST_EXEC build, which only a link shows.
# This script compiles every translation unit of the guest's libraries to an
# object, packs them the way CMake does, and links a stand-in for the guest's
# main, so that kind of mistake fails here in a few minutes, with no RISC-V
# toolchain and no CMake configure. (`make guest-build` and the unit-tests job
# build the same configuration, but as a CMake build of everything.)
#
# What is compiled (the CMake lists are the source of truth: the guest's
# prover/guest_hypercube/CMakeLists.txt, zilk_core/*/CMakeLists.txt and
# third_party/CMakeLists.txt):
#   silkworm_core       zilk_core/core/**, except subdirectories with their own
#                       library (types_zz), cli/, *_test.cpp, *_benchmark.cpp
#   silkworm_types_zz   zilk_core/core/types_zz/**
#   silkworm_dev        zilk_core/dev/**, except cli/
#   evmone              the explicit list in third_party/CMakeLists.txt, which
#                       includes evmone's test/state (the state transition)
# What is not: the guest's own sources (prover/guest_hypercube/src: SP1 entry,
# runtime, memcpy; RISC-V assembly and ecalls) and every `#ifdef SP1` branch. A
# native compiler cannot build those; see "With a RISC-V toolchain" below.
#
# Flags are the union of the two real configurations that compile this code: the
# project's warnings as errors (cmake/compiler_warnings.cmake; what `make
# guest-build` and CI's unit-tests job use) and the guest toolchain's language
# flags (-fno-exceptions -fno-rtti -fno-threadsafe-statics, per-function
# sections; prover/guest_hypercube/cmake/riscv64im-sp1.cmake). So a stray
# try/throw outside a fence fails here too. -DHOST_EXEC is never defined.
#
# Link: objects are archived (one archive per CMake library) and a stand-in for
# the guest's main, which makes the call guest main.cpp makes
# (StateTransition(envelope).run()), is linked against them twice:
#   guest settings         --gc-sections, as the guest links: reachable code only
#   default configuration  no gc, as zilkworm.tests links in the default build, so
#                          a missing definition in any member that gets pulled in
#                          fails even if the guest would discard its caller
# Exit status: 0 all clean, 1 a compile or link failure, 2 environment problem.
# Needs GCC (the warning set is GCC's; tested with 13.3), GNU make >= 4 and bash >= 4.
#
# Environment:
#   Z6M_ROOT      checkout to check (default: the checkout this script is in)
#   Z6M_OVERLAY   directory whose files win over the checkout at the same relative
#                 path: checks an edited copy without touching the tree. Overlay a
#                 .cpp together with the headers it includes with "..." (a unit
#                 reads its neighbours from its own directory first).
#   Z6M_DEPS      a configured CMake build directory, for the dependencies CMake
#                 fetches (magic_enum, nlohmann_json, blst). Default: the first of
#                 build-host, build, build-gcc15, build-rel in the root that has
#                 them. Read only.
#   CXX, CC, AR   tools (default c++, cc, ar)
#   NICE          priority prefix for compiles (default "nice -n 19")
#   GUEST_CHECK_WERROR=0   warnings stay warnings (diagnosis only)
#   GUEST_CHECK_FLAGS      extra compiler flags for every unit (e.g. -ffile-prefix-map=...
#                          to compare objects of two checkouts byte for byte)
#
# With a RISC-V toolchain (riscv-none-elf-g++ on PATH) the authoritative check is
# the one in impl/14 section 14.3: `make z6m_guest` at the merge base and at HEAD,
# then compare `sha256sum prover/guest_hypercube/build/z6m_guest.elf`. See
# docs/host-exec/guest-build.md for what that comparison says about the speed loop.
#
# --kept REGEX  after the gc link, report for every archive member whose name
#               matches REGEX (e.g. 'mphf_builder|flat_bundle') whether the linker
#               pulled it in, what referenced it, and how much of it survived
#               --gc-sections: "does the guest link this file".

set -uo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${Z6M_ROOT:-$(cd "$SELF_DIR/../.." && pwd)}"
OVERLAY="${Z6M_OVERLAY:-}"
OUT="${TMPDIR:-/tmp}/z6m-guest-check"
JOBS=2
OPT=-O1
KEPT=""
DO_LIST=0
DO_LINK=1
DO_CLEAN=0
CXX="${CXX:-c++}"
CC="${CC:-cc}"
AR="${AR:-ar}"
NICE="${NICE-nice -n 19}"

die() { echo "check-guest-build: $*" >&2; exit 2; }

while [ $# -gt 0 ]; do
  case "$1" in
    -j) JOBS="${2:?-j needs a number}"; shift 2 ;;
    -j*) JOBS="${1#-j}"; shift ;;
    -O) OPT="-O${2:?-O needs a level}"; shift 2 ;;
    --out) OUT="${2:?--out needs a directory}"; shift 2 ;;
    --kept) KEPT="${2:?--kept needs a regex}"; shift 2 ;;
    --list) DO_LIST=1; shift ;;
    --no-link) DO_LINK=0; shift ;;
    --clean) DO_CLEAN=1; shift ;;
    -h|--help) sed -n '4,/^set -uo/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

case "$ROOT$OUT$OVERLAY" in *[[:space:]]*) die "paths with whitespace are not supported" ;; esac
[ -f "$ROOT/third_party/CMakeLists.txt" ] || die "$ROOT is not a z6m checkout"
[ -z "$OVERLAY" ] || [ -d "$OVERLAY" ] || die "Z6M_OVERLAY $OVERLAY is not a directory"
command -v "${CXX%% *}" >/dev/null || die "no C++ compiler ($CXX)"
command -v make >/dev/null || die "make not found"

# ---- translation units, by the rules of the CMake lists ----------------------

# silkworm_library() globs *.cpp/*.c under the directory, minus the directories
# the parent adds as their own library, cli/, tests and benchmarks.
subdirs_of() { sed -n 's/^[[:space:]]*add_subdirectory(\([^) ]*\).*/\1/p' "$ROOT/$1/CMakeLists.txt"; }
glob_lib() {
  local dir=$1 f rel s skip; shift
  while IFS= read -r f; do
    rel=${f#"$ROOT"/}
    case "$rel" in */cli/*|*_test.cpp|*_benchmark.cpp) continue ;; esac
    skip=0
    for s in "$@"; do case "$rel" in "$dir/$s/"*) skip=1 ;; esac; done
    [ $skip = 1 ] || echo "$rel"
  done < <(find "$ROOT/$dir" \( -name '*.cpp' -o -name '*.c' \) | sort)
}
# The evmone library is an explicit list.
evmone_sources() {
  awk '
    /^add_library\(/ { if ($0 ~ /^add_library\([[:space:]]*evmone([[:space:]]|$)/) inlib = 2; else inlib = 1; next }
    inlib == 1 { inlib = ($1 == "evmone") ? 2 : 0; next }
    inlib == 2 && /^\)/ { exit }
    inlib == 2 && $1 ~ /\.(cpp|c)$/ { print "third_party/" $1 }
  ' "$ROOT/third_party/CMakeLists.txt"
}
guest_sources() {
  awk '
    /^add_executable\(z6m_guest/ { in_exe = 1; next }
    in_exe && /^\)/ { exit }
    in_exe { print "prover/guest_hypercube/" $1 }
  ' "$ROOT/prover/guest_hypercube/CMakeLists.txt"
}

mapfile -t CORE_SRCS < <(glob_lib zilk_core/core $(subdirs_of zilk_core/core))
mapfile -t TYPES_SRCS < <(glob_lib zilk_core/core/types_zz)
mapfile -t DEV_SRCS < <(glob_lib zilk_core/dev $(subdirs_of zilk_core/dev))
mapfile -t EVM_SRCS < <(evmone_sources)
mapfile -t GUEST_ONLY < <(guest_sources)
if [ ${#CORE_SRCS[@]} -eq 0 ] || [ ${#TYPES_SRCS[@]} -eq 0 ] || [ ${#DEV_SRCS[@]} -eq 0 ] || [ ${#EVM_SRCS[@]} -eq 0 ]; then
  die "found no sources for a library: the CMake lists changed shape; fix the discovery in this script"
fi

if [ $DO_LIST = 1 ]; then
  for s in "${CORE_SRCS[@]}"; do echo "silkworm_core      $s"; done
  for s in "${TYPES_SRCS[@]}"; do echo "silkworm_types_zz  $s"; done
  for s in "${DEV_SRCS[@]}"; do echo "silkworm_dev       $s"; done
  for s in "${EVM_SRCS[@]}"; do echo "evmone             $s"; done
  for s in "${GUEST_ONLY[@]}"; do echo "z6m_guest (not built here)  $s"; done
  exit 0
fi

# ---- dependencies CMake fetches ----------------------------------------------

DEPS=""
for d in "${Z6M_DEPS:-}" "$ROOT/build-host" "$ROOT/build" "$ROOT/build-gcc15" "$ROOT/build-rel"; do
  [ -n "$d" ] || continue
  if [ -d "$d/deps/src/blst/bindings" ] && [ -f "$d/deps/src/blst/libblst.a" ] &&
     [ -d "$d/_deps/magic_enum-src/include" ] && [ -d "$d/_deps/nlohmann_json-src/include" ]; then
    DEPS=$d; break
  fi
done
[ -n "$DEPS" ] || die "no build directory with the fetched dependencies (magic_enum, nlohmann_json, blst).
  Configure once (cmake -S . -B build) or point Z6M_DEPS at a configured build directory."
BLST_LIB="$DEPS/deps/src/blst/libblst.a"

# ---- flags -------------------------------------------------------------------

# Include roots in the order the real build gives them; when the overlay holds
# headers, its directories that exist go in front of their counterparts in the
# checkout.
OV_HEADERS=0
if [ -n "$OVERLAY" ] && [ -n "$(find "$OVERLAY" \( -name '*.hpp' -o -name '*.h' \) -print -quit)" ]; then OV_HEADERS=1; fi
inc() {  # inc <relative dir>...   ("." is the repository root)
  local r p o
  for r in "$@"; do
    if [ "$r" = . ]; then p=$ROOT; o=$OVERLAY; else p=$ROOT/$r; o=$OVERLAY/$r; fi
    if [ $OV_HEADERS = 1 ] && [ -d "$o" ]; then printf -- '-I%s ' "$o"; fi
    printf -- '-I%s ' "$p"
  done
}
# intx is evmone's vendored snapshot (third_party/evmone/third_party/intx), the
# one the build compiles (third_party/CMakeLists.txt); the plain third_party/intx
# submodule is unused and lacks the RISC-V additions the guest's evmone needs.
CORE_INC=$(inc . third_party/evmone/evmc/include third_party/evmone/include third_party/evmone/lib third_party third_party/evmone/third_party/intx/include)
EVM_INC=$(inc third_party/evmone/include third_party/evmone/lib . third_party/evmone third_party/evmone/evmc/include third_party/evmone/third_party/intx/include)

WERROR=-Werror; [ "${GUEST_CHECK_WERROR:-1}" = 0 ] && WERROR=-Wno-error
# cmake/compiler_warnings.cmake (GNU), without the Clang-only part.
WARN="$WERROR -Wall -Wextra -pedantic -Wshadow -Wimplicit-fallthrough -Wunused -Wsign-compare -Wsign-conversion
 -Wdouble-promotion -Wold-style-cast -Wnon-virtual-dtor -Woverloaded-virtual -Wtype-limits -Wformat=2
 -Wno-missing-field-initializers -Wduplicated-cond -Wduplicated-branches -Wlogical-op -Wno-attributes
 -Wno-error=maybe-uninitialized -Wno-error=mismatched-new-delete"
WARN=$(echo $WARN)
# prover/guest_hypercube/cmake/riscv64im-sp1.cmake: the flags that are not about the CPU.
GUEST_C="-ffunction-sections -fdata-sections -fno-PIC"
GUEST_CXX="$GUEST_C -fno-exceptions -fno-rtti -fno-threadsafe-statics"
SYS_INC="-isystem $DEPS/deps/src/blst/bindings -isystem $DEPS/_deps/magic_enum-src/include -isystem $DEPS/_deps/nlohmann_json-src/include"

# silkworm_* libraries get the project's strict warnings; third_party/ is added
# before compiler_warnings.cmake, so evmone is built without them (and without -Werror).
USER_FLAGS="${GUEST_CHECK_FLAGS:-}"
CORE_CXXFLAGS="-std=c++23 -fcoroutines $OPT -DNDEBUG $GUEST_CXX $WARN $CORE_INC $SYS_INC $USER_FLAGS"
CORE_CFLAGS="$OPT -DNDEBUG $GUEST_C $WARN $CORE_INC $SYS_INC $USER_FLAGS"
EVM_CXXFLAGS="-std=c++23 -fcoroutines $OPT -DNDEBUG $GUEST_CXX -Wno-attributes $EVM_INC -isystem $DEPS/deps/src/blst/bindings $USER_FLAGS"
EVM_CFLAGS="$OPT -DNDEBUG $GUEST_C -Wno-attributes $EVM_INC -isystem $DEPS/deps/src/blst/bindings $USER_FLAGS"

# set_source_files_properties(<file> PROPERTIES COMPILE_DEFINITIONS <defs>) in third_party/CMakeLists.txt
EXTRA_DEFS=$(sed -n 's/^set_source_files_properties(\([^ ]*\) PROPERTIES COMPILE_DEFINITIONS \(.*\))[[:space:]]*$/\1 \2/p' \
  "$ROOT/third_party/CMakeLists.txt")

# ---- build -------------------------------------------------------------------

[ $DO_CLEAN = 1 ] && rm -rf "$OUT"
mkdir -p "$OUT/obj" "$OUT/lib" || die "cannot create $OUT"
# The archives are always rebuilt (it takes a second). One built earlier from other members -- a unit that
# moved between the checkout and the overlay -- can be newer than every object it now lists, and
# make would keep it: the link would check the old objects, and could report OK for a tree that
# does not link.
rm -f "$OUT"/lib/*.a
# Objects are rebuilt when the flags change; headers are tracked by -MMD.
printf '%s\n' "$CXX|$CC|$CORE_CXXFLAGS|$CORE_CFLAGS|$EVM_CXXFLAGS|$EVM_CFLAGS|$EXTRA_DEFS" > "$OUT/flags.new"
if cmp -s "$OUT/flags.new" "$OUT/flags.txt" 2>/dev/null; then rm -f "$OUT/flags.new"; else mv -f "$OUT/flags.new" "$OUT/flags.txt"; fi

declare -A EXTRA=()
while read -r file defs; do
  [ -n "$file" ] || continue
  defs=${defs//\"/\\\"}
  EXTRA["third_party/$file"]="-D${defs//;/ -D}"
done <<< "$EXTRA_DEFS"

MK="$OUT/Makefile"
emit() {  # emit <library> <flag prefix> <relative source>...
  local lib=$1 pfx=$2 rel src obj cmd flags objs="" deps=""; shift 2
  for rel in "$@"; do
    # An overlaid unit gets its own object directory, so objects built from an
    # overlay are never taken for the checkout's when the overlay goes away.
    src="$ROOT/$rel"; obj="$OUT/obj/$rel"
    if [ -n "$OVERLAY" ] && [ -f "$OVERLAY/$rel" ]; then src="$OVERLAY/$rel"; obj="$OUT/obj-overlay/$rel"; fi
    case "$rel" in
      *.c) cmd="$CC";  flags="\$(${pfx}_CFLAGS)" ;;
      *)   cmd="$CXX"; flags="\$(${pfx}_CXXFLAGS)" ;;
    esac
    printf '%s.o: %s %s/flags.txt\n' "$obj" "$src" "$OUT"
    printf '\t@mkdir -p $(dir $@)\n\t@echo "  CC   %s"\n' "$rel"
    printf '\t@%s %s %s %s -iquote %s -MMD -MP -c $< -o $@\n' "$NICE" "$cmd" "$flags" "${EXTRA[$rel]:-}" "$ROOT/$(dirname "$rel")"
    objs="$objs $obj.o"; deps="$deps $obj.d"
  done
  printf '%s/lib/lib%s.a:%s\n\t@rm -f $@ && %s rcs $@ $^\n' "$OUT" "$lib" "$objs" "$AR"
  printf -- '-include%s\n' "$deps"
}
{
  echo "# generated by check-guest-build.sh; every object is compiled without HOST_EXEC"
  echo "all: $OUT/lib/libsilkworm_core.a $OUT/lib/libsilkworm_types_zz.a $OUT/lib/libsilkworm_dev.a $OUT/lib/libevmone.a"
  printf 'CORE_CXXFLAGS := %s\nCORE_CFLAGS := %s\nEVM_CXXFLAGS := %s\nEVM_CFLAGS := %s\n' \
    "$CORE_CXXFLAGS" "$CORE_CFLAGS" "$EVM_CXXFLAGS" "$EVM_CFLAGS"
  emit silkworm_core CORE "${CORE_SRCS[@]}"
  emit silkworm_types_zz CORE "${TYPES_SRCS[@]}"
  emit silkworm_dev CORE "${DEV_SRCS[@]}"
  emit evmone EVM "${EVM_SRCS[@]}"
} > "$MK"

NTU=$(( ${#CORE_SRCS[@]} + ${#TYPES_SRCS[@]} + ${#DEV_SRCS[@]} + ${#EVM_SRCS[@]} ))
echo "== guest configuration check: $NTU translation units, no HOST_EXEC, $OPT, -j$JOBS =="
echo "   root $ROOT${OVERLAY:+, overlay $OVERLAY}; dependencies from $DEPS"
echo "   silkworm_core ${#CORE_SRCS[@]}, silkworm_types_zz ${#TYPES_SRCS[@]}, silkworm_dev ${#DEV_SRCS[@]}, evmone ${#EVM_SRCS[@]}"
echo "   not built here (SP1/RISC-V): $(printf '%s ' "${GUEST_ONLY[@]##*/}")"

status=0
if [ -z "$OVERLAY" ] && [ -x "$ROOT/tools/lint/check_layering.sh" ]; then
  if "$ROOT/tools/lint/check_layering.sh" > "$OUT/layering.log" 2>&1; then echo "layering: OK"
  else status=1; echo "layering: FAILED"; sed 's/^/   /' "$OUT/layering.log"; fi
fi

BUILD_LOG="$OUT/build.log"
make -f "$MK" -k -j"$JOBS" --output-sync=target > "$BUILD_LOG" 2>&1
make_rc=$?
if [ $make_rc -ne 0 ]; then
  status=1
  echo "COMPILE FAILED (log: $BUILD_LOG)"
  grep -v '^  CC  ' "$BUILD_LOG" | head -80
  echo "link not attempted"
else
  echo "compile: all $NTU translation units built"
  grep -E 'warning:' "$BUILD_LOG" | head -20
fi

# ---- link --------------------------------------------------------------------

if [ $DO_LINK = 1 ] && [ $make_rc -eq 0 ]; then
  cat > "$OUT/standin_main.cpp" <<'EOF'
// Stand-in for prover/guest_hypercube/src/main.cpp: the same call into the same
// code, without the SP1 syscalls (input from a file instead of the hint stream).
#include <zilk_core/dev/state_transition.hpp>

#include <cstdint>
#include <cstdio>
#include <span>
#include <vector>

int main(int argc, char** argv) {
    std::vector<uint8_t> input;
    if (argc > 1) {
        if (std::FILE* f = std::fopen(argv[1], "rb")) {
            uint8_t buf[4096];
            for (size_t n; (n = std::fread(buf, 1, sizeof buf, f)) > 0;) input.insert(input.end(), buf, buf + n);
            std::fclose(f);
        }
    }
    std::span<uint8_t> envelope{input.data(), input.size()};
    auto st = silkworm::cmd::state_transition::StateTransition(envelope);
    const auto r = st.run();
    std::printf("gas_used=%llu chain_id=%llu failed=%d\n", static_cast<unsigned long long>(r.gas_used),
                static_cast<unsigned long long>(r.chain_id), st.failed() ? 1 : 0);
    return st.failed() ? 1 : 0;
}
EOF
  # The guest's main must still be what the stand-in mirrors.
  if ! grep -q 'StateTransition(envelope)' "$ROOT/prover/guest_hypercube/src/main.cpp" ||
     ! grep -q 'st.run()' "$ROOT/prover/guest_hypercube/src/main.cpp"; then
    echo "note: prover/guest_hypercube/src/main.cpp no longer calls StateTransition(envelope).run(); update the stand-in main in this script"
  fi
  # shellcheck disable=SC2086
  $NICE "$CXX" -std=c++23 $OPT -DNDEBUG $GUEST_CXX $CORE_INC $SYS_INC $USER_FLAGS -iquote "$ROOT" \
    -c "$OUT/standin_main.cpp" -o "$OUT/standin_main.o" || die "the stand-in main does not compile"

  LIBS=("$OUT/lib/libsilkworm_dev.a" "$OUT/lib/libsilkworm_core.a" "$OUT/lib/libsilkworm_types_zz.a" "$OUT/lib/libevmone.a" "$BLST_LIB")
  do_link() {  # do_link <label> <log> <linker flags>...
    local label=$1 log=$2; shift 2
    if "$CXX" -no-pie "$@" -o "$OUT/guest-standin" "$OUT/standin_main.o" \
         -Wl,--start-group "${LIBS[@]}" -Wl,--end-group -lm -lpthread > "$log" 2>&1; then
      echo "link ($label): OK"
    else
      status=1
      echo "link ($label): FAILED; unresolved references:"
      grep -o "undefined reference to .*" "$log" | sort | uniq -c | sort -rn | sed 's/^ */   /' | head -40
      echo "   (full output: $log)"
      return 1
    fi
  }
  do_link "guest settings, --gc-sections" "$OUT/link-gc.log" -Wl,--gc-sections -Wl,-Map="$OUT/guest-standin.map"
  gc_rc=$?
  do_link "default configuration, no gc" "$OUT/link-nogc.log" -Wl,--no-gc-sections

  if [ -n "$KEPT" ] && [ $gc_rc -eq 0 ]; then
    echo "== archive members matching '$KEPT' in the --gc-sections link =="
    awk -v pat="$KEPT" '
      function hex(s,   i, c, v, d) {
        v = 0; s = tolower(s); sub(/^0x/, "", s)
        for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); d = index("0123456789abcdef", c) - 1; v = v * 16 + d }
        return v
      }
      function member(s) { if (match(s, /\([^()]*\)$/)) return substr(s, RSTART + 1, RLENGTH - 2); return "" }
      /^Archive member included/ { st = "inc"; next }
      /^Discarded input sections/ { st = "disc"; next }
      /^Linker script and memory map/ { st = "kept"; next }
      st == "inc" {
        if ($0 ~ /^\//) { cur = $0; next }
        if ($0 ~ /^[[:space:]]+\//) {
          m = member(cur)
          if (m != "" && m ~ pat) { w = $0; sub(/^[[:space:]]+/, "", w); who[m] = w; seen[m] = 1 }
        }
        next
      }
      st == "disc" || st == "kept" {
        if ($0 !~ /^ \.[A-Za-z_]/) next
        if (NF >= 4) { size = $3; file = $4 }
        else { getline nxt; split(nxt, a, " "); size = a[2]; file = a[3] }
        m = member(file); if (m == "" || m !~ pat) next
        if (st == "kept") { kept[m]++; kbytes[m] += hex(size) } else { disc[m]++; dbytes[m] += hex(size) }
        seen[m] = 1
      }
      END {
        for (m in seen) {
          if (!(m in who)) { printf "   %-26s not pulled in by any reference\n", m; continue }
          r = who[m]; sub(/^[^ ]*\//, "", r)        # drop the directory of the referencing archive
          if (length(r) > 110) r = substr(r, 1, 107) "..."
          printf "   %-26s kept %3d sections, %7d bytes (gc dropped %3d sections, %6d bytes); pulled in by %s\n", m, kept[m], kbytes[m], disc[m], dbytes[m], r
        }
      }' "$OUT/guest-standin.map" | sort
  fi
fi

# ---- verdict -----------------------------------------------------------------

if command -v riscv-none-elf-g++ >/dev/null 2>&1; then
  echo "riscv-none-elf-g++ found: the authoritative guest check is \`make z6m_guest\` and sha256sum of the ELF against the merge base (impl/14 section 14.3)"
fi
if [ $status = 0 ]; then
  what="compiles and links"; [ $DO_LINK = 1 ] || what="compiles; --no-link, so it was not linked"
  echo "RESULT: OK in ${SECONDS}s (the guest configuration $what; SP1 branches and the RISC-V link are not covered)"
else
  echo "RESULT: FAILED after ${SECONDS}s"
fi
exit $status
