# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

SHELL = /bin/bash
.SHELLFLAGS = -o pipefail -c

# Auto-detect global xPacks riscv-none-elf-gcc if installed
XPACKS_MAC := $(shell ls -1d $(HOME)/Library/xPacks/@xpack-dev-tools/riscv-none-elf-gcc/*/.content/bin 2>/dev/null | head -n 1)
XPACKS_LINUX := $(shell ls -1d $(HOME)/.local/xPacks/@xpack-dev-tools/riscv-none-elf-gcc/*/.content/bin 2>/dev/null | head -n 1)

ifneq ($(XPACKS_MAC),)
export PATH := $(XPACKS_MAC):$(PATH)
else ifneq ($(XPACKS_LINUX),)
export PATH := $(XPACKS_LINUX):$(PATH)
endif

.PHONY: test-fixtures \
        z6m_guest z6m_guest_airbender z6m_prover z6m_prover_airbender \
        eest-prover-test z6m_eest_convert eest-blockchain-tests \
        execute-block selftest tests eest-mfbd-build \
        eest-blockchain-tests-json eest-prover-test-json tests-json \
        eest-zkevm-tests zkevm-fixtures \
        eest-engine-fetch eest-engine-tests \
        sp1-benchmark-corpus sp1-benchmark derive_vk ere-bin \
        ere-workload-checkout ere-fixtures ere-bin-link ere-validate ere-cost ere-compare \
        release-artifacts \
        zkevm-benchmark-fixtures z6m_guest_slib z6m_prover_slib slib-benchmark \
        host-build host-tests guest-build guest-tests dual-build layering host-asan \
        replay-fixture \
        z6m_guest_zisk zisk-emu-check \
        z6m_guest_zisk_rollup zisk-rollup-ref zisk-corpus-chiado zisk-corpus-gnosis zisk-emu-check-rollup rollup-leaf-test rollup-negatives-test \
        z6m_prover_zisk zisk-eest zisk-benchmark

# ---- HOST_EXEC (witness-generator node) ----------------------------------
# Both configurations must build and test green at every commit: HOST_EXEC
# changes the layout of DirectState, so the guest path is only safe if it is
# continuously proven untouched. See temp/impl/14-build-and-ci.md.

BUILD_GUEST ?= build
BUILD_HOST  ?= build-host

guest-build:
	cmake -S . -B $(BUILD_GUEST) -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
	cmake --build $(BUILD_GUEST) -j$$(nproc) --target zilkworm.tests

guest-tests: guest-build
	cd $(BUILD_GUEST) && ./zilkworm.tests

host-build:
	cmake -S . -B $(BUILD_HOST) -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DZILK_HOST_EXEC=ON
	cmake --build $(BUILD_HOST) -j$$(nproc) --target zilkworm.tests

host-tests: host-build
	cd $(BUILD_HOST) && ./zilkworm.tests

# The gate for any HOST_EXEC change: layering clean, both configs green.
dual-build: layering guest-tests host-tests
	@echo "dual-build: guest and HOST_EXEC configurations both green"

layering:
	@./tools/lint/check_layering.sh

# ASAN + UBSAN over the host path. Covers seam C (the node sink and the recorder
# must COPY buffers that mdbx and encode_line reuse) and any container the
# per-block reset forgets. Needs GCC 15; see temp/impl/STATUS.md.
BUILD_ASAN ?= build-asan
XPACK_GCC  ?= $(HOME)/.local/xPacks/xpack-gcc-15.2.0-1

# Replays a stored real mainnet block (574 txs, 10 of them EIP-7702) through the
# whole HOST_EXEC path and requires the header's state root. This is the check
# with proven teeth for the absent-slot update-set bug: it failed before the fix
# and passes after. Needs the fixtures under $(FIXTURES).
# Fixtures are a gitignored cache, not in git: a 21 MB Erigon witness.
FIXTURES ?= test-fixtures-cache/z6m-fixtures
replay-fixture:
	@test -f $(FIXTURES)/BLOCK || { \
	   echo "replay-fixture: no fixtures at $(FIXTURES)"; \
	   echo "  override with: make replay-fixture FIXTURES=/path/to/them"; \
	   echo "  fixtures are a real mainnet block plus its Erigon witness (BLOCK file)"; exit 1; }
	@N=$$(cat $(FIXTURES)/BLOCK); \
	 rm -f /tmp/z6m_replay_fixture.mdbx*; \
	 $(BUILD_HOST)/zilk_core/node/cli/z6m_replay_block \
	   $(FIXTURES)/witness_$$N.json \
	   $(FIXTURES)/block_$$N.raw.json \
	   /tmp/z6m_replay_fixture.mdbx --chain 1 | grep -E '^(status|computed|expected)'; \
	 rm -f /tmp/z6m_replay_fixture.mdbx*

host-asan:
	cmake -S . -B $(BUILD_ASAN) -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_TESTING=ON \
	  -DZILK_HOST_EXEC=ON \
	  -DCMAKE_C_COMPILER=$(XPACK_GCC)/bin/gcc -DCMAKE_CXX_COMPILER=$(XPACK_GCC)/bin/g++ \
	  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
	  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
	  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
	cmake --build $(BUILD_ASAN) -j$$(nproc) --target zilkworm.tests
	cd $(BUILD_ASAN) && ASAN_OPTIONS=detect_leaks=0 ./zilkworm.tests "[node]"

clean: 
	rm -rf prover/guest_hypercube/build/
	rm -rf prover/target
	rm -rf prover/guest_zisk/build*/
	rm -rf prover/prover_zisk/target
	
# USE_HASH_KEY=ON enables node-store account recovery. For the hypercube guest only: the
# Airbender and ZisK guests default it ON via their own build files (don't export this one,
# which would turn them off).
USE_HASH_KEY ?= $(if $(filter ON,$(Z6M_ROLLUP)),ON,OFF)
Z6M_POST_MERGE_ONLY ?= OFF
Z6M_ROLLUP ?= OFF
Z6M_EEZ_GUEST ?= OFF
Z6M_KEYED_HASH ?= $(if $(filter ON,$(Z6M_ROLLUP)),ON,OFF)
Z6M_CHAIN ?=
Z6M_SINGLE_BUNDLE ?= OFF
z6m_guest:
	cmake -S prover/guest_hypercube -B prover/guest_hypercube/build \
		-DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/prover/guest_hypercube/cmake/riscv64im-sp1.cmake \
		-DCMAKE_BUILD_TYPE=Release \
		-DSP1=ON \
		-DUSE_HASH_KEY=$(USE_HASH_KEY) \
		-DZ6M_POST_MERGE_ONLY=$(Z6M_POST_MERGE_ONLY) \
		-DZ6M_ROLLUP=$(Z6M_ROLLUP) \
		-DZ6M_CHAIN=$(Z6M_CHAIN) \
		-DZ6M_SINGLE_BUNDLE=$(Z6M_SINGLE_BUNDLE)
	cmake --build prover/guest_hypercube/build -j$$(nproc)

z6m_prover: z6m_guest
	cd prover && cargo build --release --manifest-path prover_hypercube/Cargo.toml

z6m_guest_airbender:
	$(MAKE) -C prover/guest_airbender z6m_guest

z6m_prover_airbender: z6m_guest_airbender
	cd prover/prover_airbender && cargo build --release

# ZisK v1.4.0-alpha. ZISK_GCC_BIN: xPack bin dir.
ZISK_GCC_BIN   ?=
ZISK_BUILD_DIR ?= prover/guest_zisk/build
ZISKEMU        ?= ziskemu
ZISK_EMU_JOBS  ?= 8
ZISK_REF_BUILD_DIR ?= build-zisk-ref
ZISK_ENV := $(if $(ZISK_GCC_BIN),PATH=$(ZISK_GCC_BIN):$$PATH,)
# Native reference must match the guest.
ZISK_USE_HASH_KEY ?= ON

z6m_guest_zisk:
	$(ZISK_ENV) cmake -S prover/guest_zisk -B $(ZISK_BUILD_DIR) \
		-DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/prover/guest_zisk/cmake/riscv64im-zisk.cmake \
		-DCMAKE_BUILD_TYPE=Release \
		-DZISK=ON \
		-DUSE_HASH_KEY=$(ZISK_USE_HASH_KEY) \
		-DZ6M_POST_MERGE_ONLY=$(Z6M_POST_MERGE_ONLY) \
		-DZ6M_ROLLUP=$(Z6M_ROLLUP) \
		-DZ6M_EEZ_GUEST=$(Z6M_EEZ_GUEST) \
		-DZ6M_KEYED_HASH=$(Z6M_KEYED_HASH) \
		-DZ6M_CHAIN=$(Z6M_CHAIN) \
		-DZ6M_SINGLE_BUNDLE=$(Z6M_SINGLE_BUNDLE)
	$(ZISK_ENV) cmake --build $(ZISK_BUILD_DIR) -j$$(nproc)

# ziskemu vs native public values on BENCH_CORPUS_DIR.
zisk-emu-check: z6m_guest_zisk
	cmake -DCMAKE_BUILD_TYPE=Release -B $(ZISK_REF_BUILD_DIR) -G Ninja -S . \
		-DUSE_HASH_KEY=$(ZISK_USE_HASH_KEY) \
		-DZ6M_POST_MERGE_ONLY=$(Z6M_POST_MERGE_ONLY) \
		-DZ6M_CHAIN=$(Z6M_CHAIN) \
		-DZ6M_SINGLE_BUNDLE=$(Z6M_SINGLE_BUNDLE)
	cmake --build $(ZISK_REF_BUILD_DIR) --target state_transition -j$$(nproc)
	python3 tools/scripts/zisk_execute.py --elf $(ZISK_BUILD_DIR)/z6m_guest.elf \
		--dir $(BENCH_CORPUS_DIR) --native $(ZISK_REF_BUILD_DIR)/zilk_core/dev/cli/state_transition --ziskemu "$(ZISKEMU)" -j $(ZISK_EMU_JOBS)

# Usage: docs/zisk-docs.md, rollup leaf table.
ZISK_ROLLUP_BUILD_DIR     ?= prover/guest_zisk/build-rollup
ZISK_ROLLUP_REF_BUILD_DIR ?= build-zisk-ref-rollup
ZISK_ROLLUP_LOG_DIR       ?=
CHIADO_SAMPLES    ?=
CHIADO_FROM       ?=
CHIADO_TO         ?=
CHIADO_CORPUS_DIR ?=
GNOSIS_SAMPLES    ?=
# Its forged read-only slot reaches the binding check.
GNOSIS_SAMPLE_BLOCK ?= 49612300
GNOSIS_FROM       ?=
GNOSIS_TO         ?=
GNOSIS_CORPUS_DIR ?=
# Chain the checks expect: chiado or gnosis.
ROLLUP_CHAIN        ?= chiado
ROLLUP_CHAIN_ID     := $(if $(filter chiado,$(ROLLUP_CHAIN)),10200,$(if $(filter gnosis,$(ROLLUP_CHAIN)),100,$(error ROLLUP_CHAIN must be chiado or gnosis, got '$(ROLLUP_CHAIN)')))
ROLLUP_SAMPLES      ?= $(if $(filter gnosis,$(ROLLUP_CHAIN)),$(GNOSIS_SAMPLES),$(CHIADO_SAMPLES))
ROLLUP_SAMPLE_BLOCK ?= $(if $(filter gnosis,$(ROLLUP_CHAIN)),$(GNOSIS_SAMPLE_BLOCK),24294613)

z6m_guest_zisk_rollup:
	$(MAKE) z6m_guest_zisk ZISK_BUILD_DIR=$(ZISK_ROLLUP_BUILD_DIR) Z6M_ROLLUP=ON

ZISK_EEZ_BUILD_DIR     ?= prover/guest_zisk/build-eez
ZISK_EEZ_REF_BUILD_DIR ?= build-zisk-ref-eez

z6m_guest_zisk_eez:
	$(MAKE) z6m_guest_zisk ZISK_BUILD_DIR=$(ZISK_EEZ_BUILD_DIR) Z6M_ROLLUP=ON Z6M_EEZ_GUEST=ON

zisk-eez-ref:
	cmake -DCMAKE_BUILD_TYPE=Release -B $(ZISK_EEZ_REF_BUILD_DIR) -G Ninja -S . \
		-DUSE_HASH_KEY=$(ZISK_USE_HASH_KEY) \
		-DZ6M_ROLLUP=ON -DZ6M_EEZ_GUEST=ON -DZ6M_CHAIN=
	cmake --build $(ZISK_EEZ_REF_BUILD_DIR) --target state_transition eez_input -j$$(nproc)

zisk-rollup-ref:
	cmake -DCMAKE_BUILD_TYPE=Release -B $(ZISK_ROLLUP_REF_BUILD_DIR) -G Ninja -S . \
		-DUSE_HASH_KEY=$(ZISK_USE_HASH_KEY) \
		-DZ6M_ROLLUP=ON -DZ6M_CHAIN=
	cmake --build $(ZISK_ROLLUP_REF_BUILD_DIR) --target state_transition json_witness_to_flat_bundle -j$$(nproc)

zisk-corpus-chiado: zisk-rollup-ref
	tools/scripts/chiado_corpus.sh --samples "$(CHIADO_SAMPLES)" --from "$(CHIADO_FROM)" --to "$(CHIADO_TO)" \
		--out "$(CHIADO_CORPUS_DIR)" --build $(ZISK_ROLLUP_REF_BUILD_DIR)

zisk-corpus-gnosis: zisk-rollup-ref
	tools/scripts/chiado_corpus.sh --fork gnosis --samples "$(GNOSIS_SAMPLES)" --from "$(GNOSIS_FROM)" --to "$(GNOSIS_TO)" \
		--out "$(GNOSIS_CORPUS_DIR)" --build $(ZISK_ROLLUP_REF_BUILD_DIR)

zisk-emu-check-rollup: z6m_guest_zisk_rollup zisk-rollup-ref
	python3 tools/scripts/zisk_execute.py --v1 --chain-id $(ROLLUP_CHAIN_ID) --elf $(ZISK_ROLLUP_BUILD_DIR)/z6m_guest.elf \
		--dir $(BENCH_CORPUS_DIR) --native $(ZISK_ROLLUP_REF_BUILD_DIR)/zilk_core/dev/cli/state_transition \
		--ziskemu "$(ZISKEMU)" -j $(ZISK_EMU_JOBS) $(if $(ZISK_ROLLUP_LOG_DIR),--log-dir $(ZISK_ROLLUP_LOG_DIR),)

ROLLUP_LEAF_TEST_BUILD_DIR ?= build-rollup-leaf-test
ZISK_DEFAULT_ELF           ?= prover/guest_zisk/build/z6m_guest.elf

rollup-leaf-test: z6m_guest_zisk z6m_guest_zisk_rollup zisk-rollup-ref
	cmake -S . -B $(ROLLUP_LEAF_TEST_BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
		-DZILK_ROLLUP_BACKEND=ON -DZILK_ROLLUP_SAMPLES_DIR="$(ROLLUP_SAMPLES)" \
		-DZILK_ROLLUP_CHAIN_ID=$(ROLLUP_CHAIN_ID) -DZILK_ROLLUP_FORK=$(ROLLUP_CHAIN) \
		-DZILK_ROLLUP_SAMPLE_BLOCK=$(ROLLUP_SAMPLE_BLOCK) \
		-DZILK_ZISK_LEAF_REQUIRED=ON -DZILK_ZISK_LEAF_ELF="$(abspath $(ZISK_ROLLUP_BUILD_DIR))/z6m_guest.elf" \
		-DZILK_ZISK_LEAF_NATIVE_DIR="$(abspath $(ZISK_ROLLUP_REF_BUILD_DIR))" -DZILK_ZISK_LEAF_ZISKEMU="$(ZISKEMU)" \
		-DZILK_ZISK_LEAF_DEFAULT_ELF="$(abspath $(ZISK_DEFAULT_ELF))"
	ctest --test-dir $(ROLLUP_LEAF_TEST_BUILD_DIR) -R rollup_zisk_leaf.test --output-on-failure

ROLLUP_NEG_BUILD_DIR ?= build-rollup-negatives
ROLLUP_OTHER_FORK    := $(if $(filter gnosis,$(ROLLUP_CHAIN)),chiado,gnosis)
ROLLUP_OTHER_SAMPLES ?= $(if $(filter gnosis,$(ROLLUP_CHAIN)),$(CHIADO_SAMPLES),$(GNOSIS_SAMPLES))
ROLLUP_OTHER_BLOCK   ?= $(if $(filter gnosis,$(ROLLUP_CHAIN)),24294613,$(GNOSIS_SAMPLE_BLOCK))

rollup-negatives-test:
	cmake -S . -B $(ROLLUP_NEG_BUILD_DIR) -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
		-DZ6M_ROLLUP=ON -DZ6M_CHAIN= -DZILK_ROLLUP_SAMPLES_DIR="$(ROLLUP_SAMPLES)" \
		-DZILK_ROLLUP_FORK=$(ROLLUP_CHAIN) -DZILK_ROLLUP_SAMPLE_BLOCK=$(ROLLUP_SAMPLE_BLOCK) \
		-DZILK_ROLLUP_NEGATIVES_REQUIRED=ON -DZILK_ROLLUP_OTHER_SAMPLES_DIR="$(ROLLUP_OTHER_SAMPLES)" \
		-DZILK_ROLLUP_OTHER_SAMPLE_BLOCK=$(ROLLUP_OTHER_BLOCK) -DZILK_ROLLUP_OTHER_FORK=$(ROLLUP_OTHER_FORK) \
		-DZILK_ROLLUP_MB_LEAF_ELF="$(abspath $(ZISK_ROLLUP_BUILD_DIR))/z6m_guest.elf" -DZILK_ROLLUP_MB_ZISKEMU="$(ZISKEMU)"
	cmake --build $(ROLLUP_NEG_BUILD_DIR) --target state_transition json_witness_to_flat_bundle witness_forge mfbd_chain public_values_v1_test
	ctest --test-dir $(ROLLUP_NEG_BUILD_DIR) -R '^(rollup_witness_negatives|rollup_multiblock|public_values_v1_test)$$' --output-on-failure

# zisk-sdk host; execute needs no key.
# ZISK_EXECUTOR: emulator, assembly or ziskemu.
ZISK_PROVER     := prover/prover_zisk/target/release/z6m_prover_zisk
ZISK_HOST_V1    := $(if $(filter ON,$(Z6M_ROLLUP)),Z6M_ZISK_V1=1 Z6M_ZISK_V1_CHAIN_ID=$(ROLLUP_CHAIN_ID),)
ZISK_EXECUTOR   ?= emulator
ZISK_EEST_FLAGS ?=
z6m_prover_zisk: z6m_guest_zisk
	cd prover/prover_zisk && env -u MAKEFLAGS -u MAKELEVEL -u MFLAGS cargo build --release

zisk-eest: z6m_prover_zisk eest-mfbd-build
	$(ZISK_HOST_V1) Z6M_ZISK_EXECUTOR=$(ZISK_EXECUTOR) python3 tools/scripts/eest_runner.py --prover $(ZISK_PROVER) \
		--fixtures $(EEST_MFBD_DIR) --log-dir target/zisk-eest-logs $(ZISK_EEST_FLAGS)

zisk-benchmark: z6m_prover_zisk sp1-benchmark-corpus
	$(ZISK_HOST_V1) Z6M_ZISK_EXECUTOR=$(ZISK_EXECUTOR) python3 tools/scripts/sp1_benchmark.py --prover $(ZISK_PROVER) \
		--dir $(BENCH_CORPUS_DIR)

test_hc: z6m_prover
	prover/target/release/z6m_prover execute --block-number 23540896 --data-dir prover/prover_turbo/temp

z6m_guest_turbo:
	rm -r prover/target/elf-compilation/riscv32im-succinct-zkvm-elf/release/build/z6m_guest-* || true
	(cd prover/guest_turbo && cargo prove build)

z6m_prover_turbo: z6m_guest_turbo
	cd prover && cargo build --release --manifest-path prover_turbo/Cargo.toml

execute-block: z6m_prover
	prover/target/release/z6m_prover execute --file-name prover/temp/blocks/23519000/unifiedBlockAndStateRlp23519000.bin

# Pinned EEST fixture releases (test-fixtures.json, erigon-style manifest):
# `make test-fixtures` downloads, sha256-verifies and extracts every entry
# into test-fixtures-cache/<key>/. Re-runs are no-ops while the pin matches.
FIXTURES_CACHE := $(CURDIR)/test-fixtures-cache
# Manifest key selecting which pinned corpus to run.
EEST_KEY ?= eest_stable
EEST_FIXTURES_DIR := $(FIXTURES_CACHE)/$(EEST_KEY)/fixtures

test-fixtures:
	tools/test-fixtures.sh test-fixtures.json $(FIXTURES_CACHE)

SELFTEST_JSON := $(EEST_FIXTURES_DIR)/blockchain_tests/for_osaka/ported_static/stExample/add11/add11.json
SELFTEST_MFBD := build/selftest.mfbd

selftest: z6m_prover z6m_eest_convert test-fixtures
	@mkdir -p $(dir $(SELFTEST_MFBD))
	$(EEST_CONVERT_BIN) emit --json $(SELFTEST_JSON) --index 0 > $(SELFTEST_MFBD)
	prover/target/release/z6m_prover execute --file-name $(SELFTEST_MFBD)

TESTS_LOG_DIR := target/logs

tests: z6m_prover eest-mfbd-build
	@mkdir -p $(TESTS_LOG_DIR)/$(TESTS_SUBDIR)
	prover/target/release/z6m_prover --test-service \
		--test-dir $(EEST_MFBD_DIR)/$(TESTS_SUBDIR) \
		--execution-log-dir $(TESTS_LOG_DIR)/$(TESTS_SUBDIR)

.DELETE_ON_ERROR:

EEST_CONVERT_BIN := build/zilk_core/dev/cli/eest_to_flat_bundle

# Build the C++ eest_to_flat_bundle binary (emit / bulk-convert). Phony — cmake handles freshness.
z6m_eest_convert:
	cmake -DCMAKE_BUILD_TYPE=Release -B build -G Ninja -S .
	cmake --build build --target eest_to_flat_bundle -j$$(nproc)

# MFBD fixtures tree, produced by the C++ `eest_to_flat_bundle bulk-convert`.
# Content-addressed by the pinned tarball sha (test-fixtures.json) so
# different pins coexist in test-fixtures-cache/mfbd-<sha>/. CI overrides
# EEST_MFBD_DIR with a cache-keyed path.
EEST_SHA := $(shell python3 -c "import json;print(json.load(open('test-fixtures.json'))['$(EEST_KEY)']['sha256'][:12])" 2>/dev/null)
EEST_MFBD_DIR ?= $(FIXTURES_CACHE)/mfbd-$(EEST_SHA)

# Regenerate the MFBD corpus whenever it is missing OR the converter binary
# changed. The binary hash covers every transitive source that affects the
# output bytes (eest_to_flat_bundle.cpp, direct_state_builder.cpp, flat_bundle.*,
# account.hpp, ...); ninja only relinks it when those change, so the hash is
# stable across no-op runs and self-heals a stale corpus automatically.
eest-mfbd-build: z6m_eest_convert
	@conv_sha=$$(sha256sum "$(EEST_CONVERT_BIN)" | cut -c1-16); \
	if [ -f "$(EEST_MFBD_DIR)/manifest.json" ] && \
	   grep -q "\"converter_sha\": *\"$$conv_sha\"" "$(EEST_MFBD_DIR)/manifest.json"; then \
	    echo "  $(EEST_MFBD_DIR) up to date (converter $$conv_sha); skipping fixtures fetch + bulk-convert"; \
	else \
	    echo "  Regenerating MFBD corpus (converter $$conv_sha)"; \
	    tools/test-fixtures.sh test-fixtures.json $(FIXTURES_CACHE) $(EEST_KEY); \
	    rm -rf "$(EEST_MFBD_DIR)/blockchain_tests" "$(EEST_MFBD_DIR)/manifest.json"; \
	    mkdir -p "$(EEST_MFBD_DIR)"; \
	    $(EEST_CONVERT_BIN) bulk-convert \
	        --input-dir $(EEST_FIXTURES_DIR)/blockchain_tests \
	        --output-dir "$(EEST_MFBD_DIR)/blockchain_tests"; \
	    printf '{"eest_sha":"%s","converter_sha":"%s"}\n' "$(EEST_SHA)" "$$conv_sha" > "$(EEST_MFBD_DIR)/manifest.json"; \
	fi

eest-blockchain-tests: eest-mfbd-build
	cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
		-DEEST_MFBD_DIR=$(EEST_MFBD_DIR)
	cmake --build build
	ctest --test-dir build --parallel

eest-prover-test: z6m_prover eest-mfbd-build
	prover/target/release/z6m_prover --test-service --test-dir $(EEST_MFBD_DIR)

EEST_JSON_DIR ?= $(EEST_FIXTURES_DIR)/blockchain_tests

eest-blockchain-tests-json:
	cmake -B build/eest-json -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
		-DEEST_JSON_DIR=$(EEST_JSON_DIR)
	cmake --build build/eest-json
	ctest --test-dir build/eest-json --parallel

# The engine-API way of running EESTs (docs/running_tests/test_formats/
# blockchain_test_engine.md): z6m_eest_engine drives the node's real
# EngineApi::handle with each fixture's engineNewPayloads, against a HostDb
# built from the test's pre alloc (the pre-state a snapshot would carry), then
# checks the payload statuses, the validationError classes, the final head
# (lastblockhash) and the post-state root. Separate build dir: the runner is
# HOST_EXEC-only (zilk_core/node), unlike the guest-path state_transition suite
# above. The fixture fetch adds the eest_engine manifest key (same pinned
# tarball, the blockchain_tests_engine paths extracted beside eest_stable's).
# Runner flags ride EEST_ENGINE_FLAGS, e.g. the loop's speculative line:
#   make eest-engine-tests EEST_ENGINE_FLAGS="--spec-race on --reuse-deltas \
#       --spec-race-reexec-max-gas 500000"
EEST_ENGINE_DIR ?= $(FIXTURES_CACHE)/eest_engine/fixtures/blockchain_tests_engine

eest-engine-fetch:
	tools/test-fixtures.sh test-fixtures.json $(FIXTURES_CACHE) eest_stable eest_engine

eest-engine-tests: eest-engine-fetch
	cmake -B build-eest-engine -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
		-DZILK_HOST_EXEC=ON -DEEST_ENGINE_DIR=$(EEST_ENGINE_DIR) \
		$(if $(EEST_ENGINE_FLAGS),"-DEEST_ENGINE_FLAGS=$(EEST_ENGINE_FLAGS)")
	cmake --build build-eest-engine --target z6m_eest_engine
	ctest --test-dir build-eest-engine -R eest_engine --parallel

eest-prover-test-json: z6m_prover
	prover/target/release/z6m_prover --test-service --test-dir $(EEST_JSON_DIR)

tests-json: z6m_prover
	@mkdir -p $(TESTS_LOG_DIR)/$(TESTS_SUBDIR)
	prover/target/release/z6m_prover --test-service \
		--test-dir $(EEST_JSON_DIR)/$(TESTS_SUBDIR) \
		--execution-log-dir $(TESTS_LOG_DIR)/$(TESTS_SUBDIR)

# tests-zkevm StatelessInputBytes fixtures. These are ordinary blockchain_test
# JSON cases except that each block carries a `statelessInputBytes` hex field,
# the SSZ stateless input the HashState backend consumes. Sourced from the
# ethereum/execution-specs release `tests-zkevm@$(ZKEVM_RELEASE_VERSION)` (asset
# fixtures_zkevm.tar.gz, ~595 MiB), the release ere-guests tests against. The
# cache directory carries the version, so a bump never runs on a stale corpus.
ZKEVM_RELEASE_VERSION := v21.0.7
ZKEVM_RELEASE_TAG  := tests-zkevm@$(ZKEVM_RELEASE_VERSION)
ZKEVM_RELEASE_REPO := ethereum/execution-specs
ZKEVM_FIXTURES_DIR := $(FIXTURES_CACHE)/zkevm_stateless-$(ZKEVM_RELEASE_VERSION)/fixtures
ZKEVM_JSON_DIR ?= $(ZKEVM_FIXTURES_DIR)/blockchain_tests

# Download + extract the tests-zkevm fixtures. Mirrors eest-mfbd-build's
# fixtures fetch (staged .tmp dir, `fixtures/blockchain_tests` allowlist, skip
# when already present) but via `gh release download` instead of the
# sha256-pinned test-fixtures.json manifest: the 524 MiB tarball has not been
# fetched/pinned yet, and adding an unverifiable entry to test-fixtures.json
# would break `make test-fixtures`, which verifies every manifest key. Once the
# tarball is pinned this can move to the manifest idiom like eest_stable.
zkevm-fixtures:
	@dst="$(FIXTURES_CACHE)/zkevm_stateless-$(ZKEVM_RELEASE_VERSION)"; \
	tarball="$(FIXTURES_CACHE)/fixtures_zkevm-$(ZKEVM_RELEASE_VERSION).tar.gz"; \
	if [ -d "$$dst/fixtures/blockchain_tests" ]; then \
	    echo "  zkevm fixtures present at $$dst; skipping download"; \
	else \
	    mkdir -p "$(FIXTURES_CACHE)"; \
	    echo "  downloading $(ZKEVM_RELEASE_TAG) fixtures_zkevm.tar.gz (~595 MiB) from $(ZKEVM_RELEASE_REPO)"; \
	    gh release download '$(ZKEVM_RELEASE_TAG)' --repo $(ZKEVM_RELEASE_REPO) \
	        -p 'fixtures_zkevm.tar.gz' -O "$$tarball" --clobber; \
	    echo "  extracting fixtures/blockchain_tests"; \
	    rm -rf "$$dst.tmp" "$$dst"; mkdir -p "$$dst.tmp"; \
	    tar --no-same-owner --no-same-permissions -xzf "$$tarball" -C "$$dst.tmp" fixtures/blockchain_tests; \
	    mv "$$dst.tmp" "$$dst"; \
	    echo "  zkevm fixtures ready at $$dst"; \
	fi

# Run the tests-zkevm StatelessInputBytes corpus through HashState (flag-on build in build/zkevm).
# See docs/hashstate.md, "Build flag and test targets".
eest-zkevm-tests: zkevm-fixtures
	cmake -B build/zkevm -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
		-DZ6M_HASH_STATE=ON \
		-DEEST_JSON_DIR=$(ZKEVM_JSON_DIR)
	cmake --build build/zkevm
	ctest --test-dir build/zkevm --parallel

# SP1 benchmark corpus: flat MFBD bundles converted from the raw mainnet
# witness blocks under $(BENCH_SRC_DIR)/<N>/unifiedBlockAndStateRlp<N>.bin.
BENCH_CORPUS_DIR ?= temp/200_benchmark_blocks_mfbd_v2
BENCH_SRC_DIR    ?= temp/200_benchmark_blocks

# Rebuild the benchmark corpus by converting each raw witness block to MFBD
# with the C++ legacy_to_flat_bundle CLI.
sp1-benchmark-corpus:
	cmake -DCMAKE_BUILD_TYPE=Release -B build -G Ninja -S .
	cmake --build build --target legacy_to_flat_bundle -j$$(nproc)
	@echo "  Regenerating SP1 benchmark corpus into $(BENCH_CORPUS_DIR)"
	@for d in $(BENCH_SRC_DIR)/*/; do \
		N=$$(basename $$d); \
		src=$$d/unifiedBlockAndStateRlp$$N.bin; \
		[ -f $$src ] || { echo "  skip $$N (no $$src)"; continue; }; \
		mkdir -p $(BENCH_CORPUS_DIR)/$$N; \
		build/zilk_core/dev/cli/legacy_to_flat_bundle $$src $(BENCH_CORPUS_DIR)/$$N/flatWitnessBundle$$N.mfbd; \
	done
	@echo "  SP1 benchmark corpus ready in $(BENCH_CORPUS_DIR)"

# Run the SP1 benchmark. Regenerate the corpus and rebuild the prover first.
sp1-benchmark: z6m_prover sp1-benchmark-corpus
	python3 tools/scripts/sp1_benchmark.py --dir $(BENCH_CORPUS_DIR)

# Stage release artifacts into ./temp/
RELEASE_DIR := temp
# Recursive: $(ERE_VK) is defined below.
RELEASE_BINS = \
	prover/guest_hypercube/build/z6m_guest.elf:z6m_guest_hypercube_mfbd.elf \
	prover/guest_hypercube/build/z6m_guest.vk:z6m_guest_hypercube_mfbd.vk \
	$(ERE_ELF):$(ERE_GUEST_NAME)-$(ERE_SP1_SDK_VERSION).elf \
	$(ERE_VK):$(ERE_GUEST_NAME)-$(ERE_SP1_SDK_VERSION).vk \
	prover/target/release/z6m_prover:z6m_prover_hypercube \
	build/zilk_core/dev/cli/state_transition:state_transition_linux_x86_64

release-artifacts:
	@mkdir -p $(RELEASE_DIR)
	@names=""; \
	for pair in $(RELEASE_BINS); do \
	    src=$${pair%%:*}; dst=$${pair##*:}; \
	    if [ ! -f "$$src" ]; then echo "missing: $$src" >&2; exit 1; fi; \
	    cp "$$src" "$(RELEASE_DIR)/$$dst"; \
	    names="$$names $$dst"; \
	done; \
	(cd $(RELEASE_DIR) && sha256sum $$names > SHA256SUMS.txt)
	@echo "release artifacts staged in $(RELEASE_DIR)/:"
	@ls -l $(foreach pair,$(RELEASE_BINS),$(RELEASE_DIR)/$(lastword $(subst :, ,$(pair)))) $(RELEASE_DIR)/SHA256SUMS.txt
	@echo "--- $(RELEASE_DIR)/SHA256SUMS.txt ---"
	@cat $(RELEASE_DIR)/SHA256SUMS.txt

# =============================================================================
# HashState/slib SP1 cycle benchmark (tests-zkevm-benchmark@v0.8.2, Amsterdam)
# =============================================================================
# See docs/hashstate.md, "SP1 cycle benchmark".

# The curated compute benchmark corpus: single heavy Amsterdam blocks packed to
# a fixed gas budget, one tarball per budget (30M here). Same on-wire schema
# (0x1501 || SSZ) as the eest-zkevm-tests corpus, only the content differs.
# Sourced from the ethereum/execution-specs release tests-zkevm-benchmark@v21.0.5.
ZKEVM_BENCH_RELEASE_VERSION := v21.0.5
ZKEVM_BENCH_RELEASE_TAG  := tests-zkevm-benchmark@$(ZKEVM_BENCH_RELEASE_VERSION)
ZKEVM_BENCH_ASSET        := fixtures_zkevm-benchmark_0030M.tar.gz
ZKEVM_BENCH_RELEASE_REPO := ethereum/execution-specs
ZKEVM_BENCH_FIXTURES_DIR := $(FIXTURES_CACHE)/zkevm_benchmark-$(ZKEVM_BENCH_RELEASE_VERSION)/fixtures
ZKEVM_BENCH_JSON_DIR ?= $(ZKEVM_BENCH_FIXTURES_DIR)/blockchain_tests

# Download + extract the benchmark fixtures. Idempotent: skips when already
# present. Same staged-.tmp / blockchain_tests-allowlist / gh-release-download
# shape as zkevm-fixtures; the tarball is not yet pinned in test-fixtures.json,
# so it uses `gh release download` rather than the sha256-verified manifest.
zkevm-benchmark-fixtures:
	@dst="$(FIXTURES_CACHE)/zkevm_benchmark-$(ZKEVM_BENCH_RELEASE_VERSION)"; \
	tarball="$(FIXTURES_CACHE)/$(ZKEVM_BENCH_ASSET)"; \
	if [ -d "$$dst/fixtures/blockchain_tests" ]; then \
	    echo "  zkevm-benchmark fixtures present at $$dst; skipping download"; \
	else \
	    mkdir -p "$(FIXTURES_CACHE)"; \
	    echo "  downloading $(ZKEVM_BENCH_RELEASE_TAG) $(ZKEVM_BENCH_ASSET) from $(ZKEVM_BENCH_RELEASE_REPO)"; \
	    gh release download '$(ZKEVM_BENCH_RELEASE_TAG)' --repo $(ZKEVM_BENCH_RELEASE_REPO) \
	        -p '$(ZKEVM_BENCH_ASSET)' -D "$(FIXTURES_CACHE)" --clobber; \
	    echo "  extracting fixtures/blockchain_tests"; \
	    rm -rf "$$dst.tmp" "$$dst"; mkdir -p "$$dst.tmp"; \
	    tar --no-same-owner --no-same-permissions -xzf "$$tarball" -C "$$dst.tmp" fixtures/blockchain_tests; \
	    mv "$$dst.tmp" "$$dst"; \
	    echo "  zkevm-benchmark fixtures ready at $$dst"; \
	fi

# The flag-ON guest is built in a DEDICATED tree ($(GUEST_SLIB_BUILD)) so the
# normal OFF build cache is never contaminated with Z6M_HASH_STATE=ON. (A fresh
# tree also re-applies the blst SP1 patch via its PATCH_COMMAND.)
GUEST_SLIB_BUILD := prover/guest_hypercube/build-slib

z6m_guest_slib:
	cmake -S prover/guest_hypercube -B $(GUEST_SLIB_BUILD) \
		-DCMAKE_TOOLCHAIN_FILE=$(CURDIR)/prover/guest_hypercube/cmake/riscv64im-sp1.cmake \
		-DCMAKE_BUILD_TYPE=Release \
		-DSP1=ON \
		-DZ6M_HASH_STATE=ON \
		-DZ6M_POST_MERGE_ONLY=$(Z6M_POST_MERGE_ONLY) \
		-DZ6M_ROLLUP=$(Z6M_ROLLUP) \
		-DZ6M_CHAIN=$(Z6M_CHAIN) \
		-DZ6M_SINGLE_BUNDLE=$(Z6M_SINGLE_BUNDLE)
	cmake --build $(GUEST_SLIB_BUILD) -j$$(nproc)

# Z6M_GUEST_ELF: staging a copy blocks z6m_guest relinks.
z6m_prover_slib: z6m_guest_slib
	cd prover && Z6M_GUEST_ELF=$(CURDIR)/$(GUEST_SLIB_BUILD)/z6m_guest.elf \
		cargo build --release --manifest-path prover_hypercube/Cargo.toml

# slib benchmark run knobs. (Comments kept on their own lines: a trailing inline
# comment would leave whitespace in the value and corrupt the paths.)
SLIB_BENCH_WORK  ?= temp/slib_benchmark
# one-case-per-file JSONs:
SLIB_BENCH_CASES ?= $(SLIB_BENCH_WORK)/cases
# cycle_stats.py-format log:
SLIB_BENCH_LOG   ?= $(SLIB_BENCH_WORK)/execution.log
# per-block (per-case) cycles:
SLIB_BENCH_CSV   ?= $(SLIB_BENCH_WORK)/per_case.csv
SLIB_PROVER      := prover/target/release/z6m_prover

# Run the HashState/slib guest over every benchmark case, one prover run per case, and collect cycles.
# See docs/hashstate.md, "SP1 cycle benchmark".
slib-benchmark: zkevm-benchmark-fixtures z6m_prover_slib
	@echo "  [slib-benchmark] splitting fixtures into one-case-per-file ..."
	@rm -rf "$(SLIB_BENCH_CASES)"; mkdir -p "$(SLIB_BENCH_CASES)" "$(SLIB_BENCH_WORK)"
	python3 tools/scripts/slib_split_fixtures.py \
		--in "$(ZKEVM_BENCH_JSON_DIR)" --out "$(SLIB_BENCH_CASES)"
	@echo "  [slib-benchmark] running each case through z6m_prover execute --is-test ..."
	@: > "$(SLIB_BENCH_LOG)"; \
	echo "case,gas_used,cycles,prover_gas,syscall_count" > "$(SLIB_BENCH_CSV)"; \
	i=0; \
	for f in $$(find "$(SLIB_BENCH_CASES)" -name '*.json' | sort); do \
	    i=$$((i+1)); name=$$(basename "$$f" .json); \
	    line=$$($(SLIB_PROVER) execute --is-test --file-name "$$f" 2>/dev/null \
	        | grep -oE 'Executed block [0-9]+ \(gas_used=[0-9]+, cycles=[0-9]+, prover_gas=[0-9]+, syscall_count=[0-9]+\)') || true; \
	    if [ -z "$$line" ]; then echo "  WARN: no cycle line for $$name"; continue; fi; \
	    g=$$(echo "$$line" | grep -oE 'gas_used=[0-9]+'      | cut -d= -f2); \
	    c=$$(echo "$$line" | grep -oE 'cycles=[0-9]+'        | cut -d= -f2); \
	    p=$$(echo "$$line" | grep -oE 'prover_gas=[0-9]+'    | cut -d= -f2); \
	    s=$$(echo "$$line" | grep -oE 'syscall_count=[0-9]+' | cut -d= -f2); \
	    echo "$$name,$$g,$$c,$$p,$$s" >> "$(SLIB_BENCH_CSV)"; \
	    echo "block $$i executed, gas_used=$$g, cycle_count=$$c, prover_gas=$$p  # $$name" >> "$(SLIB_BENCH_LOG)"; \
	    printf '  %-64s cycles=%s gas=%s\n' "$$name" "$$c" "$$g"; \
	done
	@echo "  [slib-benchmark] per-case cycles (per block): $(SLIB_BENCH_CSV)"
	@echo "  [slib-benchmark] summarizing with tools/stats/cycle_stats.py ..."
	python3 tools/stats/cycle_stats.py --filename "$(SLIB_BENCH_LOG)" \
		--output "$(SLIB_BENCH_WORK)/cycle_stats.png" --no-display \
	    || echo "  (cycle_stats.py needs matplotlib+scipy; raw per-case numbers are in $(SLIB_BENCH_CSV))"

# ERE benchmark integration: build the SP1 guest ELF + VK as expected by ere-hosts.
ERE_BIN_DIR ?= $(CURDIR)/build/ere-bin
ERE_GUEST_NAME ?= stateless-validator-zilkworm-sp1
ERE_ELF := $(ERE_BIN_DIR)/$(ERE_GUEST_NAME).elf
ERE_VK := $(ERE_BIN_DIR)/$(ERE_GUEST_NAME).vk
# The SP1 SDK version in the published guest's name (guest handbook:
# stateless-validator-<guest>-<zkVM>-<zkVM version>.{elf,vk}): the sp1-sdk tag derive_vk builds
# against, which computes the published VK and must be the one ere resolves (ere-bin-link
# checks that against the workload at benchmark time).
ERE_SP1_SDK_VERSION := $(shell sed -nE 's/^sp1-sdk = \{ git = "https:\/\/github\.com\/succinctlabs\/sp1", tag = "([^"]+)".*/\1/p' prover/stateless_validator/Cargo.toml)
$(if $(ERE_SP1_SDK_VERSION),,$(error cannot read the sp1-sdk tag from prover/stateless_validator/Cargo.toml))
DERIVE_VK_BIN := prover/target/release/derive_vk

derive_vk:
	cargo build --release -p z6m_stateless_validator --bin derive_vk --features vk-derive

z6m_guest_vk: z6m_guest derive_vk
	SP1_PROVER=mock $(DERIVE_VK_BIN) prover/guest_hypercube/build/z6m_guest.elf prover/guest_hypercube/build/z6m_guest.vk

# The ERE guest is the HashState build: ere-hosts feeds it the fixtures' statelessInputBytes
# unchanged. The DirectState guest (MFBD input) is z6m_guest; z6m_guest_vk derives its VK.
ere-bin: z6m_guest_slib derive_vk
	@mkdir -p $(ERE_BIN_DIR)
	cp $(GUEST_SLIB_BUILD)/z6m_guest.elf $(ERE_ELF)
	SP1_PROVER=mock $(DERIVE_VK_BIN) $(ERE_ELF) $(ERE_VK)
	@echo "ere-bin staged at $(ERE_BIN_DIR):"
	@ls -la $(ERE_BIN_DIR)

# ERE benchmark integration: validation/comparison.
ERE_WORKLOAD_REPO   ?= https://github.com/eth-act/zkevm-benchmark-workload.git
ERE_WORKLOAD_BRANCH ?= master
ERE_WORKLOAD_DIR    ?= $(CURDIR)/temp/zkevm-benchmark-workload
ERE_FIXTURE_FILTER  ?= 10M # scopes generation for tractable local runs. default: 10M-gas fixtures, i.e. the 1077-fixture subset
ERE_TIMEOUT         ?= 60m
# Registry hosting ere's prebuilt zkVM images; unset => ere builds them from source.
ERE_IMAGE_REGISTRY  ?= ghcr.io/eth-act/ere
# Optional local guest ELF dir; empty => download the published guest from the registry.
ERE_BIN_PATH        ?=
# Temporary while the workload [patch]es ere-guests: its build.rs cannot derive the guest download
# source from a path dependency, so the reth leg of ere-compare needs the artifact base URL. Taken
# from the registry of the ere-guests the workload actually resolves (dirname of the reth sp1 elf_url).
ERE_RETH_ARTIFACT_URL ?= $(shell python3 $(CURDIR)/tools/ere_workload.py "$(ERE_WORKLOAD_DIR)" reth-artifact-url 2>/dev/null)
# Fixture folder passed to ere-hosts (--input-folder); default: cached Sepolia batch.
ERE_INPUT_FOLDER    ?= $(FIXTURES_CACHE)/ere-sepolia/eest_batch
# Opt-in: set non-empty to (re)generate EEST fixtures via witness-generator-cli first.
ERE_GEN_FIXTURES    ?=
ERE_FIXTURE_ENV     := EF_TEST_TRIE=default RUST_MIN_STACK=16388608 RUST_LOG=info
ERE_RUN_ENV         := ERE_IMAGE_REGISTRY=$(ERE_IMAGE_REGISTRY) RUST_LOG=info

ere-workload-checkout:
	@if [ ! -d "$(ERE_WORKLOAD_DIR)/.git" ]; then \
	    echo "cloning $(ERE_WORKLOAD_REPO) ($(ERE_WORKLOAD_BRANCH)) into $(ERE_WORKLOAD_DIR)"; \
	    git clone --branch $(ERE_WORKLOAD_BRANCH) $(ERE_WORKLOAD_REPO) "$(ERE_WORKLOAD_DIR)"; \
	else \
	    echo "using existing workload checkout at $(ERE_WORKLOAD_DIR)"; \
	fi

ere-fixtures: ere-workload-checkout
	cd "$(ERE_WORKLOAD_DIR)" && $(ERE_FIXTURE_ENV) \
	    cargo run -p witness-generator-cli --release -- \
	        tests $(if $(ERE_FIXTURE_FILTER),--include $(ERE_FIXTURE_FILTER))

# ere-hosts loads <bin-path>/$(ERE_GUEST_NAME)-<SP1 SDK version>.{elf,vk}, the version being the one
# of the ere the workload resolves; link the unversioned ere-bin outputs under that name.
ere-bin-link:
	v=$$(python3 tools/ere_workload.py "$(ERE_WORKLOAD_DIR)" sp1-sdk-version) && \
	if [ "$$v" != "$(ERE_SP1_SDK_VERSION)" ]; then \
	    echo "the workload's ere resolves SP1 $$v, derive_vk builds against $(ERE_SP1_SDK_VERSION): bump prover/stateless_validator/Cargo.toml" >&2; exit 1; \
	fi && \
	for ext in elf vk; do ln -sf $(ERE_GUEST_NAME).$$ext "$(abspath $(ERE_BIN_PATH))/$(ERE_GUEST_NAME)-$$v.$$ext"; done

ere-validate: $(if $(ERE_GEN_FIXTURES),ere-fixtures) $(if $(ERE_BIN_PATH),ere-bin-link)
	cd "$(ERE_WORKLOAD_DIR)" && $(ERE_RUN_ENV) \
	    cargo run -p ere-hosts --release -- --zkvms sp1 --force-rerun --timeout $(ERE_TIMEOUT) \
	        $(if $(ERE_BIN_PATH),--bin-path $(abspath $(ERE_BIN_PATH)),) stateless-validator --execution-client zilkworm --input-folder $(abspath $(ERE_INPUT_FOLDER))
	python3 $(CURDIR)/tools/ere_compare.py --validate 'zilkworm-*' "$(ERE_WORKLOAD_DIR)/zkevm-metrics"

ere-cost: $(if $(ERE_GEN_FIXTURES),ere-fixtures) $(if $(ERE_BIN_PATH),ere-bin-link)
	cd "$(ERE_WORKLOAD_DIR)" && $(ERE_RUN_ENV) \
	    cargo run -p ere-hosts --release -- --zkvms sp1 --force-rerun --timeout $(ERE_TIMEOUT) --action estimate-cost \
	        $(if $(ERE_BIN_PATH),--bin-path $(abspath $(ERE_BIN_PATH)),) stateless-validator --execution-client zilkworm --input-folder $(abspath $(ERE_INPUT_FOLDER))
	python3 $(CURDIR)/tools/ere_compare.py --table 'zilkworm-*' "$(ERE_WORKLOAD_DIR)/zkevm-metrics"
	python3 $(CURDIR)/tools/ere_compare.py --cost 'zilkworm-*' "$(ERE_WORKLOAD_DIR)/zkevm-metrics"

# `make ere-compare -o ere-cost` reuses an earlier ere-cost.
ere-compare: ere-cost
	cd "$(ERE_WORKLOAD_DIR)" && url="$(ERE_RETH_ARTIFACT_URL)" && $(ERE_RUN_ENV) \
	    cargo run -p ere-hosts --release -- --zkvms sp1 --force-rerun --timeout $(ERE_TIMEOUT) --action estimate-cost \
	        $${url:+--guest-artifact-base-url $$url} stateless-validator --execution-client reth --input-folder $(abspath $(ERE_INPUT_FOLDER))
	python3 $(CURDIR)/tools/ere_compare.py --table 'zilkworm-*' --table 'reth-*' "$(ERE_WORKLOAD_DIR)/zkevm-metrics"
	python3 $(CURDIR)/tools/ere_compare.py "$(ERE_WORKLOAD_DIR)/zkevm-metrics"

