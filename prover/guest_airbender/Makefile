BUILD_DIR := $(CURDIR)/build
# CMAKE_TOOLCHAIN := $(CURDIR)/cmake/riscv32im-clang.cmake
CMAKE_TOOLCHAIN := $(CURDIR)/cmake/riscv32im.cmake
# Node-store account recovery, on by default: mainnet witnesses lack the address of an account
# that the block deletes (see docs/airbender-docker-service.md). `make z6m_guest USE_HASH_KEY=OFF`
# (or `make z6m_guest_airbender USE_HASH_KEY=OFF` from the root) builds without it.
USE_HASH_KEY ?= ON
Z6M_POST_MERGE_ONLY ?= OFF
Z6M_ROLLUP ?= OFF
Z6M_CHAIN ?=
Z6M_SINGLE_BUNDLE ?= OFF
LINKER_SCRIPT := $(CURDIR)/link.x
START_ASM := start.S

ELF := $(BUILD_DIR)/z6m_guest


zilkworm:
	@mkdir -p $(BUILD_DIR)/zilkworm
	cmake -B$(BUILD_DIR)/zilkworm -S../.. \
		-DCMAKE_TOOLCHAIN_FILE=$(CMAKE_TOOLCHAIN) \
		-DUSE_HASH_KEY=$(USE_HASH_KEY) \
		-DZ6M_POST_MERGE_ONLY=$(Z6M_POST_MERGE_ONLY) \
		-DZ6M_ROLLUP=$(Z6M_ROLLUP) \
		-DZ6M_EEZ=OFF \
		-DZ6M_CHAIN=$(Z6M_CHAIN) \
		-DZ6M_SINGLE_BUNDLE=$(Z6M_SINGLE_BUNDLE) \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_MESSAGE_LOG_LEVEL=VERBOSE \
		-DCMAKE_VERBOSE_MAKEFILE=ON \
		-DCMAKE_INSTALL_PREFIX=$(BUILD_DIR)/zilkworm-install \
	    -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
		-G "Unix Makefiles" \
		-DAIRBENDER=ON \
		-Wno-dev
	cmake --build $(BUILD_DIR)/zilkworm -j --target install

z6m_guest: zilkworm
	cmake -B$(BUILD_DIR) -S. \
		-DCMAKE_TOOLCHAIN_FILE=$(CMAKE_TOOLCHAIN) \
		-DUSE_HASH_KEY=$(USE_HASH_KEY) \
		-DZ6M_ROLLUP=$(Z6M_ROLLUP) \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_MESSAGE_LOG_LEVEL=VERBOSE \
		-DCMAKE_VERBOSE_MAKEFILE=ON \
		-G "Unix Makefiles" \
		-DSTART_ASM=$(START_ASM) \
		-DBUILD_TESTING=ON \
		-DTESTS_DIR=$(CURDIR)/../third_party/eest-fixtures/blockchain_tests \
		-Wno-dev
	cmake --build $(BUILD_DIR) -j --verbose