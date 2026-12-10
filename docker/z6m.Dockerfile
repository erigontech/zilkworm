# syntax=docker/dockerfile:1.7
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# The Gnosis proving stack in one image: the z6m node and its tools, the rollup tools and one proving
# service with both GPU provers (ZisK and Airbender range proofs), the 2 of 2 live loop and settlement
# poster (Python with Foundry), the built settlement contracts, and both pinned rollup guest programs.
# One entrypoint (`z6m`) supervises them.
# Runbook: docs/rollup/z6m-container.md.
#
#   docker buildx build -f docker/z6m.Dockerfile --build-context guest=<dir with z6m_guest_rollup.elf> \
#     [--build-arg ZISK_BUNDLE=bake|reference] [--build-arg CUDA_ARCHS="120"] -t zilkworm-gnosis .
#
# ZISK_BUNDLE=bake (default): ZisK's tools and z6m_prover_zisk are built here and shipped.
# ZISK_BUNDLE=reference: the image holds no ZisK code; `z6m zisk-bootstrap` (run by the first start)
# builds ZisK at the pinned tag from its official repository, and the prover against it, into /keys.

ARG ZISK_BUNDLE=bake
ARG CUDA_IMAGE_TAG=13.1.0
ARG ZISK_VERSION=1.4.0-alpha
ARG ZISK_GUEST_SHA256=e7b2144bfbe1a06bdd29a8b101e5132ae0f08ad1739bede9031742c9edc5bb19
# matter-labs/zksync-airbender 1132405b (prover/prover_airbender/Cargo.toml)
ARG AIRBENDER_REV=1132405b5db980a30dca0bbbeb79d3c365b1d835
# Airbender rollup guest program .bin (make z6m_guest_airbender_rollup) and its joined range program key
ARG AIRBENDER_GUEST_SHA256=ea808cc964e25d65bd8fa76df8068844c953845ea143a862d14032d977e0056d
ARG AIRBENDER_PROGRAM_VK=0x060bc8877e95d9bbc53b4a9de7a5336307b05e5a3174f57346321a413d8cd454

# ═══ The pinned rollup guest program, from the named build context `guest` ═══
# Without `--build-context guest=DIR` this stage runs and stops the build with the reason.
FROM ubuntu:24.04 AS guest
RUN echo "no guest program: pass --build-context guest=<dir holding z6m_guest_rollup.elf> (sha256 in ZISK_GUEST_SHA256)" >&2; exit 1

FROM ubuntu:24.04 AS guest-check
ARG ZISK_GUEST_SHA256
COPY --from=guest z6m_guest_rollup.elf /out/z6m_guest.elf
RUN echo "${ZISK_GUEST_SHA256}  /out/z6m_guest.elf" | sha256sum -c - \
    || { echo "guest program sha256 $(sha256sum /out/z6m_guest.elf | cut -d' ' -f1) is not the pinned ${ZISK_GUEST_SHA256}" >&2; exit 1; }

# ═══ Build toolchain shared by every compile stage ═══
FROM nvidia/cuda:${CUDA_IMAGE_TAG}-devel-ubuntu24.04 AS toolchain
ENV DEBIAN_FRONTEND=noninteractive
# install_zisk_gpu.sh step apt (the ZisK book's list) plus what the C++ and Airbender builds use.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git curl ca-certificates pkg-config libssl-dev xz-utils python3 patch jq \
      ninja-build libzstd-dev libgmp-dev libsodium-dev libomp-dev libopenmpi-dev openmpi-bin \
      nlohmann-json3-dev nasm clang libclang-dev protobuf-compiler libprotobuf-dev uuid-dev \
      libgrpc++-dev libsecp256k1-dev libpqxx-dev nodejs npm time rsync \
    && rm -rf /var/lib/apt/lists/*
# Kitware CMake: noble's 3.28 cannot parse the patched blst URL (prover/Dockerfile).
ARG CMAKE_VERSION=3.31.6
ARG CMAKE_SHA256=518c76bd18cc4ca5faab891db69b1289dc1bf134f394f0983a19576711b95210
RUN curl -fsSL -o /tmp/cmake.sh "https://github.com/Kitware/CMake/releases/download/v${CMAKE_VERSION}/cmake-${CMAKE_VERSION}-linux-x86_64.sh" \
    && echo "${CMAKE_SHA256}  /tmp/cmake.sh" | sha256sum -c - \
    && sh /tmp/cmake.sh --skip-license --prefix=/usr/local && rm /tmp/cmake.sh
# xPack GCC 15: the C++23 sources need g++ >= 14; noble ships 13.
ARG GCC_XPACK_VERSION=15.2.0-1
RUN mkdir -p /opt/xpack-gcc \
    && curl -fsSL "https://github.com/xpack-dev-tools/gcc-xpack/releases/download/v${GCC_XPACK_VERSION}/xpack-gcc-${GCC_XPACK_VERSION}-linux-x64.tar.gz" \
       | tar xz -C /opt/xpack-gcc --strip-components=1 \
    && ln -s /opt/xpack-gcc/bin/gcc /usr/local/bin/gcc-15 && ln -s /opt/xpack-gcc/bin/g++ /usr/local/bin/g++-15
ENV PATH=/usr/local/cuda/bin:${PATH}

# ═══ C++: node and its tools (HOST_EXEC), rollup tools and proving service (guest layout) ═══
FROM toolchain AS cpp
ARG JOBS=0
WORKDIR /src
COPY CMakeLists.txt ./
COPY cmake cmake
COPY third_party third_party
COPY zilk_core zilk_core
COPY rollup rollup
ENV CC=/opt/xpack-gcc/bin/gcc CXX=/opt/xpack-gcc/bin/g++
# HOST_EXEC changes the DirectState layout directory-wide, so the node and the rollup tools are two builds.
RUN j=$([ "$JOBS" -gt 0 ] && echo "$JOBS" || nproc) \
    && cmake -S . -B /build/host -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DZILK_HOST_EXEC=ON -DZILK_NODE=ON \
         -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
    && cmake --build /build/host -j"$j" --target z6m_node z6m_import z6m_export z6m_reconcile z6m_diff
RUN j=$([ "$JOBS" -gt 0 ] && echo "$JOBS" || nproc) \
    && cmake -S . -B /build/rollup -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DZILK_ROLLUP_BACKEND=ON \
         -DZILK_ROLLUP_ZSTD=ON -DCMAKE_EXE_LINKER_FLAGS="-static-libstdc++ -static-libgcc" \
    && cmake --build /build/rollup -j"$j" --target z6m_rollup z6m_prove_server mfbd_chain
RUN mkdir -p /out/bin \
    && for t in z6m_node z6m_import z6m_export z6m_reconcile z6m_diff; do cp /build/host/zilk_core/node/cli/$t /out/bin/; done \
    && cp /build/rollup/rollup/driver/z6m_rollup /build/rollup/rollup/prover_service/z6m_prove_server \
          /build/rollup/zilk_core/dev/cli/mfbd_chain /out/bin/ \
    && strip --strip-unneeded /out/bin/*

# ═══ ZisK tools at the pinned tag: cargo-zisk, cargo-zisk-dev, ziskemu, proofman setup files, pilfflonk-js ═══
FROM toolchain AS zisk-tools
ARG JOBS=0
ARG ZISK_VERSION
ARG CUDA_ARCHS="120"
COPY rollup/scripts/install_zisk_gpu.sh /opt/install_zisk_gpu.sh
RUN j=$([ "$JOBS" -gt 0 ] && echo "$JOBS" || nproc) \
    && CUDA_ARCHS=$(echo "$CUDA_ARCHS" | tr ';' ',') WORK=/opt/zisk-work JOBS="$j" ZISK_VERSION="$ZISK_VERSION" \
       bash /opt/install_zisk_gpu.sh fetch rustup build install proofman
RUN set -eu; Z=/opt/zisk-work/zisk-${ZISK_VERSION}; mkdir -p /opt/zisk/home \
    && cp -a "$Z/bin" /opt/zisk/bin && rm -f /opt/zisk/bin/*.a \
    && cp -a "$Z/home-blake3/zisk" /opt/zisk/home/zisk \
    && cp "$(ls -d "$Z"/rustup/toolchains/*/bin/cargo | head -1)" /opt/zisk/cargo \
    && git -C "$Z/src" rev-parse HEAD > /opt/zisk/home/zisk/.z6m-id \
    && /opt/zisk/bin/cargo-zisk --version | tee /opt/zisk/VERSION | grep -q "${ZISK_VERSION}.*\[gpu\]"

# ═══ z6m_prover_zisk (SDK client, resident mode, proof inspector) with the GPU build of proofman ═══
FROM toolchain AS zisk-prover
ARG JOBS=0
ARG CUDA_ARCHS="120"
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.93.1
ENV PATH=/root/.cargo/bin:${PATH}
WORKDIR /src
COPY CMakeLists.txt ./
COPY cmake cmake
COPY third_party third_party
COPY zilk_core zilk_core
COPY tests tests
COPY prover prover
COPY --from=guest-check /out/z6m_guest.elf prover/guest_zisk/build/z6m_guest.elf
WORKDIR /src/prover/prover_zisk
RUN j=$([ "$JOBS" -gt 0 ] && echo "$JOBS" || nproc) \
    && CUDA_ARCHS=$(echo "$CUDA_ARCHS" | tr ';' ',') Z6M_STATIC_LIBSTDCXX=1 \
       cargo build --release --locked -j"$j" --no-default-features --features gpu,resident \
    && cat target/release/build/proofman-starks-lib-c-*/output | grep 'STARKS compiled' \
    && grep -q 'STARKS compiled with GPU support' target/release/build/proofman-starks-lib-c-*/output \
    && mkdir -p /out/bin && cp target/release/z6m_prover_zisk /out/bin/

# ═══ Foundry (cast signs settlements; forge and anvil for deploys and rehearsals), pinned and checked ═══
FROM ubuntu:24.04 AS foundry
ARG FOUNDRY_VERSION=1.10.1
ARG FOUNDRY_SHA256=577ba5548f74748c7e75bd324a98084b8812b1a34001b5c9527c832975ad06bc
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/foundry.tgz "https://github.com/foundry-rs/foundry/releases/download/v${FOUNDRY_VERSION}/foundry_v${FOUNDRY_VERSION}_linux_amd64.tar.gz" \
    && echo "${FOUNDRY_SHA256}  /tmp/foundry.tgz" | sha256sum -c - \
    && mkdir -p /opt/foundry/bin && tar xzf /tmp/foundry.tgz -C /opt/foundry/bin cast forge anvil \
    && /opt/foundry/bin/cast --version | grep -q "Version: ${FOUNDRY_VERSION}"

# ═══ Settlement contracts: pinned libraries (deps.lock) and both compiler profiles, built where the loop reads them ═══
FROM foundry AS contracts
COPY contracts /opt/z6m/src/contracts
WORKDIR /opt/z6m/src/contracts
RUN ./script/fetch_deps.sh \
    && /opt/foundry/bin/forge build --skip test --skip script \
    && FOUNDRY_PROFILE=airbender /opt/foundry/bin/forge build --skip test --skip script \
    && mkdir -p /opt/z6m/share && cp -a /root/.svm /opt/z6m/share/svm

FROM scratch AS zisk-payload-bake
COPY --from=zisk-tools /opt/zisk /opt/zisk
COPY --from=zisk-prover /out/bin/z6m_prover_zisk /opt/z6m/bin/z6m_prover_zisk
# The contracts' lib/ holds ZisK's AGPL verifier sources, so they ship with the bake bundle only.
COPY --from=contracts /opt/z6m/src/contracts /opt/z6m/src/contracts
COPY --from=contracts /opt/z6m/share/svm /opt/z6m/share/svm

FROM scratch AS zisk-payload-reference
COPY docker/z6m/zisk-reference.txt /opt/zisk/REFERENCE

FROM zisk-payload-${ZISK_BUNDLE} AS zisk-payload

# ═══ Airbender: rollup guest program (pinned), GPU prover, calldata tool, recursion verifier programs ═══
FROM toolchain AS airbender
ARG CUDA_ARCHS="120"
ARG AIRBENDER_GUEST_SHA256
ARG RISCV_GCC_VERSION=15.2.0-1
RUN mkdir -p /opt/riscv-gcc \
    && curl -fsSL "https://github.com/xpack-dev-tools/riscv-none-elf-gcc-xpack/releases/download/v${RISCV_GCC_VERSION}/xpack-riscv-none-elf-gcc-${RISCV_GCC_VERSION}-linux-x64.tar.gz" \
       | tar xz -C /opt/riscv-gcc --strip-components=1
ARG RUST_TOOLCHAIN=nightly-2026-08-09
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain ${RUST_TOOLCHAIN}
ENV PATH=/opt/riscv-gcc/bin:/root/.cargo/bin:${PATH}
WORKDIR /src
COPY CMakeLists.txt ./
COPY cmake cmake
COPY third_party third_party
COPY zilk_core zilk_core
COPY tests tests
COPY prover prover
WORKDIR /src/prover/guest_airbender
RUN make z6m_guest Z6M_ROLLUP=ON BUILD_DIR=/src/prover/guest_airbender/build-rollup \
    && got=$(sha256sum build-rollup/z6m_guest.bin | cut -d' ' -f1) \
    && { [ "$got" = "$AIRBENDER_GUEST_SHA256" ] || { echo "Airbender rollup guest program sha256 $got is not the pinned $AIRBENDER_GUEST_SHA256" >&2; exit 1; }; }
WORKDIR /src/prover/airbender_l1_calldata
RUN cargo build --release --locked
WORKDIR /src/prover/prover_airbender
ENV RUST_MIN_STACK=1073741824
ENV AIRBENDER_44G_SRC=/src/airbender-44g
RUN CUDAARCHS="${CUDA_ARCHS}" Z6M_STATIC_LIBSTDCXX=1 ./cargo_44g.sh
RUN set -eu; \
    src=$AIRBENDER_44G_SRC/tools/gkr_verifier/full_statement_verifiers; \
    mkdir -p /out/fsv /out/guest /out/bin; \
    for f in $(awk '{print $2}' /src/prover/docker/fsv.sha256); do mkdir -p "/out/fsv/$(dirname "$f")"; cp "$src/$f" "/out/fsv/$f"; done; \
    cp /src/prover/docker/fsv.sha256 /out/fsv/; \
    cd /out/fsv && sha256sum --strict -c fsv.sha256; \
    cp /src/prover/guest_airbender/build-rollup/z6m_guest.bin /src/prover/guest_airbender/build-rollup/z6m_guest.text /out/guest/; \
    cp /src/prover/prover_airbender/target/release/z6m_prover_airbender \
       /src/prover/airbender_l1_calldata/target/release/airbender_l1_calldata /out/bin/

# ═══ Run-time bases ═══
# Both carry g++, make and the GMP headers: ZisK's first fold builds the recurser's witness library.
FROM nvidia/cuda:${CUDA_IMAGE_TAG}-runtime-ubuntu24.04 AS runtime-base-bake
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates tini python3 curl jq procps util-linux \
      libgmp10 libsodium23 libgomp1 libopenmpi3t64 libssl3t64 zlib1g libzstd1 nodejs npm \
      make g++ libgmp-dev libomp-dev libsodium-dev nlohmann-json3-dev nasm \
    && rm -rf /var/lib/apt/lists/*

FROM toolchain AS runtime-base-reference
RUN apt-get update && apt-get install -y --no-install-recommends tini procps util-linux && rm -rf /var/lib/apt/lists/*
COPY CMakeLists.txt /opt/z6m/build-src/
COPY cmake /opt/z6m/build-src/cmake
COPY third_party /opt/z6m/build-src/third_party
COPY zilk_core /opt/z6m/build-src/zilk_core
COPY tests /opt/z6m/build-src/tests
COPY prover /opt/z6m/build-src/prover

# ═══ The image ═══
FROM runtime-base-${ZISK_BUNDLE} AS runtime
ARG ZISK_BUNDLE
ARG ZISK_VERSION
ARG ZISK_GUEST_SHA256
ARG AIRBENDER_REV
ARG AIRBENDER_GUEST_SHA256
ARG AIRBENDER_PROGRAM_VK
ARG ZILKWORM_REVISION=local
COPY --from=cpp /out/bin/ /opt/z6m/bin/
COPY --from=airbender /out/bin/ /opt/z6m/bin/
COPY --from=airbender /out/guest/ /opt/z6m/guest/airbender/
COPY --from=airbender /out/fsv/ /opt/z6m/fsv/
COPY --from=zisk-payload / /
COPY --from=foundry /opt/foundry/bin/ /opt/foundry/bin/
COPY --from=guest-check /out/z6m_guest.elf /opt/z6m/guest/zisk/z6m_guest.elf
COPY docker/z6m/keys-e7b2144b.json /opt/z6m/guest/zisk/keys.json
COPY rollup/live /opt/z6m/src/rollup/live
COPY tools/beacon /opt/z6m/src/tools/beacon
COPY rollup/guest/z6m_zisk_guest.sh /opt/z6m/src/rollup/guest/
COPY rollup/circuits/Cargo.toml rollup/circuits/aggregate_publics.circom /opt/z6m/src/rollup/circuits/
COPY rollup/circuits/guest_stub /opt/z6m/src/rollup/circuits/guest_stub
COPY rollup/circuits/aggregations /opt/z6m/src/rollup/circuits/aggregations
COPY rollup/vectors /opt/z6m/src/rollup/vectors
COPY rollup/scripts/install_zisk_gpu.sh rollup/scripts/zisk_keys.sh rollup/scripts/gpu_preflight.sh /opt/z6m/src/rollup/scripts/
COPY --chmod=0755 docker/z6m/z6m docker/z6m/z6m-prove docker/z6m/z6m-zisk-keys \
     docker/z6m/z6m-zisk-bootstrap docker/z6m/z6m-smoke /opt/z6m/bin/
COPY docker/z6m/z6m-env.sh docker/z6m/z6m_supervisor.py docker/z6m/z6m_health.py /opt/z6m/bin/
RUN set -eu; \
    if [ -x /opt/zisk/cargo ]; then mv /opt/zisk/cargo /opt/z6m/bin/cargo; fi; \
    rm -rf /opt/z6m/src/rollup/live/__pycache__ /opt/z6m/src/rollup/live/test_*.py; \
    echo "${ZISK_GUEST_SHA256}  /opt/z6m/guest/zisk/z6m_guest.elf" | sha256sum -c -; \
    echo "${AIRBENDER_GUEST_SHA256}  /opt/z6m/guest/airbender/z6m_guest.bin" | sha256sum -c -; \
    groupadd -g 10001 z6m && useradd -u 10001 -g 10001 -d /data -M -s /usr/sbin/nologin z6m; \
    mkdir -p /data /keys /config /secrets && chown z6m:z6m /data /keys; \
    if [ -d /opt/z6m/src/contracts ]; then chown -R z6m:z6m /opt/z6m/src/contracts; fi
ENV PATH=/opt/z6m/bin:/opt/zisk/bin:/opt/foundry/bin:${PATH} \
    ZISK_BUNDLE=${ZISK_BUNDLE} \
    ZISK_VERSION=${ZISK_VERSION} \
    Z6M_GUEST_SHA256=${ZISK_GUEST_SHA256} \
    AIRBENDER_REV=${AIRBENDER_REV} \
    Z6M_AIRBENDER_GUEST_SHA256=${AIRBENDER_GUEST_SHA256} \
    Z6M_AIRBENDER_PROGRAM_VK=${AIRBENDER_PROGRAM_VK} \
    ZILKWORM_REVISION=${ZILKWORM_REVISION} \
    FSV_DIR=/opt/z6m/fsv \
    XDG_DATA_HOME=/opt/z6m/share \
    RISCV_MERGE_WINDOW=0 \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    PYTHONDONTWRITEBYTECODE=1
LABEL org.opencontainers.image.title=zilkworm-gnosis \
      org.opencontainers.image.revision=${ZILKWORM_REVISION} \
      io.zilkworm.zisk.bundle=${ZISK_BUNDLE} \
      io.zilkworm.zisk.version=${ZISK_VERSION} \
      io.zilkworm.zisk.guest.sha256=${ZISK_GUEST_SHA256} \
      io.zilkworm.airbender.rev=${AIRBENDER_REV} \
      io.zilkworm.airbender.guest.sha256=${AIRBENDER_GUEST_SHA256}
USER 10001:10001
WORKDIR /data
ENTRYPOINT ["tini", "--", "z6m"]
CMD ["run"]
HEALTHCHECK --interval=30s --timeout=30s --start-period=15m --retries=4 CMD ["z6m", "health", "--quiet"]
STOPSIGNAL SIGTERM
