// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// Differential test: the host's MODEXP (evmone parsing + GMP mpz_powm; routed: GMP above 32-byte
// moduli) must give evmone's status, output size and output bytes for every input. Default: kShortN cases; "[modexp-fuzz-long]": 1M.
// Z6M_MODEXP_FUZZ_N / Z6M_MODEXP_FUZZ_THREADS override the count and the thread count.

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>
#include <zilk_core/core/crypto/modexp_fuzz.hpp>
#include <evmone/test/state/precompiles_gmp.hpp>
#include <evmone/test/state/precompiles_internal.hpp>
#include <zilk_core/core/crypto/modexp_gmp.hpp>

namespace {

using namespace modexp_fuzz;

bool same(const Case& k) {
    using namespace evmone::state;
    // GMP itself on every input, and the routed precompile, against evmone's own code.
    Bytes oa(k.mod_len, 0xa5), ob(k.mod_len, 0x5a), oc(k.mod_len, 0x3c);
    const auto ra = expmod_execute_gmp(k.in.data(), k.in.size(), oa.data(), oa.size());
    const auto rb = expmod_execute_evmone(k.in.data(), k.in.size(), ob.data(), ob.size());
    const auto rc = expmod_execute(k.in.data(), k.in.size(), oc.data(), oc.size());
    return ra.status_code == rb.status_code && ra.output_size == rb.output_size && oa == ob &&
           rc.status_code == rb.status_code && rc.output_size == rb.output_size && oc == ob;
}

void diff_all(size_t n) {
    REQUIRE(silkworm::modexp_gmp::init());
    std::cout << "modexp gmp " << silkworm::modexp_gmp::version() << "\n";
    run("modexp diff", n, same);
}

}  // namespace

TEST_CASE("modexp gmp: known answers and edge inputs", "[crypto][modexp]") {
    REQUIRE(silkworm::modexp_gmp::init());
    CHECK(std::string(silkworm::modexp_gmp::version()) == "6.3.0");
    using namespace evmone::state;
    // Header only, mod_len 3: zero output of mod_len.
    Bytes in(96, 0);
    in[95] = 3;
    Bytes out(3, 0xa5);
    auto r = expmod_execute_gmp(in.data(), in.size(), out.data(), out.size());
    CHECK(r.status_code == EVMC_SUCCESS);
    CHECK(r.output_size == 3);
    CHECK(out == Bytes(3, 0));
    // mod_len 0: empty output.
    Bytes in0(96, 0);
    r = expmod_execute_gmp(in0.data(), in0.size(), nullptr, 0);
    CHECK(r.status_code == EVMC_SUCCESS);
    CHECK(r.output_size == 0);
    // base 0, exp 0, mod 7: 0^0 = 1.
    Bytes z(96, 0);
    z[31] = 1;
    z[63] = 1;
    z[95] = 1;
    z.insert(z.end(), {0, 0, 7});
    Bytes o1(1, 0xa5);
    expmod_execute_gmp(z.data(), z.size(), o1.data(), 1);
    CHECK(o1[0] == 1);
}

TEST_CASE("modexp gmp: z6m_node refuses to start when GMP init fails", "[crypto][modexp]") {
    REQUIRE(std::filesystem::exists(Z6M_NODE_BIN));
    const auto dir = std::filesystem::temp_directory_path() / ("modexp-gmp-refuse-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    { std::ofstream(dir / "jwt.hex") << std::string(64, 'a'); }
    const auto db = dir / "store" / "state.mdbx";
    const auto err = dir / "err.txt";
    const std::string cmd = "Z6M_MODEXP_GMP_FAIL_INIT=1 '" Z6M_NODE_BIN "' --db '" + db.string() +
                            "' --jwt-secret '" + (dir / "jwt.hex").string() + "' >/dev/null 2>'" + err.string() + "'";
    const int status = std::system(cmd.c_str());
    std::ifstream in(err);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    INFO("stderr: " << text);
    REQUIRE(WIFEXITED(status));
    CHECK(WEXITSTATUS(status) == 1);
    CHECK(text.find("MODEXP backend (GMP) failed to initialize; refusing to start") != std::string::npos);
    CHECK_FALSE(std::filesystem::exists(dir / "store"));
    std::filesystem::remove_all(dir);
}

TEST_CASE("modexp gmp: same results as evmone (random + edge inputs)", "[crypto][modexp]") {
    diff_all(env_size("Z6M_MODEXP_FUZZ_N", kShortN));
}

TEST_CASE("modexp gmp: same results as evmone, 1M", "[.][modexp-fuzz-long]") {
    diff_all(env_size("Z6M_MODEXP_FUZZ_N", kLongN));
}
