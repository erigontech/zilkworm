// SPDX-License-Identifier: Apache-2.0
// Test-only fake guest: derives public values from headers, proves nothing.
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>

#include "guest_executor.hpp"

namespace {
constexpr const char* kFlag = "--fake-guest-i-understand-this-proves-nothing";
}

int main(int argc, char** argv) {
    using namespace zilk::rollup;
    std::fputs("FAKE GUEST: proves nothing\n", stderr);
    std::string mfbd, witness, out;
    uint64_t chain = 0;
    bool ack = false;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        bool missing = false;
        auto val = [&]() -> std::string {
            if (i + 1 < argc) return argv[++i];
            missing = true;
            return {};
        };
        if (a == kFlag) ack = true;
        else if (a == "--mfbd") mfbd = val();
        else if (a == "--witness-json") witness = val();
        else if (a == "--out") out = val();
        else if (a == "--chain-id") {
            const std::string v = val();
            char* end = nullptr;
            chain = std::strtoull(v.c_str(), &end, 10);
            if (v.empty() || *end != 0 || v[0] == '-') {
                std::fprintf(stderr, "z6m_fake_guest: bad --chain-id '%s'\n", v.c_str());
                return 2;
            }
        } else {
            std::fprintf(stderr, "z6m_fake_guest: unknown argument %s\n", a.c_str());
            return 2;
        }
        if (missing) {
            std::fprintf(stderr, "z6m_fake_guest: missing value for %s\n", a.c_str());
            return 2;
        }
    }
    if (!ack) {
        std::fprintf(stderr, "z6m_fake_guest: refusing to run without %s\n", kFlag);
        return 64;
    }
    if (witness.empty() || out.empty() || mfbd.empty() || chain == 0) {
        std::fputs("usage: z6m_fake_guest --mfbd P --witness-json P --out P --chain-id N\n", stderr);
        return 2;
    }
    if (!std::ifstream(mfbd).good()) {
        std::fprintf(stderr, "z6m_fake_guest: mfbd not found: %s\n", mfbd.c_str());
        return 1;
    }
    // No witness JSON: headers from the MFBD.
    std::error_code ec;
    const bool from_mfbd = !std::filesystem::exists(witness, ec);
    std::ifstream in(from_mfbd ? mfbd : witness, std::ios::binary);
    if (!in) {
        std::fprintf(stderr, "z6m_fake_guest: cannot read %s\n", (from_mfbd ? mfbd : witness).c_str());
        return 1;
    }
    std::stringstream ss;
    ss << in.rdbuf();
    const std::string text = ss.str();
    const auto p = from_mfbd ? derive_fake_publics_mfbd({reinterpret_cast<const uint8_t*>(text.data()), text.size()}, chain)
                             : derive_fake_publics(text, chain);
    if (!p) {
        std::fprintf(stderr, "z6m_fake_guest: %s\n", p.error().c_str());
        return 1;
    }
    const Stream s = encode(*p);
    std::ofstream o(out, std::ios::binary | std::ios::trunc);
    o.write(reinterpret_cast<const char*>(s.data()), s.size());
    o.close();
    if (!o) {
        std::fprintf(stderr, "z6m_fake_guest: cannot write %s\n", out.c_str());
        return 1;
    }
    std::fprintf(stderr, "FAKE stream: anchor=%llu terminal=%llu\n", static_cast<unsigned long long>(p->anchor.number),
                 static_cast<unsigned long long>(p->terminal.number));
    return 0;
}
