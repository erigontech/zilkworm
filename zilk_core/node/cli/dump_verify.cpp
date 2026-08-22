// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Check a state dump against a live node, without importing it.
//
// Motivated by a real failure: an import that reversed the byte order of every
// account balance produced a wrong state root and cost two full imports to find,
// because the only end-to-end test built its expected leaves with the same
// encoder it was testing. This compares the dump, and the storage roots derived
// from it, against eth_getProof -- an oracle that is not ours -- and does it in
// minutes rather than hours.

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/types_zz/account.hpp>
#include <zilk_core/node/el_fetch.hpp>
#include <zilk_core/node/snapshot_import.hpp>

using namespace zilkworm::host;
using nlohmann::json;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

constexpr size_t kAcct = 92;
constexpr size_t kStor = 84;

struct Reader {
    std::FILE* f{nullptr};
    size_t rec{0};
    std::vector<uint8_t> buf;
    size_t have{0}, cur{0};
    bool eof{false};
    Reader(const std::string& p, size_t r) : rec{r}, buf(r * 4096) {
        f = std::fopen(p.c_str(), "rb");
    }
    ~Reader() { if (f) std::fclose(f); }
    const uint8_t* next() {
        if (cur >= have) {
            if (eof) return nullptr;
            const size_t got = std::fread(buf.data(), rec, buf.size() / rec, f);
            if (got < buf.size() / rec) eof = true;
            have = got;
            cur = 0;
            if (!got) return nullptr;
        }
        return buf.data() + (cur++) * rec;
    }
};

std::string hex0x(ByteView v) { return "0x" + silkworm::to_hex(v); }

}  // namespace

int main(int argc, char** argv) {
    std::string prefix, host{"127.0.0.1"};
    uint16_t port = 8545;
    uint64_t block = 0;
    size_t want_samples = 100;
    uint64_t skip = 0;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto nx = [&] { return std::string{argv[++i]}; };
        if (a == "--dump") prefix = nx();
        else if (a == "--el") { auto v = nx(); auto c = v.find(':'); host = v.substr(0, c); port = static_cast<uint16_t>(std::stoi(v.substr(c + 1))); }
        else if (a == "--block") block = std::stoull(nx());
        else if (a == "--samples") want_samples = std::stoul(nx());
        else if (a == "--skip") skip = std::stoull(nx());
        else { std::fprintf(stderr, "usage: z6m_dump_verify --dump P --el h:p --block N [--samples K] [--skip N]\n"); return 2; }
    }
    if (prefix.empty() || block == 0) { std::fprintf(stderr, "--dump and --block required\n"); return 2; }

    Reader acc{prefix + ".acct", kAcct};
    Reader sto{prefix + ".stor", kStor};
    if (!acc.f || !sto.f) { std::fprintf(stderr, "cannot open dump\n"); return 1; }

    // Sampling only the head of the file checks the first seconds of a scan that
    // may have run for half an hour, which is exactly the window where a torn
    // dump still looks clean. --skip moves the sample deep into it.
    if (skip != 0) {
        if (std::fseek(acc.f, static_cast<long>(skip * kAcct), SEEK_SET) != 0) {
            std::fprintf(stderr, "--skip past end of accounts\n");
            return 2;
        }
        const uint8_t* first = acc.next();
        if (first == nullptr) { std::fprintf(stderr, "--skip past end\n"); return 2; }
        uint8_t target[20];
        std::memcpy(target, first, 20);
        std::fseek(acc.f, static_cast<long>(skip * kAcct), SEEK_SET);
        acc.have = acc.cur = 0;
        acc.eof = false;

        // Both files are fixed-width and address-sorted, so the storage cursor
        // can be placed by binary search rather than by scanning 137 GB.
        std::fseek(sto.f, 0, SEEK_END);
        const long bytes = std::ftell(sto.f);
        uint64_t lo = 0, hi = static_cast<uint64_t>(bytes) / kStor;
        uint8_t rec[kStor];
        while (lo < hi) {
            const uint64_t mid = lo + (hi - lo) / 2;
            std::fseek(sto.f, static_cast<long>(mid * kStor), SEEK_SET);
            if (std::fread(rec, 1, kStor, sto.f) != kStor) break;
            if (std::memcmp(rec, target, 20) < 0) lo = mid + 1; else hi = mid;
        }
        std::fseek(sto.f, static_cast<long>(lo * kStor), SEEK_SET);
        sto.have = sto.cur = 0;
        sto.eof = false;
        std::printf("sampling from account #%llu (0x%s)\n",
                    static_cast<unsigned long long>(skip),
                    silkworm::to_hex(ByteView{target, 20}).c_str());
    }

    HttpClient::Options ho{};
    ho.host = host;
    ho.port = port;
    HttpClient http{ho};

    auto getproof = [&](const uint8_t* addr) -> std::optional<json> {
        char buf[32];
        std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(block));
        std::string body = R"({"jsonrpc":"2.0","method":"eth_getProof","params":[")" +
                           hex0x(ByteView{addr, 20}) + R"(",[],")" + buf + R"("],"id":1})";
        auto r = http.post_json(body);
        if (!r) return std::nullopt;
        try {
            auto d = json::parse(*r);
            if (!d.contains("result")) return std::nullopt;
            return d["result"];
        } catch (...) { return std::nullopt; }
    };

    // Walk both streams in lockstep. Both are sorted by address, so an account's
    // slots are the run of storage records sharing its address.
    const uint8_t* srec = sto.next();
    size_t checked = 0, mismatched = 0, with_storage = 0;
    Bytes vbuf;

    while (checked < want_samples) {
        const uint8_t* arec = acc.next();
        if (!arec) break;

        std::vector<std::pair<evmc::bytes32, Bytes>> slots;
        while (srec != nullptr && std::memcmp(srec, arec, 20) < 0) srec = sto.next();
        while (srec != nullptr && std::memcmp(srec, arec, 20) == 0) {
            evmc::bytes32 sk{};
            const auto h = silkworm::keccak256(ByteView{srec + 20, 32});
            std::memcpy(sk.bytes, h.bytes, 32);
            vbuf.clear();
            silkworm::rlp::encode(vbuf, silkworm::zeroless_view(ByteView{srec + 52, 32}));
            slots.emplace_back(sk, vbuf);
            srec = sto.next();
        }

        // Only accounts with storage are worth an RPC: they exercise the storage
        // root too, and a no-storage account only re-checks fields.
        if (slots.empty()) continue;
        ++with_storage;

        std::sort(slots.begin(), slots.end(),
                  [](const auto& x, const auto& y) {
                      return std::memcmp(x.first.bytes, y.first.bytes, 32) < 0;
                  });
        silkworm::trie::HashBuilder hb;
        for (const auto& [k, v] : slots) {
            hb.add_leaf(silkworm::trie::unpack_nibbles(ByteView{k.bytes, 32}), v);
        }
        const auto sroot = hb.root_hash();

        auto pr = getproof(arec);
        if (!pr) { std::fprintf(stderr, "getProof failed for %s\n", hex0x(ByteView{arec, 20}).c_str()); continue; }

        uint64_t nonce = 0;
        for (int i = 7; i >= 0; --i) nonce = (nonce << 8) | arec[20 + static_cast<size_t>(i)];
        const auto bal = intx::be::load<intx::uint256>(*reinterpret_cast<const uint8_t(*)[32]>(arec + 28));

        const uint64_t rn = std::stoull((*pr)["nonce"].get<std::string>().substr(2), nullptr, 16);
        const auto rb = intx::from_string<intx::uint256>((*pr)["balance"].get<std::string>());
        const auto rc = (*pr)["codeHash"].get<std::string>();
        const auto rs = (*pr)["storageHash"].get<std::string>();

        const bool ok = nonce == rn && bal == rb &&
                        hex0x(ByteView{arec + 60, 32}) == rc &&
                        hex0x(ByteView{sroot.bytes, 32}) == rs;
        if (!ok) {
            ++mismatched;
            std::printf("MISMATCH %s\n", hex0x(ByteView{arec, 20}).c_str());
            if (nonce != rn) std::printf("  nonce   dump=%llu  node=%llu\n",
                                         static_cast<unsigned long long>(nonce),
                                         static_cast<unsigned long long>(rn));
            if (bal != rb) std::printf("  balance dump=%s  node=%s\n",
                                       intx::to_string(bal).c_str(), intx::to_string(rb).c_str());
            if (hex0x(ByteView{arec + 60, 32}) != rc)
                std::printf("  code    dump=%s  node=%s\n",
                            hex0x(ByteView{arec + 60, 32}).c_str(), rc.c_str());
            if (hex0x(ByteView{sroot.bytes, 32}) != rs)
                std::printf("  sroot   ours=%s  node=%s  (%zu slots)\n",
                            hex0x(ByteView{sroot.bytes, 32}).c_str(), rs.c_str(), slots.size());
        }
        ++checked;
        if (checked % 25 == 0) {
            std::printf("checked %zu, mismatched %zu\n", checked, mismatched);
            std::fflush(stdout);
        }
    }

    std::printf("\naccounts with storage checked: %zu\nmismatched: %zu\n", checked, mismatched);
    return mismatched == 0 ? 0 : 1;
}
