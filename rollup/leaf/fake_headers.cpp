// SPDX-License-Identifier: Apache-2.0
// Minimal RLP header reader; keccak from evmone_precompiles (ethash).
#include <algorithm>
#include <evmone_precompiles/keccak.hpp>
#include <optional>
#include <span>
#include <vector>
#include <nlohmann/json.hpp>

#include "leaf_executor.hpp"

namespace zilk::rollup {
namespace {

struct Item {
    size_t off = 0;  // payload offset
    size_t len = 0;
    size_t end = 0;  // end of item (header + payload)
    bool list = false;
};

std::optional<Item> read_item(std::span<const uint8_t> b, size_t pos) {
    if (pos >= b.size()) return std::nullopt;
    const uint8_t t = b[pos];
    Item it;
    size_t hdr = 1, len = 0;
    if (t < 0x80) {
        it.off = pos;
        len = 1;
        hdr = 0;
    } else if (t < 0xb8) len = t - 0x80;
    else if (t < 0xc0 || t >= 0xf8) {
        const size_t ll = t < 0xc0 ? t - 0xb7 : t - 0xf7;
        if (pos + 1 + ll > b.size() || ll > 8) return std::nullopt;
        for (size_t i = 0; i < ll; ++i) len = (len << 8) | b[pos + 1 + i];
        hdr = 1 + ll;
    } else len = t - 0xc0;
    it.list = t >= 0xc0;
    it.off = pos + hdr;
    it.len = len;
    if (len > b.size() || it.off + len > b.size()) return std::nullopt;
    it.end = it.off + len;
    return it;
}

struct Header {
    Bytes32 hash{}, parent_hash{}, state_root{};
    uint64_t number = 0;
};

std::expected<Header, std::string> parse_header(std::span<const uint8_t> b, size_t pos, size_t limit, const char* what) {
    const auto h = read_item(b.first(limit), pos);
    if (!h || !h->list) return std::unexpected(std::string(what) + ": header is not an RLP list");
    Header out;
    const auto digest = ethash::keccak256(b.data() + pos, h->end - pos);
    std::copy(digest.bytes, digest.bytes + 32, out.hash.begin());
    size_t p = h->off;
    std::vector<Item> f;
    for (int i = 0; i < 9; ++i) {
        const auto it = read_item(b, p);
        if (!it || it->list || it->end > h->end) return std::unexpected(std::string(what) + ": truncated header");
        f.push_back(*it);
        p = it->end;
    }
    if (f[0].len != 32 || f[3].len != 32 || f[8].len > 8)
        return std::unexpected(std::string(what) + ": bad header field sizes");
    std::copy_n(b.data() + f[0].off, 32, out.parent_hash.begin());
    std::copy_n(b.data() + f[3].off, 32, out.state_root.begin());
    for (size_t i = 0; i < f[8].len; ++i) out.number = (out.number << 8) | b[f[8].off + i];
    return out;
}

}  // namespace

namespace {

struct HeaderPair {
    Header cur, par;
};

std::expected<HeaderPair, std::string> parse_pair(std::string_view text) {
    nlohmann::json doc = nlohmann::json::parse(text, nullptr, false);
    if (doc.is_discarded() || !doc.is_object()) return std::unexpected("witness JSON does not parse");
    if (!doc.contains("block") || !doc["block"].is_string()) return std::unexpected("witness JSON lacks string 'block'");
    if (!doc.contains("headers") || !doc["headers"].is_array() || doc["headers"].empty())
        return std::unexpected("witness JSON lacks non-empty 'headers'");
    if (!doc["headers"].back().is_string()) return std::unexpected("headers entry is not a string");
    const auto block = from_hex(doc["block"].get<std::string>());
    const auto parent_rlp = from_hex(doc["headers"].back().get<std::string>());
    if (!block || !parent_rlp) return std::unexpected("bad hex in block or headers");

    // Block RLP is a list whose first item is the header.
    const auto outer = read_item(*block, 0);
    if (!outer || !outer->list) return std::unexpected("block is not an RLP list");
    const auto cur = parse_header(*block, outer->off, outer->end, "block");
    if (!cur) return std::unexpected(cur.error());
    const auto par = parse_header(*parent_rlp, 0, parent_rlp->size(), "parent");
    if (!par) return std::unexpected(par.error());
    if (cur->parent_hash != par->hash) return std::unexpected("block.parentHash != keccak(parent header)");
    if (cur->number != par->number + 1) return std::unexpected("block.number != parent.number + 1");

    return HeaderPair{*cur, *par};
}

}  // namespace

std::expected<BlockRef, std::string> witness_parent_ref(std::string_view text) {
    const auto p = parse_pair(text);
    if (!p) return std::unexpected(p.error());
    return BlockRef{p->par.number, p->par.hash, p->par.state_root};
}

std::expected<RangePublics, std::string> derive_fake_publics(std::string_view text, uint64_t chain_id) {
    const auto p = parse_pair(text);
    if (!p) return std::unexpected(p.error());
    RangePublics r;
    r.chain_id = chain_id;
    r.anchor = {p->par.number, p->par.hash, p->par.state_root};
    r.terminal = {p->cur.number, p->cur.hash, p->cur.state_root};
    return r;
}

}  // namespace zilk::rollup
