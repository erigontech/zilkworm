// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! Test-side reader of a `.z6t` trace (format: docs/host-exec/db-trace.md); header-only, not in the node binary.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include <zilk_core/node/db_trace.hpp>

namespace zilkworm::host::dbtrace {

namespace reader_detail {
inline uint16_t get_u16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (uint16_t{p[1]} << 8)); }

inline uint32_t get_u32(const uint8_t* p) {
    return uint32_t{p[0]} | (uint32_t{p[1]} << 8) | (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
}

inline uint64_t get_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= uint64_t{p[i]} << (8 * i);
    return v;
}

//! A cursor over a decompressed frame; every read is bounded.
class Cur {
  public:
    Cur(const uint8_t* p, size_t n) : p_(p), n_(n) {}
    bool left(size_t k) const { return pos_ + k <= n_; }
    uint8_t u8() {
        if (pos_ >= n_) { bad_ = true; return 0; }
        return p_[pos_++];
    }
    uint16_t u16() {
        if (!left(2)) { bad_ = true; return 0; }
        const uint16_t v = get_u16(p_ + pos_);
        pos_ += 2;
        return v;
    }
    uint32_t u32() {
        if (!left(4)) { bad_ = true; return 0; }
        const uint32_t v = reader_detail::get_u32(p_ + pos_);
        pos_ += 4;
        return v;
    }
    uint64_t u64() {
        if (!left(8)) { bad_ = true; return 0; }
        const uint64_t v = get_u64(p_ + pos_);
        pos_ += 8;
        return v;
    }
    std::vector<uint8_t> bytes(size_t k) {
        if (!left(k)) { bad_ = true; return {}; }
        std::vector<uint8_t> out{p_ + pos_, p_ + pos_ + k};
        pos_ += k;
        return out;
    }
    size_t pos() const { return pos_; }
    bool bad() const { return bad_; }
    void fail() { bad_ = true; }

  private:
    const uint8_t* p_;
    size_t n_;
    size_t pos_{0};
    bool bad_{false};
};

}  // namespace reader_detail

//! One event as read from the frame, with the per-block dictionaries resolved.
struct ReadEvent {
    uint8_t cls{0}, flags{0}, role{0}, plen{0};
    uint16_t vlen{0};
    uint32_t t_us{0}, dt_ns{0};
    std::vector<uint8_t> addr;    // A, S
    std::vector<uint8_t> slot;    // S
    std::vector<uint8_t> hash;    // C
    uint16_t owner_ix{kOwnerAccountTrie};  // N, O
    std::vector<uint8_t> owner;   // N, O: the resolved 32-byte owner hash, empty for the account trie
    std::vector<uint8_t> packed;  // N: the packed path
};

struct ReadStream {
    uint32_t tid{0};
    uint64_t majflt_delta{0};
    std::vector<ReadEvent> events;
};

struct ReadWriteSet {
    struct Account {
        std::vector<uint8_t> addr;  // 20
        std::vector<uint8_t> row;   // empty = delete
    };
    struct Slot {
        std::vector<uint8_t> addr;  // 20
        std::vector<uint8_t> slot;  // 32
        std::vector<uint8_t> value;  // empty = erase
    };
    struct Code {
        std::vector<uint8_t> hash;  // 32
        uint32_t len{0};
    };
    struct Node {
        uint16_t owner_ix{kOwnerAccountTrie};
        std::vector<uint8_t> owner;  // resolved, empty for the account trie
        uint8_t plen{0}, kind{0};
        std::vector<uint8_t> packed;
        std::vector<uint8_t> fp;  // 8
        std::vector<uint8_t> rlp;
    };
    std::vector<Account> accounts;
    std::vector<Slot> slots;
    std::vector<Code> code;
    std::vector<Node> nodes;
    uint32_t undo_bytes{0}, bal_bytes{0}, body_bytes{0}, header_bytes{0};
};

struct ReadHeader {
    uint16_t version{0}, level{0};
    uint64_t chain_id{0}, first_block{0};
    uint8_t schema{0}, extent_k{0};
    std::string json;
};

struct ReadBlock {
    uint64_t number{0}, gas{0}, t0_mono_ns{0};
    uint32_t txs{0};
    std::array<uint8_t, 32> hash{};
    std::array<uint32_t, kMarkCount> marks{};
    std::vector<std::vector<uint8_t>> addrs;   // 20 B each
    std::vector<std::vector<uint8_t>> owners;  // 32 B each
    std::vector<ReadStream> streams;
    ReadWriteSet ws;
};

//! Sequential reader: header, then blocks in file order.
class Reader {
  public:
    bool open(const std::string& path, std::string& why);
    //! false at end of file or on a malformed frame (`why` says which).
    bool next(ReadBlock& out, std::string& why);
    const ReadHeader& header() const noexcept { return hdr_; }
    uint64_t frame_count() const noexcept { return frames_; }

  private:
    ReadHeader hdr_{};
    std::string buf_;       // the whole file
    size_t pos_{0};
    uint64_t frames_{0};
};


inline bool Reader::open(const std::string& path, std::string& why) {
    buf_.clear();
    pos_ = 0;
    frames_ = 0;
    hdr_ = ReadHeader{};
    FILE* f = std::fopen(path.c_str(), "rb");
    if (f == nullptr) {
        why = "cannot open " + path;
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    const long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (sz < 28) {
        std::fclose(f);
        why = "file shorter than a .z6t header";
        return false;
    }
    buf_.resize(static_cast<size_t>(sz));
    const size_t got = std::fread(buf_.data(), 1, buf_.size(), f);
    std::fclose(f);
    buf_.resize(got);
    if (got < 28 || std::memcmp(buf_.data(), "Z6T1", 4) != 0) {
        why = "not a .z6t file (no Z6T1 magic)";
        return false;
    }
    reader_detail::Cur c{reinterpret_cast<const uint8_t*>(buf_.data()), buf_.size()};
    c.bytes(4);
    hdr_.version = c.u16();
    hdr_.level = c.u16();
    hdr_.chain_id = c.u64();
    hdr_.first_block = c.u64();
    hdr_.schema = c.u8();
    hdr_.extent_k = c.u8();
    const uint32_t jl = c.u32();
    const std::vector<uint8_t> j = c.bytes(jl);
    if (c.bad()) {
        why = "truncated .z6t header";
        return false;
    }
    hdr_.json.assign(j.begin(), j.end());
    // A layout change bumps the version; a reader must refuse what it cannot decode.
    if (hdr_.version != kFormatVersion) {
        why = "unsupported .z6t version " + std::to_string(hdr_.version) + " (this reader reads " +
              std::to_string(kFormatVersion) + ")";
        return false;
    }
    pos_ = c.pos();
    return true;
}

inline bool Reader::next(ReadBlock& out, std::string& why) {
    out = ReadBlock{};
    if (pos_ >= buf_.size()) return false;  // a clean end
    if (buf_.size() - pos_ < 8 || std::memcmp(buf_.data() + pos_, "BLK1", 4) != 0) {
        why = "bad frame magic at offset " + std::to_string(pos_);
        return false;
    }
    const uint32_t zlen = reader_detail::get_u32(reinterpret_cast<const uint8_t*>(buf_.data()) + pos_ + 4);
    if (buf_.size() - pos_ - 8 < zlen) {
        why = "truncated frame at offset " + std::to_string(pos_);
        return false;
    }
    std::vector<uint8_t> blk;
    if (!zstd_decompress(reinterpret_cast<const uint8_t*>(buf_.data()) + pos_ + 8, zlen, blk)) {
        why = "zstd decompress failed at offset " + std::to_string(pos_);
        return false;
    }
    pos_ += 8 + zlen;
    ++frames_;

    reader_detail::Cur c{blk.data(), blk.size()};
    out.number = c.u64();
    const std::vector<uint8_t> h = c.bytes(32);
    if (h.size() == 32) std::memcpy(out.hash.data(), h.data(), 32);
    out.gas = c.u64();
    out.txs = c.u32();
    out.t0_mono_ns = c.u64();
    for (uint32_t& m : out.marks) m = c.u32();
    const uint16_t n_addr = c.u16();
    out.addrs.reserve(n_addr);
    for (uint16_t i = 0; i < n_addr && !c.bad(); ++i) out.addrs.push_back(c.bytes(20));
    const uint16_t n_owner = c.u16();
    out.owners.reserve(n_owner);
    for (uint16_t i = 0; i < n_owner && !c.bad(); ++i) out.owners.push_back(c.bytes(32));
    const uint16_t n_streams = c.u16();
    out.streams.reserve(n_streams);
    for (uint16_t si = 0; si < n_streams && !c.bad(); ++si) {
        ReadStream s;
        s.tid = c.u32();
        s.majflt_delta = c.u64();
        const uint32_t n_events = c.u32();
        s.events.reserve(std::min<uint32_t>(n_events, 4000000u));
        for (uint32_t ei = 0; ei < n_events && !c.bad(); ++ei) {
            ReadEvent e;
            e.cls = c.u8();
            e.flags = c.u8();
            e.role = c.u8();
            e.plen = c.u8();
            e.vlen = c.u16();
            e.t_us = c.u32();
            e.dt_ns = c.u32();
            const auto addr_at = [&](uint16_t ix) {
                if (ix < out.addrs.size()) e.addr = out.addrs[ix];  // 0xFFFF = the block's dictionary was full
            };
            const auto owner_at = [&](uint16_t ix) {
                e.owner_ix = ix;
                if (ix != kOwnerAccountTrie && ix < out.owners.size()) e.owner = out.owners[ix];
            };
            switch (e.cls) {
                case kClsAccount: addr_at(c.u16()); break;
                case kClsStorage:
                    addr_at(c.u16());
                    e.slot = c.bytes(32);
                    break;
                case kClsCode: e.hash = c.bytes(32); break;
                case kClsOwner: owner_at(c.u16()); break;
                case kClsNodeTable:
                case kClsNodeExtent:
                    owner_at(c.u16());
                    e.packed = c.bytes((static_cast<size_t>(e.plen) + 1) / 2);
                    break;
                default:
                    c.fail();
                    break;
            }
            s.events.push_back(std::move(e));
        }
        out.streams.push_back(std::move(s));
    }
    // write set
    const uint32_t n_acc = c.u32();
    for (uint32_t i = 0; i < n_acc && !c.bad(); ++i) {
        ReadWriteSet::Account a;
        const uint16_t ix = c.u16();
        if (ix < out.addrs.size()) a.addr = out.addrs[ix];
        const uint8_t len = c.u8();
        a.row = c.bytes(len);
        out.ws.accounts.push_back(std::move(a));
    }
    const uint32_t n_slot = c.u32();
    for (uint32_t i = 0; i < n_slot && !c.bad(); ++i) {
        ReadWriteSet::Slot s2;
        const uint16_t ix = c.u16();
        if (ix < out.addrs.size()) s2.addr = out.addrs[ix];
        s2.slot = c.bytes(32);
        const uint8_t len = c.u8();
        s2.value = c.bytes(len);
        out.ws.slots.push_back(std::move(s2));
    }
    const uint32_t n_code = c.u32();
    for (uint32_t i = 0; i < n_code && !c.bad(); ++i) {
        ReadWriteSet::Code cc;
        cc.hash = c.bytes(32);
        cc.len = c.u32();
        out.ws.code.push_back(std::move(cc));
    }
    const uint32_t n_node = c.u32();
    for (uint32_t i = 0; i < n_node && !c.bad(); ++i) {
        ReadWriteSet::Node n;
        const uint16_t ix = c.u16();
        n.owner_ix = ix;
        if (ix != kOwnerAccountTrie && ix < out.owners.size()) n.owner = out.owners[ix];
        n.plen = c.u8();
        n.packed = c.bytes((static_cast<size_t>(n.plen) + 1) / 2);
        n.kind = c.u8();
        const uint16_t rlp_len = c.u16();
        n.fp = c.bytes(8);
        n.rlp = c.bytes(rlp_len);
        out.ws.nodes.push_back(std::move(n));
    }
    out.ws.undo_bytes = c.u32();
    out.ws.bal_bytes = c.u32();
    out.ws.body_bytes = c.u32();
    out.ws.header_bytes = c.u32();
    if (c.bad()) {
        why = "malformed block frame for block " + std::to_string(out.number);
        return false;
    }
    return true;
}


}  // namespace zilkworm::host::dbtrace

#endif  // HOST_EXEC
