// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The `.z6t` v1 writer and reader (design/db-experiments-recipe.md §3.2, §3.3).
//!
//! Shape of the code:
//!   - one process bool (dbtrace::g_on); every instrumented site reads it once;
//!   - events go to a thread-local buffer (a mutex each, uncontended): a recording
//!     thread never touches another thread's state and never writes a file;
//!   - the commit thread drains every buffer after the block's commit and writes
//!     one zstd frame per block (pipeline_commit.cpp), so nothing is written
//!     before the reply;
//!   - zstd is taken from libzstd at run time (dlopen): the repo vendors no zstd
//!     and the node build must not grow a dependency for a diagnostic. Without it
//!     the flag refuses at startup rather than writing something unreadable.
//!
//! The per-block dictionaries (addresses, owner hashes) and the write set are
//! resolved at drain time, so recording a read copies its key bytes and nothing
//! else.

#include "db_trace.hpp"

#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>

#include <zilk_core/core/rlp/encode.hpp>  // rlp::encode(Bytes&, BlockHeader)
#include <zilk_core/node/host_types.hpp>  // BlockWriteSet, AccountRow encode, trim_left
#include <zilk_core/node/leaf_stub.hpp>   // is_stub_payload, kStubAccount
#include <zilk_core/node/node_key.hpp>    // kRowHash
#include <zilk_core/print.hpp>            // sys_println

namespace zilkworm::host::dbtrace {

std::atomic<bool> g_on{false};

namespace {

// ---------------------------------------------------------------- tiny helpers

using Clock = std::chrono::steady_clock;

uint64_t mono_ns() noexcept {
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

uint64_t thread_majflt() noexcept {
    struct rusage ru{};
    if (getrusage(RUSAGE_THREAD, &ru) != 0) return 0;
    return static_cast<uint64_t>(ru.ru_majflt);
}

void put_u8(std::vector<uint8_t>& o, uint8_t v) { o.push_back(v); }

void put_u16(std::vector<uint8_t>& o, uint16_t v) {
    o.push_back(static_cast<uint8_t>(v & 0xFF));
    o.push_back(static_cast<uint8_t>(v >> 8));
}

void put_u32(std::vector<uint8_t>& o, uint32_t v) {
    for (int i = 0; i < 4; ++i) o.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

void put_u64(std::vector<uint8_t>& o, uint64_t v) {
    for (int i = 0; i < 8; ++i) o.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFF));
}

void put_bytes(std::vector<uint8_t>& o, const void* p, size_t n) {
    if (p == nullptr || n == 0) return;
    const auto* b = static_cast<const uint8_t*>(p);
    o.insert(o.end(), b, b + n);
}

uint16_t get_u16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (uint16_t{p[1]} << 8)); }

uint32_t get_u32(const uint8_t* p) {
    return uint32_t{p[0]} | (uint32_t{p[1]} << 8) | (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
}

uint64_t get_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= uint64_t{p[i]} << (8 * i);
    return v;
}

//! Path nibbles → the store's packed form (node_key.hpp): high nibble first,
//! an odd tail in the high bits.
size_t pack_path(const uint8_t* path, size_t plen, uint8_t* out) {
    size_t n = 0, i = 0;
    for (; i + 1 < plen; i += 2) out[n++] = static_cast<uint8_t>((path[i] << 4) | (path[i + 1] & 0x0F));
    if (i < plen) out[n++] = static_cast<uint8_t>(path[i] << 4);
    return n;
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
        const uint32_t v = get_u32(p_ + pos_);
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

// -------------------------------------------------------------------- zstd shim

//! The handful of libzstd entry points the tracer needs, resolved at run time.
//! The ABI is stable across 1.x; the repo vendors no zstd source, and a
//! diagnostic must not add a link dependency to the node.
struct ZstdApi {
    using CompressFn = size_t (*)(void*, size_t, const void*, size_t, int);
    using DecompressFn = size_t (*)(void*, size_t, const void*, size_t);
    using BoundFn = size_t (*)(size_t);
    using IsErrFn = int (*)(size_t);
    using NameFn = const char* (*)(size_t);
    using FrameSizeFn = unsigned long long (*)(const void*, size_t);

    CompressFn compress{};
    DecompressFn decompress{};
    BoundFn bound{};
    IsErrFn is_err{};
    NameFn name{};
    FrameSizeFn frame_size{};

    bool ok() const noexcept { return compress && decompress && bound && is_err && name && frame_size; }
};

const ZstdApi& zstd_api() {
    static const ZstdApi api = [] {
        ZstdApi a;
        void* h = dlopen("libzstd.so.1", RTLD_NOW | RTLD_LOCAL);
        if (h == nullptr) h = dlopen("libzstd.so", RTLD_NOW | RTLD_LOCAL);
        if (h == nullptr) return a;
        a.compress = reinterpret_cast<ZstdApi::CompressFn>(dlsym(h, "ZSTD_compress"));
        a.decompress = reinterpret_cast<ZstdApi::DecompressFn>(dlsym(h, "ZSTD_decompress"));
        a.bound = reinterpret_cast<ZstdApi::BoundFn>(dlsym(h, "ZSTD_compressBound"));
        a.is_err = reinterpret_cast<ZstdApi::IsErrFn>(dlsym(h, "ZSTD_isError"));
        a.name = reinterpret_cast<ZstdApi::NameFn>(dlsym(h, "ZSTD_getErrorName"));
        a.frame_size = reinterpret_cast<ZstdApi::FrameSizeFn>(dlsym(h, "ZSTD_getFrameContentSize"));
        if (!a.ok()) a = ZstdApi{};
        return a;
    }();
    return api;
}

bool zstd_compress(const std::vector<uint8_t>& in, std::vector<uint8_t>& out) {
    const ZstdApi& a = zstd_api();
    if (!a.ok()) return false;
    out.resize(a.bound(in.size()));
    const size_t n = a.compress(out.data(), out.size(), in.data(), in.size(), 1 /*level: the cheapest one*/);
    if (a.is_err(n)) return false;
    out.resize(n);
    return true;
}

bool zstd_decompress(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out) {
    const ZstdApi& a = zstd_api();
    if (!a.ok()) return false;
    const unsigned long long want = a.frame_size(src, src_len);
    const bool known = want != static_cast<unsigned long long>(-1) && want != static_cast<unsigned long long>(-2);
    size_t cap = known ? static_cast<size_t>(want) + 1 : src_len * 16 + 4096;
    for (int attempt = 0; attempt < 6; ++attempt) {
        out.resize(cap);
        const size_t n = a.decompress(out.data(), out.size(), src, src_len);
        if (!a.is_err(n)) {
            out.resize(n);
            return true;
        }
        if (known && attempt > 0) break;
        cap = cap * 4 + 4096;
        if (cap > (size_t{1} << 31)) break;
    }
    return false;
}

// ---------------------------------------------------------------- thread state

//! One recorded access, before the dictionaries exist (its key bytes are raw in
//! the buffer's arena).
struct Event {
    uint64_t at_ns{0};  // start of the store call
    uint32_t dt_ns{0};
    uint32_t bytes{0};
    uint32_t koff{0};
    uint16_t klen{0};
    uint8_t cls{0}, flags{0}, role{0}, plen{0};
};

struct Buffer {
    std::mutex m;
    std::vector<Event> ev;
    std::vector<uint8_t> arena;
    uint32_t tid{0};
    uint64_t seq{0};
    uint64_t flt_start{0};   // this thread's majflt at its first event of the block
    // The delta to the last event's post-sample (needs --db-trace-faults). Written by the owning thread
    // WITHOUT the buffer mutex (a read must not wait on the commit thread's drain) and read/reset by
    // the drain under it: atomic, relaxed (one value, no ordering with the events).
    std::atomic<uint64_t> flt_delta{0};
    std::unordered_set<std::string> seen;  // level `light`: each (thread, key) once per block
};

thread_local Buffer* t_buf{nullptr};  // leaked on purpose: the registry holds it for the process
thread_local uint8_t t_role{kRoleOther};
thread_local bool t_raw{false};
thread_local bool t_derived{false};

std::mutex g_mu;               // guards everything below; held only on block edges
std::vector<Buffer*> g_bufs;   // every thread that ever recorded
uint32_t g_next_tid{0};
std::atomic<uint64_t> g_seq{0};
std::atomic<uint64_t> g_events{0};
// Events that actually reached a frame (`g_events` minus the ones recorded after
// the last block's flush, which belong to no block and are dropped). Only a
// thread that wrote a frame adds to it, but it is atomic because a reader can ask
// for it while a block is being framed.
std::atomic<uint64_t> g_events_framed{0};

FILE* g_file{nullptr};         // the trace
FILE* g_codes{nullptr};        // code bodies the write set adds (the format's "side file")
std::string g_path, g_codes_path;
std::string g_json;
bool g_header_written{false};
std::atomic<uint64_t> g_file_bytes{0};
uint64_t g_frames{0};
uint64_t g_dict_overflow{0};
uint64_t g_write_errors{0};
bool g_full{true};
bool g_faults{false};
uint64_t g_chain_id{0};
uint8_t g_schema{0}, g_extent_k{0};

//! The write set of the block being recorded, copied at commit_block's entry.
struct WriteSetSnap {
    struct Acc {
        evmc::address addr{};
        uint16_t len{0};
        std::array<uint8_t, kAccountRowMaxEncoded> row{};
    };
    struct Slot {
        evmc::address addr{};
        evmc::bytes32 slot{};
        uint8_t len{0};
        std::array<uint8_t, 32> value{};
    };
    struct Code {
        evmc::bytes32 hash{};
        uint32_t len{0};
    };
    struct Node {
        evmc::bytes32 owner{};
        uint8_t plen{0}, kind{0};
        uint16_t len{0};
        uint32_t off{0};
        std::array<uint8_t, 8> fp{};
        std::array<uint8_t, 32> packed{};
    };
    std::vector<Acc> acc;
    std::vector<Slot> slot;
    std::vector<Code> code;
    std::vector<Node> nodes;
    std::vector<uint8_t> node_arena;
    uint32_t undo_bytes{0}, bal_bytes{0}, body_bytes{0}, header_bytes{0};
    bool have{false};
};

struct Pending {
    bool active{false};
    uint64_t number{0}, t0_ns{0};
    uint64_t gas{0};  // the block's gas USED, the VALID line's `gas` (begin_block)
    evmc::bytes32 hash{};
    uint32_t txs{0};  // set by note_txs: begin_block cannot know it (--front-overlap)
    uint32_t marks[kMarkCount]{0};
    WriteSetSnap ws;
};

Pending g_pending;

void note_error(const char* why) {
    ++g_write_errors;
    if (g_write_errors == 1)
        sys_println(std::string{"{\"db_trace\":\"off\",\"why\":\""} + why + "\",\"path\":\"" + g_path + "\"}");
    g_on.store(false, std::memory_order_relaxed);
}

Buffer* this_buffer() {
    if (t_buf == nullptr) {
        auto* b = new Buffer();
        std::lock_guard<std::mutex> g{g_mu};
        b->tid = ++g_next_tid;
        g_bufs.push_back(b);
        t_buf = b;
    }
    return t_buf;
}

//! First event of a new block on this thread: reset its key set and faults.
void rotate(Buffer& b) {
    const uint64_t s = g_seq.load(std::memory_order_relaxed);
    if (b.seq == s) return;
    b.seq = s;
    b.flt_delta.store(0, std::memory_order_relaxed);
    b.flt_start = g_faults ? thread_majflt() : 0;
    if (!g_full) b.seen.clear();
}

void append(uint64_t at_ns, uint8_t cls, const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags,
            uint64_t dt_ns, size_t bytes, const void* packed, size_t packed_len, uint8_t plen) {
    Buffer& b = *this_buffer();
    rotate(b);
    uint8_t f = flags;
    if (t_raw) f |= kFlagRaw;
    if (t_derived) f |= kFlagDerived;
    Event e;
    e.at_ns = at_ns;
    e.dt_ns = dt_ns > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(dt_ns);
    e.bytes = bytes > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(bytes);
    e.cls = cls;
    e.flags = f;
    e.role = t_role;
    e.plen = plen;
    std::lock_guard<std::mutex> g{b.m};
    const size_t koff = b.arena.size();
    put_bytes(b.arena, k0, n0);
    put_bytes(b.arena, packed, packed_len);
    put_bytes(b.arena, k1, n1);
    e.koff = static_cast<uint32_t>(koff);
    e.klen = static_cast<uint16_t>(b.arena.size() - koff);
    if (!g_full) {
        // level `light`: one event per (thread, key) per block.
        std::string dk;
        dk.reserve(e.klen + 8);
        dk.push_back(static_cast<char>(cls));
        dk.push_back(static_cast<char>(e.role));
        dk.append(reinterpret_cast<const char*>(b.arena.data() + e.koff), e.klen);  // NOLINT
        if (!b.seen.insert(std::move(dk)).second) {
            b.arena.resize(koff);
            return;
        }
    }
    b.ev.push_back(e);
    g_events.fetch_add(1, std::memory_order_relaxed);
}

// ------------------------------------------------------------------ node kind

//! Flags bits 4-6 from a node's RLP: a stub by its tag, else the hp's terminator
//! bit (the flag nibble is the HIGH nibble of the hp's first byte: 0/1 =
//! extension, 2/3 = leaf, EIP-105); a branch is recognized by its empty path,
//! which is cheaper than counting 17 items and correct for a canonical trie (no
//! extension or leaf there has an empty path, so anything else reads as "no
//! kind"). `rlp` is the RLP alone, with no hash prefix.
uint8_t kind_bits_payload(const uint8_t* rlp, size_t n) noexcept {
    if (rlp == nullptr || n == 0) return kKindNone << kFlagKindShift;
    if (const ByteView payload{rlp, n}; is_stub_payload(payload))
        return (rlp[0] == kStubAccount ? kKindAccountStub : kKindStorageStub) << kFlagKindShift;
    if (n < 2) return kKindNone << kFlagKindShift;
    const uint8_t b0 = rlp[0];
    size_t at = 0;
    if (b0 >= 0xF8) {
        const size_t extra = b0 - 0xF7;
        if (1 + extra >= n) return kKindNone << kFlagKindShift;
        at = 1 + extra;
    } else if (b0 >= 0xC0 && b0 <= 0xF7) {
        at = 1;
    } else {
        return kKindNone << kFlagKindShift;  // not a list: not a trie node
    }
    const uint8_t b1 = rlp[at];
    if (b1 == 0x80) return kKindBranch << kFlagKindShift;
    size_t hp_len = 0;
    if (b1 >= 0x81 && b1 <= 0xB7) {
        hp_len = b1 - 0x80;
        at += 1;
    } else if (b1 >= 0xB8 && b1 <= 0xBF) {
        const size_t extra = b1 - 0xB7;
        if (at + 1 + extra > n) return kKindNone << kFlagKindShift;
        for (size_t i = 0; i < extra; ++i) hp_len = (hp_len << 8) + rlp[at + 1 + i];
        at += 1 + extra;
    } else {
        return kKindNone << kFlagKindShift;
    }
    if (hp_len == 0 || at + hp_len > n) return kKindNone << kFlagKindShift;
    const uint8_t hp0 = rlp[at];  // the flag nibble is here, not in the hp's last byte
    return ((hp0 & 0x20) != 0 ? kKindFullLeaf : kKindExtension) << kFlagKindShift;
}

//! The same for a stored row: fp(8) ‖ rlp (node_key.hpp's schema-3 row).
uint8_t kind_bits(const uint8_t* row, size_t row_len) noexcept {
    if (row == nullptr || row_len <= kRowHash) return kKindNone << kFlagKindShift;
    return kind_bits_payload(row + kRowHash, row_len - kRowHash);
}

// ----------------------------------------------------------------- dictionaries

struct Dicts {
    std::unordered_map<std::string, uint16_t> addr, owner;
    std::vector<uint8_t> addr_blob, owner_blob;
    uint16_t addr_n{0}, owner_n{0};

    uint16_t add_addr(const uint8_t* a) {
        const std::string k{reinterpret_cast<const char*>(a), 20};  // NOLINT
        if (const auto it = addr.find(k); it != addr.end()) return it->second;
        if (addr_n == kOwnerAccountTrie) {
            ++g_dict_overflow;
            return kOwnerAccountTrie;
        }
        const uint16_t ix = addr_n++;
        addr.emplace(std::move(k), ix);
        addr_blob.insert(addr_blob.end(), a, a + 20);
        return ix;
    }

    uint16_t add_owner(const uint8_t* h) {
        if (std::all_of(h, h + 32, [](uint8_t b) { return b == 0; })) return kOwnerAccountTrie;  // the account trie
        const std::string k{reinterpret_cast<const char*>(h), 32};  // NOLINT
        if (const auto it = owner.find(k); it != owner.end()) return it->second;
        if (owner_n == kOwnerAccountTrie) {
            ++g_dict_overflow;
            return kOwnerAccountTrie;
        }
        const uint16_t ix = owner_n++;
        owner.emplace(std::move(k), ix);
        owner_blob.insert(owner_blob.end(), h, h + 32);
        return ix;
    }
};

//! One event's wire bytes. `t0` is the block's t0 in the same clock.
void encode_event(const Event& e, const uint8_t* arena, std::vector<uint8_t>& out, Dicts& d, uint64_t t0) {
    put_u8(out, e.cls);
    put_u8(out, e.flags);
    put_u8(out, e.role);
    put_u8(out, e.plen);
    put_u16(out, 0xFFFF);  // tx: not wired in M1a; the header json says so
    put_u16(out, static_cast<uint16_t>(std::min<uint32_t>(e.bytes, 0xFFFFu)));
    const uint64_t du = e.at_ns > t0 ? e.at_ns - t0 : 0;
    put_u32(out, g_full ? static_cast<uint32_t>(std::min<uint64_t>(du / 1000, 0xFFFFFFFFull)) : 0u);
    put_u32(out, g_full ? e.dt_ns : 0u);
    const uint8_t* k = arena + e.koff;
    // §3.2: the key field's size is fixed by the class, and the reader can only
    // know it from the class — so the field is ALWAYS emitted in full. A short
    // key (a call site passing fewer bytes than its class needs) is zero-padded:
    // emitting fewer bytes would shrink this event and desync every event after
    // it in the frame, which is a corrupt trace that still says "98 frames".
    // The key bytes start at `k` and run e.klen long; a field at `off` that the
    // format says is `need` bytes long is zero-padded when the key is short.
    const auto key_at = [&](size_t off, size_t cap) {
        std::array<uint8_t, 32> b{};
        const size_t have = e.klen > off ? std::min<size_t>(e.klen - off, cap) : 0;
        if (k != nullptr && have != 0) std::memcpy(b.data(), k + off, have);
        return b;
    };
    const auto put_span = [&](size_t off, size_t need) {
        const size_t have = e.klen > off ? e.klen - off : 0;
        const size_t n = std::min(have, need);
        if (k != nullptr && n != 0) put_bytes(out, k + off, n);
        for (size_t i = n; i < need; ++i) put_u8(out, 0);
    };
    switch (e.cls) {
        case kClsAccount:
            put_u16(out, d.add_addr(key_at(0, 20).data()));
            break;
        case kClsStorage:
            put_u16(out, d.add_addr(key_at(0, 20).data()));
            put_span(20, 32);
            break;
        case kClsCode:
            put_span(0, 32);
            break;
        case kClsOwner:
            put_u16(out, d.add_owner(key_at(0, 32).data()));
            break;
        case kClsNodeTable:
        case kClsNodeExtent:
        case kClsNodeHash:
            put_u16(out, d.add_owner(key_at(0, 32).data()));
            put_span(32, (static_cast<size_t>(e.plen) + 1) / 2);
            break;
        default:
            break;
    }
}

void encode_writeset(const WriteSetSnap& ws, std::vector<uint8_t>& out, Dicts& d) {
    put_u32(out, static_cast<uint32_t>(ws.acc.size()));
    for (const auto& a : ws.acc) {
        put_u16(out, d.add_addr(a.addr.bytes));
        put_u8(out, static_cast<uint8_t>(a.len > 255 ? 255 : a.len));
        put_bytes(out, a.row.data(), a.len > 255 ? 255 : a.len);
    }
    put_u32(out, static_cast<uint32_t>(ws.slot.size()));
    for (const auto& s : ws.slot) {
        put_u16(out, d.add_addr(s.addr.bytes));
        put_bytes(out, s.slot.bytes, 32);
        put_u8(out, s.len);
        put_bytes(out, s.value.data(), s.len);
    }
    put_u32(out, static_cast<uint32_t>(ws.code.size()));
    for (const auto& c : ws.code) {
        put_bytes(out, c.hash.bytes, 32);
        put_u32(out, c.len);
    }
    put_u32(out, static_cast<uint32_t>(ws.nodes.size()));
    for (const auto& n : ws.nodes) {
        put_u16(out, d.add_owner(n.owner.bytes));
        put_u8(out, n.plen);
        put_bytes(out, n.packed.data(), (static_cast<size_t>(n.plen) + 1) / 2);
        put_u8(out, n.kind);
        put_u16(out, n.len);
        put_bytes(out, n.fp.data(), 8);
        put_bytes(out, ws.node_arena.data() + n.off, n.len);
    }
    put_u32(out, ws.undo_bytes);
    put_u32(out, ws.bal_bytes);
    put_u32(out, ws.body_bytes);
    put_u32(out, ws.header_bytes);
}

//! The file's header, written when the first block begins (that is when its
//! number is known).
void write_header_locked(uint64_t first_block) {
    std::vector<uint8_t> h;
    put_bytes(h, "Z6T1", 4);
    put_u16(h, kFormatVersion);       // version
    put_u16(h, g_full ? 1 : 0);       // level: 1 = full, 0 = light
    put_u64(h, g_chain_id);
    put_u64(h, first_block);
    put_u8(h, g_schema);
    put_u8(h, g_extent_k);
    put_u32(h, static_cast<uint32_t>(g_json.size()));
    put_bytes(h, g_json.data(), g_json.size());
    if (std::fwrite(h.data(), 1, h.size(), g_file) != h.size()) {
        note_error("header write failed");
        return;
    }
    g_file_bytes.fetch_add(h.size(), std::memory_order_relaxed);
    g_header_written = true;
}

//! Drain every thread buffer and write this block's frame. Caller holds g_mu.
//! Exactly one frame per begun block: begin_block flushes a frame a commit never
//! reached (a failed block, the batched catch-up's path), so a trace has no
//! duplicate and no gap for a block that was begun at all.
void flush_locked() {
    if (!g_pending.active) return;
    if (g_file == nullptr) {
        g_pending = Pending{};
        return;
    }
    if (!g_header_written) {
        write_header_locked(g_pending.number);
        if (!g_header_written) return;
    }

    struct Drained {
        uint32_t tid{0};
        uint64_t majflt{0};
        std::vector<Event> ev;
        std::vector<uint8_t> arena;
    };
    std::vector<Drained> drained;
    drained.reserve(g_bufs.size());
    for (Buffer* b : g_bufs) {
        Drained dr;
        {
            std::lock_guard<std::mutex> bl{b->m};
            dr.tid = b->tid;
            dr.majflt = b->flt_delta.exchange(0, std::memory_order_relaxed);
            dr.ev.swap(b->ev);
            dr.arena.swap(b->arena);
        }
        if (!dr.ev.empty()) drained.push_back(std::move(dr));
    }

    // Pass 1: the dictionaries are per block and shared by the streams and the
    // write set, so everything is encoded into scratch before the block's bytes
    // are assembled.
    Dicts d;
    std::vector<std::vector<uint8_t>> streams;
    streams.reserve(drained.size());
    uint64_t n_events = 0;
    for (auto& dr : drained) {
        n_events += dr.ev.size();
        std::vector<uint8_t> ev_bytes;
        ev_bytes.reserve(dr.ev.size() * 20);
        for (const Event& e : dr.ev) encode_event(e, dr.arena.data(), ev_bytes, d, g_pending.t0_ns);
        std::vector<uint8_t> body;
        put_u32(body, dr.tid);
        put_u64(body, dr.majflt);
        put_u32(body, static_cast<uint32_t>(dr.ev.size()));
        put_bytes(body, ev_bytes.data(), ev_bytes.size());
        streams.push_back(std::move(body));
    }
    std::vector<uint8_t> ws_bytes;
    encode_writeset(g_pending.ws, ws_bytes, d);

    std::vector<uint8_t> blk;
    put_u64(blk, g_pending.number);
    put_bytes(blk, g_pending.hash.bytes, 32);
    put_u64(blk, g_pending.gas);  // §3.2 `gas`: the block's gas USED (see begin_block)
    put_u32(blk, g_pending.txs);   // §3.2 `txs`: noted by the pipeline once it knows (note_txs)
    put_u64(blk, g_pending.t0_ns);
    for (const uint32_t m : g_pending.marks) put_u32(blk, m);
    put_u16(blk, d.addr_n);
    put_bytes(blk, d.addr_blob.data(), d.addr_blob.size());
    put_u16(blk, d.owner_n);
    put_bytes(blk, d.owner_blob.data(), d.owner_blob.size());
    put_u16(blk, static_cast<uint16_t>(std::min<size_t>(streams.size(), kOwnerAccountTrie)));
    for (const auto& s : streams) put_bytes(blk, s.data(), s.size());
    put_bytes(blk, ws_bytes.data(), ws_bytes.size());

    std::vector<uint8_t> comp;
    if (!zstd_compress(blk, comp)) {
        note_error("zstd compress failed");
        g_pending = Pending{};
        return;
    }
    std::vector<uint8_t> fr;
    put_bytes(fr, "BLK1", 4);
    put_u32(fr, static_cast<uint32_t>(comp.size()));
    put_bytes(fr, comp.data(), comp.size());
    if (std::fwrite(fr.data(), 1, fr.size(), g_file) != fr.size()) {
        note_error("frame write failed");
    } else {
        g_file_bytes.fetch_add(fr.size(), std::memory_order_relaxed);
        ++g_frames;
        // Counted here, not where they are recorded: the drained events a frame
        // did not survive are not in the file either, and the close line has to
        // be the file's numbers (an event recorded after the last flush and never
        // framed is the same kind of drop).
        g_events_framed.fetch_add(n_events, std::memory_order_relaxed);
        std::fflush(g_file);
    }
    g_pending = Pending{};
}

//! Drop the open frame and every event the thread buffers hold for it: the block never landed.
//! Caller holds g_mu. The events are counted as recorded and never framed, so the close line's
//! `events_dropped` names them.
void discard_locked() {
    for (Buffer* b : g_bufs) {
        std::lock_guard<std::mutex> bl{b->m};
        b->ev.clear();
        b->arena.clear();
        b->flt_delta.store(0, std::memory_order_relaxed);
    }
    g_pending = Pending{};
}

}  // namespace

// ------------------------------------------------------------------ public API

bool start(const std::string& dir, const std::string& json, bool full, bool faults, uint64_t chain_id,
           uint8_t schema, uint8_t extent_k) {
    if (g_on.load(std::memory_order_acquire)) return true;
    if (!zstd_api().ok()) {
        sys_println(std::string{"{\"db_trace\":\"off\",\"why\":\"libzstd (ZSTD_compress/ZSTD_decompress) not found\"}"});
        return false;
    }
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        sys_println(std::string{"{\"db_trace\":\"off\",\"why\":\"cannot create dir: "} + ec.message() + "\"}");
        return false;
    }
    const std::string base = dir + "/z6t-" + std::to_string(static_cast<long>(::getpid()));
    FILE* f = std::fopen((base + ".z6t").c_str(), "wb");
    if (f == nullptr) {
        sys_println(std::string{"{\"db_trace\":\"off\",\"why\":\"cannot open "} + base + ".z6t\"}");
        return false;
    }
    FILE* c = std::fopen((base + "-codes.bin").c_str(), "wb");
    if (c == nullptr) {
        std::fclose(f);
        sys_println(std::string{"{\"db_trace\":\"off\",\"why\":\"cannot open "} + base + "-codes.bin\"}");
        return false;
    }
    {
        std::lock_guard<std::mutex> g{g_mu};
        g_file = f;
        g_codes = c;
        g_path = base + ".z6t";
        g_codes_path = base + "-codes.bin";
        g_json = json;
        g_header_written = false;
        g_file_bytes.store(0, std::memory_order_relaxed);
        g_frames = 0;
        g_events_framed.store(0, std::memory_order_relaxed);
        g_dict_overflow = 0;
        g_write_errors = 0;
        g_full = full;
        g_faults = faults;
        g_chain_id = chain_id;
        g_schema = schema;
        g_extent_k = extent_k;
        g_pending = Pending{};
        g_seq.store(0, std::memory_order_relaxed);
        g_events.store(0, std::memory_order_relaxed);
        // A capture starts from nothing. Records a previous capture left in a thread
        // buffer -- the tail after its last frame, which no frame ever held -- belong
        // to that capture: drained into this one they would be this block's events
        // with another capture's times, and the frame would hold more than this
        // capture ever recorded. (Seen by the tests first: one capture's tail landed
        // in the next capture's frame.)
        for (Buffer* b : g_bufs) {
            std::lock_guard<std::mutex> bl{b->m};
            b->ev.clear();
            b->arena.clear();
            b->flt_delta.store(0, std::memory_order_relaxed);
        }
    }
    g_on.store(true, std::memory_order_release);
    sys_println(std::string{"{\"db_trace\":\"on\",\"path\":\""} + g_path + "\",\"level\":\"" + (full ? "full" : "light") +
                            "\",\"faults\":" + (faults ? "1" : "0") + "}");
    return true;
}

void stop() noexcept {
    const bool was_on = g_on.exchange(false, std::memory_order_relaxed);
    std::lock_guard<std::mutex> g{g_mu};
    if (g_file == nullptr && g_codes == nullptr) return;
    if (was_on) flush_locked();
    const uint64_t frames = g_frames, bytes = g_file_bytes.load(std::memory_order_relaxed), over = g_dict_overflow;
    if (g_file != nullptr) {
        std::fclose(g_file);
        g_file = nullptr;
    }
    if (g_codes != nullptr) {
        std::fclose(g_codes);
        g_codes = nullptr;
    }
    g_pending = Pending{};
    // `events` is what the FILE holds, so it matches a walk of the frames. The
    // records that reached no frame -- everything recorded after the last block's
    // flush (the commit's tail, the pool between blocks, the shutdown path) -- is
    // named beside it rather than folded into it.
    const uint64_t framed = g_events_framed.load(std::memory_order_relaxed);
    const uint64_t recorded = g_events.load(std::memory_order_relaxed);
    sys_println(std::string{"{\"db_trace\":\"closed\",\"frames\":"} + std::to_string(frames) +
                ",\"events\":" + std::to_string(framed) + ",\"events_recorded\":" + std::to_string(recorded) +
                ",\"events_dropped\":" + std::to_string(recorded >= framed ? recorded - framed : 0) +
                ",\"bytes\":" + std::to_string(bytes) + ",\"dict_overflow\":" + std::to_string(over) +
                ",\"path\":\"" + g_path + "\"}");
}

bool level_full() noexcept { return g_full; }
bool faults_on() noexcept { return g_faults; }

uint64_t bytes_written() noexcept { return g_file_bytes.load(std::memory_order_relaxed); }
uint64_t events_recorded() noexcept { return g_events.load(std::memory_order_relaxed); }

uint64_t events_framed() noexcept { return g_events_framed.load(std::memory_order_relaxed); }

namespace detail {

void begin_block(uint64_t number, const evmc::bytes32& hash, uint64_t gas_used) {
    if (!g_on.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> g{g_mu};
    // A frame still open for this very number is an attempt that never reached its commit (a failed
    // block, a retry, a same-height reorg re-executing): the new attempt replaces it, so the trace has
    // one frame for the number, not two. Its events are dropped with it. A frame open for ANOTHER
    // number is a block whose commit never ran (the batched catch-up's path): that one is written.
    if (g_pending.active) {
        if (g_pending.number == number) discard_locked();
        else flush_locked();
    }
    g_pending = Pending{};
    g_pending.active = true;
    g_pending.number = number;
    g_pending.hash = hash;
    g_pending.gas = gas_used;  // the header's gas used, the VALID line's `gas`
    g_pending.t0_ns = mono_ns();
    g_seq.fetch_add(1, std::memory_order_relaxed);
}

void note_txs(uint32_t txs) {
    if (!g_on.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> g{g_mu};
    if (!g_pending.active) return;
    g_pending.txs = txs;
}

void mark(uint8_t m) {
    if (!g_on.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> g{g_mu};
    if (!g_pending.active || m >= kMarkCount) return;
    const uint64_t now = mono_ns();
    const uint64_t us = now > g_pending.t0_ns ? (now - g_pending.t0_ns) / 1000 : 0;
    g_pending.marks[m] = us > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(us);
}

void record_writeset(const BlockWriteSet& ws) {
    if (!g_on.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> g{g_mu};
    if (!g_pending.active) return;
    WriteSetSnap& s = g_pending.ws;
    s = WriteSetSnap{};
    s.have = true;

    s.acc.reserve(ws.accounts.size());
    for (const auto& [addr, row] : ws.accounts) {
        WriteSetSnap::Acc a;
        a.addr = addr;
        if (row) a.len = static_cast<uint16_t>(::zilkworm::host::encode(*row, a.row.data()));  // len 0 = delete
        s.acc.push_back(a);
    }
    s.slot.reserve(ws.storage.size());
    for (const auto& [addr, slot, value] : ws.storage) {
        WriteSetSnap::Slot e;
        e.addr = addr;
        e.slot = slot;
        const ByteView v{value.bytes, 32};
        const ByteView t = trim_left(v);
        if (!t.empty()) {  // a zero value is an erase: len 0
            e.len = static_cast<uint8_t>(std::min<size_t>(t.size(), 32));
            std::memcpy(e.value.data(), t.data(), e.len);
        }
        s.slot.push_back(e);
    }
    s.code.reserve(ws.code.size());
    for (const auto& [h, code] : ws.code) {
        s.code.push_back(WriteSetSnap::Code{h, static_cast<uint32_t>(code.size())});
        if (g_codes != nullptr) {  // the format keeps code bodies in a side file
            const uint8_t hl[4]{static_cast<uint8_t>(code.size() & 0xFF),
                                static_cast<uint8_t>((code.size() >> 8) & 0xFF),
                                static_cast<uint8_t>((code.size() >> 16) & 0xFF),
                                static_cast<uint8_t>((code.size() >> 24) & 0xFF)};
            if (std::fwrite(h.bytes, 1, 32, g_codes) != 32 || std::fwrite(hl, 1, 4, g_codes) != 4 ||
                (!code.empty() && std::fwrite(code.data(), 1, code.size(), g_codes) != code.size()))
                note_error("code side-file write failed");
        }
    }
    s.nodes.reserve(ws.nodes_put.size());
    s.node_arena.reserve(ws.nodes_put.size() * 96);
    for (const auto& np : ws.nodes_put) {
        WriteSetSnap::Node n;
        n.owner = np.owner;
        n.plen = np.path_len > 64 ? 64 : np.path_len;
        pack_path(np.path.data(), n.plen, n.packed.data());
        // nodes_put carries the node's RLP, not a stored row: the fp(8) prefix
        // the read path's rows carry is added by the store, so the kind comes
        // from the payload form. (Reading it as a row would skip 8 RLP bytes.)
        n.kind = kind_bits_payload(np.rlp.data(), np.rlp.size()) >> kFlagKindShift;
        n.len = static_cast<uint16_t>(std::min<size_t>(np.rlp.size(), 0xFFFFu));
        n.off = static_cast<uint32_t>(s.node_arena.size());
        put_bytes(s.node_arena, np.rlp.data(), n.len);
        std::memcpy(n.fp.data(), np.hash.bytes, 8);
        s.nodes.push_back(n);
    }
    // undo_bytes: the undo record's payload volume -- the journaled rows and
    // their keys, and the flat pre-images and theirs.
    uint64_t undo = 0;
    if (ws.undo.has_node_journal) {
        for (const auto& n : ws.undo.nodes) undo += n.raw.size() + 32 + 32 + 1;
    }
    for (const auto& [addr, row] : ws.undo.accounts) {
        uint8_t tmp[kAccountRowMaxEncoded];
        undo += 20 + (row ? ::zilkworm::host::encode(*row, tmp) : 0);
    }
    for (const auto& [addr, slot, value] : ws.undo.storage) undo += 20 + 32 + trim_left(ByteView{value.bytes, 32}).size();
    s.undo_bytes = static_cast<uint32_t>(undo > 0xFFFFFFFFull ? 0xFFFFFFFFu : undo);
    s.bal_bytes = static_cast<uint32_t>(ws.bal.size());
    s.body_bytes = static_cast<uint32_t>(ws.body_rlp.size());
    silkworm::Bytes hdr;
    silkworm::rlp::encode(hdr, ws.header);
    s.header_bytes = static_cast<uint32_t>(hdr.size());
}

void flush_block() {
    if (!g_on.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> g{g_mu};
    flush_locked();
}

}  // namespace detail

void record(uint8_t cls, const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags, uint64_t dt_ns,
            size_t bytes) {
    if (!g_on.load(std::memory_order_acquire)) return;
    append(mono_ns(), cls, k0, n0, k1, n1, flags, dt_ns, bytes, nullptr, 0, 0);
}

void record_node(uint8_t cls, const evmc::bytes32& owner, const uint8_t* path, size_t plen, uint8_t flags,
                 const uint8_t* row, size_t row_len, uint64_t dt_ns) {
    if (!g_on.load(std::memory_order_acquire)) return;
    const size_t pl = plen > 64 ? 64 : plen;
    uint8_t packed[32];
    const size_t pn = pack_path(path, pl, packed);
    append(mono_ns(), cls, owner.bytes, 32, nullptr, 0, flags | kind_bits(row, row_len), dt_ns, row_len, packed, pn,
           static_cast<uint8_t>(pl));
}

void Probe::arm_(uint8_t cls) noexcept {
    cls_ = cls;
    t0_ns_ = mono_ns();
    if (g_faults) flt0_ = thread_majflt();
}

void Probe::record_(const void* k0, size_t n0, const void* k1, size_t n1, uint8_t flags, size_t bytes) noexcept {
    const uint64_t now = mono_ns();
    const uint64_t dt = now > t0_ns_ ? now - t0_ns_ : 0;
    uint8_t f = flags;
    if (g_faults) {
        const uint64_t f1 = thread_majflt();
        if (f1 - flt0_ >= 2) f |= kFlagMultiFault;
        Buffer& b = *this_buffer();
        rotate(b);
        if (f1 > b.flt_start) b.flt_delta.store(f1 - b.flt_start, std::memory_order_relaxed);
    }
    append(t0_ns_, cls_, k0, n0, k1, n1, f, dt, bytes, nullptr, 0, 0);
    cls_ = 0;
}

void Probe::record_node_(const evmc::bytes32& owner, const uint8_t* path, size_t plen, uint8_t flags,
                         const uint8_t* row, size_t row_len) noexcept {
    const uint64_t now = mono_ns();
    const uint64_t dt = now > t0_ns_ ? now - t0_ns_ : 0;
    uint8_t f = flags | kind_bits(row, row_len);
    if (g_faults) {
        const uint64_t f1 = thread_majflt();
        if (f1 - flt0_ >= 2) f |= kFlagMultiFault;
        Buffer& b = *this_buffer();
        rotate(b);
        if (f1 > b.flt_start) b.flt_delta.store(f1 - b.flt_start, std::memory_order_relaxed);
    }
    const size_t pl = plen > 64 ? 64 : plen;
    uint8_t packed[32];
    const size_t pn = pack_path(path, pl, packed);
    append(t0_ns_, cls_, owner.bytes, 32, nullptr, 0, f, dt, row_len, packed, pn, static_cast<uint8_t>(pl));
    cls_ = 0;
}

namespace detail {

uint8_t role_swap(uint8_t r) noexcept {
    const uint8_t prev = t_role;
    t_role = r;
    return prev;
}

bool raw_swap(bool v) noexcept {
    const bool prev = t_raw;
    t_raw = v;
    return prev;
}

bool derived_swap(bool v) noexcept {
    const bool prev = t_derived;
    t_derived = v;
    return prev;
}

}  // namespace detail

uint8_t role() noexcept { return t_role; }

//! The kind bits of a row's payload, unshifted: exposed for the reader and tests.
uint8_t node_kind(const uint8_t* row, size_t row_len) noexcept {
    return kind_bits(row, row_len) >> kFlagKindShift;
}

// ---------------------------------------------------------------- header context

std::string json_escape(const std::string& in) {
    std::string o;
    o.reserve(in.size() + 8);
    for (const char ch : in) {
        const auto c = static_cast<unsigned char>(ch);
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    std::snprintf(b, sizeof b, "\\u%04x", c);
                    o += b;
                } else {
                    o.push_back(ch);
                }
        }
    }
    return o;
}

namespace {

std::string hex64(uint64_t v) {
    char b[24];
    std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(v));
    return b;
}

//! FNV-1a over a file, 1 MiB at a time; "" when it cannot be read.
std::string file_fnv64(const char* path) {
    FILE* f = std::fopen(path, "rb");
    if (f == nullptr) return {};
    std::vector<uint8_t> buf(1u << 20);
    uint64_t h = 1469598103934665603ull;
    for (;;) {
        const size_t n = std::fread(buf.data(), 1, buf.size(), f);
        for (size_t i = 0; i < n; ++i) h = (h ^ buf[i]) * 1099511628211ull;
        if (n < buf.size()) break;
    }
    std::fclose(f);
    return hex64(h);
}

//! The cgroup v2 memory limit that applies to this process, as the file says it ("max" = none); "" if unreadable.
std::string cgroup_memory_max() {
    std::FILE* f = std::fopen("/proc/self/cgroup", "r");
    if (f == nullptr) return {};
    char line[512];
    std::string path;
    while (std::fgets(line, sizeof line, f) != nullptr) {
        const std::string l{line};
        if (l.rfind("0::", 0) == 0) {
            path = l.substr(3);
            while (!path.empty() && (path.back() == '\n' || path.back() == '\r')) path.pop_back();
            break;
        }
    }
    std::fclose(f);
    if (path.empty()) return {};
    std::FILE* m = std::fopen(("/sys/fs/cgroup" + path + "/memory.max").c_str(), "r");
    if (m == nullptr) return {};
    char v[64]{};
    const bool ok = std::fgets(v, sizeof v, m) != nullptr;
    std::fclose(m);
    std::string out = ok ? v : "";
    while (!out.empty() && (out.back() == '\n' || out.back() == '\r')) out.pop_back();
    return out;
}

//! Resident pages of a file now (mincore over a read-only shared map, a window at a time so a
//! multi-TB sparse store does not need a multi-hundred-MB vector). Maps nothing it does not unmap.
bool file_resident(const std::string& path, uint64_t& size, uint64_t& res_pages, uint64_t& pages) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return false;
    }
    size = static_cast<uint64_t>(st.st_size);
    const auto psz = static_cast<uint64_t>(::sysconf(_SC_PAGESIZE));
    pages = (size + psz - 1) / psz;
    res_pages = 0;
    constexpr uint64_t kWindow = 1ull << 30;  // 1 GiB of address space at a time
    std::vector<unsigned char> vec(kWindow / psz);
    for (uint64_t off = 0; off < size; off += kWindow) {
        const uint64_t len = std::min<uint64_t>(kWindow, size - off);
        void* p = ::mmap(nullptr, len, PROT_READ, MAP_SHARED, fd, static_cast<off_t>(off));
        if (p == MAP_FAILED) {
            ::close(fd);
            return false;
        }
        if (::mincore(p, len, vec.data()) == 0) {
            const uint64_t np = (len + psz - 1) / psz;
            for (uint64_t i = 0; i < np; ++i) res_pages += vec[i] & 1u;
        }
        ::munmap(p, len);
    }
    ::close(fd);
    return true;
}

}  // namespace

std::string host_context_json(const std::vector<std::string>& store_dirs, uint32_t store_page_bytes) {
    std::string o;
    const char* sha = std::getenv("Z6M_NODE_SHA8");
    o += "\"node_sha8\":\"" + json_escape(sha != nullptr && *sha != 0 ? sha : "unset") + "\"";
    o += ",\"exe_fnv64\":\"" + file_fnv64("/proc/self/exe") + "\"";
    o += ",\"os_page_bytes\":" + std::to_string(static_cast<long>(::sysconf(_SC_PAGESIZE)));
    o += ",\"store_page_bytes\":" + std::to_string(store_page_bytes);
    o += ",\"role_names\":[\"other\",\"engine-serial\",\"engine-other\",\"spec-worker\",\"respec-worker\","
         "\"warm-queue\",\"pool-prewarm\",\"prefetch\",\"fold-engine\",\"fold-worker\",\"witness\",\"late-work\","
         "\"commit\",\"txpool\",\"rpc-diff-export\"]";
    // fincore: the pages of each store file the kernel holds now (the cold-cache start state a replay needs, §3.6).
    o += ",\"fincore\":[";
    bool first = true;
    std::error_code ec;
    std::vector<std::string> files;
    for (const auto& dir : store_dirs) {
        if (dir.empty()) continue;
        for (const auto& de : std::filesystem::directory_iterator(dir, ec)) {
            if (de.is_regular_file(ec)) files.push_back(de.path().string());
        }
    }
    std::sort(files.begin(), files.end());
    for (const auto& f : files) {
        uint64_t size = 0, res = 0, pages = 0;
        if (!file_resident(f, size, res, pages)) continue;
        if (!first) o += ",";
        first = false;
        o += "{\"file\":\"" + json_escape(f) + "\",\"bytes\":" + std::to_string(size) +
             ",\"pages\":" + std::to_string(pages) + ",\"resident_pages\":" + std::to_string(res) + "}";
    }
    o += "]";
    const std::string cg = cgroup_memory_max();
    o += ",\"cgroup_memory_max\":" + (cg.empty() ? std::string{"null"} : "\"" + json_escape(cg) + "\"");
    return o;
}

// --------------------------------------------------------------------- reader

bool Reader::open(const std::string& path, std::string& why) {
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
    Cur c{reinterpret_cast<const uint8_t*>(buf_.data()), buf_.size()};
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
    // The format is versioned so a reader can refuse what it does not know: a layout change bumps this
    // and an old reader must say so, not decode frames of another shape into plausible nonsense.
    if (hdr_.version != kFormatVersion) {
        why = "unsupported .z6t version " + std::to_string(hdr_.version) + " (this reader reads " +
              std::to_string(kFormatVersion) + ")";
        return false;
    }
    pos_ = c.pos();
    return true;
}

bool Reader::next(ReadBlock& out, std::string& why) {
    out = ReadBlock{};
    if (pos_ >= buf_.size()) return false;  // a clean end
    if (buf_.size() - pos_ < 8 || std::memcmp(buf_.data() + pos_, "BLK1", 4) != 0) {
        why = "bad frame magic at offset " + std::to_string(pos_);
        return false;
    }
    const uint32_t zlen = get_u32(reinterpret_cast<const uint8_t*>(buf_.data()) + pos_ + 4);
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

    Cur c{blk.data(), blk.size()};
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
            e.tx = c.u16();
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
                case kClsNodeHash:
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
