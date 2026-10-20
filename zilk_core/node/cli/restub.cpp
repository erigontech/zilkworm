// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_restub: convert an existing path-keyed store's account leaves to stubs
// (leaf_stub.hpp), in place, and verify a converted store.
//
// Not a descent per account. Accounts are external-sorted by keccak(address)
// and merged against ONE sequential cursor over the account-trie rows of
// nodes_p: leaf rows in key order are in full-key order (two leaves differ
// within the shorter one's depth, and a leaf never sits above another), so
// the two streams pair up in a single pass. Every pairing is itself a check:
// the leaf's RLP must equal, byte for byte, what the flat row rebuilds to.
//
// Usage:
//   z6m_restub <state.mdbx> [--tmp DIR] [--batch ROWS] [--limit ROWS] [--dry-run]
//   z6m_restub <state.mdbx> --verify [--limit ROWS]
//
// Run it on a copy. It opens the database for writing.

#include <bit>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/external_sort.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/leaf_stub.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;
using silkworm::Bytes;

namespace {

evmc::bytes32 keccak_of(ByteView v) { return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(v)); }

std::string hex(ByteView v) { return silkworm::to_hex(v); }

double secs_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
}

//! Pull cursor over fixed-size records in a file.
class RecordReader {
  public:
    RecordReader(const std::filesystem::path& p, size_t rec_len) : rec_{rec_len} {
        f_ = std::fopen(p.c_str(), "rb");
        buf_.resize(rec_len * 16384);
    }
    ~RecordReader() {
        if (f_ != nullptr) std::fclose(f_);
    }
    bool ok() const noexcept { return f_ != nullptr; }
    //! Current record, or nullptr at end. Does not advance.
    const uint8_t* peek() {
        if (cursor_ >= have_) {
            if (eof_) return nullptr;
            const size_t want = buf_.size() / rec_;
            const size_t got = std::fread(buf_.data(), rec_, want, f_);
            if (got < want) eof_ = true;
            have_ = got;
            cursor_ = 0;
            if (got == 0) return nullptr;
        }
        return buf_.data() + cursor_ * rec_;
    }
    void advance() { ++cursor_; }

  private:
    std::FILE* f_{nullptr};
    size_t rec_;
    std::vector<uint8_t> buf_;
    size_t have_{0}, cursor_{0};
    bool eof_{false};
};

struct Args {
    std::filesystem::path db;
    std::filesystem::path tmp;
    size_t batch{2'000'000};
    uint64_t limit{0};
    bool verify{false};
    bool dry_run{false};
};

int usage() {
    std::fprintf(stderr,
                 "usage: z6m_restub <state.mdbx> [--tmp DIR] [--batch ROWS] [--limit ROWS] [--dry-run]\n"
                 "       z6m_restub <state.mdbx> --verify [--limit ROWS]\n");
    return 2;
}

int run_verify(const Args& a) {
    HostDb::Options o{};
    o.read_only = true;
    o.stub_account_leaves = true;
    o.stub_storage_leaves = true;  // read side only: resolve either kind
    o.verify_stub_reads = true;
    auto db = HostDb::open(a.db, o);
    if (!db) {
        std::fprintf(stderr, "open failed: %s\n", to_string(db.error()));
        return 1;
    }
    const auto t0 = std::chrono::steady_clock::now();
    uint64_t rows = 0, stubs = 0, full_leaves = 0, others = 0, bad = 0, acct_rows = 0;
    uint64_t stub_bytes = 0, full_leaf_bytes = 0;
    evmc::bytes32 resume_owner{};
    std::array<uint8_t, 64> resume_path{};
    size_t resume_len = 0;
    bool started = false, done = false;
    while (!done) {
        auto r = (*db)->begin_read();
        if (!r) return 1;
        auto cur = (*db)->node_cursor(*r);
        if (!cur) return 1;
        bool ok = started ? cur->seek(resume_owner, {resume_path.data(), resume_len}) : cur->first();
        if (started && ok) ok = cur->next();  // the resume key was already counted
        started = true;
        size_t in_txn = 0;
        for (; ok; ok = cur->next()) {
            ++rows;
            ++in_txn;
            const ByteView payload = cur->raw().substr(kRowHash);
            if (evmc::is_zero(cur->owner())) ++acct_rows;
            if (is_stub_payload(payload)) {
                ++stubs;
                stub_bytes += cur->raw().size();
                auto node = (*db)->get_node_at(*r, cur->owner(), cur->path());
                if (!node) {
                    ++bad;
                    if (bad <= 10) {
                        std::printf("{\"bad_stub\":{\"owner\":\"%s\",\"depth\":%zu,\"payload\":\"%s\"}}\n",
                                    hex(ByteView{cur->owner().bytes, 32}).c_str(), cur->path().size(),
                                    hex(payload).c_str());
                    }
                }
                if ((stubs & 0xFFFF) == 0) r->reset_scratch();
            } else {
                LeafView leaf{};
                if (parse_leaf(payload, leaf)) {
                    ++full_leaves;
                    full_leaf_bytes += cur->raw().size();
                } else {
                    ++others;
                }
            }
            if ((rows % 10'000'000) == 0) {
                std::printf("{\"verify\":\"progress\",\"rows\":%llu,\"stubs\":%llu,\"full_leaves\":%llu,"
                            "\"bad\":%llu,\"s\":%.0f}\n",
                            static_cast<unsigned long long>(rows), static_cast<unsigned long long>(stubs),
                            static_cast<unsigned long long>(full_leaves), static_cast<unsigned long long>(bad),
                            secs_since(t0));
                std::fflush(stdout);
            }
            if (a.limit != 0 && rows >= a.limit) {
                done = true;
                break;
            }
            if (in_txn >= 20'000'000) {
                resume_owner = cur->owner();
                resume_len = cur->path().size();
                std::memcpy(resume_path.data(), cur->path().data(), resume_len);
                break;
            }
        }
        if (!ok) done = true;
    }
    const auto st = (*db)->stub_stats();
    std::printf("{\"verify\":\"done\",\"rows\":%llu,\"account_rows\":%llu,\"stubs\":%llu,\"full_leaves\":%llu,"
                "\"other\":%llu,\"bad_stubs\":%llu,\"hash_bad\":%llu,\"unresolved\":%llu,"
                "\"stub_row_bytes\":%llu,\"full_leaf_row_bytes\":%llu,\"s\":%.0f}\n",
                static_cast<unsigned long long>(rows), static_cast<unsigned long long>(acct_rows),
                static_cast<unsigned long long>(stubs), static_cast<unsigned long long>(full_leaves),
                static_cast<unsigned long long>(others), static_cast<unsigned long long>(bad),
                static_cast<unsigned long long>(st.stub_hash_bad),
                static_cast<unsigned long long>(st.stub_unresolved),
                static_cast<unsigned long long>(stub_bytes), static_cast<unsigned long long>(full_leaf_bytes),
                secs_since(t0));
    return bad == 0 ? 0 : 1;
}

int run_convert(const Args& a) {
    HostDb::Options o{};
    o.read_only = a.dry_run;
    o.stub_account_leaves = true;
    o.verify_stub_reads = false;
    o.write_hash_nodes = false;
    // A batch dirties ~one leaf page per rewritten row; keep them in memory
    // until commit rather than spilling one at a time (see Options).
    o.dirty_pages_limit = 4u << 20;  // pages: 16 GB ceiling, far above a batch
    o.rp_augment_limit = 1024;
    auto dbr = HostDb::open(a.db, o);
    if (!dbr) {
        std::fprintf(stderr, "open failed: %s\n", to_string(dbr.error()));
        return 1;
    }
    HostDb& db = **dbr;
    const auto t0 = std::chrono::steady_clock::now();

    std::error_code ec;
    std::filesystem::create_directories(a.tmp, ec);
    const auto hashed_path = a.tmp / "hashed_accounts.bin";

    // ---- accounts, sorted by keccak(address), carrying their row -------------
    // The row rides along (len + encoded AccountRow, 108 bytes) so the pairing
    // pass below never reads the accounts table at random: measured at one
    // random read per leaf it ran at 18 k rows/s, which is nine hours.
    constexpr size_t kRec = 32 + 20 + 1 + kAccountRowMaxEncoded;  // 160
    uint64_t accounts = 0;
    {
        ExternalSorter sorter{a.tmp / "sort", kRec, 32, 1ull << 30};
        auto r = db.begin_read();
        if (!r) return 1;
        uint8_t rec[kRec];
        bool bad = false;
        auto res = db.for_each_account(*r, [&](const evmc::address& addr, const AccountRow& row) {
            const auto h = keccak_of(ByteView{addr.bytes, 20});
            std::memcpy(rec, h.bytes, 32);
            std::memcpy(rec + 32, addr.bytes, 20);
            std::memset(rec + 52, 0, kRec - 52);
            rec[52] = static_cast<uint8_t>(encode(row, rec + 53));
            if (!sorter.add(rec)) {
                bad = true;
                return false;
            }
            ++accounts;
            if ((accounts % 20'000'000) == 0) {
                std::printf("{\"restub\":\"hashing\",\"accounts\":%llu,\"s\":%.0f}\n",
                            static_cast<unsigned long long>(accounts), secs_since(t0));
                std::fflush(stdout);
            }
            return true;
        });
        if (!res || bad) return 1;
        std::FILE* f = std::fopen(hashed_path.c_str(), "wb");
        if (f == nullptr) return 1;
        auto m = sorter.merge([&](const uint8_t* rr) {
            if (!bad && std::fwrite(rr, 1, kRec, f) != kRec) bad = true;
        });
        if (std::fclose(f) != 0) bad = true;
        if (!m || bad) return 1;
        std::printf("{\"restub\":\"hashed\",\"accounts\":%llu,\"runs\":%zu,\"s\":%.0f}\n",
                    static_cast<unsigned long long>(accounts), sorter.runs(), secs_since(t0));
        std::fflush(stdout);
    }

    // ---- one pass over the account trie --------------------------------------
    RecordReader reader{hashed_path, kRec};
    if (!reader.ok()) return 1;
    uint64_t rows = 0, leaves = 0, stubbed = 0, already = 0, mismatch = 0, leaf_no_account = 0,
             account_no_leaf = 0, nonleaf = 0, bytes_before = 0, bytes_after = 0;
    // Mismatch classes. stale_dup: a second row for a key already paired (a
    // garbage position below a lifted leaf), left alone. repaired: the stored
    // RLP does not hash to the row's own hash but the flat row's rebuild does
    // -- a corrupted row, replaced by the stub that rebuilds it correctly.
    // flat_disagrees: the row is sound and the flat table says otherwise;
    // never expected, never touched.
    uint64_t stale_dup = 0, repaired = 0, flat_disagrees = 0;
    evmc::bytes32 last_key{};
    evmc::address last_addr{};
    AccountRow last_row{};
    bool have_last = false;
    bool done = false;
    std::array<uint8_t, 64> resume_path{};
    size_t resume_len = 0;
    bool started = false;
    uint8_t synth[kLeafRlpMax];

    while (!done) {
        auto w = a.dry_run ? db.begin_read() : db.begin_write();
        if (!w) {
            std::fprintf(stderr, "txn failed: %s\n", to_string(w.error()));
            return 1;
        }
        auto cur = db.node_cursor(*w);
        if (!cur) return 1;
        bool ok = cur->seek(evmc::bytes32{}, {resume_path.data(), resume_len});
        if (started && ok) ok = cur->next();
        started = true;
        size_t in_batch = 0;
        for (; ok && evmc::is_zero(cur->owner()); ok = cur->next()) {
            ++rows;
            ++in_batch;
            const ByteView raw = cur->raw();
            const ByteView payload = raw.substr(kRowHash);
            bytes_before += raw.size();
            size_t after = raw.size();
            if (is_stub_payload(payload)) {
                ++already;
            } else {
                LeafView leaf{};
                evmc::bytes32 key{};
                if (parse_leaf(payload, leaf) && leaf_full_key(cur->path(), leaf, key)) {
                    ++leaves;
                    // Pair with the account stream.
                    const uint8_t* rec = reader.peek();
                    while (rec != nullptr && std::memcmp(rec, key.bytes, 32) < 0) {
                        ++account_no_leaf;
                        reader.advance();
                        rec = reader.peek();
                    }
                    evmc::address addr{};
                    std::optional<AccountRow> row;
                    bool dup = false;
                    if (rec != nullptr && std::memcmp(rec, key.bytes, 32) == 0) {
                        std::memcpy(addr.bytes, rec + 32, 20);
                        if (auto dec = decode_account_row(ByteView{rec + 53, rec[52]})) row = *dec;
                        reader.advance();
                        last_key = key;
                        last_addr = addr;
                        if (row) last_row = *row;
                        have_last = true;
                    } else if (have_last && key == last_key) {
                        addr = last_addr;  // a stale row for an account seen just before
                        row = last_row;
                        dup = true;
                    }
                    if (!row) {
                        ++leaf_no_account;
                    } else {
                        const size_t n = synth_account_leaf(key, cur->path().size(), *row, synth);
                        bool same = n == payload.size() && std::memcmp(synth, payload.data(), n) == 0;
                        evmc::bytes32 h{};
                        std::memcpy(h.bytes, raw.data(), kRowHash);
                        if (!same) {
                            if (dup) {
                                ++stale_dup;
                            } else {
                                const bool stored_ok = node_hash_matches(h, keccak_of(payload));
                                const bool synth_ok = node_hash_matches(h, keccak_of(ByteView{synth, n}));
                                if (!stored_ok && synth_ok) {
                                    ++repaired;
                                    same = true;  // the stub rebuilds what the hash vouches for
                                } else {
                                    ++flat_disagrees;
                                }
                                ++mismatch;
                                if (mismatch <= 10) {
                                    std::printf("{\"mismatch\":{\"addr\":\"%s\",\"depth\":%zu,\"stored_hashes\":%s,"
                                                "\"rebuilt_hashes\":%s,\"stored\":\"%s\",\"rebuilt\":\"%s\"}}\n",
                                                hex(ByteView{addr.bytes, 20}).c_str(), cur->path().size(),
                                                stored_ok ? "true" : "false", synth_ok ? "true" : "false",
                                                hex(payload).c_str(), hex(ByteView{synth, n}).c_str());
                                }
                            }
                        }
                        if (same) {
                            uint8_t stub[21];
                            stub[0] = kStubAccount;
                            std::memcpy(stub + 1, addr.bytes, 20);
                            if (!a.dry_run) {
                                if (auto x = cur->replace_payload(h, ByteView{stub, 21}); !x) {
                                    std::fprintf(stderr, "replace failed: %s\n", to_string(x.error()));
                                    return 1;
                                }
                            }
                            after = 32 + 21;
                            ++stubbed;
                        }
                    }
                } else {
                    ++nonleaf;
                }
            }
            bytes_after += after;
            if (a.limit != 0 && rows >= a.limit) {
                done = true;
                break;
            }
            if (in_batch >= a.batch) {
                resume_len = cur->path().size();
                std::memcpy(resume_path.data(), cur->path().data(), resume_len);
                break;
            }
        }
        if (!ok || !evmc::is_zero(cur->owner())) done = true;
        *cur = HostDb::NodeCursor{};  // close before commit
        if (!a.dry_run) {
            if (auto c = w->commit(); !c) {
                std::fprintf(stderr, "commit failed: %s\n", to_string(c.error()));
                return 1;
            }
        }
        std::printf("{\"restub\":\"batch\",\"rows\":%llu,\"leaves\":%llu,\"stubbed\":%llu,\"already\":%llu,"
                    "\"mismatch\":%llu,\"leaf_no_account\":%llu,\"account_no_leaf\":%llu,"
                    "\"bytes_before\":%llu,\"bytes_after\":%llu,\"s\":%.0f}\n",
                    static_cast<unsigned long long>(rows), static_cast<unsigned long long>(leaves),
                    static_cast<unsigned long long>(stubbed), static_cast<unsigned long long>(already),
                    static_cast<unsigned long long>(mismatch),
                    static_cast<unsigned long long>(leaf_no_account),
                    static_cast<unsigned long long>(account_no_leaf),
                    static_cast<unsigned long long>(bytes_before),
                    static_cast<unsigned long long>(bytes_after), secs_since(t0));
        std::fflush(stdout);
    }
    // Accounts left in the stream never met a leaf.
    while (reader.peek() != nullptr) {
        ++account_no_leaf;
        reader.advance();
    }
    std::printf("{\"restub\":\"done\",\"account_rows\":%llu,\"leaves\":%llu,\"nonleaf\":%llu,\"stubbed\":%llu,"
                "\"already\":%llu,\"mismatch\":%llu,\"stale_dup\":%llu,\"repaired\":%llu,\"flat_disagrees\":%llu,"
                "\"leaf_no_account\":%llu,\"account_no_leaf\":%llu,"
                "\"accounts\":%llu,\"row_bytes_before\":%llu,\"row_bytes_after\":%llu,\"dry_run\":%s,\"s\":%.0f}\n",
                static_cast<unsigned long long>(rows), static_cast<unsigned long long>(leaves),
                static_cast<unsigned long long>(nonleaf), static_cast<unsigned long long>(stubbed),
                static_cast<unsigned long long>(already), static_cast<unsigned long long>(mismatch),
                static_cast<unsigned long long>(stale_dup), static_cast<unsigned long long>(repaired),
                static_cast<unsigned long long>(flat_disagrees),
                static_cast<unsigned long long>(leaf_no_account),
                static_cast<unsigned long long>(account_no_leaf), static_cast<unsigned long long>(accounts),
                static_cast<unsigned long long>(bytes_before), static_cast<unsigned long long>(bytes_after),
                a.dry_run ? "true" : "false", secs_since(t0));
    std::filesystem::remove(hashed_path, ec);
    return flat_disagrees == 0 ? 0 : 1;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) return usage();
    Args a{};
    a.db = argv[1];
    for (int i = 2; i < argc; ++i) {
        const std::string s = argv[i];
        if (s == "--verify") {
            a.verify = true;
        } else if (s == "--dry-run") {
            a.dry_run = true;
        } else if (s == "--tmp" && i + 1 < argc) {
            a.tmp = argv[++i];
        } else if (s == "--batch" && i + 1 < argc) {
            a.batch = std::strtoull(argv[++i], nullptr, 10);
        } else if (s == "--limit" && i + 1 < argc) {
            a.limit = std::strtoull(argv[++i], nullptr, 10);
        } else {
            return usage();
        }
    }
    if (a.tmp.empty()) a.tmp = a.db.parent_path() / "restub-tmp";
    return a.verify ? run_verify(a) : run_convert(a);
}
