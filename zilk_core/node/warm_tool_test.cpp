// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_warm's walk counts exactly the rows a table holds, across its renewals
// (cli/warm_walk.hpp). Renewal is the part a quiet store can still check: the
// resume must neither skip nor repeat a row, so batch_rows=7 against 100 rows
// runs the resume path ~14 times and the count must still be 100.

#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <bit>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/cli/warm_walk.hpp>
#include <zilk_core/node/host_db.hpp>

using namespace zilkworm::host;
using silkworm::ByteView;

namespace {

constexpr int kAccounts = 100, kCode = 12, kSlots = 30, kSlots2 = 10;
constexpr size_t kBigCode = 20 * 1024;

struct TempDb {
    std::filesystem::path dir;
    explicit TempDb(const char* tag) {
        static std::atomic<int> seq{0};
        dir = std::filesystem::temp_directory_path() /
              ("z6m_warm_" + std::string{tag} + "_" + std::to_string(seq++));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
    }
    ~TempDb() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

evmc::address addr_at(int i) {
    evmc::address a{};
    a.bytes[18] = static_cast<uint8_t>(i >> 8);
    a.bytes[19] = static_cast<uint8_t>(i);
    return a;
}

//! Rows of `name` by a straight single-transaction cursor: the walk's oracle,
//! without the renewals warm_table runs.
uint64_t plain_count(HostDb& db, const char* name) {
    auto t = db.begin_read();
    REQUIRE(t.has_value());
    MDBX_dbi dbi = 0;
    REQUIRE(mdbx_dbi_open(t->raw(), name, MDBX_DB_ACCEDE, &dbi) == MDBX_SUCCESS);
    MDBX_cursor* c = nullptr;
    REQUIRE(mdbx_cursor_open(t->raw(), dbi, &c) == MDBX_SUCCESS);
    MDBX_val k{}, v{};
    uint64_t n = 0;
    for (int rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
         rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
        ++n;
    }
    mdbx_cursor_close(c);
    return n;
}

//! Key+value bytes of `name` by a straight single-transaction cursor.
uint64_t plain_bytes(HostDb& db, const char* name) {
    auto t = db.begin_read();
    REQUIRE(t.has_value());
    MDBX_dbi dbi = 0;
    REQUIRE(mdbx_dbi_open(t->raw(), name, MDBX_DB_ACCEDE, &dbi) == MDBX_SUCCESS);
    MDBX_cursor* c = nullptr;
    REQUIRE(mdbx_cursor_open(t->raw(), dbi, &c) == MDBX_SUCCESS);
    MDBX_val k{}, v{};
    uint64_t n = 0;
    for (int rc = mdbx_cursor_get(c, &k, &v, MDBX_FIRST); rc == MDBX_SUCCESS;
         rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT)) {
        n += k.iov_len + v.iov_len;
    }
    mdbx_cursor_close(c);
    return n;
}

uint64_t stat_entries(HostDb& db, const std::string& name) {
    auto t = db.begin_read();
    REQUIRE(t.has_value());
    for (const auto& [n, st] : db.table_stats(*t)) {
        if (n == name) return st.entries;
    }
    FAIL("table absent from table_stats: " + name);
    return 0;
}

#ifndef Z6M_WARM_BIN
#define Z6M_WARM_BIN ""  // CMake bakes the tool's path; no path, nothing to run
#endif

std::string slurp(const std::filesystem::path& p) {
    std::ifstream f{p, std::ios::binary};
    return {std::istreambuf_iterator<char>{f}, std::istreambuf_iterator<char>{}};
}

// three storage addresses, various slot counts
constexpr int kAddrSlots[3] = {30, 10, 23};

std::string addr_hex_str(const evmc::address& a) {
    static const char* const d = "0123456789abcdef";
    std::string s = "0x";
    for (const uint8_t x : a.bytes) {
        s += d[x >> 4];
        s += d[x & 15];
    }
    return s;
}

void make_addr_store(const std::filesystem::path& file) {
    HostDb::Options o{};
    o.map_size = 512ull << 20;
    auto db = HostDb::open(file, o);
    REQUIRE(db.has_value());
    auto txn = (**db).begin_write();
    REQUIRE(txn.has_value());
    for (int a = 0; a < 3; ++a) {
        for (int i = 0; i < kAddrSlots[a]; ++i) {
            evmc::bytes32 slot{}, value{};
            slot.bytes[31] = static_cast<uint8_t>(i + 1);
            value.bytes[31] = static_cast<uint8_t>(i + 1);
            REQUIRE((**db).put_storage(*txn, addr_at(a), slot, value));
        }
    }
    REQUIRE(txn->commit().has_value());
}

//! Independent oracle: dups of one storage key by a straight NEXT_DUP loop.
uint64_t plain_dups(HostDb& db, const evmc::address& a) {
    auto t = db.begin_read();
    REQUIRE(t.has_value());
    MDBX_dbi dbi = 0;
    REQUIRE(mdbx_dbi_open(t->raw(), "storage", MDBX_DB_ACCEDE, &dbi) == MDBX_SUCCESS);
    MDBX_cursor* c = nullptr;
    REQUIRE(mdbx_cursor_open(t->raw(), dbi, &c) == MDBX_SUCCESS);
    MDBX_val k{const_cast<uint8_t*>(a.bytes), 20}, v{};
    uint64_t n = 0;
    if (mdbx_cursor_get(c, &k, &v, MDBX_SET_KEY) == MDBX_SUCCESS) {
        ++n;
        for (int rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_DUP); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &k, &v, MDBX_NEXT_DUP)) {
            ++n;
        }
    }
    mdbx_cursor_close(c);
    return n;
}

//! rows of the final line for `hex`; 0 if that address never reached a final line.
uint64_t final_rows(const std::string& out, const std::string& hex) {
    const std::string head = "\"addr\":\"" + hex + "\",\"rows\":";
    for (size_t p = out.find(head); p != std::string::npos; p = out.find(head, p + 1)) {
        const size_t e = out.find('}', p);
        const std::string line = out.substr(p, e - p);
        if (line.find("\"final\":true") != std::string::npos) return std::stoull(line.substr(head.size()));
    }
    return 0;
}

struct ToolRun {
    int status{-1};  // wait() exit status, -1 if the child died of a signal
    std::string out, err;
};

//! Run z6m_warm with args; stdout/stderr go to files, so a chatty child cannot
//! fill a pipe while the parent waits.
ToolRun run_warm(const std::filesystem::path& dir, const std::vector<std::string>& args) {
    ToolRun r;
    const auto outf = dir / "warm.out";
    const auto errf = dir / "warm.err";
    const int fo = ::open(outf.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    const int fe = ::open(errf.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    REQUIRE(fo >= 0);
    REQUIRE(fe >= 0);
    const pid_t pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0) {
        if (::dup2(fo, STDOUT_FILENO) < 0 || ::dup2(fe, STDERR_FILENO) < 0) ::_exit(126);
        ::close(fo);
        ::close(fe);
        std::vector<char*> argv{const_cast<char*>(Z6M_WARM_BIN)};
        for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
        argv.push_back(nullptr);
        ::execv(Z6M_WARM_BIN, argv.data());
        ::_exit(127);  // exec never happened
    }
    ::close(fo);
    ::close(fe);
    int status = 0;
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    r.status = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    r.out = slurp(outf);
    r.err = slurp(errf);
    return r;
}

}  // namespace

TEST_CASE("z6m_warm walks whole tables and counts every row") {
    TempDb tmp{"walk"};
    {
        HostDb::Options o{};
        o.map_size = 512ull << 20;
        auto db = HostDb::open(tmp.dir / "state.mdbx", o);
        REQUIRE(db.has_value());
        auto txn = (**db).begin_write();
        REQUIRE(txn.has_value());
        for (int i = 0; i < kAccounts; ++i) {
            AccountRow row{};
            row.nonce = static_cast<uint64_t>(i) + 1;
            REQUIRE((**db).put_account(*txn, addr_at(i), row));
        }
        for (int i = 0; i < kCode; ++i) {
            const uint8_t payload = static_cast<uint8_t>(i + 1);
            const auto h = std::bit_cast<evmc::bytes32>(
                silkworm::keccak256(ByteView{&payload, 1}));
            REQUIRE((**db).put_code(*txn, h, ByteView{&payload, 1}));
        }
        {  // off the leaf page: its pages are warmed only if the walk touches them
            std::vector<uint8_t> big(kBigCode, 0xa5);
            const auto h = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{big.data(), big.size()}));
            REQUIRE((**db).put_code(*txn, h, ByteView{big.data(), big.size()}));
        }
        for (int i = 0; i < kSlots; ++i) {
            evmc::bytes32 slot{}, value{};
            slot.bytes[31] = static_cast<uint8_t>(i + 1);
            value.bytes[31] = static_cast<uint8_t>(i + 1);
            REQUIRE((**db).put_storage(*txn, addr_at(0), slot, value));
        }
        for (int i = 0; i < kSlots2; ++i) {  // a second key the DUPSORT resume must reach
            evmc::bytes32 slot{}, value{};
            slot.bytes[31] = static_cast<uint8_t>(i + 1);
            value.bytes[31] = static_cast<uint8_t>(i + 1);
            REQUIRE((**db).put_storage(*txn, addr_at(1), slot, value));
        }
        REQUIRE(txn->commit().has_value());
    }

    HostDb::Options ro{};
    ro.read_only = true;
    ro.map_size = 512ull << 20;
    auto db = HostDb::open(tmp.dir / "state.mdbx", ro);
    REQUIRE(db.has_value());

    // renew at every batch edge (renew_ms 0): the resume path runs ~14 times
    WarmOpts o;
    o.batch_rows = 7;
    o.renew_ms = 0;

    SECTION("every row counted once, across renewals") {
        for (const std::string table : {"accounts", "code", "storage"}) {
            const auto r = warm_table(**db, table, o);
            REQUIRE(r.has_value());
            CHECK(r->rows == static_cast<uint64_t>(plain_count(**db, table.c_str())));
            CHECK(r->bytes > 0);
            CHECK_FALSE(r->capped);
        }
        // table_stats is an independent count for the non-DUPSORT tables
        const auto a = warm_table(**db, "accounts", o);
        REQUIRE(a.has_value());
        CHECK(a->rows == stat_entries(**db, "accounts"));
        const auto c = warm_table(**db, "code", o);
        REQUIRE(c.has_value());
        CHECK(c->rows == stat_entries(**db, "code"));
    }

    SECTION("progress fires at each batch edge and a false return stops") {
        int calls = 0;
        uint64_t rows_at_stop = 0;
        o.batch_rows = 10;
        WarmOpts stop = o;
        const auto r = warm_table(**db, "accounts", stop, [&](const char*, uint64_t rows, uint64_t, double) {
            ++calls;
            rows_at_stop = rows;
            return false;
        });
        REQUIRE(r.has_value());
        CHECK(calls == 1);
        CHECK(rows_at_stop == 10);
        CHECK(r->rows == 10);
        CHECK_FALSE(r->capped);
    }

    SECTION("the last dup of a key deleted at the batch edge does not end the table") {
        // Own store, one handle: the callback writes on the same env the walk reads.
        TempDb t2{"dupdel"};
        HostDb::Options w{};
        w.map_size = 512ull << 20;
        auto wdb = HostDb::open(t2.dir / "state.mdbx", w);
        REQUIRE(wdb.has_value());
        {
            auto txn = (**wdb).begin_write();
            REQUIRE(txn.has_value());
            for (int a = 0; a < 2; ++a) {
                const int n = a == 0 ? kSlots : kSlots2;
                for (int i = 0; i < n; ++i) {
                    evmc::bytes32 slot{}, value{};
                    slot.bytes[31] = static_cast<uint8_t>(i + 1);
                    value.bytes[31] = static_cast<uint8_t>(i + 1);
                    REQUIRE((**wdb).put_storage(*txn, addr_at(a), slot, value));
                }
            }
            REQUIRE(txn->commit().has_value());
        }
        WarmOpts s;
        s.batch_rows = kSlots;  // the batch edge lands on addr0's last dup
        int calls = 0;
        const auto r = warm_table(**wdb, "storage", s,
                                  [&](const char*, uint64_t rows, uint64_t, double) {
                                      if (++calls == 1) {
                                          REQUIRE(rows == kSlots);
                                          const evmc::address a0 = addr_at(0);
                                          auto wt = (**wdb).begin_write();  // read txn already closed
                                          REQUIRE(wt.has_value());
                                          MDBX_dbi dbi = 0;
                                          REQUIRE(mdbx_dbi_open(wt->raw(), "storage", MDBX_DB_ACCEDE, &dbi) ==
                                                  MDBX_SUCCESS);
                                          MDBX_cursor* c = nullptr;
                                          REQUIRE(mdbx_cursor_open(wt->raw(), dbi, &c) == MDBX_SUCCESS);
                                          MDBX_val k{const_cast<uint8_t*>(a0.bytes), 20}, v{};
                                          REQUIRE(mdbx_cursor_get(c, &k, &v, MDBX_SET) == MDBX_SUCCESS);
                                          REQUIRE(mdbx_cursor_get(c, &k, &v, MDBX_LAST_DUP) == MDBX_SUCCESS);
                                          REQUIRE(mdbx_cursor_del(c, MDBX_CURRENT) == MDBX_SUCCESS);
                                          mdbx_cursor_close(c);
                                          REQUIRE(wt->commit().has_value());
                                      }
                                      return true;
                                  });
        REQUIRE(r.has_value());
        CHECK(calls == 1);            // one edge, and the walk went on rather than stopping
        CHECK(r->rows == kSlots + kSlots2);  // the deleted dup was counted before the delete
    }

    SECTION("a 20 KiB off-page value counts rows and bytes like the plain cursor") {
        const auto r = warm_table(**db, "code", o);
        REQUIRE(r.has_value());
        CHECK(r->rows == static_cast<uint64_t>(kCode) + 1);
        CHECK(r->rows == plain_count(**db, "code"));
        CHECK(r->bytes == plain_bytes(**db, "code"));
        CHECK(r->bytes >= kBigCode);
        CHECK_FALSE(r->capped);
    }

    SECTION("byte budget stops the walk and says it capped") {
        WarmOpts cap;
        cap.batch_rows = 1;
        cap.max_bytes = 1;
        const auto r = warm_table(**db, "code", cap);
        REQUIRE(r.has_value());
        CHECK(r->capped);
        CHECK(r->rows == 1);
        CHECK(r->bytes > 1);
    }

    SECTION("an unknown table is kNotFound") {
        const auto r = warm_table(**db, "no_such_table", o);
        REQUIRE_FALSE(r.has_value());
        CHECK(r.error() == Error::kNotFound);
    }

    SECTION("an empty table walks to zero rows") {
        const auto r = warm_table(**db, "undo", o);
        REQUIRE(r.has_value());
        CHECK(r->rows == 0);
    }
}

// The CLI's open path on a split store: refused without --extent-dir (exit 1,
// the message names the mismatch), open and walked with it.
TEST_CASE("z6m_warm --extent-dir opens a split store, and exits 1 without it") {
    if (!std::filesystem::exists(Z6M_WARM_BIN)) {
        WARN("z6m_warm not built at \"" Z6M_WARM_BIN "\": CLI open path not exercised");
        return;
    }
    TempDb tmp{"extent"};
    const auto file = tmp.dir / "state.mdbx";
    const auto extent = tmp.dir / "extent";
    {
        HostDb::Options o{};
        o.map_size = 512ull << 20;
        o.extent_dir = extent;  // fresh store: the meta records extent_k 5
        auto db = HostDb::open(file, o);
        REQUIRE(db.has_value());
        REQUIRE((*db)->extent_k() == 5);
        REQUIRE((*db)->extent_region() != nullptr);
        auto txn = (**db).begin_write();
        REQUIRE(txn.has_value());
        for (int i = 0; i < kAccounts; ++i) {
            AccountRow row{};
            row.nonce = static_cast<uint64_t>(i) + 1;
            REQUIRE((**db).put_account(*txn, addr_at(i), row));
        }
        REQUIRE(txn->commit().has_value());
    }

    SECTION("without --extent-dir: exit 1, stderr names the store, stdout the mismatch") {
        const auto r = run_warm(tmp.dir, {"--db", file.string(), "--tables", "accounts"});
        INFO("stdout: " << r.out << "stderr: " << r.err);
        CHECK(r.status == 1);
        CHECK(r.err.find("cannot open") != std::string::npos);
        CHECK(r.err.find(file.string()) != std::string::npos);
        CHECK(r.out.find("extent_mismatch") != std::string::npos);
    }

    SECTION("with --extent-dir: the walk counts the table and exits 0") {
        const auto r = run_warm(tmp.dir, {"--db", file.string(), "--extent-dir", extent.string(),
                                          "--tables", "accounts"});
        INFO("stdout: " << r.out << "stderr: " << r.err);
        CHECK(r.status == 0);
        CHECK(r.out.find("\"rows\":100") != std::string::npos);
    }

    SECTION("--help lists the flag") {
        const auto r = run_warm(tmp.dir, {"--help"});
        INFO("stdout: " << r.out << "stderr: " << r.err);
        CHECK(r.status == 0);
        CHECK(r.out.find("--extent-dir") != std::string::npos);
    }
}

// --storage-addrs walks one address's dup subtree per line of the file; the
// resume inside a key is the GET_BOTH_RANGE path, so batch_rows 7 against 30
// dups runs it ~4 times and the count must still be exact.
TEST_CASE("z6m_warm only_key walks exactly one address's dups, dup_count matches") {
    TempDb tmp{"onlykey"};
    const auto file = tmp.dir / "state.mdbx";
    make_addr_store(file);

    HostDb::Options ro{};
    ro.read_only = true;
    ro.map_size = 512ull << 20;
    auto db = HostDb::open(file, ro);
    REQUIRE(db.has_value());

    WarmOpts o;
    o.batch_rows = 7;
    o.renew_ms = 0;  // resume at every batch edge

    SECTION("each address counts only its own dups, across renewals") {
        for (int a = 0; a < 3; ++a) {
            const evmc::address addr = addr_at(a);
            o.only_key = std::vector<uint8_t>{addr.bytes, addr.bytes + 20};
            const auto r = warm_table(**db, "storage", o);
            REQUIRE(r.has_value());
            CHECK(r->rows == static_cast<uint64_t>(kAddrSlots[a]));
            CHECK(r->rows == plain_dups(**db, addr));
            CHECK_FALSE(r->capped);
        }
    }

    SECTION("an absent address walks zero rows") {
        const evmc::address none = addr_at(9);
        o.only_key = std::vector<uint8_t>{none.bytes, none.bytes + 20};
        const auto r = warm_table(**db, "storage", o);
        REQUIRE(r.has_value());
        CHECK(r->rows == 0);
    }

    SECTION("byte budget stops mid-address and says it capped") {
        const evmc::address addr = addr_at(0);
        WarmOpts cap = o;
        cap.batch_rows = 1;
        cap.max_bytes = 1;
        cap.only_key = std::vector<uint8_t>{addr.bytes, addr.bytes + 20};
        const auto r = warm_table(**db, "storage", cap);
        REQUIRE(r.has_value());
        CHECK(r->capped);
        CHECK(r->rows == 1);
    }

    SECTION("dup_count matches a plain NEXT_DUP loop") {
        for (int a = 0; a < 3; ++a) {
            const evmc::address addr = addr_at(a);
            const auto n = dup_count(**db, "storage",
                                     std::vector<uint8_t>{addr.bytes, addr.bytes + 20});
            REQUIRE(n.has_value());
            CHECK(*n == static_cast<uint64_t>(kAddrSlots[a]));
            CHECK(*n == plain_dups(**db, addr));
        }
        const evmc::address none = addr_at(9);
        const auto n =
            dup_count(**db, "storage", std::vector<uint8_t>{none.bytes, none.bytes + 20});
        REQUIRE(n.has_value());
        CHECK(*n == 0);
    }
}

// The CLI shapes: per-address lines, a skip note, the dry-run estimate and the
// capped summary.
TEST_CASE("z6m_warm --storage-addrs and --dry-run print per-address JSON") {
    if (!std::filesystem::exists(Z6M_WARM_BIN)) {
        WARN("z6m_warm not built at \"" Z6M_WARM_BIN "\": CLI address path not exercised");
        return;
    }
    TempDb tmp{"addrcli"};
    const auto file = tmp.dir / "state.mdbx";
    make_addr_store(file);
    const auto addrs = tmp.dir / "addrs.txt";
    {
        std::ofstream f{addrs};
        f << "# hot set\n\n" << addr_hex_str(addr_at(0)) << "\n" << addr_hex_str(addr_at(1))
          << "\n" << addr_hex_str(addr_at(2)) << "\n" << addr_hex_str(addr_at(9)) << "\n";
    }
    const std::string h0 = addr_hex_str(addr_at(0)), h1 = addr_hex_str(addr_at(1));
    const std::string h2 = addr_hex_str(addr_at(2)), h9 = addr_hex_str(addr_at(9));

    SECTION("--storage-addrs walks the list, skips the absent address") {
        const auto r =
            run_warm(tmp.dir, {"--db", file.string(), "--storage-addrs", addrs.string()});
        INFO("stdout: " << r.out << "stderr: " << r.err);
        CHECK(r.status == 0);
        CHECK(final_rows(r.out, h0) == 30);
        CHECK(final_rows(r.out, h1) == 10);
        CHECK(final_rows(r.out, h2) == 23);
        CHECK(r.out.find("\"addr\":\"" + h9 + "\",\"skipped\":true") != std::string::npos);
        CHECK(r.out.find("\"addresses\":4,\"rows\":63") != std::string::npos);
        CHECK(r.out.find("\"table\":") == std::string::npos);  // no table walk
        CHECK(r.out.find("\"capped\":false") != std::string::npos);
    }

    SECTION("--dry-run counts dups and estimates bytes, walking nothing") {
        const auto r = run_warm(tmp.dir, {"--db", file.string(), "--storage-addrs",
                                          addrs.string(), "--dry-run"});
        INFO("stdout: " << r.out << "stderr: " << r.err);
        CHECK(r.status == 0);
        CHECK(r.out.find("\"addr\":\"" + h0 + "\",\"dups\":30,\"est_bytes\":1920") !=
              std::string::npos);
        CHECK(r.out.find("\"addr\":\"" + h9 + "\",\"dups\":0,\"est_bytes\":0") !=
              std::string::npos);
        CHECK(r.out.find("\"addresses\":4,\"dups\":63,\"est_bytes\":4032,\"dry_run\":true") !=
              std::string::npos);
        CHECK(r.out.find("\"final\":true") == std::string::npos);  // nothing walked
    }

    SECTION("--max-gib caps mid-address and the summary says capped") {
        const auto r = run_warm(tmp.dir, {"--db", file.string(), "--storage-addrs",
                                          addrs.string(), "--max-gib", "1e-6"});
        INFO("stdout: " << r.out << "stderr: " << r.err);
        CHECK(r.status == 0);
        const uint64_t rows0 = final_rows(r.out, h0);
        CHECK(rows0 >= 1);
        CHECK(rows0 < 30);                              // stopped inside the first address
        CHECK(r.out.find("\"addr\":\"" + h1 + "\"") == std::string::npos);  // never reached
        CHECK(r.out.find("\"addresses\":4,") != std::string::npos);
        CHECK(r.out.find("\"capped\":true") != std::string::npos);
    }

    SECTION("--help lists the flags, --dry-run alone exits 2") {
        const auto h = run_warm(tmp.dir, {"--help"});
        CHECK(h.status == 0);
        CHECK(h.out.find("--storage-addrs") != std::string::npos);
        CHECK(h.out.find("--dry-run") != std::string::npos);
        const auto d = run_warm(tmp.dir, {"--db", file.string(), "--dry-run"});
        CHECK(d.status == 2);
        CHECK(d.err.find("--dry-run needs --storage-addrs") != std::string::npos);
    }
}
