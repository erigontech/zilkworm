// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// z6m_codefix: find and repair bytecode rows whose keccak256 no longer matches
// their key in a z6m store's "code" table (key = 32-byte code hash, value = raw
// code bytes, see HostDb::put_code / get_code).
//
//   z6m_codefix scan  <state.mdbx>                 read-only, whole table
//   z6m_codefix check <state.mdbx> <key> [<key>..] read-only, named rows
//   z6m_codefix fix   <state.mdbx> <key> <index> <old> <new> <backup> [--dry-run]
//
// fix opens the environment MDBX_EXCLUSIVE (refused while any other process
// has it open), checks the old byte and that keccak256 of the result equals the
// key, writes the old row to <backup> (fsync'd) and only then overwrites the row.

#include <fcntl.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <evmone_precompiles/keccak.hpp>
#include <mdbx.h>

namespace {

using Bytes = std::vector<uint8_t>;

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n + 2);
    s += "0x";
    for (size_t i = 0; i < n; ++i) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

int nib(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool parse_hex(const char* s, Bytes& out) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    const size_t n = std::strlen(s);
    if (n % 2 != 0) return false;
    out.clear();
    for (size_t i = 0; i < n; i += 2) {
        const int a = nib(s[i]), b = nib(s[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<uint8_t>((a << 4) | b));
    }
    return true;
}

bool hash_is(const uint8_t* data, size_t len, const uint8_t* key32) {
    const ethash::hash256 h = ethash::keccak256(data, len);
    return std::memcmp(h.bytes, key32, 32) == 0;
}

int fail(const char* what, int rc) {
    std::fprintf(stderr, "error: %s: %s (%d)\n", what, mdbx_strerror(rc), rc);
    return 2;
}

struct Env {
    MDBX_env* env = nullptr;
    ~Env() {
        if (env != nullptr) mdbx_env_close(env);
    }
};

int open_env(Env& e, const char* path, bool write) {
    int rc = mdbx_env_create(&e.env);
    if (rc != MDBX_SUCCESS) return fail("env_create", rc);
    rc = mdbx_env_set_option(e.env, MDBX_opt_max_db, 16);
    if (rc != MDBX_SUCCESS) return fail("max_db", rc);
    // No set_geometry: the file's own geometry and page size apply.
    unsigned flags = MDBX_NOSUBDIR;
    flags |= write ? MDBX_EXCLUSIVE : MDBX_RDONLY;
    rc = mdbx_env_open(e.env, path, static_cast<MDBX_env_flags_t>(flags), 0664);
    if (rc != MDBX_SUCCESS) return fail(write ? "env_open (exclusive, read-write)" : "env_open (read-only)", rc);
    return 0;
}

// Report every single-bit change of v that restores keccak(v) == key.
void bit_search(const uint8_t* key, const uint8_t* v, size_t len, std::vector<std::pair<size_t, int>>& hits) {
    Bytes buf(v, v + len);
    for (size_t i = 0; i < len; ++i) {
        for (int b = 0; b < 8; ++b) {
            buf[i] = static_cast<uint8_t>(buf[i] ^ (1u << b));
            if (hash_is(buf.data(), len, key)) hits.emplace_back(i, b);
            buf[i] = v[i];
        }
    }
}

void report_bad(const uint8_t* key, size_t klen, const uint8_t* v, size_t len) {
    const ethash::hash256 h = ethash::keccak256(v, len);
    std::printf("MISMATCH key=%s len=%zu keccak=%s\n", hex(key, klen).c_str(), len, hex(h.bytes, 32).c_str());
    if (klen != 32) {
        std::printf("  key is not 32 bytes; no bit search\n");
        return;
    }
    std::vector<std::pair<size_t, int>> hits;
    bit_search(key, v, len, hits);
    if (hits.empty()) std::printf("  no single-bit change restores the key\n");
    for (const auto& [i, b] : hits) {
        const uint8_t now = v[i], want = static_cast<uint8_t>(v[i] ^ (1u << b));
        std::printf("  RESTORE index=%zu bit=0x%02x stored=0x%02x correct=0x%02x (bit %s in store)\n", i, 1u << b, now,
                    want, (now & (1u << b)) ? "set" : "cleared");
    }
    std::fflush(stdout);
}

int cmd_scan(const char* path, const std::vector<Bytes>* only) {
    Env e;
    if (int r = open_env(e, path, false)) return r;
    MDBX_txn* t = nullptr;
    int rc = mdbx_txn_begin(e.env, nullptr, MDBX_TXN_RDONLY, &t);
    if (rc != MDBX_SUCCESS) return fail("txn_begin", rc);
    MDBX_dbi dbi = 0;
    rc = mdbx_dbi_open(t, "code", MDBX_DB_DEFAULTS, &dbi);
    if (rc != MDBX_SUCCESS) {
        mdbx_txn_abort(t);
        return fail("dbi_open code", rc);
    }
    MDBX_stat st{};
    if (mdbx_dbi_stat(t, dbi, &st, sizeof(st)) == MDBX_SUCCESS) {
        std::printf("code table: entries=%llu depth=%u branch=%llu leaf=%llu overflow=%llu psize=%u txnid=%llu\n",
                    static_cast<unsigned long long>(st.ms_entries), st.ms_depth,
                    static_cast<unsigned long long>(st.ms_branch_pages),
                    static_cast<unsigned long long>(st.ms_leaf_pages),
                    static_cast<unsigned long long>(st.ms_overflow_pages), st.ms_psize,
                    static_cast<unsigned long long>(mdbx_txn_id(t)));
        std::fflush(stdout);
    }
    uint64_t rows = 0, bad = 0, bytes = 0, empty = 0;
    if (only != nullptr) {
        for (const Bytes& k : *only) {
            MDBX_val kv{const_cast<uint8_t*>(k.data()), k.size()}, vv{};
            rc = mdbx_get(t, dbi, &kv, &vv);
            if (rc != MDBX_SUCCESS) {
                std::printf("ABSENT key=%s (%s)\n", hex(k.data(), k.size()).c_str(), mdbx_strerror(rc));
                ++bad;
                continue;
            }
            ++rows;
            const auto* v = static_cast<const uint8_t*>(vv.iov_base);
            if (k.size() == 32 && hash_is(v, vv.iov_len, k.data())) {
                std::printf("OK key=%s len=%zu\n", hex(k.data(), 32).c_str(), vv.iov_len);
            } else {
                ++bad;
                report_bad(k.data(), k.size(), v, vv.iov_len);
            }
        }
    } else {
        MDBX_cursor* c = nullptr;
        rc = mdbx_cursor_open(t, dbi, &c);
        if (rc != MDBX_SUCCESS) {
            mdbx_txn_abort(t);
            return fail("cursor_open", rc);
        }
        MDBX_val kv{}, vv{};
        for (rc = mdbx_cursor_get(c, &kv, &vv, MDBX_FIRST); rc == MDBX_SUCCESS;
             rc = mdbx_cursor_get(c, &kv, &vv, MDBX_NEXT)) {
            ++rows;
            bytes += vv.iov_len;
            if (vv.iov_len == 0) ++empty;
            const auto* k = static_cast<const uint8_t*>(kv.iov_base);
            const auto* v = static_cast<const uint8_t*>(vv.iov_base);
            if (kv.iov_len != 32 || !hash_is(v, vv.iov_len, k)) {
                ++bad;
                report_bad(k, kv.iov_len, v, vv.iov_len);
            }
            if (rows % 500000 == 0) {
                std::fprintf(stderr, "... %llu rows, %llu bad\n", static_cast<unsigned long long>(rows),
                             static_cast<unsigned long long>(bad));
            }
        }
        mdbx_cursor_close(c);
        if (rc != MDBX_NOTFOUND) {
            mdbx_txn_abort(t);
            return fail("cursor walk", rc);
        }
    }
    mdbx_txn_abort(t);
    std::printf("checked rows=%llu bytes=%llu empty=%llu mismatches=%llu\n", static_cast<unsigned long long>(rows),
                static_cast<unsigned long long>(bytes), static_cast<unsigned long long>(empty),
                static_cast<unsigned long long>(bad));
    return bad == 0 ? 0 : 1;
}

int cmd_fix(const char* path, const char* key_s, const char* idx_s, const char* old_s, const char* new_s,
            const char* backup, bool dry) {
    Bytes key, ob, nb;
    if (!parse_hex(key_s, key) || key.size() != 32) {
        std::fprintf(stderr, "error: key must be 32 bytes of hex\n");
        return 2;
    }
    if (!parse_hex(old_s, ob) || ob.size() != 1 || !parse_hex(new_s, nb) || nb.size() != 1) {
        std::fprintf(stderr, "error: old and new must be one hex byte each (e.g. 0x67)\n");
        return 2;
    }
    char* end = nullptr;
    errno = 0;
    const unsigned long long idx = std::strtoull(idx_s, &end, 10);
    if (errno != 0 || end == idx_s || *end != '\0') {
        std::fprintf(stderr, "error: bad index\n");
        return 2;
    }

    Env e;
    if (int r = open_env(e, path, true)) return r;
    MDBX_txn* t = nullptr;
    int rc = mdbx_txn_begin(e.env, nullptr, MDBX_TXN_READWRITE, &t);
    if (rc != MDBX_SUCCESS) return fail("txn_begin rw", rc);
    MDBX_dbi dbi = 0;
    rc = mdbx_dbi_open(t, "code", MDBX_DB_DEFAULTS, &dbi);
    if (rc != MDBX_SUCCESS) {
        mdbx_txn_abort(t);
        return fail("dbi_open code", rc);
    }
    MDBX_val kv{key.data(), key.size()}, vv{};
    rc = mdbx_get(t, dbi, &kv, &vv);
    if (rc != MDBX_SUCCESS) {
        mdbx_txn_abort(t);
        return fail("get row", rc);
    }
    const Bytes old_row(static_cast<const uint8_t*>(vv.iov_base),
                        static_cast<const uint8_t*>(vv.iov_base) + vv.iov_len);
    std::printf("row key=%s len=%zu\n", hex(key.data(), 32).c_str(), old_row.size());
    if (hash_is(old_row.data(), old_row.size(), key.data())) {
        std::fprintf(stderr, "error: row already hashes to its key; nothing to fix\n");
        mdbx_txn_abort(t);
        return 3;
    }
    if (idx >= old_row.size()) {
        std::fprintf(stderr, "error: index %llu out of range (len %zu)\n", idx, old_row.size());
        mdbx_txn_abort(t);
        return 3;
    }
    if (old_row[idx] != ob[0]) {
        std::fprintf(stderr, "error: byte %llu is 0x%02x, expected 0x%02x\n", idx, old_row[idx], ob[0]);
        mdbx_txn_abort(t);
        return 3;
    }
    Bytes new_row = old_row;
    new_row[idx] = nb[0];
    if (!hash_is(new_row.data(), new_row.size(), key.data())) {
        std::fprintf(stderr, "error: keccak of the changed row does not equal the key; refusing\n");
        mdbx_txn_abort(t);
        return 3;
    }
    std::printf("verified: byte %llu 0x%02x -> 0x%02x makes keccak256(code) == key\n", idx, ob[0], nb[0]);
    if (dry) {
        std::printf("dry run: no backup written, nothing changed\n");
        mdbx_txn_abort(t);
        return 0;
    }

    // Backup first: raw old value, fsync'd, refusing to overwrite a file.
    const int fd = ::open(backup, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0) {
        std::fprintf(stderr, "error: create backup %s: %s\n", backup, std::strerror(errno));
        mdbx_txn_abort(t);
        return 2;
    }
    size_t off = 0;
    while (off < old_row.size()) {
        const ssize_t w = ::write(fd, old_row.data() + off, old_row.size() - off);
        if (w <= 0) {
            std::fprintf(stderr, "error: write backup: %s\n", std::strerror(errno));
            ::close(fd);
            mdbx_txn_abort(t);
            return 2;
        }
        off += static_cast<size_t>(w);
    }
    if (::fsync(fd) != 0 || ::close(fd) != 0) {
        std::fprintf(stderr, "error: fsync/close backup: %s\n", std::strerror(errno));
        mdbx_txn_abort(t);
        return 2;
    }
    std::printf("backup: %s (%zu bytes, raw old value)\n", backup, old_row.size());

    MDBX_val nv{new_row.data(), new_row.size()};
    rc = mdbx_put(t, dbi, &kv, &nv, MDBX_CURRENT);
    if (rc != MDBX_SUCCESS) {
        mdbx_txn_abort(t);
        return fail("put", rc);
    }
    rc = mdbx_txn_commit(t);
    if (rc != MDBX_SUCCESS) return fail("commit", rc);
    rc = mdbx_env_sync_ex(e.env, true, false);
    if (rc != MDBX_SUCCESS && rc != MDBX_RESULT_TRUE) return fail("env_sync", rc);

    // Read back in a fresh transaction.
    rc = mdbx_txn_begin(e.env, nullptr, MDBX_TXN_RDONLY, &t);
    if (rc != MDBX_SUCCESS) return fail("txn_begin verify", rc);
    MDBX_val rv{};
    rc = mdbx_get(t, dbi, &kv, &rv);
    const bool ok = rc == MDBX_SUCCESS && rv.iov_len == new_row.size() &&
                    hash_is(static_cast<const uint8_t*>(rv.iov_base), rv.iov_len, key.data());
    mdbx_txn_abort(t);
    std::printf("%s: committed; read-back keccak %s the key\n", ok ? "FIXED" : "ERROR", ok ? "equals" : "does NOT equal");
    return ok ? 0 : 4;
}

// Test fixture only: a fresh store at <path> (must not exist) holding three
// code rows, one good and two with a corrupted byte (one repairable by a
// single bit, one not).
int cmd_mktest(const char* path) {
    if (::access(path, F_OK) == 0) {
        std::fprintf(stderr, "error: %s exists\n", path);
        return 2;
    }
    MDBX_env* env = nullptr;
    int rc = mdbx_env_create(&env);
    if (rc != MDBX_SUCCESS) return fail("env_create", rc);
    mdbx_env_set_option(env, MDBX_opt_max_db, 16);
    rc = mdbx_env_open(env, path, MDBX_NOSUBDIR, 0664);
    if (rc != MDBX_SUCCESS) return fail("env_open", rc);
    MDBX_txn* t = nullptr;
    mdbx_txn_begin(env, nullptr, MDBX_TXN_READWRITE, &t);
    MDBX_dbi dbi = 0;
    rc = mdbx_dbi_open(t, "code", MDBX_CREATE, &dbi);
    if (rc != MDBX_SUCCESS) return fail("dbi_open", rc);
    for (int n = 0; n < 3; ++n) {
        Bytes code(1637);
        for (size_t i = 0; i < code.size(); ++i) code[i] = static_cast<uint8_t>((i * 31 + static_cast<size_t>(n) * 7) & 0xff);
        code[1609] = 0x6f;
        const ethash::hash256 h = ethash::keccak256(code.data(), code.size());
        if (n == 1) code[1609] = 0x67;
        if (n == 2) code[100] = static_cast<uint8_t>(code[100] ^ 0x81);
        MDBX_val kv{const_cast<uint8_t*>(h.bytes), 32}, vv{code.data(), code.size()};
        rc = mdbx_put(t, dbi, &kv, &vv, MDBX_NOOVERWRITE);
        if (rc != MDBX_SUCCESS) return fail("put", rc);
        std::printf("row %d key=%s\n", n, hex(h.bytes, 32).c_str());
    }
    rc = mdbx_txn_commit(t);
    mdbx_env_close(env);
    return rc == MDBX_SUCCESS ? 0 : fail("commit", rc);
}

void usage() {
    std::fprintf(stderr,
                 "usage:\n"
                 "  z6m_codefix scan  <state.mdbx>\n"
                 "  z6m_codefix check <state.mdbx> <key> [<key> ...]\n"
                 "  z6m_codefix fix   <state.mdbx> <key> <index> <old> <new> <backup> [--dry-run]\n");
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        usage();
        return 2;
    }
    const std::string cmd = argv[1];
    if (cmd == "scan" && argc == 3) return cmd_scan(argv[2], nullptr);
    if (cmd == "mktest" && argc == 3) return cmd_mktest(argv[2]);
    if (cmd == "check" && argc >= 4) {
        std::vector<Bytes> keys;
        for (int i = 3; i < argc; ++i) {
            Bytes k;
            if (!parse_hex(argv[i], k)) {
                std::fprintf(stderr, "error: bad key %s\n", argv[i]);
                return 2;
            }
            keys.push_back(std::move(k));
        }
        return cmd_scan(argv[2], &keys);
    }
    if (cmd == "fix" && (argc == 8 || (argc == 9 && std::string(argv[8]) == "--dry-run"))) {
        return cmd_fix(argv[2], argv[3], argv[4], argv[5], argv[6], argv[7], argc == 9);
    }
    usage();
    return 2;
}
