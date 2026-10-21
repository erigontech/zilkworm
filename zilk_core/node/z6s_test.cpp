// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include <catch2/catch_test_macros.hpp>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/z6s.hpp>

using namespace zilkworm::host;
using namespace zilkworm::host::z6s;

namespace {

struct TempFile {
    std::filesystem::path path;
    TempFile() {
        char tmpl[] = "/tmp/z6s_test_XXXXXX";
        const int fd = ::mkstemp(tmpl);
        REQUIRE(fd >= 0);
        ::close(fd);
        path = tmpl;
    }
    ~TempFile() { std::filesystem::remove(path); }
};

std::string hex(std::span<const uint8_t> b) { return silkworm::to_hex(silkworm::ByteView{b.data(), b.size()}); }

}  // namespace

TEST_CASE("z6s: SHA-256 matches the FIPS vectors, one-shot and streamed") {
    const std::string abc = "abc";
    CHECK(hex(Sha256::of({reinterpret_cast<const uint8_t*>(abc.data()), abc.size()})) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(hex(Sha256::of({})) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const std::string two = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    CHECK(hex(Sha256::of({reinterpret_cast<const uint8_t*>(two.data()), two.size()})) ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    // A million 'a', fed in odd-sized pieces so every buffer path runs.
    Sha256 s;
    std::vector<uint8_t> chunk(997, 'a');
    size_t left = 1'000'000;
    while (left != 0) {
        const size_t n = std::min(left, chunk.size());
        s.update(chunk.data(), n);
        left -= n;
    }
    uint8_t out[32];
    s.finish(out);
    CHECK(hex({out, 32}) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

TEST_CASE("z6s: a container round-trips its header, sections and metadata") {
    TempFile f;
    Header h;
    h.chain_id = 1;
    h.block_number = 26'000'000;
    h.timestamp = 1'760'000'000;
    h.block_hash.bytes[0] = 0xab;
    h.state_root.bytes[31] = 0xcd;
    h.flags = kFlagUnproven;

    std::vector<uint8_t> big(3 * 1024 * 1024 + 17);
    for (size_t i = 0; i < big.size(); ++i) big[i] = static_cast<uint8_t>(i * 7 + 3);

    {
        Writer w;
        REQUIRE(w.open(f.path, h).has_value());
        REQUIRE(w.begin_section(kind::kCode).has_value());
        put_record(w, std::span<const uint8_t>{big.data(), 5});
        put_record(w, std::span<const uint8_t>{big.data(), 0});
        put_record(w, big);
        REQUIRE(w.end_section(3).has_value());
        REQUIRE(w.begin_section(kind::kHdrs).has_value());  // an empty section is legal
        REQUIRE(w.end_section(0).has_value());
        REQUIRE(w.begin_section(kind::kPreimAddr).has_value());
        w.put(big.data(), 1000);
        REQUIRE(w.end_section(1).has_value());
        // No nesting, no fifth-byte kinds.
        CHECK_FALSE(w.begin_section("TOOLONG").has_value());
        REQUIRE(w.close("{\"producer\":\"z6s_test\"}").has_value());
    }

    Reader r;
    REQUIRE(r.open(f.path).has_value());
    CHECK(r.header().is_checkpoint());
    CHECK(r.header().chain_id == 1);
    CHECK(r.header().block_number == 26'000'000);
    CHECK(r.header().from_block == 0);
    CHECK(r.header().timestamp == 1'760'000'000);
    CHECK(r.header().block_hash.bytes[0] == 0xab);
    CHECK(r.header().state_root.bytes[31] == 0xcd);
    CHECK(r.header().flags == kFlagUnproven);
    CHECK(r.metadata() == "{\"producer\":\"z6s_test\"}");
    REQUIRE(r.sections().size() == 3);
    CHECK(r.sections()[0].off % 8 == 0);
    CHECK(r.sections()[1].off % 8 == 0);
    CHECK(r.sections()[2].off % 8 == 0);
    CHECK(r.find("HDRS") != nullptr);
    CHECK(r.find("HDRS")->len == 0);
    CHECK(r.find("NOPE") == nullptr);
    CHECK_FALSE(r.verify_all().has_value());

    const auto* code = r.find(kind::kCode);
    REQUIRE(code != nullptr);
    CHECK(code->count == 3);
    CHECK(code->len == 4 + 5 + 4 + 0 + 4 + big.size());
    RecordCursor c{r.body(*code)};
    auto a = c.next();
    REQUIRE(a);
    CHECK(a->size() == 5);
    auto b = c.next();
    REQUIRE(b);
    CHECK(b->empty());
    auto d = c.next();
    REQUIRE(d);
    CHECK(d->size() == big.size());
    CHECK(std::memcmp(d->data(), big.data(), big.size()) == 0);
    CHECK_FALSE(c.next());
    CHECK_FALSE(c.truncated());

    const auto* pre = r.find(kind::kPreimAddr);
    REQUIRE(pre != nullptr);
    CHECK(pre->len == 1000);
    CHECK(r.verify(*pre));
}

TEST_CASE("z6s: a diff header carries from_block and the D magic") {
    TempFile f;
    Header h;
    h.magic = {{'Z', '6', 'S', 'D'}};
    h.chain_id = 1;
    h.from_block = 100;
    h.block_number = 164;
    {
        Writer w;
        REQUIRE(w.open(f.path, h).has_value());
        REQUIRE(w.begin_section(kind::kBalX).has_value());
        REQUIRE(w.end_section(0).has_value());
        REQUIRE(w.close("{}").has_value());
    }
    Reader r;
    REQUIRE(r.open(f.path).has_value());
    CHECK(r.header().is_diff());
    CHECK_FALSE(r.header().is_checkpoint());
    CHECK(r.header().from_block == 100);
    CHECK(r.header().block_number == 164);
}

TEST_CASE("z6s: a flipped byte fails exactly its section; a truncated file fails to open") {
    TempFile f;
    {
        Writer w;
        REQUIRE(w.open(f.path, Header{}).has_value());
        REQUIRE(w.begin_section(kind::kAcct).has_value());
        std::vector<uint8_t> a(5000, 1);
        w.put(a.data(), a.size());
        REQUIRE(w.end_section(1).has_value());
        REQUIRE(w.begin_section(kind::kStor).has_value());
        std::vector<uint8_t> b(5000, 2);
        w.put(b.data(), b.size());
        REQUIRE(w.end_section(1).has_value());
        REQUIRE(w.close("{}").has_value());
    }
    uint64_t stor_off = 0;
    {
        Reader r;
        REQUIRE(r.open(f.path).has_value());
        CHECK_FALSE(r.verify_all().has_value());
        stor_off = r.find(kind::kStor)->off;
    }
    {
        std::fstream fs{f.path, std::ios::in | std::ios::out | std::ios::binary};
        fs.seekp(static_cast<std::streamoff>(stor_off + 1234));
        fs.put(static_cast<char>(0x55));
    }
    {
        Reader r;
        REQUIRE(r.open(f.path).has_value());
        CHECK(r.verify(*r.find(kind::kAcct)));
        CHECK_FALSE(r.verify(*r.find(kind::kStor)));
        CHECK(r.verify_all() == std::optional<std::string>{"STOR"});
    }
    std::filesystem::resize_file(f.path, stor_off + 100);
    {
        Reader r;
        CHECK_FALSE(r.open(f.path).has_value());  // the table points past the end
    }
}

TEST_CASE("z6s: a writer that never closed leaves no file behind") {
    TempFile f;
    {
        Writer w;
        REQUIRE(w.open(f.path, Header{}).has_value());
        REQUIRE(w.begin_section(kind::kAcct).has_value());
    }
    CHECK_FALSE(std::filesystem::exists(f.path));
}

TEST_CASE("z6s: a record cursor reports a frame that overruns the body") {
    uint8_t body[6] = {10, 0, 0, 0, 1, 2};  // claims 10 bytes, has 2
    RecordCursor c{std::span<const uint8_t>{body, 6}};
    CHECK_FALSE(c.next());
    CHECK(c.truncated());
}

#endif  // HOST_EXEC
