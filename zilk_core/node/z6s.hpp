// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The .z6s container: one self-describing file of checksummed sections.
// See docs/host-exec/design-state-checkpoint-format.md and impl/09 §9.1.
//
// A checkpoint ("Z6SN") and a diff ("Z6SD") are the same container with
// different section kinds. The header names the chain, the block (and for a
// diff the block the change starts after), the block hash and the state root
// the sections are claimed against; every section carries its byte length,
// its record count and its SHA-256, so a truncated or altered file is caught
// section by section before anything is imported.
//
// Layout (all integers little-endian):
//
//   +0     magic[4] "Z6SN" | "Z6SD"
//   +4     u32 version (2)
//   +8     u32 flags
//   +12    u64 chain_id
//   +20    u64 block_number      checkpoint block, or a diff's to_block
//   +28    u64 from_block        0 for a checkpoint; a diff covers (from, to]
//   +36    u64 timestamp         the block's
//   +44    block_hash[32]
//   +76    state_root[32]        at block_number
//   +108   u64 meta_off | u32 meta_len     metadata JSON, written last
//   +120   u32 n_sections
//   +124   SectionEntry[kMaxSections]      {char kind[4], u64 off, u64 len, u64 count, u8 sha256[32]}
//   +1084  (padding to 8)
//   +1088  section bodies, each starting 8-byte aligned, then the metadata
//
// The writer streams: a section is opened, records are appended (hashed as
// they go, so a 100 GB section is never held), and closed; the table and the
// header are patched at the end. The reader maps the file and hands out views.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host::z6s {

constexpr uint32_t kVersion = 2;
constexpr size_t kMaxSections = 16;
constexpr size_t kEntryBytes = 4 + 8 + 8 + 8 + 32;        // 60
constexpr size_t kHeaderBytes = 1088;                      // 124 + 16 * 60 = 1084, padded to 8

//! Section kinds. Four ASCII bytes, compared as such.
namespace kind {
    // v1 (impl/09 §9.1), plain key order
    constexpr std::string_view kAcct = "ACCT";   //!< addr[20] ‖ AccountRow-encoded
    constexpr std::string_view kStor = "STOR";   //!< addr[20] ‖ slot[32] ‖ len:u8 ‖ value
    constexpr std::string_view kCode = "CODE";   //!< code_hash[32] ‖ len:u32 ‖ bytecode, by code_hash
    constexpr std::string_view kHdrs = "HDRS";   //!< num:u64 ‖ len:u32 ‖ header RLP, by number
    // v2, keccak order with proofs (the checkpoint)
    constexpr std::string_view kAcctRange = "ACCR";  //!< account ranges, checkpoint.hpp
    constexpr std::string_view kStorRange = "STRR";  //!< storage ranges, checkpoint.hpp
    constexpr std::string_view kPreimAddr = "PREA";  //!< keccak(addr)[32] ‖ addr[20], by hash
    constexpr std::string_view kPreimSlot = "PRES";  //!< keccak(slot)[32] ‖ slot[32], by hash
    // v2, the diff (bal.hpp)
    constexpr std::string_view kBal = "BAL ";    //!< one EIP-7928 block access list per block, in block order
    constexpr std::string_view kBalX = "BALX";   //!< one collapsed access list for the whole range
}  // namespace kind

//! A checkpoint's header fields, "Z6SN"; a diff's, "Z6SD" (from_block set).
struct Header {
    std::array<char, 4> magic{{'Z', '6', 'S', 'N'}};
    uint32_t flags{0};
    uint64_t chain_id{0};
    uint64_t block_number{0};
    uint64_t from_block{0};
    uint64_t timestamp{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 state_root{};

    bool is_checkpoint() const noexcept { return magic == std::array<char, 4>{{'Z', '6', 'S', 'N'}}; }
    bool is_diff() const noexcept { return magic == std::array<char, 4>{{'Z', '6', 'S', 'D'}}; }
};

//! Header flags.
constexpr uint32_t kFlagUnproven = 1u << 0;  //!< range sections carry no proofs (a flat-only producer)
constexpr uint32_t kFlagNoPreimages = 1u << 1;  //!< PREA/PRES omitted (trie-only consumer)

struct SectionEntry {
    std::array<char, 4> kind{};
    uint64_t off{0};     //!< absolute file offset of the body
    uint64_t len{0};     //!< body bytes
    uint64_t count{0};   //!< records, as the producer counts them
    std::array<uint8_t, 32> sha256{};

    std::string_view kind_view() const noexcept { return {kind.data(), 4}; }
};

//! Incremental SHA-256 (FIPS 180-4), for sections hashed as they stream.
class Sha256 {
  public:
    Sha256() noexcept { reset(); }
    void reset() noexcept;
    void update(const uint8_t* p, size_t n) noexcept;
    void finish(uint8_t out[32]) noexcept;
    static std::array<uint8_t, 32> of(std::span<const uint8_t> data) noexcept;

  private:
    void block_(const uint8_t* p) noexcept;
    uint32_t h_[8];
    uint8_t buf_[64];
    size_t buf_len_{0};
    uint64_t total_{0};
};

//! Streams a container to disk. Sections are written one at a time, in call
//! order; nothing is held beyond a write buffer.
class Writer {
  public:
    Writer() = default;
    ~Writer();
    Writer(const Writer&) = delete;
    Writer& operator=(const Writer&) = delete;

    //! Create the file and reserve the header. The header's fields may still
    //! change until close(); `h` is what close() writes unless set_header()
    //! replaces it.
    Result<void> open(const std::filesystem::path&, const Header& h);
    void set_header(const Header& h) { header_ = h; }

    //! Open a section. Fails if one is open or kMaxSections are written.
    Result<void> begin_section(std::string_view kind);
    //! Append record bytes to the open section.
    void put(const uint8_t* p, size_t n);
    void put(std::span<const uint8_t> b) { put(b.data(), b.size()); }
    //! Close the open section, recording its record count.
    Result<void> end_section(uint64_t count);

    //! Write the metadata, the section table and the header; sync; close.
    //! `metadata` is JSON text (self-describing: producer, generated_at, ...).
    Result<void> close(std::string_view metadata);

    bool ok() const noexcept { return f_ != nullptr && !failed_; }
    uint64_t bytes_written() const noexcept { return pos_; }
    const std::vector<SectionEntry>& sections() const noexcept { return entries_; }

  private:
    bool flush_();
    bool write_at_(uint64_t off, const uint8_t* p, size_t n);
    bool pad_to_8_();

    static constexpr size_t kFlush = 1u << 20;
    std::FILE* f_{nullptr};
    std::filesystem::path path_;
    Header header_{};
    std::vector<SectionEntry> entries_;
    std::vector<uint8_t> buf_;
    uint64_t pos_{0};        //!< file position after what is buffered
    bool in_section_{false};
    Sha256 hash_;
    uint64_t section_start_{0};
    bool failed_{false};
    bool closed_{false};
};

//! Maps a container read-only and hands out views into it. The sections are
//! not verified on open: verify() is explicit, because hashing a 100 GB
//! section is a decision, not a side effect of looking at the header.
class Reader {
  public:
    Reader() = default;
    ~Reader();
    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;

    //! Map the file; parse and sanity-check the header and the section table
    //! (magic, version, entries inside the file, metadata inside the file).
    Result<void> open(const std::filesystem::path&);

    const Header& header() const noexcept { return header_; }
    std::string_view metadata() const noexcept { return meta_; }
    const std::vector<SectionEntry>& sections() const noexcept { return entries_; }

    //! The entry for a kind, if present (the first, if a producer wrote several).
    const SectionEntry* find(std::string_view kind) const noexcept;
    //! The body of an entry as a view into the mapping.
    std::span<const uint8_t> body(const SectionEntry&) const noexcept;

    //! Recompute an entry's SHA-256 over its body and compare.
    bool verify(const SectionEntry&) const noexcept;
    //! verify() every section; the first failing kind, or nullopt when all pass.
    std::optional<std::string> verify_all() const;
    //! One pass over the mapping (1 MiB steps) that feeds a whole-file SHA-256
    //! and, for the bytes inside each section's [off, off+len), that section's
    //! hash. True only when the whole-file digest equals `whole` AND every
    //! section's digest equals its entry's: verify_all() and a file checksum
    //! for one read of the data, for a chunk file listed in a manifest.
    bool verify_file(const std::array<uint8_t, 32>& whole) const noexcept;

    uint64_t file_size() const noexcept { return size_; }

  private:
    //! The descriptor is closed once the file is mapped (the mapping outlives
    //! it), so a hundred open Readers hold no fds.
    int fd_{-1};
    const uint8_t* map_{nullptr};
    uint64_t size_{0};
    Header header_{};
    std::vector<SectionEntry> entries_;
    std::string meta_;
};

//! SHA-256 of a whole file, read in 1 MiB steps. What a chunk manifest
//! records per file: it cannot be streamed by the Writer, whose close()
//! patches the header at offset 0 last.
Result<std::array<uint8_t, 32>> sha256_file(const std::filesystem::path&);

//! Record helpers shared by producers and consumers of section bodies.
inline void put_u32_le(uint32_t v, uint8_t* o) noexcept {
    for (int i = 0; i < 4; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
}
inline void put_u64_le(uint64_t v, uint8_t* o) noexcept {
    for (int i = 0; i < 8; ++i) o[i] = static_cast<uint8_t>(v >> (8 * i));
}
inline uint32_t get_u32_le(const uint8_t* p) noexcept {
    uint32_t v = 0;
    for (int i = 3; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}
inline uint64_t get_u64_le(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    return v;
}

//! A cursor over length-prefixed records in a section body. Each record is
//! `len:u32 ‖ bytes`; a producer that frames its records this way lets every
//! consumer skip what it does not understand.
class RecordCursor {
  public:
    explicit RecordCursor(std::span<const uint8_t> body) noexcept : body_{body} {}
    //! The next record, or nullopt at the end (or on a frame that overruns the
    //! body, which the caller distinguishes with truncated()).
    std::optional<std::span<const uint8_t>> next() noexcept;
    bool truncated() const noexcept { return truncated_; }
    uint64_t offset() const noexcept { return pos_; }

  private:
    std::span<const uint8_t> body_;
    uint64_t pos_{0};
    bool truncated_{false};
};

//! Frame one record for RecordCursor.
inline void put_record(Writer& w, std::span<const uint8_t> rec) {
    uint8_t len[4];
    put_u32_le(static_cast<uint32_t>(rec.size()), len);
    w.put(len, 4);
    w.put(rec);
}

}  // namespace zilkworm::host::z6s

#endif  // HOST_EXEC
