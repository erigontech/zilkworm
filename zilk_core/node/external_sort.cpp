// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "external_sort.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <memory>
#include <queue>
#include <string>

namespace zilkworm::host {

namespace {

    //! One run being merged: a buffered reader over a spill file.
    struct RunReader {
        std::FILE* f{nullptr};
        std::vector<uint8_t> block;
        size_t rec_len{0};
        size_t have{0};    // records currently in `block`
        size_t cursor{0};  // next record index
        bool eof{false};

        bool refill() {
            if (eof) return false;
            const size_t want = block.size() / rec_len;
            const size_t got = std::fread(block.data(), rec_len, want, f);
            have = got;
            cursor = 0;
            if (got < want) eof = true;
            return got > 0;
        }
        const uint8_t* peek() {
            if (cursor >= have && !refill()) return nullptr;
            return block.data() + cursor * rec_len;
        }
        void pop() { ++cursor; }
        ~RunReader() {
            if (f != nullptr) std::fclose(f);
        }
    };

}  // namespace

ExternalSorter::ExternalSorter(std::filesystem::path tmp_dir, size_t record_len, size_t key_len,
                               size_t buffer_bytes)
    : tmp_dir_{std::move(tmp_dir)}, rec_len_{record_len}, key_len_{key_len} {
    max_records_ = buffer_bytes / (record_len == 0 ? 1 : record_len);
    if (max_records_ == 0) max_records_ = 1;
    buf_.resize(max_records_ * rec_len_);
}

ExternalSorter::~ExternalSorter() {
    std::error_code ec;
    for (const auto& p : run_paths_) std::filesystem::remove(p, ec);
}

Result<void> ExternalSorter::add(const uint8_t* record) {
    if (in_buf_ == max_records_) {
        if (auto r = spill(); !r) return r;
    }
    std::memcpy(buf_.data() + in_buf_ * rec_len_, record, rec_len_);
    ++in_buf_;
    ++total_;
    return {};
}

Result<void> ExternalSorter::spill() {
    if (in_buf_ == 0) return {};

    // Sort an index rather than the records: a record is up to ~150 bytes and
    // std::sort would move it O(n log n) times.
    std::vector<uint32_t> idx(in_buf_);
    for (uint32_t i = 0; i < in_buf_; ++i) idx[i] = i;
    const uint8_t* base = buf_.data();
    const size_t rl = rec_len_, kl = key_len_;
    std::sort(idx.begin(), idx.end(), [base, rl, kl](uint32_t a, uint32_t b) {
        return std::memcmp(base + a * rl, base + b * rl, kl) < 0;
    });

    std::error_code ec;
    std::filesystem::create_directories(tmp_dir_, ec);
    auto path = tmp_dir_ / ("run_" + std::to_string(run_paths_.size()) + ".bin");
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (f == nullptr) return std::unexpected(Error::kDbIo);

    // Write through a modest staging buffer: one fwrite per record is dominated
    // by call overhead at these record counts.
    std::vector<uint8_t> out;
    out.reserve(std::min<size_t>(in_buf_, 4096) * rec_len_);
    bool failed = false;
    for (size_t i = 0; i < in_buf_ && !failed; ++i) {
        out.insert(out.end(), base + idx[i] * rl, base + idx[i] * rl + rl);
        if (out.size() >= 4096 * rec_len_) {
            if (std::fwrite(out.data(), 1, out.size(), f) != out.size()) failed = true;
            out.clear();
        }
    }
    if (!failed && !out.empty()) {
        if (std::fwrite(out.data(), 1, out.size(), f) != out.size()) failed = true;
    }
    if (std::fclose(f) != 0) failed = true;
    if (failed) {
        std::filesystem::remove(path, ec);
        return std::unexpected(Error::kDbIo);
    }

    run_paths_.push_back(std::move(path));
    in_buf_ = 0;
    return {};
}

Result<void> ExternalSorter::merge(const std::function<void(const uint8_t*)>& cb) {
    // Everything still in memory: sort and emit, no file ever created. This is
    // the common case for storage tries, which are small.
    if (run_paths_.empty()) {
        std::vector<uint32_t> idx(in_buf_);
        for (uint32_t i = 0; i < in_buf_; ++i) idx[i] = i;
        const uint8_t* base = buf_.data();
        const size_t rl = rec_len_, kl = key_len_;
        std::sort(idx.begin(), idx.end(), [base, rl, kl](uint32_t a, uint32_t b) {
            return std::memcmp(base + a * rl, base + b * rl, kl) < 0;
        });
        for (size_t i = 0; i < in_buf_; ++i) cb(base + idx[i] * rl);
        return {};
    }

    if (auto r = spill(); !r) return r;

    std::vector<std::unique_ptr<RunReader>> readers;
    readers.reserve(run_paths_.size());
    for (const auto& p : run_paths_) {
        auto rr = std::make_unique<RunReader>();
        rr->f = std::fopen(p.c_str(), "rb");
        if (rr->f == nullptr) return std::unexpected(Error::kDbIo);
        rr->rec_len = rec_len_;
        rr->block.resize(std::max<size_t>(1, 64 * 1024 / rec_len_) * rec_len_);
        readers.push_back(std::move(rr));
    }

    const size_t kl = key_len_;
    auto worse = [&](size_t a, size_t b) {
        return std::memcmp(readers[a]->peek(), readers[b]->peek(), kl) > 0;
    };
    std::priority_queue<size_t, std::vector<size_t>, decltype(worse)> heap{worse};
    for (size_t i = 0; i < readers.size(); ++i) {
        if (readers[i]->peek() != nullptr) heap.push(i);
    }
    while (!heap.empty()) {
        const size_t i = heap.top();
        heap.pop();
        cb(readers[i]->peek());
        readers[i]->pop();
        if (readers[i]->peek() != nullptr) heap.push(i);
    }
    return {};
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
