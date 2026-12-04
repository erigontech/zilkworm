// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "witness_dump.hpp"

#include <cerrno>
#include <chrono>
#include <cstring>
#include <system_error>

#include <fcntl.h>
#include <unistd.h>

#include <zilk_core/core/common/util.hpp>  // to_hex
#include <zilk_core/node/witness_store.hpp>  // witness_block
#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {

    void log_line(const std::string& msg) noexcept {
        try {
            sys_println(msg);
        } catch (...) {
        }
    }

    bool write_all(int fd, const uint8_t* p, size_t n) {
        while (n > 0) {
            const ssize_t w = ::write(fd, p, n);
            if (w < 0) {
                if (errno == EINTR) continue;
                return false;
            }
            p += w;
            n -= static_cast<size_t>(w);
        }
        return true;
    }

    std::optional<uint64_t> block_of(const std::filesystem::path& p) {
        if (p.extension() != ".mfbd") return std::nullopt;
        const std::string s = p.stem().string();
        if (s.empty() || s.size() > 19 || s.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
        return std::stoull(s);
    }

    std::string hash_hex(const evmc::bytes32& h) { return silkworm::to_hex(ByteView{h.bytes, 32}, true); }

}  // namespace

WitnessDump::WitnessDump(std::filesystem::path dir, size_t keep) : dir_{std::move(dir)}, keep_{keep < 1 ? 1 : keep} {
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    for (std::filesystem::directory_iterator it{dir_, ec}, end; !ec && it != end; it.increment(ec)) {
        const auto& p = it->path();
        const std::string name = p.filename().string();
        if (name.starts_with('.') && name.ends_with(".tmp")) {
            std::error_code rm;
            std::filesystem::remove(p, rm);  // a write cut short by a kill
        } else if (const auto n = block_of(p)) {
            files_[*n] = evmc::bytes32{};
        }
    }
    index_fd_ = ::open((dir_ / "index.jsonl").c_str(), O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (index_fd_ < 0) {
        log_line("{\"witness_dump\":\"index open failed\",\"dir\":\"" + dir_.string() + "\",\"errno\":" +
                 std::to_string(errno) + "}");
    }
    while (files_.size() > keep_) {
        std::error_code rm;
        std::filesystem::remove(dir_ / (std::to_string(files_.begin()->first) + ".mfbd"), rm);
        files_.erase(files_.begin());
    }
}

WitnessDump::~WitnessDump() {
    if (index_fd_ >= 0) ::close(index_fd_);
}

void WitnessDump::index_line(const std::string& line) {
    // One write per line: O_APPEND keeps a line whole beside other appenders.
    if (index_fd_ < 0 || !write_all(index_fd_, reinterpret_cast<const uint8_t*>(line.data()), line.size())) {
        log_line("{\"witness_dump\":\"index write failed\",\"errno\":" + std::to_string(errno) + "}");
    }
}

std::optional<uint32_t> WitnessDump::write(uint64_t number, ByteView mfbd, uint64_t asm_us) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto wb = witness_block(mfbd);
    const evmc::bytes32 hash = wb ? wb->hash : evmc::bytes32{};
    std::lock_guard lk{mu_};
    last_number_ = number;
    last_hash_ = hash;
    const std::string name = std::to_string(number) + ".mfbd";
    const std::filesystem::path tmp = dir_ / ("." + name + ".tmp");
    const char* what = nullptr;
    int err = 0;
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        what = "open";
        err = errno;
    } else {
        if (!write_all(fd, mfbd.data(), mfbd.size())) {
            what = "write";
            err = errno;
        }
        if (::close(fd) != 0 && what == nullptr) {
            what = "close";
            err = errno;
        }
        if (what == nullptr && ::rename(tmp.c_str(), (dir_ / name).c_str()) != 0) {
            what = "rename";
            err = errno;
        }
        if (what != nullptr) ::unlink(tmp.c_str());
    }
    if (what != nullptr) {
        log_line("{\"witness_dump_failed\":{\"block\":" + std::to_string(number) + ",\"step\":\"" + what +
                 "\",\"errno\":" + std::to_string(err) + ",\"error\":\"" + std::strerror(err) + "\"}}");
        return std::nullopt;
    }
    const auto us = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
    files_[number] = hash;
    const auto unix_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    index_line("{\"block\":" + std::to_string(number) + ",\"hash\":\"" + hash_hex(hash) +
               "\",\"bytes\":" + std::to_string(mfbd.size()) + ",\"asm_us\":" + std::to_string(asm_us) +
               ",\"dump_us\":" + std::to_string(us) + ",\"unix_ms\":" + std::to_string(unix_ms) + "}\n");
    while (files_.size() > keep_) {
        const uint64_t old = files_.begin()->first;
        files_.erase(files_.begin());
        if (::unlink((dir_ / (std::to_string(old) + ".mfbd")).c_str()) != 0 && errno != ENOENT) {
            log_line("{\"witness_dump\":\"remove failed\",\"block\":" + std::to_string(old) + ",\"errno\":" +
                     std::to_string(errno) + "}");
        }
    }
    return us;
}

bool WitnessDump::seen(uint64_t number, const evmc::bytes32& hash) const {
    std::lock_guard lk{mu_};
    if (last_number_ == number && last_hash_ == hash) return true;
    const auto it = files_.find(number);
    return it != files_.end() && it->second == hash;
}

void WitnessDump::drop(uint64_t number, const evmc::bytes32& hash) {
    std::lock_guard lk{mu_};
    if (last_number_ == number && last_hash_ == hash) last_number_ = UINT64_MAX;
    const auto it = files_.find(number);
    if (it == files_.end() || it->second != hash) return;
    files_.erase(it);
    (void)::unlink((dir_ / (std::to_string(number) + ".mfbd")).c_str());
    const auto unix_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    index_line("{\"block\":" + std::to_string(number) + ",\"hash\":\"" + hash_hex(hash) +
               "\",\"removed\":true,\"unix_ms\":" + std::to_string(unix_ms) + "}\n");
}

size_t WitnessDump::files() const {
    std::lock_guard lk{mu_};
    return files_.size();
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
