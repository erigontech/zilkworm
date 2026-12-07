// SPDX-License-Identifier: Apache-2.0
#include "file_util.hpp"

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <fstream>
#include <iterator>

#include <evmone_precompiles/sha256.hpp>

namespace zilk::rollup {

namespace fs = std::filesystem;

Result<std::string> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) return fail("cannot read " + p.string());
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

Result<void> write_file(const fs::path& p, std::string_view bytes) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    f.close();
    if (!f) return fail("cannot write " + p.string());
    return {};
}

namespace {
std::atomic<unsigned> g_tmp_seq{0};
}

Result<void> write_atomic(const fs::path& target, std::string_view bytes) {
    std::error_code ec;
    fs::create_directories(target.parent_path(), ec);
    if (ec) return fail("cannot create " + target.parent_path().string() + ": " + ec.message());
    const fs::path tmp = target.string() + ".tmp." + std::to_string(getpid()) + "." + std::to_string(g_tmp_seq++);
    auto bail = [&](const std::string& why) {
        std::error_code rm;
        fs::remove(tmp, rm);
        return fail(why);
    };
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return bail("cannot create " + tmp.string());
    size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + done, bytes.size() - done);
        if (n <= 0) {
            ::close(fd);
            return bail("cannot write " + tmp.string());
        }
        done += static_cast<size_t>(n);
    }
    if (::fsync(fd) != 0) {
        ::close(fd);
        return bail("cannot fsync " + tmp.string());
    }
    ::close(fd);
    fs::rename(tmp, target, ec);
    if (ec) return bail("cannot rename to " + target.string() + ": " + ec.message());
    const int dfd = ::open(target.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        ::fsync(dfd);
        ::close(dfd);
    }
    return {};
}

Bytes32 sha256_of(std::string_view bytes) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(bytes.data()), bytes.size());
    return h;
}

std::string sha256_hex(std::string_view bytes) { return to_hex(sha256_of(bytes)); }

std::string sha256_hex(std::span<const uint8_t> bytes) {
    return sha256_hex(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
}

}  // namespace zilk::rollup
