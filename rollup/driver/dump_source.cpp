// SPDX-License-Identifier: Apache-2.0
#include "dump_source.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <span>
#include <thread>

#include <nlohmann/json.hpp>

#include "node_source.hpp"

namespace zilk::rollup {

namespace fs = std::filesystem;
using nlohmann::json;

void DumpIndex::refresh() {
    struct stat st {};
    if (::stat(file_.c_str(), &st) != 0) return;
    const auto size = static_cast<uint64_t>(st.st_size);
    const auto dev = static_cast<uint64_t>(st.st_dev), ino = static_cast<uint64_t>(st.st_ino);
    if (ino != inode_ || dev != dev_ || size < offset_) {  // replaced or truncated: start over
        inode_ = ino;
        dev_ = dev;
        offset_ = 0;
        partial_.clear();
        entries_.clear();
        top_kept_.reset();
    }
    if (size == offset_) return;
    std::ifstream in(file_, std::ios::binary);
    if (!in) return;
    in.seekg(static_cast<std::streamoff>(offset_));
    std::string chunk;
    while (offset_ < size) {
        chunk.resize(static_cast<size_t>(std::min<uint64_t>(size - offset_, kChunk)));
        in.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        chunk.resize(static_cast<size_t>(in.gcount()));
        if (chunk.empty()) break;
        offset_ += chunk.size();
        partial_ += chunk;
        parse_lines();
    }
    prune();
}

void DumpIndex::parse_lines() {
    size_t start = 0;
    for (size_t nl; (nl = partial_.find('\n', start)) != std::string::npos; start = nl + 1) {
        const std::string_view line(partial_.data() + start, nl - start);
        if (line.find_first_not_of(" \t\r") == std::string_view::npos) continue;
        try {
            const json j = json::parse(line);
            const uint64_t n = j.at("block").get<uint64_t>();
            DumpEntry e;
            e.removed = j.value("removed", false);
            if (!e.removed) {
                auto h = bytes32_from_hex(j.at("hash").get<std::string>());
                if (!h) throw std::runtime_error("bad hash");
                e.hash = *h;
                e.bytes = j.at("bytes").get<uint64_t>();
            }
            entries_[n] = e;
            if (!e.removed && (!top_kept_ || n > *top_kept_)) top_kept_ = n;
            if (e.removed && top_kept_ == n) top_kept_ = highest_kept_below(n);
        } catch (const std::exception&) {
            ++bad_;
        }
    }
    partial_.erase(0, start);
}

std::optional<uint64_t> DumpIndex::highest_kept_below(uint64_t n) const {
    for (auto it = std::make_reverse_iterator(entries_.lower_bound(n)); it != entries_.rend(); ++it)
        if (!it->second.removed) return it->first;
    return std::nullopt;
}

void DumpIndex::prune() {
    const auto w = window();
    if (!w) return;
    entries_.erase(entries_.begin(), entries_.lower_bound(w->first));
}

std::optional<DumpEntry> DumpIndex::entry(uint64_t number) const {
    auto it = entries_.find(number);
    if (it == entries_.end()) return std::nullopt;
    return it->second;
}

std::optional<std::pair<uint64_t, uint64_t>> DumpIndex::window() const {
    if (!top_kept_) return std::nullopt;
    // Node pruning writes no removed line.
    const uint64_t floor = *top_kept_ >= keep_ ? *top_kept_ - keep_ + 1 : 0;
    uint64_t lo = *top_kept_;
    for (auto it = std::make_reverse_iterator(entries_.upper_bound(*top_kept_));
         it != entries_.rend() && !it->second.removed && it->first >= floor; ++it)
        lo = it->first;
    return std::pair{lo, *top_kept_};
}

DumpWitnessSource::DumpWitnessSource(DumpSourceOptions options, SourceFactory fallback)
    : opts_(std::move(options)), factory_(std::move(fallback)), index_(opts_.dir / "index.jsonl", opts_.keep) {}

bool DumpWitnessSource::is_dump_dir(const fs::path& dir) {
    std::error_code ec;
    return fs::is_regular_file(dir / "index.jsonl", ec);
}

DumpWitnessSource::Look DumpWitnessSource::lookup(uint64_t number, DumpEntry* e, std::string* window) {
    std::lock_guard lk(mu_);
    index_.refresh();
    const auto w = index_.window();
    *window = w ? "[" + std::to_string(w->first) + ", " + std::to_string(w->second) + "]" : "empty";
    const auto x = index_.entry(number);
    if (x && x->removed) {  // reorged out: cached refs are stale
        refs_.erase(number);
        refs_.erase(number - 1);
    }
    if (w)
        while (!refs_.empty() && refs_.begin()->first + kRefsKeep < w->first) refs_.erase(refs_.begin());
    if (w && number < w->first) return Look::below;
    if (x && !x->removed) {
        *e = *x;
        return Look::found;
    }
    return !w || number >= w->second ? Look::above : Look::below;
}

std::optional<BlockWitness> DumpWitnessSource::read(uint64_t number, const DumpEntry& e, std::string* why) {
    const fs::path p = opts_.dir / (std::to_string(number) + ".mfbd");
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        *why = "cannot open " + p.string();
        return std::nullopt;
    }
    std::error_code ec;
    const uint64_t on_disk = fs::file_size(p, ec);
    if (ec || on_disk != e.bytes) {
        *why = p.string() + " has " + (ec ? "no size" : std::to_string(on_disk)) + " bytes, the index says " + std::to_string(e.bytes);
        return std::nullopt;
    }
    std::vector<uint8_t> data(static_cast<size_t>(e.bytes));
    in.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (static_cast<uint64_t>(in.gcount()) != e.bytes || in.peek() != std::char_traits<char>::eof()) {
        *why = p.string() + " changed size while read";
        return std::nullopt;
    }
    auto mf = mfbd_facts(std::span<const uint8_t>(data));
    if (!mf) {
        *why = p.string() + ": " + mf.error().message;
        return std::nullopt;
    }
    if (mf->block.number != number || mf->block.hash != e.hash) {
        *why = p.string() + " holds block " + std::to_string(mf->block.number) + " " + to_hex(mf->block.hash) +
               ", the index says " + to_hex(e.hash);
        return std::nullopt;
    }
    BlockWitness w;
    w.facts = mf->block;
    w.mfbd = std::move(data);
    std::lock_guard lk(mu_);
    refs_[number] = BlockRef{number, mf->block.hash, mf->block.state_root};
    refs_[number - 1] = mf->parent;
    return w;
}

WitnessResult<WitnessSource*> DumpWitnessSource::fallback(const std::string& why) {
    std::lock_guard lk(fb_mu_);
    if (!fb_) {
        if (!factory_) return witness_fail(WitnessErrorKind::null_result, why + " and there is no fallback source");
        auto r = factory_();
        if (!r) return witness_fail(r.error().kind, why + "; fallback source: " + r.error().message);
        fb_ = std::move(*r);
    }
    return fb_.get();
}

WitnessResult<BlockWitness> DumpWitnessSource::fetch(uint64_t number) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + opts_.wait;
    auto done = [&](BlockWitness w, std::chrono::steady_clock::time_point found) {
        const auto now = std::chrono::steady_clock::now();
        w.fetch_seconds = std::chrono::duration<double>(now - t0).count();
        w.wait_seconds = std::chrono::duration<double>(found - t0).count();
        return WitnessResult<BlockWitness>(std::move(w));
    };
    auto use_fallback = [&](const std::string& why) -> WitnessResult<BlockWitness> {
        auto fb = fallback(why);
        if (!fb) return std::unexpected(fb.error());
        auto r = (*fb)->fetch(number);
        if (r && r->source.empty()) r->source = std::string((*fb)->id());
        return r;
    };
    std::string why;
    for (unsigned misreads = 0;;) {
        DumpEntry e;
        std::string window;
        const Look l = lookup(number, &e, &window);
        if (l == Look::below)
            return use_fallback("block " + std::to_string(number) + " is outside the dump keep window " + window);
        if (l == Look::found) {
            const auto found = std::chrono::steady_clock::now();
            if (auto w = read(number, e, &why)) return done(std::move(*w), found);
            if (++misreads >= kMaxMisreads) return use_fallback("dump read failed " + std::to_string(misreads) + " times: " + why);
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            if (l == Look::found) return use_fallback("dump read failed: " + why);
            return use_fallback("block " + std::to_string(number) + " was not dumped within " +
                                std::to_string(opts_.wait.count()) + " ms (dump window " + window + ")");
        }
        std::this_thread::sleep_for(opts_.poll);
    }
}

WitnessResult<BlockRef> DumpWitnessSource::header(uint64_t number) {
    DumpEntry e;
    std::string window;
    const Look l = lookup(number, &e, &window);
    {
        std::lock_guard lk(mu_);
        auto it = refs_.find(number);  // a parent read from a dumped child is verified by mfbd_facts
        if (it != refs_.end() && (l != Look::found || it->second.hash == e.hash)) return it->second;
    }
    if (l != Look::found) {
        auto fb = fallback("block " + std::to_string(number) + " is not in the dump window " + window);
        if (!fb) return std::unexpected(fb.error());
        return (*fb)->header(number);
    }
    std::string why;
    for (unsigned i = 0; i < 5; ++i) {
        if (auto w = read(number, e, &why)) return BlockRef{number, w->facts.hash, w->facts.state_root};
        std::this_thread::sleep_for(opts_.poll);
        if (lookup(number, &e, &window) != Look::found) break;
    }
    auto fb = fallback("dump read of header " + std::to_string(number) + " failed: " + why);
    if (!fb) return std::unexpected(fb.error());
    return (*fb)->header(number);
}

void DumpWitnessSource::release_connections() {
    std::lock_guard lk(fb_mu_);
    if (fb_) fb_->release_connections();
}

}  // namespace zilk::rollup
