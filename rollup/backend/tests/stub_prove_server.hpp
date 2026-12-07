// SPDX-License-Identifier: Apache-2.0
// Stand-in for z6m_prove_server over z6m_fake_zisk.
#pragma once

#include <catch2/catch_test_macros.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#include <evmone_precompiles/sha256.hpp>
#include <nlohmann/json.hpp>

#include "proof_store.hpp"
#include "zisk_backend.hpp"

namespace zilk::rollup::stubtest {

namespace fs = std::filesystem;
using nlohmann::json;

inline std::string stub_slurp(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

inline void stub_put(const fs::path& p, const std::string& text) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f << text;
    REQUIRE(f.good());
}

inline Bytes32 stub_sha(std::string_view s) {
    Bytes32 h;
    evmone::crypto::sha256(reinterpret_cast<std::byte*>(h.data()), reinterpret_cast<const std::byte*>(s.data()), s.size());
    return h;
}


struct StubOptions {
    bool fail_block = false;
    bool never_done = false;
    bool tamper_publics = false;
    std::string tamper;
    std::string tamper_kind;
    std::string verify_reply;
    bool verify_never_done = false;
    bool health_no_tool = false;
    bool health_no_hwid = false;
    std::string health_tool = "fake";
    nlohmann::json health_provers;  // null: no provers[]
    int drop_posts = 0;  // job created, reply dropped
    int restart_at_poll = 0;
    int polls_before_done = 2;
    std::function<void(uint64_t block, const fs::path& dir)> prepare_block;
};

class StubServer {
public:
    StubServer(BackendConfig cfg, fs::path dir, StubOptions o) : cfg_(std::move(cfg)), dir_(std::move(dir)), o_(o) {
        cfg_.work_dir = dir_ / "work";
        auto be = make_zisk_backend(cfg_);
        REQUIRE(be.has_value());
        be_ = std::move(*be);
        elf_sha_ = to_hex(stub_sha(stub_slurp(cfg_.guest_elf)));
        listen_on(0);
        thread_ = std::thread([this] { loop(); });
    }
    ~StubServer() {
        stop_ = true;
        thread_.join();
        if (lfd_ >= 0) ::close(lfd_);
    }
    std::string url() const { return "http://127.0.0.1:" + std::to_string(port_); }

    std::atomic<int> proves{0}, posts{0}, polls{0}, verifies{0};

private:
    struct Job {
        std::string kind, state = "running", error;
        int polls = 0;
        ProofArtifact art;
        json manifest;
        std::string proof;
    };

    void listen_on(uint16_t port) {
        lfd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        int one = 1;
        ::setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = htons(port);
        REQUIRE(::bind(lfd_, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
        REQUIRE(::listen(lfd_, 16) == 0);
        socklen_t len = sizeof a;
        ::getsockname(lfd_, reinterpret_cast<sockaddr*>(&a), &len);
        port_ = ntohs(a.sin_port);
    }

    void loop() {
        while (!stop_) {
            pollfd p{lfd_, POLLIN, 0};
            if (::poll(&p, 1, 20) != 1) continue;
            const int c = ::accept4(lfd_, nullptr, nullptr, SOCK_CLOEXEC);
            if (c < 0) continue;
            serve(c);
            ::close(c);
        }
    }

    static std::string header(const std::string& head, const std::string& name) {
        const auto at = head.find("\r\n" + name + ": ");
        if (at == std::string::npos) return {};
        const auto from = at + name.size() + 4;
        return head.substr(from, head.find("\r\n", from) - from);
    }

    static bool read_request(int c, std::string& method, std::string& target, std::string& body, std::string& head_out) {
        std::string buf;
        char tmp[65536];
        size_t head = std::string::npos, need = 0;
        for (;;) {
            if (head != std::string::npos && buf.size() >= head + need) break;
            pollfd p{c, POLLIN, 0};
            if (::poll(&p, 1, 5000) != 1) return false;
            const ssize_t n = ::recv(c, tmp, sizeof tmp, 0);
            if (n <= 0) return false;
            buf.append(tmp, static_cast<size_t>(n));
            if (head == std::string::npos && (head = buf.find("\r\n\r\n")) != std::string::npos) {
                head += 4;
                const auto cl = buf.find("Content-Length: ");
                if (cl != std::string::npos && cl < head) need = std::stoull(buf.substr(cl + 16));
            }
        }
        const auto sp1 = buf.find(' '), sp2 = buf.find(' ', sp1 + 1);
        method = buf.substr(0, sp1);
        target = buf.substr(sp1 + 1, sp2 - sp1 - 1);
        body = buf.substr(head, need);
        head_out = buf.substr(0, head);
        return true;
    }

    static void reply(int c, int status, const std::string& body, const char* type = "application/json") {
        const std::string r = "HTTP/1.1 " + std::to_string(status) + " X\r\nContent-Type: " + type +
                              "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
        size_t done = 0;
        while (done < r.size()) {
            const ssize_t n = ::send(c, r.data() + done, r.size() - done, MSG_NOSIGNAL);
            if (n <= 0) return;
            done += static_cast<size_t>(n);
        }
    }
    static void err(int c, int status, const std::string& m) { reply(c, status, json{{"error", m}}.dump()); }

    std::string job_id(const std::string& kind, const json& params, const std::string& body) const {
        std::string pre = kind;
        pre.push_back('\0');
        pre += params.dump();
        pre.push_back('\0');
        return to_hex(stub_sha(pre + body)).substr(2);
    }

    void finish(Job& j, Result<ProofArtifact> a) {
        ++proves;
        if (!a) {
            j.state = "failed";
            j.error = a.error().message;
            return;
        }
        ProofStore store(dir_ / "out", cfg_.chain_id);
        auto saved = store.save(*a);
        REQUIRE(saved.has_value());
        j.art = *saved;
        auto range = artifact_range(*saved, cfg_.chain_id).value();
        j.manifest = json::parse(stub_slurp(store.manifest_path("zisk", stage_of(saved->kind), range.anchor.number, range.terminal.number)));
        if (j.kind == "wrap") j.manifest["calldata"] = json::parse(calldata_to_json(export_calldata(*saved).value()));
        j.proof = stub_slurp(j.kind == "wrap" ? j.art.sidecars.at("snark.bin") : j.art.blob);
        j.manifest["proofSha256"] = to_hex(stub_sha(j.proof));
        if (!o_.tamper_kind.empty() && o_.tamper_kind != j.kind) return;
        auto flip = [](std::string& h, size_t i) { h[i] = h[i] == '0' ? '1' : '0'; };
        if (o_.tamper_publics) {
            std::string p = j.manifest["publics"];
            flip(p, 10);
            j.manifest["publics"] = p;
        }
        const std::string& t = o_.tamper;
        if (t == "vk" || t == "rootc") {
            const char* k = t == "vk" ? "programVk" : "rootC";
            std::string v = j.manifest[k];
            flip(v, 10);
            j.manifest[k] = v;
        } else if (t == "kind") {
            j.manifest["kind"] = j.kind == "block" ? "fold" : "block";
        } else if (t == "aggregate") {
            j.manifest["isAggregate"] = !j.manifest["isAggregate"].get<bool>();
        } else if (t == "sha") {
            std::string v = j.manifest["proofSha256"];
            flip(v, 10);
            j.manifest["proofSha256"] = v;
        } else if (t == "proof") {
            const auto at = j.proof.find("publics=0x");
            REQUIRE(at != std::string::npos);
            j.proof[at + 12] = j.proof[at + 12] == '0' ? '1' : '0';
            j.manifest["proofSha256"] = to_hex(stub_sha(j.proof));
        } else if (t == "calldata_pv") {
            std::string v = j.manifest["calldata"]["publicValues"];
            flip(v, 10);
            j.manifest["calldata"]["publicValues"] = v;
        } else if (t == "calldata_words") {
            j.manifest["calldata"]["proof"].erase(j.manifest["calldata"]["proof"].size() - 1);
        }
    }

    void submit(int c, const std::string& kind, const json& params, const std::string& body) {
        ++posts;
        const std::string id = job_id(kind, params, body);
        Job* j = nullptr;
        if (auto it = jobs_.find(id); it != jobs_.end() && it->second.state != "failed" && kind != "verify") {
            j = &it->second;
        } else {
            Job& nj = jobs_[id];
            nj = Job{};
            nj.kind = kind;
            j = &nj;
            if (kind == "block") {
                const fs::path in = dir_ / id / "input.mfbd";
                fs::create_directories(in.parent_path());
                stub_put(in, body);
                BlockInput li;
                li.block_number = params["block"];
                if (o_.prepare_block) o_.prepare_block(li.block_number, in.parent_path());
                li.input = in;
                finish(nj, o_.fail_block ? Result<ProofArtifact>(fail("cargo-zisk exited 1, log prove.log")) : be_->prove_block(li));
            } else if (kind == "verify") {
                ++verifies;
                const std::string of = params["job"];
                auto v = be_->verify(jobs_.at(of).art);
                nj.manifest = {{"jobId", id}, {"kind", "verify"}, {"job", of}, {"ok", v.has_value()},
                               {"error", v ? json(nullptr) : json(v.error().message)}};
                if (o_.verify_reply == "fail") nj.manifest = {{"jobId", id}, {"kind", "verify"}, {"job", of}, {"ok", false}, {"error", nullptr}};
                if (o_.verify_reply == "kind") nj.manifest["kind"] = "block";
                if (o_.verify_reply == "job") nj.manifest["job"] = id;
            } else if (kind == "fold") {
                finish(nj, be_->fold(jobs_.at(params["a"]).art, jobs_.at(params["b"]).art));
            } else {
                finish(nj, be_->wrap(jobs_.at(params["job"]).art, "pilfflonk"));
            }
            if (nj.state == "running" && (o_.never_done || (kind == "verify" && o_.verify_never_done))) nj.polls = -1000000;
        }
        if (o_.drop_posts > 0) {
            --o_.drop_posts;
            return;
        }
        reply(c, j->state == "done" ? 200 : 202, json{{"jobId", id}, {"state", j->state}}.dump());
    }

    void serve(int c) {
        std::string method, target, body, head;
        if (!read_request(c, method, target, body, head)) return;
        std::lock_guard lock(mu_);
        const std::string path = target.substr(0, target.find('?'));
        const std::string host = header(head, "Host");
        if (!host.starts_with("127.0.0.1:") && !host.starts_with("localhost:") && !host.starts_with("[::1]:"))
            return err(c, 400, "Host must be a loopback address");
        if (method == "POST") {
            const std::string want = path == "/v1/block" ? "application/octet-stream" : "application/json";
            if (header(head, "Content-Type") != want) return err(c, 415, "Content-Type must be " + want);
        }
        if (method == "GET" && path == "/v1/health") {
            json h{{"zisk", kZiskVersionDefault}, {"tool", o_.health_tool}, {"workers", 2}, {"hardwareId", "host:stub/gpu:TestGPUx2/cuda:12.8"},
                   {"hardware", {{"hostname", "stub"}, {"gpus", json::array({{{"model", "TestGPU"}}, {{"model", "TestGPU"}}})}, {"cuda", "12.8"}}},
                   {"guestElfSha256", elf_sha_},
                   {"keys", {{"programVK", to_hex(cfg_.program_vk)}, {"rootC", to_hex(cfg_.root_c)},
                             {"recurserVK", to_hex(cfg_.recurser_vk)}}}};
            if (o_.health_no_tool) h["tool"] = nullptr;
            if (o_.health_no_hwid) h.erase("hardwareId");
            if (!o_.health_provers.is_null()) h["provers"] = o_.health_provers;
            reply(c, 200, h.dump());
        } else if (method == "POST" && path == "/v1/block") {
            std::map<std::string, std::string> q;
            for (std::string_view rest = std::string_view(target).substr(target.find('?') + 1); !rest.empty();) {
                const auto amp = rest.find('&');
                const auto kv = rest.substr(0, amp);
                q[std::string(kv.substr(0, kv.find('=')))] = std::string(kv.substr(kv.find('=') + 1));
                rest = amp == std::string_view::npos ? std::string_view() : rest.substr(amp + 1);
            }
            if (q["elfSha256"] != elf_sha_) return err(c, 400, "elfSha256 differs");
            submit(c, "block", {{"block", std::stoull(q["block"])}, {"chainId", std::stoull(q["chainId"])}, {"elfSha256", q["elfSha256"]}}, body);
        } else if (method == "POST" && (path == "/v1/fold" || path == "/v1/wrap")) {
            const json b = json::parse(body);
            for (const auto& [k, v] : b.items())
                if (!jobs_.contains(v.get<std::string>())) return err(c, 400, "input must be a job on this server");
            submit(c, path == "/v1/fold" ? "fold" : "wrap", b, "");
        } else if (method == "POST" && path == "/v1/verify") {
            const json b = json::parse(body);
            if (!jobs_.contains(b.value("job", std::string()))) return err(c, 404, "no such job");
            submit(c, "verify", b, "");
        } else if (method == "GET" && path.starts_with("/v1/jobs/")) {
            std::string id = path.substr(9), sub;
            if (const auto slash = id.find('/'); slash != std::string::npos) {
                sub = id.substr(slash + 1);
                id = id.substr(0, slash);
            }
            auto it = jobs_.find(id);
            if (it == jobs_.end()) return err(c, 404, "no such job");
            Job& j = it->second;
            if (sub.empty()) {
                ++polls;
                if (o_.restart_at_poll > 0 && polls == o_.restart_at_poll) return restart();
                if (j.state == "running" && ++j.polls >= o_.polls_before_done) j.state = "done";
                json st{{"jobId", id}, {"kind", j.kind}, {"state", j.state}, {"stage", j.state == "running" ? "prove" : ""},
                        {"gpu", 1}, {"tool", "fake"}, {"hardwareId", "host:stub/gpu:TestGPUx2/cuda:12.8"},
                        {"stageMs", {{"execute", 3}, {"prove", 7}}}, {"proveMs", 7}, {"error", j.error.empty() ? json(nullptr) : json(j.error)},
                        {"proofSha256", j.manifest.is_object() ? j.manifest.value("proofSha256", json(nullptr)) : json(nullptr)}, {"logTail", "stub log tail"}};
                return reply(c, 200, st.dump());
            }
            if (j.state != "done") return err(c, 409, "job is " + j.state);
            if (sub == "result") return reply(c, 200, j.manifest.dump());
            if (j.kind == "verify") return err(c, 404, "verify jobs have no proof");
            reply(c, 200, j.proof, "application/octet-stream");
        } else {
            err(c, 404, "unknown route");
        }
    }

    void restart() {
        for (auto& [id, j] : jobs_)
            if (j.state == "running") {
                j.state = "failed";
                j.error = "server restarted";
            }
        const uint16_t port = port_;
        ::close(lfd_);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        listen_on(port);
    }

    BackendConfig cfg_;
    fs::path dir_;
    StubOptions o_;
    std::unique_ptr<ProofBackend> be_;
    std::string elf_sha_;
    std::map<std::string, Job> jobs_;
    std::mutex mu_;
    std::atomic<bool> stop_{false};
    int lfd_ = -1;
    uint16_t port_ = 0;
    std::thread thread_;
};

}  // namespace zilk::rollup::stubtest
