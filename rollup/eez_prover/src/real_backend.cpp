#include "real_backend.hpp"

#include <sys/stat.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <cstring>
#include <regex>

#include "events.hpp"
#include "settlement.hpp"
#include "subprocess.hpp"

namespace eez {
namespace fs = std::filesystem;
namespace {

std::string hex(const std::string& s) {
  static const char* d = "0123456789abcdef";
  std::string o = "0x";
  for (unsigned char c : s) {
    o.push_back(d[c >> 4]);
    o.push_back(d[c & 15]);
  }
  return o;
}

std::string hex_list(const google::protobuf::RepeatedPtrField<std::string>& v) {
  std::string o = "[";
  for (int i = 0; i < v.size(); ++i) o += (i ? ",\"" : "\"") + hex(v[i]) + "\"";
  return o + "]";
}

std::string witness_json(const prove::v1::ExecutionWitness& w) {
  return "{\"state\":" + hex_list(w.state()) + ",\"codes\":" + hex_list(w.codes()) + ",\"keys\":" + hex_list(w.keys()) +
         ",\"headers\":" + hex_list(w.headers()) + "}";
}

bool write_file(const fs::path& p, const std::string& s) {
  std::ofstream f(p, std::ios::binary | std::ios::trunc);
  f.write(s.data(), static_cast<std::streamsize>(s.size()));
  return static_cast<bool>(f);
}

bool read_file(const fs::path& p, std::string* s) {
  std::ifstream f(p, std::ios::binary);
  if (!f) return false;
  s->assign(std::istreambuf_iterator<char>(f), {});
  return true;
}

bool parse_hash(const std::string& hex_text, Hash* h) {
  if (hex_text.size() != 64) return false;
  for (size_t i = 0; i < 32; ++i) {
    unsigned v;
    if (std::sscanf(hex_text.c_str() + 2 * i, "%2x", &v) != 1) return false;
    (*h)[i] = static_cast<uint8_t>(v);
  }
  return true;
}

struct Stored {
  std::string rlp, witness;
};

class RealSession final : public SessionBackend {
 public:
  RealSession(const RealBackendConfig& cfg, const SessionAnchor& anchor) : cfg_(cfg), anchor_(anchor) {}

  BlockOutcome add_block(const BlockInput& in) override {
    BlockOutcome out;
    out.post_state_root = in.header_post_state_root;
    blocks_[in.number] = {in.block->rlp(), witness_json(in.block->witness())};
    return out;
  }

  void rewind(uint64_t ancestor) override { blocks_.erase(blocks_.upper_bound(ancestor), blocks_.end()); }
  void promote_anchor(uint64_t number) override { blocks_.erase(blocks_.begin(), blocks_.upper_bound(number)); }

  FinalizeOutcome finalize(const FinalizeInput& in) override;

 private:
  FinalizeOutcome fail(int code, std::string msg) {
    FinalizeOutcome o;
    o.status = {code, std::move(msg)};
    return o;
  }
  const RealBackendConfig& cfg_;
  SessionAnchor anchor_;
  std::map<uint64_t, Stored> blocks_;
};

std::atomic<uint64_t> g_runs{0};
constexpr int kEezInputBlobMismatch = 3;  // eez_input --blob-in: physical blobs differ from the packing

FinalizeOutcome RealSession::finalize(const FinalizeInput& in) {
  const auto t0 = std::chrono::steady_clock::now();
  Settlement s;
  if (Status st = decode_settlement(in.settlement->abi_calldata(), anchor_.rollup_id, &s); !st.ok()) {
    write_file(fs::path(cfg_.work_dir) / "rejected-settlement.hex", hex(in.settlement->abi_calldata()));
    return fail(st.code, st.message);
  }
  if (s.anchor != in.parent.hash || s.terminal != in.terminal_hash)
    return fail(kFailedPrecondition, "settlement anchor or terminal differs from the selected range");
  const auto& set = *in.settlement;
  Hash l1_parent{};
  uint64_t target_ts = 0;
  if (set.has_posting_context()) {
    std::memcpy(l1_parent.data(), set.posting_context().parent_hash().data(), 32);
    target_ts = set.posting_context().target_timestamp();
  }
  if (Status st = check_carrier(s, {static_cast<size_t>(set.blobs_size()), set.has_posting_context(), target_ts, in.terminal_timestamp});
      !st.ok())
    return fail(st.code, st.message);
  const bool blob = set.blobs_size() > 0;
  const bool live = s.block_number == kLiveBlockNumber;

  const fs::path dir = fs::path(cfg_.work_dir) / ("f" + std::to_string(in.from_block) + "-" + std::to_string(in.to_block) + "-" +
                                                  std::to_string(g_runs.fetch_add(1)));
  std::error_code ec;
  fs::create_directories(dir, ec);
  if (ec) return fail(kInternal, "cannot create work directory");
  struct Cleanup {
    fs::path p;
    bool keep;
    ~Cleanup() {
      std::error_code e;
      if (!keep) fs::remove_all(p, e);
    }
  } cleanup{dir, cfg_.keep_work};

  std::string chain_config;
  if (!read_file(cfg_.chain_config, &chain_config)) return fail(kInternal, "cannot read chain config");
  write_file(dir / "chain-config.json", chain_config);
  write_file(dir / "settlement.hex", hex(in.settlement->abi_calldata()));
  for (uint64_t n = in.from_block; n <= in.to_block; ++n) {
    auto it = blocks_.find(n);
    if (it == blocks_.end()) return fail(kFailedPrecondition, "block " + std::to_string(n) + " is not stored");
    write_file(dir / ("block-" + std::to_string(n) + ".rlp.hex"), hex(it->second.rlp));
    write_file(dir / ("witness-" + std::to_string(n) + ".json"), it->second.witness);
  }

  RunResult build;
  const fs::path zin = dir / "input.zin";
  std::vector<std::string> args = {cfg_.eez_input, "--fixture", dir.string(), "--rollup-id", std::to_string(anchor_.rollup_id),
                                   "--l1-chain-id", std::to_string(cfg_.l1_chain_id), "--registry", cfg_.registry, "--from",
                                   std::to_string(in.from_block), "--to", std::to_string(in.to_block), "--print-vkey", "--out",
                                   zin.string(), "--zisk-frame"};
  if (blob) {
    fs::create_directories(dir / "blobs", ec);
    for (int i = 0; i < set.blobs_size(); ++i)
      if (!write_file(dir / "blobs" / ("blob-" + std::to_string(i) + ".bin"), set.blobs(i))) return fail(kInternal, "cannot write blobs");
    args.insert(args.end(), {"--blob-in", (dir / "blobs").string()});
  }
  if (live) args.insert(args.end(), {"--live", "--l1-parent", hex(std::string(reinterpret_cast<const char*>(l1_parent.data()), 32))});
  if (!run_process(args, &build)) return fail(kInternal, "cannot run eez_input");
  if (build.exit_code == kEezInputBlobMismatch) return fail(kFailedPrecondition, "physical blobs differ from the guest packing of the window");
  if (build.exit_code != 0) return fail(kInternal, "eez_input failed: " + build.output.substr(0, 200));
  std::vector<Hash> blob_hashes;
  const std::regex vh_re("blob_versioned_hash 0x([0-9a-f]{64})");
  for (std::sregex_iterator it(build.output.begin(), build.output.end(), vh_re), end; it != end; ++it) {
    Hash h{};
    if (!parse_hash((*it)[1], &h)) return fail(kInternal, "eez_input printed a bad versioned hash");
    blob_hashes.push_back(h);
  }
  if (blob_hashes.size() != static_cast<size_t>(set.blobs_size())) return fail(kInternal, "eez_input printed the wrong number of versioned hashes");
  const std::string custom = live ? live_custom_data(target_ts, l1_parent) : std::string{};
  std::smatch m;
  Hash derived{};
  if (!std::regex_search(build.output, m, std::regex("vkey 0x([0-9a-f]{64})")) || !parse_hash(m[1], &derived))
    return fail(kInternal, "eez_input printed no vkey");

  RunResult emu;
  const fs::path outp = dir / "emu.out";
  const auto t1 = std::chrono::steady_clock::now();
  if (!run_process({cfg_.ziskemu, "-e", cfg_.elf, "-i", zin.string(), "-o", outp.string(), "-m"}, &emu))
    return fail(kInternal, "cannot run ziskemu");
  const auto t2 = std::chrono::steady_clock::now();
  std::string pv;
  if (emu.exit_code != 0 || !read_file(outp, &pv))
    return fail(kFailedPrecondition, "guest rejected the window (ziskemu exit " + std::to_string(emu.exit_code) + ")");
  const auto frame_p = eez_hash_from_output(pv);
  if (!frame_p) return fail(kFailedPrecondition, "guest output is not an EEZ public values frame");
  const Hash guest_p = *frame_p;

  const Hash expected = settlement_digest(s, derived, blob_hashes, custom);
  if (guest_p != expected) return fail(kFailedPrecondition, "guest publicInputsHash differs from the settlement input");

  FinalizeOutcome out;
  const Hash digest = cfg_.raw_vkey ? settlement_digest(s, *cfg_.raw_vkey, blob_hashes, custom) : guest_p;
  out.public_inputs_hash.assign(reinterpret_cast<const char*>(digest.data()), 32);
  ProofRequest req;
  req.digest = digest;
  req.from_block = in.from_block;
  req.to_block = in.to_block;
  req.proof_system = s.proof_system;
  req.input_path = zin.string();
  read_file(zin, &req.envelope);
  ProofResult pr = cfg_.producer->produce(req);
  if (!pr.status.ok()) {
    events_emit("\"event\":\"finalize\",\"ok\":false,\"from\":" + std::to_string(in.from_block) + ",\"to\":" + std::to_string(in.to_block) +
                ",\"code\":" + std::to_string(pr.status.code) + ",\"error\":" + json_quote(pr.status.message.substr(0, 300)));
    return fail(pr.status.code, pr.status.message);
  }
  out.proof = std::move(pr.proof);

  std::smatch sm;
  const std::string steps = std::regex_search(emu.output, sm, std::regex("steps=([0-9]+)")) ? sm[1].str() : "?";
  const auto ms = [](auto a, auto b) { return std::chrono::duration_cast<std::chrono::milliseconds>(b - a).count(); };
  std::cerr << "eez_prover finalize " << in.from_block << ".." << in.to_block << " input_bytes=" << req.envelope.size()
            << " emu_steps=" << steps << " emu_ms=" << ms(t1, t2) << " total_ms=" << ms(t0, std::chrono::steady_clock::now()) << " P=" << hex(std::string(reinterpret_cast<const char*>(guest_p.data()), 32)) << " digest_ok=1\n";
  events_emit("\"event\":\"finalize\",\"ok\":true,\"from\":" + std::to_string(in.from_block) + ",\"to\":" + std::to_string(in.to_block) +
              ",\"p\":\"" + hex(std::string(reinterpret_cast<const char*>(guest_p.data()), 32)) + "\",\"terminalHash\":\"" +
              hex(std::string(reinterpret_cast<const char*>(in.terminal_hash.data()), 32)) + "\",\"proofSystem\":\"" + hex(s.proof_system) +
              "\",\"inputBytes\":" + std::to_string(req.envelope.size()) + ",\"emuSteps\":" + (steps == "?" ? "null" : steps) +
              ",\"emuMs\":" + std::to_string(ms(t1, t2)) + ",\"ms\":" + std::to_string(ms(t0, std::chrono::steady_clock::now())));
  return out;
}

}  // namespace

std::unique_ptr<SessionBackend> RealBackend::open_session(const SessionAnchor& anchor) {
  return std::make_unique<RealSession>(cfg_, anchor);
}

}  // namespace eez
