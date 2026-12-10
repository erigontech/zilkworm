#include <grpcpp/grpcpp.h>

#include <cstdlib>
#include <iostream>
#include <string>

#include <cctype>
#include <cstdio>
#include <memory>

#include "events.hpp"
#include "fake_backend.hpp"
#include "proof_producer.hpp"
#include "real_backend.hpp"
#include "service.hpp"

namespace {
void usage() {
  std::cerr << "eez_prover_server (--oracle FILE | --backend real --eez-input BIN --elf ELF --chain-config FILE\n"
               "  --l1-chain-id N --registry 0x.. [--ziskemu CMD] [--work-dir DIR] [--raw-vkey 0x..] [--keep-work]\n"
               "  [--proof-producer mock|zisk-resident|airbender|zisk-airbender] [--mock-program-vk 0x..] [--mock-root-c 0x..]\n"
               "  [--prover-url http://127.0.0.1:PORT] [--zisk-prove-timeout-s N] [--program-vk 0x..] [--tamper-file PATH]\n"
               "  [--airbender-guest BIN] [--airbender-program-vk 0x..] [--airbender-prove-timeout-s N]\n"
               "  [--zisk-proof-system 0x..] [--airbender-proof-system 0x..])\n"
               "  [--events-file PATH] [--events-max-bytes N]\n"
               "  [--pause-file PATH] [--stop-file PATH] [--cadence-s N (default 300, at least 120)]\n"
               "  [--listen ADDR] [--rollup-id N]\n"
               "  [--max-message-bytes N] [--max-request-blocks N] [--max-request-bytes N]\n"
               "  [--max-request-witness-items N] [--max-sessions N]\n";
}
}  // namespace

int main(int argc, char** argv) {
  eez::ServerConfig cfg;
  eez::RealBackendConfig rb;
  std::string backend, producer = "mock", prove_program_vk, prover_url;
  unsigned prove_timeout_s = 120, ab_timeout_s = 180;
  std::string ab_guest, ab_vk, zisk_ps, ab_ps;
  std::string program_vk = "keccak:zilkworm-eez-guest", root_c = "keccak:rootc";
  rb.ziskemu = "ziskemu";
  rb.work_dir = ".";
  // Every long flag has an environment fallback: EEZ_PROVER_<FLAG>, dashes as underscores.
  auto env = [](const std::string& flag) -> const char* {
    std::string n = "EEZ_PROVER_";
    for (char c : flag.substr(2)) n.push_back(c == '-' ? '_' : static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    return std::getenv(n.c_str());
  };
  std::string listen = "127.0.0.1:50061", oracle, raw_vkey, tamper_file, events_file;
  uint64_t events_max = 8u << 20;
  std::string pause_file, stop_file;
  unsigned cadence_s = 300;
  size_t max_message = 64u << 20;
  for (const char* f : {"--listen", "--oracle", "--backend", "--eez-input", "--ziskemu", "--elf", "--chain-config",
                        "--work-dir", "--l1-chain-id", "--registry", "--raw-vkey", "--proof-producer", "--mock-program-vk",
                        "--mock-root-c", "--zisk-prove-timeout-s", "--program-vk", "--tamper-file",
                        "--prover-url", "--airbender-guest", "--airbender-program-vk", "--airbender-prove-timeout-s",
                        "--zisk-proof-system", "--airbender-proof-system", "--events-file"}) {
    const char* v = env(f);
    if (!v) continue;
    const std::string a = f;
    if (a == "--listen") listen = v;
    else if (a == "--oracle") oracle = v;
    else if (a == "--backend") backend = v;
    else if (a == "--eez-input") rb.eez_input = v;
    else if (a == "--ziskemu") rb.ziskemu = v;
    else if (a == "--elf") rb.elf = v;
    else if (a == "--chain-config") rb.chain_config = v;
    else if (a == "--work-dir") rb.work_dir = v;
    else if (a == "--l1-chain-id") rb.l1_chain_id = std::strtoull(v, nullptr, 10);
    else if (a == "--registry") rb.registry = v;
    else if (a == "--raw-vkey") raw_vkey = v;
    else if (a == "--proof-producer") producer = v;
    else if (a == "--mock-program-vk") program_vk = v;
    else if (a == "--mock-root-c") root_c = v;
    else if (a == "--tamper-file") tamper_file = v;
    else if (a == "--zisk-prove-timeout-s") prove_timeout_s = static_cast<unsigned>(std::strtoul(v, nullptr, 10));
    else if (a == "--program-vk") prove_program_vk = v;
    else if (a == "--prover-url") prover_url = v;
    else if (a == "--airbender-guest") ab_guest = v;
    else if (a == "--airbender-program-vk") ab_vk = v;
    else if (a == "--airbender-prove-timeout-s") ab_timeout_s = static_cast<unsigned>(std::strtoul(v, nullptr, 10));
    else if (a == "--zisk-proof-system") zisk_ps = v;
    else if (a == "--airbender-proof-system") ab_ps = v;
    else if (a == "--events-file") events_file = v;
  }
  for (int i = 1; i < argc; ++i) {
    const std::string a = argv[i];
    auto next = [&]() -> const char* { return i + 1 < argc ? argv[++i] : (usage(), std::exit(2), nullptr); };
    if (a == "--listen") listen = next();
    else if (a == "--oracle") oracle = next();
    else if (a == "--rollup-id") cfg.rollup_id = std::strtoull(next(), nullptr, 10);
    else if (a == "--max-message-bytes") max_message = std::strtoull(next(), nullptr, 10);
    else if (a == "--max-request-blocks") cfg.max_request_blocks = std::strtoull(next(), nullptr, 10);
    else if (a == "--max-request-bytes") cfg.max_request_bytes = std::strtoull(next(), nullptr, 10);
    else if (a == "--max-sessions") cfg.max_sessions = std::strtoull(next(), nullptr, 10);
    else if (a == "--max-request-witness-items") cfg.max_request_witness_items = std::strtoull(next(), nullptr, 10);
    else if (a == "--backend") backend = next();
    else if (a == "--eez-input") rb.eez_input = next();
    else if (a == "--ziskemu") rb.ziskemu = next();
    else if (a == "--elf") rb.elf = next();
    else if (a == "--chain-config") rb.chain_config = next();
    else if (a == "--work-dir") rb.work_dir = next();
    else if (a == "--l1-chain-id") rb.l1_chain_id = std::strtoull(next(), nullptr, 10);
    else if (a == "--registry") rb.registry = next();
    else if (a == "--raw-vkey") raw_vkey = next();
    else if (a == "--keep-work") rb.keep_work = true;
    else if (a == "--proof-producer") producer = next();
    else if (a == "--mock-program-vk") program_vk = next();
    else if (a == "--mock-root-c") root_c = next();
    else if (a == "--zisk-prove-timeout-s") prove_timeout_s = static_cast<unsigned>(std::strtoul(next(), nullptr, 10));
    else if (a == "--program-vk") prove_program_vk = next();
    else if (a == "--prover-url") prover_url = next();
    else if (a == "--tamper-file") tamper_file = next();
    else if (a == "--airbender-guest") ab_guest = next();
    else if (a == "--airbender-program-vk") ab_vk = next();
    else if (a == "--airbender-prove-timeout-s") ab_timeout_s = static_cast<unsigned>(std::strtoul(next(), nullptr, 10));
    else if (a == "--zisk-proof-system") zisk_ps = next();
    else if (a == "--airbender-proof-system") ab_ps = next();
    else if (a == "--events-file") events_file = next();
    else if (a == "--events-max-bytes") events_max = std::strtoull(next(), nullptr, 10);
    else if (a == "--pause-file") pause_file = next();
    else if (a == "--stop-file") stop_file = next();
    else if (a == "--cadence-s") cadence_s = static_cast<unsigned>(std::strtoul(next(), nullptr, 10));
    else return usage(), 2;
  }
  if (backend.empty()) backend = oracle.empty() ? "real" : "fake";

  eez::OracleTable table;
  std::unique_ptr<eez::ProvingBackend> proving;
  std::string err;
  if (backend == "fake") {
    if (oracle.empty() || !table.load(oracle, &err)) {
      std::cerr << (err.empty() ? "--oracle is required" : err) << "\n";
      return err.empty() ? usage(), 2 : 1;
    }
    proving = std::make_unique<eez::FakeBackend>([&table](const eez::FinalizeInput& in) { return table.answer(in); });
  } else if (backend == "real") {
    if (rb.eez_input.empty() || rb.elf.empty() || rb.chain_config.empty() || rb.registry.empty() || rb.l1_chain_id == 0)
      return usage(), 2;
    auto parse = [](const std::string& v, eez::Hash* h) {
      if (v.rfind("keccak:", 0) == 0) {
        const std::string t = v.substr(7);
        *h = eez::keccak256(reinterpret_cast<const uint8_t*>(t.data()), t.size());
        return true;
      }
      if (v.size() != 66 || v[0] != '0' || v[1] != 'x') return false;
      for (size_t i = 0; i < 32; ++i) {
        unsigned b;
        if (std::sscanf(v.c_str() + 2 + 2 * i, "%2x", &b) != 1) return false;
        (*h)[i] = static_cast<uint8_t>(b);
      }
      return true;
    };
    if (const std::string e = eez::producer_flag_error(producer, !raw_vkey.empty(), !prove_program_vk.empty(), !ab_vk.empty(),
                                                       !zisk_ps.empty() && !ab_ps.empty());
        !e.empty()) {
      std::cerr << e << "\n";
      return 2;
    }
    if (!raw_vkey.empty()) {
      eez::Hash h;
      if (!parse(raw_vkey, &h)) return usage(), 2;
      rb.raw_vkey = h;
    }
    if (producer == "mock") {
      eez::Hash vk, rc;
      if (!parse(program_vk, &vk) || !parse(root_c, &rc)) return usage(), 2;
      rb.producer = eez::make_mock_producer(vk, rc);
    } else if (producer == "zisk-resident" || producer == "airbender" || producer == "zisk-airbender") {
      if (prover_url.empty() || prove_timeout_s == 0 || ab_timeout_s == 0) return usage(), 2;
      std::shared_ptr<eez::ProofProducer> zisk, ab;
      if (producer != "airbender") {
        eez::Hash h;
        if (!parse(prove_program_vk, &h)) return usage(), 2;
        zisk = eez::make_zisk_resident_producer(prover_url, rb.elf, prove_timeout_s, h);
        if (!zisk) {
          std::cerr << "--prover-url must be a loopback http://HOST:PORT and --elf readable\n";
          return 2;
        }
      }
      if (producer != "zisk-resident") {
        eez::Hash h;
        if (!parse(ab_vk, &h)) return usage(), 2;
        ab = eez::make_airbender_producer(prover_url, ab_guest, h, ab_timeout_s);
        if (!ab) {
          std::cerr << "--prover-url must be a loopback http://HOST:PORT and --airbender-guest readable\n";
          return 2;
        }
      }
      if (producer == "zisk-airbender") {
        auto addr = [](const std::string& v, std::string* out) {
          if (v.size() != 42 || v[0] != '0' || v[1] != 'x') return false;
          out->clear();
          for (size_t i = 0; i < 20; ++i) {
            unsigned b;
            if (std::sscanf(v.c_str() + 2 + 2 * i, "%2x", &b) != 1) return false;
            out->push_back(static_cast<char>(b));
          }
          return true;
        };
        std::string zp, ap;
        if (!addr(zisk_ps, &zp) || !addr(ab_ps, &ap)) return usage(), 2;
        rb.producer = eez::make_two_of_two_producer(zisk, zp, ab, ap);
        if (!rb.producer) {
          std::cerr << "--zisk-proof-system and --airbender-proof-system must differ\n";
          return 2;
        }
      } else {
        rb.producer = zisk ? zisk : ab;
      }
    } else {
      return usage(), 2;
    }
    if (!tamper_file.empty()) rb.producer = eez::make_tamper_producer(std::move(rb.producer), tamper_file);
    proving = std::make_unique<eez::RealBackend>(rb);
  } else {
    return usage(), 2;
  }
  if (cadence_s < eez::FinalizeGate::kMinCadenceS) {
    std::cerr << "--cadence-s must be at least " << eez::FinalizeGate::kMinCadenceS << "\n";
    return 2;
  }
  eez::FinalizeGate gate(pause_file, stop_file, cadence_s);
  if (backend == "real") cfg.gate = &gate;
  eez::ProverService service(cfg, *proving);

  grpc::ServerBuilder builder;
  builder.AddListeningPort(listen, grpc::InsecureServerCredentials());
  builder.RegisterService(&service);
  builder.SetMaxReceiveMessageSize(static_cast<int>(max_message));
  builder.SetMaxSendMessageSize(static_cast<int>(cfg.max_reply_bytes));
  auto server = builder.BuildAndStart();
  if (!server) return 1;
  std::cerr << "eez_prover_server listening on " << listen << " (" << backend << " backend)\n";
  eez::events_open(events_file, events_max);
  const bool zk = producer == "zisk-resident" || producer == "zisk-airbender", ab = producer == "airbender" || producer == "zisk-airbender";
  std::string systems;
  if (backend == "real" && zk)
    systems += "{\"name\":\"zisk\",\"address\":" + eez::json_quote(zisk_ps) + ",\"programKey\":" + eez::json_quote(prove_program_vk) + "}";
  if (backend == "real" && ab)
    systems += std::string(systems.empty() ? "" : ",") + "{\"name\":\"airbender\",\"address\":" + eez::json_quote(ab_ps) +
               ",\"programKey\":" + eez::json_quote(ab_vk) + "}";
  eez::events_emit("\"event\":\"start\",\"listen\":" + eez::json_quote(listen) + ",\"backend\":" + eez::json_quote(backend) +
                   ",\"producer\":" + eez::json_quote(backend == "real" ? producer : "") + ",\"rollupId\":" + std::to_string(cfg.rollup_id) +
                   ",\"l1ChainId\":" + std::to_string(rb.l1_chain_id) + ",\"registry\":" + eez::json_quote(rb.registry) +
                   ",\"proofSystems\":[" + systems + "]");
  server->Wait();
}
