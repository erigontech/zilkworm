#include <grpcpp/grpcpp.h>

#include <cstdlib>
#include <iostream>
#include <string>

#include <cctype>
#include <cstdio>
#include <memory>

#include "fake_backend.hpp"
#include "proof_producer.hpp"
#include "real_backend.hpp"
#include "service.hpp"

namespace {
void usage() {
  std::cerr << "eez_prover_server (--oracle FILE | --backend real --eez-input BIN --elf ELF --chain-config FILE\n"
               "  --l1-chain-id N --registry 0x.. [--ziskemu CMD] [--work-dir DIR] [--raw-vkey 0x..] [--keep-work]\n"
               "  [--proof-producer mock|zisk-gpu|zisk-resident] [--mock-program-vk 0x..] [--mock-root-c 0x..] [--zisk-prove-cmd CMD]\n"
               "  [--prover-url http://127.0.0.1:PORT] [--prover-program NAME (eez)] [--zisk-prove-timeout-s N] [--program-vk 0x..] [--tamper-file PATH])\n"
               "  [--listen ADDR] [--rollup-id N]\n"
               "  [--max-message-bytes N] [--max-request-blocks N] [--max-request-bytes N]\n"
               "  [--max-request-witness-items N] [--max-sessions N]\n";
}
}  // namespace

int main(int argc, char** argv) {
  eez::ServerConfig cfg;
  eez::RealBackendConfig rb;
  std::string backend, producer = "mock", prove_cmd, prove_program_vk, prover_url, prover_program = "eez";
  unsigned prove_timeout_s = 120;
  std::string program_vk = "keccak:zilkworm-eez-guest", root_c = "keccak:rootc";
  rb.ziskemu = "ziskemu";
  rb.work_dir = ".";
  // Every long flag has an environment fallback: EEZ_PROVER_<FLAG>, dashes as underscores.
  auto env = [](const std::string& flag) -> const char* {
    std::string n = "EEZ_PROVER_";
    for (char c : flag.substr(2)) n.push_back(c == '-' ? '_' : static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    return std::getenv(n.c_str());
  };
  std::string listen = "127.0.0.1:50061", oracle, raw_vkey, tamper_file;
  size_t max_message = 64u << 20;
  for (const char* f : {"--listen", "--oracle", "--backend", "--eez-input", "--ziskemu", "--elf", "--chain-config",
                        "--work-dir", "--l1-chain-id", "--registry", "--raw-vkey", "--proof-producer", "--mock-program-vk",
                        "--mock-root-c", "--zisk-prove-cmd", "--zisk-prove-timeout-s", "--program-vk", "--tamper-file",
                        "--prover-url", "--prover-program"}) {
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
    else if (a == "--prover-program") prover_program = v;
    else prove_cmd = v;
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
    else if (a == "--zisk-prove-cmd") prove_cmd = next();
    else if (a == "--zisk-prove-timeout-s") prove_timeout_s = static_cast<unsigned>(std::strtoul(next(), nullptr, 10));
    else if (a == "--program-vk") prove_program_vk = next();
    else if (a == "--prover-url") prover_url = next();
    else if (a == "--prover-program") prover_program = next();
    else if (a == "--tamper-file") tamper_file = next();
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
    if (const std::string e = eez::producer_flag_error(producer, !raw_vkey.empty(), !prove_program_vk.empty()); !e.empty()) {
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
    } else if (producer == "zisk-gpu" || producer == "zisk-resident") {
      if (producer == "zisk-gpu" ? prove_cmd.empty() : prover_url.empty() || prover_program.empty()) return usage(), 2;
      std::optional<eez::Hash> vk;
      if (!prove_program_vk.empty()) {
        eez::Hash h;
        if (!parse(prove_program_vk, &h)) return usage(), 2;
        vk = h;
      }
      if (prove_timeout_s == 0) return usage(), 2;
      if (producer == "zisk-gpu") {
        rb.producer = eez::make_zisk_gpu_producer(prove_cmd, prove_timeout_s, vk);
      } else {
        rb.producer = eez::make_zisk_resident_producer(prover_url, prover_program, rb.elf, prove_timeout_s, vk);
        if (!rb.producer) {
          std::cerr << "--prover-url must be a loopback http://HOST:PORT and --elf readable\n";
          return 2;
        }
      }
    } else {
      return usage(), 2;
    }
    if (!tamper_file.empty()) rb.producer = eez::make_tamper_producer(std::move(rb.producer), tamper_file);
    proving = std::make_unique<eez::RealBackend>(rb);
  } else {
    return usage(), 2;
  }
  eez::ProverService service(cfg, *proving);

  grpc::ServerBuilder builder;
  builder.AddListeningPort(listen, grpc::InsecureServerCredentials());
  builder.RegisterService(&service);
  builder.SetMaxReceiveMessageSize(static_cast<int>(max_message));
  builder.SetMaxSendMessageSize(static_cast<int>(cfg.max_reply_bytes));
  auto server = builder.BuildAndStart();
  if (!server) return 1;
  std::cerr << "eez_prover_server listening on " << listen << " (" << backend << " backend)\n";
  server->Wait();
}
