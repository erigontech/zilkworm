#include <grpcpp/grpcpp.h>

#include <cstdlib>
#include <iostream>
#include <string>

#include "fake_backend.hpp"
#include "service.hpp"

namespace {
void usage() {
  std::cerr << "eez_prover_server --oracle FILE [--listen ADDR] [--rollup-id N]\n"
               "  [--max-message-bytes N] [--max-request-blocks N] [--max-request-bytes N]\n"
               "  [--max-request-witness-items N] [--max-sessions N]\n";
}
}  // namespace

int main(int argc, char** argv) {
  eez::ServerConfig cfg;
  std::string listen = "127.0.0.1:50061", oracle;
  size_t max_message = 256u << 20;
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
    else return usage(), 2;
  }
  if (oracle.empty()) return usage(), 2;

  eez::OracleTable table;
  std::string err;
  if (!table.load(oracle, &err)) {
    std::cerr << err << "\n";
    return 1;
  }
  eez::FakeBackend backend([&table](const eez::FinalizeInput& in) { return table.answer(in); });
  eez::ProverService service(cfg, backend);

  grpc::ServerBuilder builder;
  builder.AddListeningPort(listen, grpc::InsecureServerCredentials());
  builder.RegisterService(&service);
  builder.SetMaxReceiveMessageSize(static_cast<int>(max_message));
  builder.SetMaxSendMessageSize(static_cast<int>(cfg.max_reply_bytes));
  auto server = builder.BuildAndStart();
  if (!server) return 1;
  std::cerr << "eez_prover_server listening on " << listen << " (" << table.size() << " oracle rows)\n";
  server->Wait();
}
