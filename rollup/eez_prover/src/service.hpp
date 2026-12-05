#pragma once
#include "backend.hpp"
#include "prove.grpc.pb.h"
#include "stream_handler.hpp"

namespace eez {

class ProverService final : public prove::v1::Prover::Service {
 public:
  ProverService(ServerConfig cfg, ProvingBackend& backend) : cfg_(cfg), backend_(backend), store_(cfg.max_sessions) {}
  grpc::Status ProveStream(grpc::ServerContext* ctx,
                           grpc::ServerReaderWriter<prove::v1::ServerFrame, prove::v1::ClientFrame>* stream) override;

 private:
  ServerConfig cfg_;
  ProvingBackend& backend_;
  SessionStore store_;
};

}  // namespace eez
