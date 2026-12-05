#include "service.hpp"

namespace eez {

grpc::Status ProverService::ProveStream(
    grpc::ServerContext* ctx, grpc::ServerReaderWriter<prove::v1::ServerFrame, prove::v1::ClientFrame>* stream) {
  stream->SendInitialMetadata();  // clients wait for headers before sending the first frame
  StreamHandler handler(cfg_, backend_, store_);
  prove::v1::ClientFrame frame;
  while (!ctx->IsCancelled() && stream->Read(&frame)) {
    Reply reply = handler.handle(frame);
    if (!stream->Write(reply.frame)) break;
    if (reply.close_stream) break;
  }
  return grpc::Status::OK;
}

}  // namespace eez
