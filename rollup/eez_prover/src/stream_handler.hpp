#pragma once
#include <memory>
#include <string>
#include <vector>

#include "backend.hpp"

namespace eez {

struct ServerConfig {
  uint64_t rollup_id = 1;
  uint64_t max_request_blocks = 0;         // 0 = unlimited; counted per session
  uint64_t max_request_bytes = 0;          // sum of BlockWitness sizes per session
  uint64_t max_request_witness_items = 0;  // state+codes+keys+headers entries per session
  size_t max_reply_bytes = 64 * 1024;      // Composer decoding limit for a ServerFrame
};

struct Reply {
  prove::v1::ServerFrame frame;
  bool close_stream = false;  // Proof ends the baseline stream
};

// Baseline state machine for one ProveStream: one stream-local session, sequential frames.
class StreamHandler {
 public:
  StreamHandler(const ServerConfig& cfg, ProvingBackend& backend) : cfg_(cfg), backend_(backend) {}
  Reply handle(const prove::v1::ClientFrame& frame);

 private:
  struct Entry {
    uint64_t number;
    Hash hash, parent_hash, post_state_root;
    std::string rlp;
  };

  Reply reject(const prove::v1::ClientFrame& f, int code, std::string msg, bool bound);
  Reply on_begin(const prove::v1::ClientFrame& f);
  Reply on_block(const prove::v1::ClientFrame& f);
  Reply on_finalize(const prove::v1::ClientFrame& f);
  uint64_t tip_number() const { return anchor_.number + blocks_.size(); }
  const Hash& tip_hash() const { return blocks_.empty() ? anchor_.hash : blocks_.back().hash; }
  const Hash& tip_root() const { return blocks_.empty() ? anchor_.state_root : blocks_.back().post_state_root; }

  const ServerConfig& cfg_;
  ProvingBackend& backend_;
  bool bound_ = false;
  std::string session_id_;
  uint64_t epoch_ = 1;
  SessionAnchor anchor_;
  std::vector<Entry> blocks_;  // blocks_[i].number == anchor_.number + 1 + i
  std::unique_ptr<SessionBackend> session_;
  uint64_t used_blocks_ = 0, used_bytes_ = 0, used_items_ = 0;
};

}  // namespace eez
