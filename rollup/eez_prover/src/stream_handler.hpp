#pragma once
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "backend.hpp"
#include "gate.hpp"

namespace eez {

struct ServerConfig {
  uint64_t rollup_id = 1;
  uint64_t max_request_blocks = 64;        // guest block cap; 0 = unlimited; counted over a session's unproved suffix
  uint64_t max_request_bytes = 512ull << 20;  // sum of BlockWitness sizes over the unproved suffix
  uint64_t max_request_witness_items = 2000000;  // state+codes+keys+headers entries over the unproved suffix
  size_t max_sessions = 64;                // retained sessions
  size_t max_reply_bytes = 64 * 1024;      // Composer decoding limit for a ServerFrame
  FinalizeGate* gate = nullptr;            // optional pause, stop and cadence gate
};

struct Reply {
  prove::v1::ServerFrame frame;
  bool close_stream = false;  // Proof and Cancelled end the stream
};

struct SessionEntry {
  uint64_t number;
  Hash hash, parent_hash, post_state_root;
  Hash rlp_hash;  // the RLP itself is not retained
  uint64_t bytes, items;
  uint64_t timestamp = 0;
};

// A session survives its stream; a stream owns it until another stream resumes it.
struct Session {
  std::mutex mu;
  std::string id;
  uint64_t epoch = 1;
  const void* owner = nullptr;  // stream token of the live attachment, null when detached
  SessionAnchor anchor;
  std::vector<SessionEntry> blocks;  // blocks[i].number == anchor.number + 1 + i
  uint64_t proved_upto = 0;          // blocks up to this number are covered by a Proof
  uint64_t used_blocks = 0, used_bytes = 0, used_items = 0;  // unproved suffix, kept incrementally

  void recompute_quota() {
    used_blocks = used_bytes = used_items = 0;
    for (const auto& e : blocks)
      if (e.number > proved_upto) {
        used_blocks += 1;
        used_bytes += e.bytes;
        used_items += e.items;
      }
  }
  std::unique_ptr<SessionBackend> backend;

  uint64_t tip_number() const { return anchor.number + blocks.size(); }
  const Hash& tip_hash() const { return blocks.empty() ? anchor.hash : blocks.back().hash; }
  const Hash& tip_root() const { return blocks.empty() ? anchor.state_root : blocks.back().post_state_root; }
};

class SessionStore {
 public:
  explicit SessionStore(size_t max_sessions = 64) : max_(max_sessions) {}
  // Evicts the oldest detached session at capacity; null when every session is attached.
  std::shared_ptr<Session> create(std::string id, const void* owner = nullptr);
  std::shared_ptr<Session> find(const std::string& id);
  void erase(const std::string& id);

 private:
  std::mutex mu_;
  size_t max_;
  std::deque<std::shared_ptr<Session>> order_;
  std::map<std::string, std::shared_ptr<Session>> by_id_;
};

// State machine for one ProveStream; frames are handled sequentially.
class StreamHandler {
 public:
  StreamHandler(const ServerConfig& cfg, ProvingBackend& backend, SessionStore& store)
      : cfg_(cfg), backend_(backend), store_(store) {}
  ~StreamHandler();
  Reply handle(const prove::v1::ClientFrame& frame);

 private:
  Reply reject(const prove::v1::ClientFrame& f, int code, std::string msg, bool bound);
  Reply on_begin(const prove::v1::ClientFrame& f);
  Reply on_resume(const prove::v1::ClientFrame& f);
  Reply on_rewind(const prove::v1::ClientFrame& f);
  Reply handle_bound(const prove::v1::ClientFrame& f);  // runs under the session lock
  Reply on_cancel(const prove::v1::ClientFrame& f);
  Reply on_block(const prove::v1::ClientFrame& f);
  Reply on_finalize(const prove::v1::ClientFrame& f);
  Reply ready(const prove::v1::ClientFrame& f);

  const ServerConfig& cfg_;
  ProvingBackend& backend_;
  SessionStore& store_;
  std::shared_ptr<Session> s_;
  bool erase_after_unlock_ = false;
  uint64_t epoch_ = 0;  // last epoch this stream was told
};

}  // namespace eez
