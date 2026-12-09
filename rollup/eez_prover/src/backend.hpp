#pragma once
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "keccak.hpp"
#include "prove.pb.h"

namespace eez {

// Numeric gRPC status codes, as carried in Rejected.code.
enum Code : int {
  kOk = 0,
  kInvalidArgument = 3,
  kResourceExhausted = 8,
  kFailedPrecondition = 9,
  kOutOfRange = 11,
  kUnimplemented = 12,
  kInternal = 13,
  kUnavailable = 14,
};

struct Status {
  int code = kOk;
  std::string message;
  bool ok() const { return code == kOk; }
};

struct SessionAnchor {
  uint64_t rollup_id = 0;
  uint64_t number = 0;
  Hash hash{};
  Hash state_root{};
};

// One accepted block, already bound to its consensus bytes by the session.
struct BlockInput {
  uint64_t number = 0;
  Hash hash{};
  Hash parent_hash{};
  Hash pre_state_root{};
  Hash header_post_state_root{};  // from the header; an executing backend recomputes it
  const prove::v1::BlockWitness* block = nullptr;  // valid during the call only
};

struct BlockOutcome {
  Status status;
  Hash post_state_root{};
};

struct ValidatedBlock {
  uint64_t number = 0;
  Hash hash{};
  Hash post_state_root{};
};

struct FinalizeInput {
  uint64_t from_block = 0;
  uint64_t to_block = 0;
  Hash terminal_hash{};
  uint64_t terminal_timestamp = 0;      // L2 header timestamp of the terminal block
  SessionAnchor parent;                 // settlement parent: the session anchor
  std::vector<ValidatedBlock> blocks;   // from_block..to_block in order
  const prove::v1::SettlementInput* settlement = nullptr;
};

struct FinalizeOutcome {
  Status status;
  std::string public_inputs_hash;  // 32 bytes on success
  std::string proof;
};

// Per-session proving state; blocks are handed over one at a time.
class SessionBackend {
 public:
  virtual ~SessionBackend() = default;
  virtual BlockOutcome add_block(const BlockInput& in) = 0;
  // A failed finalize yields no proof and leaves the added blocks untouched.
  virtual FinalizeOutcome finalize(const FinalizeInput& in) = 0;
  // Drops every block above ancestor_number; the session anchor is never rewound.
  virtual void rewind(uint64_t ancestor_number) = 0;
  // After a Proof: blocks below `number` can be released (it is the promoted anchor).
  virtual void promote_anchor(uint64_t number) { (void)number; }
};

class ProvingBackend {
 public:
  virtual ~ProvingBackend() = default;
  virtual std::unique_ptr<SessionBackend> open_session(const SessionAnchor& anchor) = 0;
  // Blob carriers and live posting contexts; without it they are UNIMPLEMENTED.
  virtual bool settles_blobs_and_live() const { return false; }
};

}  // namespace eez
