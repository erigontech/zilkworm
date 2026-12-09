#pragma once
#include <array>
#include <span>
#include <string>
#include <vector>

#include "backend.hpp"

namespace eez {

constexpr uint64_t kLiveBlockNumber = UINT64_MAX;

struct Update {
  uint64_t rollup_id = 0;
  std::string ether_delta;  // int192 as a sign-extended 32-byte word
  Hash current{}, next{};
};

struct Call {  // L2ToL1Call
  uint16_t revert_next = 0;
  bool is_static = false;
  uint64_t gas = 0;
  std::string source, target;  // 20 bytes
  uint64_t source_rollup = 0;
  std::string value;  // 32-byte word
  std::string data;
};

struct Entry {  // ExecutionEntry with no expectedL1ToL2Calls
  std::vector<Update> updates;
  Hash proxy{};
  std::vector<Call> calls;
  Hash rolling{};
  uint64_t destination = 0;
  bool success = true;
  std::string return_data;
};

// A postAndVerifyBatch call of the signer profile: entries [anchor, outbound*, inbound*], one proof system.
struct Settlement {
  uint64_t rollup_id = 0;
  std::vector<Entry> entries;
  uint64_t immediate_entry_count = 0;
  std::string proof_system;  // 20-byte address of the single proof system asked
  std::vector<uint64_t> blob_indices;
  std::string call_data;
  std::vector<std::string> proofs;  // zero or one
  uint64_t block_number = 0;        // 0 timeless, kLiveBlockNumber live
  Hash anchor{};                    // current root of the first entry: the window's parent block hash
  Hash terminal{};                  // new root of the last entry: the window's last block hash
  std::vector<Hash> entry_hashes;
};

std::string int192_word(int64_t v);
// -1, 0 or 1.
int ether_delta_sign(const std::string& word);

std::string encode_entry(const Entry& e);                // the tuple, without the leading offset word
Hash entry_hash(const Entry& e);                         // keccak(abi.encode(entry))
std::string encode_settlement(const Settlement& s);      // selector and the full call, entries as given
Hash l1_seed(uint64_t rid, const Hash& current, const Hash& proxy);

// Exact decode, canonical re-encode equality and the signer profile rules 1 to 10 plus the entry shapes of SPEC 8.
// Malformed encodings are INVALID_ARGUMENT, profile violations FAILED_PRECONDITION.
Status decode_settlement(const std::string& abi_calldata, uint64_t expected_rollup_id, Settlement* out);

struct Carrier {
  size_t blob_count = 0;
  bool has_context = false;
  uint64_t target_timestamp = 0;
  uint64_t terminal_timestamp = 0;
};
// Rule 8 and 9 against the physical carrier: blobs, posting context and the terminal L2 timestamp.
Status check_carrier(const Settlement& s, const Carrier& c);

std::string live_custom_data(uint64_t timestamp, const Hash& l1_parent);

// publicInputsHash = keccak(shared || keccak(0 || rollupId || vkey)).
Hash settlement_digest(const Settlement& s, const Hash& vkey, std::span<const Hash> blob_hashes = {},
                       const std::string& custom_data = {});

}  // namespace eez
