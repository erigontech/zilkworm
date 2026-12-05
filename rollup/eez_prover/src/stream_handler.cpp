#include "stream_handler.hpp"

#include <cstring>
#include <limits>
#include <random>

#include "rlp.hpp"

namespace eez {
namespace {
using prove::v1::ClientFrame;
using prove::v1::ServerFrame;

constexpr size_t kMaxMessage = 256;

std::string as_str(const Hash& h) { return std::string(reinterpret_cast<const char*>(h.data()), 32); }

bool as_hash(const std::string& s, Hash* out) {
  if (s.size() != 32) return false;
  std::memcpy(out->data(), s.data(), 32);
  return true;
}

bool is_zero(const std::string& s) {
  for (char c : s)
    if (c) return false;
  return true;
}

std::string new_session_id() {
  static std::random_device rd;
  std::string id(32, '\0');
  for (auto& c : id) c = static_cast<char>(rd());
  return id;
}

uint64_t witness_items(const prove::v1::ExecutionWitness& w) {
  return static_cast<uint64_t>(w.state_size()) + w.codes_size() + w.keys_size() + w.headers_size();
}
}  // namespace

Reply StreamHandler::reject(const ClientFrame& f, int code, std::string msg, bool bound) {
  Reply r;
  auto& out = r.frame;
  out.set_request_id(f.request_id());
  auto* rej = out.mutable_rejected();
  rej->set_code(code);
  if (msg.size() > kMaxMessage) msg.resize(kMaxMessage);
  rej->set_message(std::move(msg));
  if (bound) {
    out.set_session_id(session_id_);
    out.set_epoch(epoch_);
    rej->set_validated_through(tip_number());
    rej->set_validated_hash(as_str(tip_hash()));
  }
  return r;
}

Reply StreamHandler::handle(const ClientFrame& f) {
  using K = ClientFrame::KindCase;
  if (!bound_) {
    switch (f.kind_case()) {
      case K::kBegin:
        return on_begin(f);
      case K::kResume:
        return reject(f, kUnimplemented, "Resume is not supported", false);
      case K::KIND_NOT_SET:
        return reject(f, kUnimplemented, "unrecognized operation", false);
      default:
        break;
    }
    if (f.session_id().size() != 32) return reject(f, kInvalidArgument, "operation requires a bound session", false);
    return reject(f, 7, "unknown session", false);  // PERMISSION_DENIED
  }

  if (f.session_id().size() != 32) return reject(f, kInvalidArgument, "session id must be 32 bytes", false);
  if (f.session_id() != session_id_ || f.epoch() != epoch_) return reject(f, 7, "session or epoch mismatch", false);
  switch (f.kind_case()) {
    case K::kBegin:
      return reject(f, kInvalidArgument, "stream already bound", false);
    case K::kBlock:
      return on_block(f);
    case K::kFinalize:
      return on_finalize(f);
    case K::kResume:
      return reject(f, kUnimplemented, "Resume is not supported", true);
    case K::kRewind:
      return reject(f, kUnimplemented, "Rewind is not supported", true);
    case K::kCancel:
      return reject(f, kUnimplemented, "Cancel is not supported", true);
    case K::KIND_NOT_SET:
      break;
  }
  return reject(f, kUnimplemented, "unrecognized operation", true);
}

Reply StreamHandler::on_begin(const ClientFrame& f) {
  const auto& b = f.begin();
  if (!f.session_id().empty() || f.epoch() != 0) return reject(f, kInvalidArgument, "Begin needs an empty session and epoch 0", false);
  SessionAnchor a;
  if (!as_hash(b.anchor_hash(), &a.hash) || !as_hash(b.anchor_state_root(), &a.state_root))
    return reject(f, kInvalidArgument, "anchor hash and state root must be 32 bytes", false);
  if (b.anchor_number() == std::numeric_limits<uint64_t>::max())
    return reject(f, kInvalidArgument, "anchor number leaves no room for a block", false);
  if (b.rollup_id() != cfg_.rollup_id) return reject(f, kUnimplemented, "unsupported rollup", false);
  a.rollup_id = b.rollup_id();
  a.number = b.anchor_number();
  anchor_ = a;
  session_ = backend_.open_session(a);
  session_id_ = new_session_id();
  bound_ = true;
  Reply r;
  r.frame.set_session_id(session_id_);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  r.frame.mutable_ready()->set_validated_through(anchor_.number);
  r.frame.mutable_ready()->set_validated_hash(as_str(anchor_.hash));
  return r;
}

Reply StreamHandler::on_block(const ClientFrame& f) {
  if (!f.block().has_data()) return reject(f, kInvalidArgument, "block data is missing", true);
  const auto& d = f.block().data();
  if (!d.has_witness()) return reject(f, kInvalidArgument, "execution witness is missing", true);
  Hash hash, parent;
  if (!as_hash(d.hash(), &hash) || !as_hash(d.parent_hash(), &parent))
    return reject(f, kInvalidArgument, "block hash and parent hash must be 32 bytes", true);

  const uint64_t n = d.number();
  if (n <= anchor_.number) return reject(f, kFailedPrecondition, "block is not above the anchor", true);
  if (n <= tip_number()) {
    const Entry& e = blocks_[n - anchor_.number - 1];
    if (e.hash != hash || e.parent_hash != parent || e.rlp != d.rlp())
      return reject(f, kInvalidArgument, "contradicts the validated block", true);
    Reply r;  // exact duplicate is idempotent
    r.frame.set_session_id(session_id_);
    r.frame.set_request_id(f.request_id());
    r.frame.set_epoch(epoch_);
    auto* v = r.frame.mutable_validated();
    v->set_number(e.number);
    v->set_hash(as_str(e.hash));
    v->set_post_state_root(as_str(e.post_state_root));
    return r;
  }
  if (n != tip_number() + 1) return reject(f, kFailedPrecondition, "gap before block", true);
  if (parent != tip_hash()) return reject(f, kFailedPrecondition, "parent hash is not the validated tip", true);

  auto hdr = parse_block(d.rlp());
  if (!hdr) return reject(f, kFailedPrecondition, "block RLP is malformed", true);
  if (hdr->hash != hash) return reject(f, kFailedPrecondition, "block hash does not match its header", true);
  if (hdr->parent_hash != parent || hdr->number != n)
    return reject(f, kFailedPrecondition, "header contradicts the declared parent or number", true);

  const auto& w = d.witness();
  if (w.headers_size() == 0) return reject(f, kFailedPrecondition, "witness carries no ancestor headers", true);
  auto prev = parse_header(w.headers(w.headers_size() - 1));
  if (!prev || prev->hash != parent || prev->number + 1 != n)
    return reject(f, kFailedPrecondition, "witness parent header does not match the block parent", true);
  if (prev->state_root != tip_root())
    return reject(f, kFailedPrecondition, "witness parent state root differs from the validated state", true);

  const uint64_t items = witness_items(w);
  const uint64_t bytes = d.ByteSizeLong();
  if ((cfg_.max_request_blocks && used_blocks_ + 1 > cfg_.max_request_blocks) ||
      (cfg_.max_request_bytes && used_bytes_ + bytes > cfg_.max_request_bytes) ||
      (cfg_.max_request_witness_items && used_items_ + items > cfg_.max_request_witness_items))
    return reject(f, kResourceExhausted, "session quota exceeded", true);

  BlockInput in;
  in.number = n;
  in.hash = hash;
  in.parent_hash = parent;
  in.pre_state_root = tip_root();
  in.header_post_state_root = hdr->state_root;
  in.block = &d;
  BlockOutcome out = session_->add_block(in);
  if (!out.status.ok()) return reject(f, out.status.code, out.status.message, true);

  used_blocks_ += 1;
  used_bytes_ += bytes;
  used_items_ += items;
  blocks_.push_back({n, hash, parent, out.post_state_root, d.rlp()});
  Reply r;
  r.frame.set_session_id(session_id_);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  auto* v = r.frame.mutable_validated();
  v->set_number(n);
  v->set_hash(as_str(hash));
  v->set_post_state_root(as_str(out.post_state_root));
  return r;
}

Reply StreamHandler::on_finalize(const ClientFrame& f) {
  const auto& fin = f.finalize();
  if (fin.from_block() == 0 || fin.to_block() < fin.from_block())
    return reject(f, kInvalidArgument, "range must be nonempty and start above zero", true);
  Hash terminal;
  if (!as_hash(fin.terminal_hash(), &terminal)) return reject(f, kInvalidArgument, "terminal hash must be 32 bytes", true);
  if (!fin.has_settlement()) return reject(f, kInvalidArgument, "settlement is required", true);
  const auto& s = fin.settlement();
  const bool has_pc = s.has_posting_context();
  if (has_pc) {
    const auto& pc = s.posting_context();
    if (pc.chain_id() != 0 || pc.parent_number() != 0 || pc.parent_hash().size() != 32 || is_zero(pc.parent_hash()) ||
        pc.target_timestamp() == 0)
      return reject(f, kInvalidArgument, "malformed posting context", true);
  }

  if (fin.from_block() <= anchor_.number) return reject(f, kOutOfRange, "range starts at or below the anchor", true);
  if (fin.to_block() > tip_number()) return reject(f, kFailedPrecondition, "range is not fully validated", true);
  if (blocks_[fin.to_block() - anchor_.number - 1].hash != terminal)
    return reject(f, kFailedPrecondition, "terminal hash does not match the selected block", true);
  if (fin.from_block() != anchor_.number + 1)
    return reject(f, kUnimplemented, "subrange finalization is not supported", true);
  if (!s.blobs().empty()) {
    if (!s.abi_calldata().empty()) return reject(f, kFailedPrecondition, "blob carrier must have empty calldata", true);
    return reject(f, kUnimplemented, "blob settlement is not supported", true);
  }
  if (has_pc) return reject(f, kUnimplemented, "posting context is not supported", true);
  if (s.abi_calldata().empty()) return reject(f, kInvalidArgument, "settlement calldata is empty", true);

  FinalizeInput in;
  in.from_block = fin.from_block();
  in.to_block = fin.to_block();
  in.terminal_hash = terminal;
  in.parent = anchor_;
  in.settlement = &s;
  for (uint64_t n = in.from_block; n <= in.to_block; ++n) {
    const Entry& e = blocks_[n - anchor_.number - 1];
    in.blocks.push_back({e.number, e.hash, e.post_state_root});
  }
  FinalizeOutcome out = session_->finalize(in);
  if (!out.status.ok()) return reject(f, out.status.code, out.status.message, true);
  if (out.public_inputs_hash.size() != 32 || out.proof.size() + 64 > cfg_.max_reply_bytes)
    return reject(f, kInternal, "backend produced an unusable proof", true);

  Reply r;
  r.close_stream = true;
  r.frame.set_session_id(session_id_);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  r.frame.mutable_proof()->set_public_inputs_hash(std::move(out.public_inputs_hash));
  r.frame.mutable_proof()->set_proof(std::move(out.proof));
  return r;
}

}  // namespace eez
