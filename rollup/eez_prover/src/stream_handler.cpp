#include "stream_handler.hpp"

#include <algorithm>
#include <chrono>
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

Hash rlp_hash(const std::string& rlp) { return keccak256(reinterpret_cast<const uint8_t*>(rlp.data()), rlp.size()); }

uint64_t witness_items(const prove::v1::ExecutionWitness& w) {
  return static_cast<uint64_t>(w.state_size()) + w.codes_size() + w.keys_size() + w.headers_size();
}
}  // namespace

std::shared_ptr<Session> SessionStore::create(std::string id, const void* owner) {
  std::lock_guard<std::mutex> g(mu_);
  if (order_.size() >= max_) {
    auto it = order_.begin();
    for (; it != order_.end(); ++it) {
      std::lock_guard<std::mutex> sg((*it)->mu);
      if (!(*it)->owner) break;
    }
    if (it == order_.end()) return nullptr;
    by_id_.erase((*it)->id);
    order_.erase(it);
  }
  auto s = std::make_shared<Session>();
  s->id = std::move(id);
  s->owner = owner;
  order_.push_back(s);
  by_id_[s->id] = s;
  return s;
}

std::shared_ptr<Session> SessionStore::find(const std::string& id) {
  std::lock_guard<std::mutex> g(mu_);
  auto it = by_id_.find(id);
  return it == by_id_.end() ? nullptr : it->second;
}

void SessionStore::erase(const std::string& id) {
  std::lock_guard<std::mutex> g(mu_);
  auto it = by_id_.find(id);
  if (it == by_id_.end()) return;
  order_.erase(std::remove(order_.begin(), order_.end(), it->second), order_.end());
  by_id_.erase(it);
}

StreamHandler::~StreamHandler() {
  if (!s_) return;
  std::lock_guard<std::mutex> g(s_->mu);
  if (s_->owner == this) s_->owner = nullptr;
}

Reply StreamHandler::reject(const ClientFrame& f, int code, std::string msg, bool bound) {
  Reply r;
  auto& out = r.frame;
  out.set_request_id(f.request_id());
  auto* rej = out.mutable_rejected();
  rej->set_code(code);
  if (msg.size() > kMaxMessage) msg.resize(kMaxMessage);
  rej->set_message(std::move(msg));
  if (bound) {
    out.set_session_id(s_->id);
    out.set_epoch(epoch_);
    rej->set_validated_through(s_->tip_number());
    rej->set_validated_hash(as_str(s_->tip_hash()));
  }
  return r;
}

Reply StreamHandler::handle(const ClientFrame& f) {
  using K = ClientFrame::KindCase;
  if (!s_) {
    switch (f.kind_case()) {
      case K::kBegin:
        return on_begin(f);
      case K::kResume:
        return on_resume(f);
      case K::KIND_NOT_SET:
        return reject(f, kUnimplemented, "unrecognized operation", false);
      default:
        break;
    }
    if (f.session_id().size() != 32) return reject(f, kInvalidArgument, "operation requires a bound session", false);
    return reject(f, 7, "unknown session", false);  // PERMISSION_DENIED
  }

  if (f.session_id().size() != 32) return reject(f, kInvalidArgument, "session id must be 32 bytes", false);
  if (f.session_id() != s_->id || f.epoch() != epoch_) return reject(f, 7, "session or epoch mismatch", false);
  Reply r = handle_bound(f);
  if (erase_after_unlock_) store_.erase(s_->id);  // never under Session::mu: create() locks mu_ then Session::mu
  return r;
}

Reply StreamHandler::handle_bound(const ClientFrame& f) {
  using K = ClientFrame::KindCase;
  std::lock_guard<std::mutex> g(s_->mu);
  if (s_->owner != this || s_->epoch != epoch_) return reject(f, 10, "attachment was fenced", false);  // ABORTED
  switch (f.kind_case()) {
    case K::kBegin:
    case K::kResume:
      return reject(f, kInvalidArgument, "stream already bound", false);
    case K::kBlock:
      return on_block(f);
    case K::kFinalize:
      return on_finalize(f);
    case K::kRewind:
      return on_rewind(f);
    case K::kCancel:
      return on_cancel(f);
    case K::KIND_NOT_SET:
      break;
  }
  return reject(f, kUnimplemented, "unrecognized operation", true);
}

Reply StreamHandler::ready(const ClientFrame& f) {
  Reply r;
  r.frame.set_session_id(s_->id);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  r.frame.mutable_ready()->set_validated_through(s_->tip_number());
  r.frame.mutable_ready()->set_validated_hash(as_str(s_->tip_hash()));
  return r;
}

Reply StreamHandler::on_resume(const ClientFrame& f) {
  if (f.session_id().size() != 32 || f.epoch() != 0)
    return reject(f, kInvalidArgument, "Resume needs a 32-byte session id and epoch 0", false);
  auto s = store_.find(f.session_id());
  if (!s) return reject(f, 5, "session not found", false);  // NOT_FOUND
  std::lock_guard<std::mutex> g(s->mu);
  s->epoch += 1;  // fences the previous attachment
  s->owner = this;
  s_ = s;
  epoch_ = s->epoch;
  return ready(f);
}

Reply StreamHandler::on_rewind(const ClientFrame& f) {
  const std::string& anc = f.rewind().ancestor_hash();
  if (anc.size() != 32) return reject(f, kInvalidArgument, "ancestor hash must be 32 bytes", true);
  Session& s = *s_;
  size_t keep = 0;  // blocks to keep
  bool found = false;
  if (as_str(s.anchor.hash) == anc) {
    found = true;
  } else {
    for (size_t i = 0; i < s.blocks.size(); ++i)
      if (as_str(s.blocks[i].hash) == anc) {
        keep = i + 1;
        found = true;
        break;
      }
  }
  if (!found) return reject(f, kFailedPrecondition, "ancestor is not in the active prefix", true);
  s.blocks.resize(keep);
  s.backend->rewind(s.tip_number());
  s.proved_upto = std::min(s.proved_upto, s.tip_number());
  s.recompute_quota();
  s.epoch += 1;
  epoch_ = s.epoch;
  return ready(f);
}

Reply StreamHandler::on_cancel(const ClientFrame& f) {
  Reply r;
  r.close_stream = true;
  r.frame.set_session_id(s_->id);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  r.frame.mutable_cancelled();
  s_->owner = nullptr;
  erase_after_unlock_ = true;
  return r;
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
  auto s = store_.create(new_session_id(), this);
  if (!s) return reject(f, kResourceExhausted, "session capacity reached", false);
  std::lock_guard<std::mutex> g(s->mu);
  s->anchor = a;
  s->proved_upto = a.number;
  s->backend = backend_.open_session(a);
  s_ = s;
  epoch_ = s->epoch;
  return ready(f);
}

Reply StreamHandler::on_block(const ClientFrame& f) {
  Session& S = *s_;
  if (!f.block().has_data()) return reject(f, kInvalidArgument, "block data is missing", true);
  const auto& d = f.block().data();
  if (!d.has_witness()) return reject(f, kInvalidArgument, "execution witness is missing", true);
  Hash hash, parent;
  if (!as_hash(d.hash(), &hash) || !as_hash(d.parent_hash(), &parent))
    return reject(f, kInvalidArgument, "block hash and parent hash must be 32 bytes", true);

  const uint64_t n = d.number();
  if (n <= S.anchor.number) return reject(f, kFailedPrecondition, "block is not above the anchor", true);
  if (n <= S.tip_number()) {
    const SessionEntry& e = S.blocks[n - S.anchor.number - 1];
    if (e.hash != hash || e.parent_hash != parent || e.rlp_hash != rlp_hash(d.rlp()))
      return reject(f, kInvalidArgument, "contradicts the validated block", true);
    Reply r;  // exact duplicate is idempotent
    r.frame.set_session_id(S.id);
    r.frame.set_request_id(f.request_id());
    r.frame.set_epoch(epoch_);
    auto* v = r.frame.mutable_validated();
    v->set_number(e.number);
    v->set_hash(as_str(e.hash));
    v->set_post_state_root(as_str(e.post_state_root));
    return r;
  }
  if (n != S.tip_number() + 1) return reject(f, kFailedPrecondition, "gap before block", true);
  if (parent != S.tip_hash()) return reject(f, kFailedPrecondition, "parent hash is not the validated tip", true);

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
  if (prev->state_root != S.tip_root())
    return reject(f, kFailedPrecondition, "witness parent state root differs from the validated state", true);

  const uint64_t items = witness_items(w);
  const uint64_t bytes = d.ByteSizeLong();
  if ((cfg_.max_request_blocks && S.used_blocks + 1 > cfg_.max_request_blocks) ||
      (cfg_.max_request_bytes && S.used_bytes + bytes > cfg_.max_request_bytes) ||
      (cfg_.max_request_witness_items && S.used_items + items > cfg_.max_request_witness_items))
    return reject(f, kResourceExhausted, "session quota exceeded", true);

  BlockInput in;
  in.number = n;
  in.hash = hash;
  in.parent_hash = parent;
  in.pre_state_root = S.tip_root();
  in.header_post_state_root = hdr->state_root;
  in.block = &d;
  BlockOutcome out = S.backend->add_block(in);
  if (!out.status.ok()) return reject(f, out.status.code, out.status.message, true);

  S.blocks.push_back({n, hash, parent, out.post_state_root, rlp_hash(d.rlp()), bytes, items, hdr->timestamp});
  S.used_blocks += 1;
  S.used_bytes += bytes;
  S.used_items += items;
  Reply r;
  r.frame.set_session_id(S.id);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  auto* v = r.frame.mutable_validated();
  v->set_number(n);
  v->set_hash(as_str(hash));
  v->set_post_state_root(as_str(out.post_state_root));
  return r;
}

Reply StreamHandler::on_finalize(const ClientFrame& f) {
  Session& S = *s_;
  const auto& fin = f.finalize();
  if (cfg_.gate) {
    // FAILED_PRECONDITION is not a retryable code for the composer.
    if (const std::string why = cfg_.gate->check_markers(); !why.empty()) return reject(f, kFailedPrecondition, why, true);
  }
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

  if (fin.from_block() <= S.anchor.number) return reject(f, kOutOfRange, "range starts at or below the anchor", true);
  if (fin.to_block() > S.tip_number()) return reject(f, kFailedPrecondition, "range is not fully validated", true);
  if (S.blocks[fin.to_block() - S.anchor.number - 1].hash != terminal)
    return reject(f, kFailedPrecondition, "terminal hash does not match the selected block", true);
  if (backend_.settles_blobs_and_live()) {
    if (!s.blobs().empty()) {
      if (s.blobs_size() > 16) return reject(f, kInvalidArgument, "at most 16 blobs", true);
      for (const auto& b : s.blobs())
        if (b.size() != 131072) return reject(f, kInvalidArgument, "every blob must be 131072 bytes", true);
    }
  } else {
    if (!s.blobs().empty()) {
      if (!s.abi_calldata().empty()) return reject(f, kFailedPrecondition, "blob carrier must have empty calldata", true);
      return reject(f, kUnimplemented, "blob settlement is not supported", true);
    }
    if (has_pc) return reject(f, kUnimplemented, "posting context is not supported", true);
  }
  if (s.abi_calldata().empty()) return reject(f, kInvalidArgument, "settlement calldata is empty", true);

  FinalizeInput in;
  in.from_block = fin.from_block();
  in.to_block = fin.to_block();
  in.terminal_hash = terminal;
  in.terminal_timestamp = S.blocks[fin.to_block() - S.anchor.number - 1].timestamp;
  in.parent = S.anchor;
  if (fin.from_block() > S.anchor.number + 1) {  // subrange: the predecessor is a validated block
    const SessionEntry& p = S.blocks[fin.from_block() - S.anchor.number - 2];
    in.parent.number = p.number;
    in.parent.hash = p.hash;
    in.parent.state_root = p.post_state_root;
  }
  in.settlement = &s;
  for (uint64_t n = in.from_block; n <= in.to_block; ++n) {
    const SessionEntry& e = S.blocks[n - S.anchor.number - 1];
    in.blocks.push_back({e.number, e.hash, e.post_state_root});
  }
  bool reserved = false;
  if (cfg_.gate) {
    std::string why;
    const std::string window = std::to_string(in.from_block) + "-" + std::to_string(in.to_block) + ":" + fin.terminal_hash();
    if (!cfg_.gate->reserve(std::chrono::steady_clock::now(), window, &why, &reserved))
      return reject(f, kFailedPrecondition, why, true);
  }
  FinalizeOutcome out = S.backend->finalize(in);
  if (!out.status.ok()) {
    if (reserved) cfg_.gate->release();
    return reject(f, out.status.code, out.status.message, true);
  }
  if (out.public_inputs_hash.size() != 32 || out.proof.size() + 64 > cfg_.max_reply_bytes) {
    if (reserved) cfg_.gate->release();
    return reject(f, kInternal, "backend produced an unusable proof", true);
  }

  S.proved_upto = std::max(S.proved_upto, in.to_block);
  if (in.parent.number > S.anchor.number) {  // promote the selected predecessor to anchor
    S.blocks.erase(S.blocks.begin(), S.blocks.begin() + (in.parent.number - S.anchor.number));
    S.anchor = in.parent;
    S.backend->promote_anchor(in.parent.number);
  }
  S.recompute_quota();
  Reply r;
  r.close_stream = true;
  r.frame.set_session_id(S.id);
  r.frame.set_request_id(f.request_id());
  r.frame.set_epoch(epoch_);
  r.frame.mutable_proof()->set_public_inputs_hash(std::move(out.public_inputs_hash));
  r.frame.mutable_proof()->set_proof(std::move(out.proof));
  return r;
}

}  // namespace eez
