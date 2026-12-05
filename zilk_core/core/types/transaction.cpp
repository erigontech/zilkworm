// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "transaction.hpp"

#include <algorithm>
#include <bit>

#include <evmone_precompiles/keccak.hpp>
#include <evmone_precompiles/secp256k1.hpp>
#include <evmone_precompiles/keccak4.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/crypto/ecdsa.h>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/param.hpp>
#include <zilk_core/core/rlp/decode_vector.hpp>
#include <zilk_core/core/rlp/encode_vector.hpp>
#include <zilk_core/core/types/address.hpp>
#include <zilk_core/core/types/evmc_bytes32.hpp>

#include "y_parity_and_chain_id.hpp"

namespace silkworm {

// Clear-and-reuse RLP scratches; single-threaded zkVM lacks TLS.
namespace {
#if defined(__cpp_threadsafe_static_init) && !defined(NO_THREAD_LOCAL) && !defined(SP1) && !defined(QEMU_DEBUG) && !defined(AIRBENDER)
    thread_local Bytes tl_tx_hash_scratch_{};
    thread_local Bytes tl_tx_sender_scratch_{};
#else
    Bytes tl_tx_hash_scratch_{};
    Bytes tl_tx_sender_scratch_{};
#endif
}  // namespace

intx::uint256 Authorization::v() const {
    return y_parity_and_chain_id_to_v(y_parity, chain_id);
}

// https://eips.ethereum.org/EIPS/eip-155
intx::uint256 Transaction::v() const { return y_parity_and_chain_id_to_v(odd_y_parity, chain_id); }

// https://eips.ethereum.org/EIPS/eip-155
bool Transaction::set_v(const intx::uint256& v) {
    const std::optional<YParityAndChainId> parity_and_id{v_to_y_parity_and_chain_id(v)};
    if (parity_and_id == std::nullopt) {
        return false;
    }
    odd_y_parity = parity_and_id->odd;
    chain_id = parity_and_id->chain_id;
    reset();
    return true;
}

#ifdef HOST_EXEC
void Transaction::set_data(Bytes d) {
    auto buf{std::make_shared<const Bytes>(std::move(d))};
    data = ByteView{*buf};
    // reset() less a sender the caller set in code (see the header). A sender only recovered -- by
    // sender() or one of the batches -- was the signature over the data this replaces: keeping it would
    // have the swapped calldata ride a sender its signature no longer names, so it goes, and sender()
    // answers what the new fields recover to.
    if (!sender_stamped_) {
        sender_recovered_ = false;
        sender_.reset();
    }
    data_non_zero_bytes_ = 0;
    hash_computed_.reset();
    rlp_encoded_ = {};
    rlp_unsigned_ = {};
    backing_ = std::move(buf);
}

void Transaction::own_bytes_(const uint8_t* start, size_t len) {
    auto buf{std::make_shared<const Bytes>(start, len)};
    const uint8_t* const copy{buf->data()};
    const auto rebase = [start, len, copy](ByteView& v) {
        if (v.empty() || v.data() < start || v.data() + v.size() > start + len) return;
        v = ByteView{copy + (v.data() - start), v.size()};
    };
    rebase(data);
    rebase(rlp_encoded_);
    rebase(rlp_unsigned_);
    backing_ = std::move(buf);
}
#endif

evmc::bytes32 Transaction::hash() const {
    hash_computed_.call_once([this]() {
        // View is byte-identical to wrap=false encode.
        if (const ByteView view{rlp_encoded_}; !view.empty()) [[likely]] {
            cached_hash_ = std::bit_cast<evmc_bytes32>(keccak256(view));
        } else {
            Bytes& rlp = tl_tx_hash_scratch_;
            rlp.clear();
            rlp::encode(rlp, *this, /*wrap_eip2718_into_string=*/false);
            cached_hash_ = std::bit_cast<evmc_bytes32>(keccak256(rlp));
        }
    });
    return cached_hash_;
}

namespace rlp {

    static Header header(const AccessListEntry& e) {
        return {.list = true, .payload_length = kAddressLength + 1 + length(e.storage_keys)};
    }

    size_t length(const AccessListEntry& e) {
        Header h{header(e)};
        return length_of_length(h.payload_length) + h.payload_length;
    }

    void encode(Bytes& to, const AccessListEntry& e) {
        encode_header(to, header(e));
        encode(to, e.account);
        encode(to, e.storage_keys);
    }

    static Header header(const Authorization& authorization) {
        Header header{.list = true};
        header.payload_length = length(authorization.chain_id);
        header.payload_length += kAddressLength + 1;  // address is kAddressLength and one byte for size prefix
        header.payload_length += length(authorization.nonce);
        header.payload_length += length(authorization.y_parity);
        header.payload_length += length(authorization.r);
        header.payload_length += length(authorization.s);

        return header;
    }

    size_t length(const Authorization& authorization) {
        Header h{header(authorization)};
        return length_of_length(h.payload_length) + h.payload_length;
    }

    void encode(Bytes& to, const Authorization& authorization) {
        encode_header(to, header(authorization));
        encode(to, authorization.chain_id);
        encode(to, authorization.address);
        encode(to, authorization.nonce);
        encode(to, authorization.y_parity);
        encode(to, authorization.r);
        encode(to, authorization.s);
    }

    DecodingResult decode(ByteView& from, AccessListEntry& to, Leftover mode) noexcept {
        return decode(from, mode, to.account.bytes, to.storage_keys);
    }

    DecodingResult decode(ByteView& from, Authorization& to, Leftover mode) noexcept {
        return decode(from, mode, to.chain_id, to.address.bytes, to.nonce, to.y_parity, to.r, to.s);
    }

    static Header header_base(const UnsignedTransaction& txn) {
        Header h{.list = true};

        if (txn.type != TransactionType::kLegacy) {
            h.payload_length += length(txn.chain_id.value_or(0));
        }

        h.payload_length += length(txn.nonce);
        if (txn.type == TransactionType::kDynamicFee || txn.type == TransactionType::kBlob || txn.type == TransactionType::kSetCode) {
            h.payload_length += length(txn.max_priority_fee_per_gas);
        }
        h.payload_length += length(txn.max_fee_per_gas);
        h.payload_length += length(txn.gas_limit);
        h.payload_length += txn.to ? (kAddressLength + 1) : 1;
        h.payload_length += length(txn.value);
        h.payload_length += length(txn.data);

        if (txn.type != TransactionType::kLegacy) {
            h.payload_length += length(txn.access_list);
            if (txn.type == TransactionType::kBlob) {
                h.payload_length += length(txn.max_fee_per_blob_gas);
                h.payload_length += length(txn.blob_versioned_hashes);
            }
            if (txn.type == TransactionType::kSetCode) {
                h.payload_length += length(txn.authorizations);
            }
        }

        return h;
    }

    static Header header(const UnsignedTransaction& txn) {
        Header h{header_base(txn)};
        if (txn.type == TransactionType::kLegacy && txn.chain_id) {
            h.payload_length += length(*txn.chain_id) + 2;
        }
        return h;
    }

#ifdef Z6M_EEZ
    static Header eez_header(const Transaction& txn) {
        Header h{.list = true};
        h.payload_length = length(txn.chain_id.value_or(0)) + length(txn.source_hash) + length(txn.gas_limit) +
                           kAddressLength + 1 + length(txn.value) + length(txn.data);
        return h;
    }
#endif

    static Header header(const Transaction& txn) {
#ifdef Z6M_EEZ
        if (txn.type == TransactionType::kEezSystem) return eez_header(txn);
#endif
        Header h{header_base(txn)};

        if (txn.type != TransactionType::kLegacy) {
            h.payload_length += length(txn.odd_y_parity);
        } else {
            h.payload_length += length(txn.v());
        }
        h.payload_length += length(txn.r);
        h.payload_length += length(txn.s);

        return h;
    }

    size_t length(const Transaction& txn, bool wrap_eip2718_into_string) {
        Header h{header(txn)};
        size_t rlp_len{length_of_length(h.payload_length) + h.payload_length};
        if (txn.type != TransactionType::kLegacy && wrap_eip2718_into_string) {
            return length_of_length(rlp_len + 1) + rlp_len + 1;
        }
        return rlp_len;
    }

    static void legacy_encode_base(Bytes& to, const UnsignedTransaction& txn) {
        encode(to, txn.nonce);
        encode(to, txn.max_fee_per_gas);
        encode(to, txn.gas_limit);
        if (txn.to) {
            encode(to, *txn.to);
        } else {
            to.push_back(kEmptyStringCode);
        }
        encode(to, txn.value);
        encode(to, txn.data);
    }

    static void eip2718_encode_for_signing(Bytes& to, const UnsignedTransaction& txn, const Header h,
                                           bool wrap_eip2718_into_string) {
        if (wrap_eip2718_into_string) {
            auto rlp_len{static_cast<size_t>(length_of_length(h.payload_length) + h.payload_length)};
            encode_header(to, {false, rlp_len + 1});
        }

        to.push_back(static_cast<uint8_t>(txn.type));

        encode_header(to, h);

        encode(to, txn.chain_id.value_or(0));

        encode(to, txn.nonce);
        if (txn.type != TransactionType::kAccessList) {
            encode(to, txn.max_priority_fee_per_gas);
        }
        encode(to, txn.max_fee_per_gas);
        encode(to, txn.gas_limit);
        if (txn.to) {
            encode(to, *txn.to);
        } else {
            to.push_back(kEmptyStringCode);
        }
        encode(to, txn.value);
        encode(to, txn.data);
        encode(to, txn.access_list);

        if (txn.type == TransactionType::kBlob) {
            encode(to, txn.max_fee_per_blob_gas);
            encode(to, txn.blob_versioned_hashes);
        }

        if (txn.type == TransactionType::kSetCode) {
            encode(to, txn.authorizations);
        }
    }

    void encode(Bytes& to, const Transaction& txn, bool wrap_eip2718_into_string) {
#ifdef Z6M_EEZ
        if (txn.type == TransactionType::kEezSystem) {
            const Header h{eez_header(txn)};
            if (wrap_eip2718_into_string) {
                encode_header(to, {false, length_of_length(h.payload_length) + h.payload_length + 1});
            }
            to.push_back(static_cast<uint8_t>(txn.type));
            encode_header(to, h);
            encode(to, txn.chain_id.value_or(0));
            encode(to, txn.source_hash);
            encode(to, txn.gas_limit);
            encode(to, txn.to.value_or(evmc::address{}));
            encode(to, txn.value);
            encode(to, txn.data);
            return;
        }
#endif
        if (txn.type == TransactionType::kLegacy) {
            encode_header(to, header(txn));
            legacy_encode_base(to, txn);
            encode(to, txn.v());
            encode(to, txn.r);
            encode(to, txn.s);
        } else {
            eip2718_encode_for_signing(to, txn, header(txn), wrap_eip2718_into_string);
            encode(to, txn.odd_y_parity);
            encode(to, txn.r);
            encode(to, txn.s);
        }
    }

    // `sig` is where the signature items start.
    static DecodingResult legacy_decode_items(ByteView& from, Transaction& to, const uint8_t*& sig) noexcept {
        if (DecodingResult res{decode_items(from, to.nonce, to.max_priority_fee_per_gas)}; !res) {
            return res;
        }
        to.max_fee_per_gas = to.max_priority_fee_per_gas;

        if (DecodingResult res{decode(from, to.gas_limit, Leftover::kAllow)}; !res) {
            return res;
        }

        if (from.empty()) {  // `to` is peeked, which must not read past the transaction
            return std::unexpected{DecodingError::kInputTooShort};
        }
        if (from[0] == kEmptyStringCode) {
            to.to = std::nullopt;
            from.remove_prefix(1);
        } else {
            to.to = evmc::address{};
            if (DecodingResult res{decode(from, to.to->bytes, Leftover::kAllow)}; !res) {
                return res;
            }
        }

        intx::uint256 v;
        if (DecodingResult res{decode_items(from, to.value, to.data)}; !res) {
            return res;
        }
        sig = from.data();
        if (DecodingResult res{decode(from, v, Leftover::kAllow)}; !res) {
            return res;
        }
        if (!to.set_v(v)) {
            return std::unexpected{DecodingError::kInvalidVInSignature};
        }

        return decode_items(from, to.r, to.s);
    }

#ifdef Z6M_EEZ
    static DecodingResult eez_decode(ByteView& from, Transaction& to, const uint8_t*& items,
                                     const uint8_t*& sig) noexcept {
        const auto h{decode_header(from)};
        if (!h) {
            return std::unexpected{h.error()};
        }
        if (!h->list) {
            return std::unexpected{DecodingError::kUnexpectedString};
        }
        items = from.data();

        intx::uint256 chain_id;
        if (DecodingResult res{decode(from, chain_id, Leftover::kAllow)}; !res) {
            return res;
        }
        to.chain_id = chain_id;
        to.to = evmc::address{};
        if (DecodingResult res{decode(from, to.source_hash.bytes, Leftover::kAllow)}; !res) {
            return res;
        }
        if (DecodingResult res{decode(from, to.gas_limit, Leftover::kAllow)}; !res) {
            return res;
        }
        if (DecodingResult res{decode(from, to.to->bytes, Leftover::kAllow)}; !res) {
            return res;
        }
        if (DecodingResult res{decode_items(from, to.value, to.data)}; !res) {
            return res;
        }
        sig = from.data();
        if (static_cast<size_t>(sig - items) != h->payload_length) {
            return std::unexpected{DecodingError::kUnexpectedListElements};
        }
        if (*to.to != protocol::eez::kL2Address || to.gas_limit > protocol::eez::kSystemTxGasCap) {
            return std::unexpected{DecodingError::kUnexpectedLength};
        }
        to.nonce = 0;
        to.max_priority_fee_per_gas = 0;
        to.max_fee_per_gas = 0;
        to.access_list.clear();
        to.max_fee_per_blob_gas = 0;
        to.blob_versioned_hashes.clear();
        to.authorizations.clear();
        to.odd_y_parity = false;
        to.r = 0;
        to.s = 0;
        to.set_sender(protocol::eez::kSystemAddress);
        return {};
    }
#endif

    // `items` is where the list items start, `sig` where the signature items start.
    static DecodingResult eip2718_decode(ByteView& from, Transaction& to, const uint8_t*& items,
                                         const uint8_t*& sig) noexcept {
#ifdef Z6M_EEZ
        if (to.type == TransactionType::kEezSystem) return eez_decode(from, to, items, sig);
#endif
        if (to.type != TransactionType::kAccessList &&
            to.type != TransactionType::kDynamicFee &&
            to.type != TransactionType::kBlob &&
            to.type != TransactionType::kSetCode) {
            return std::unexpected{DecodingError::kUnsupportedTransactionType};
        }

        const auto h{decode_header(from)};
        if (!h) {
            return std::unexpected{h.error()};
        }
        if (!h->list) {
            return std::unexpected{DecodingError::kUnexpectedString};
        }
        items = from.data();

        intx::uint256 chain_id;
        if (DecodingResult res{decode(from, chain_id, Leftover::kAllow)}; !res) {
            return res;
        }
        to.chain_id = chain_id;

        if (DecodingResult res{decode_items(from, to.nonce, to.max_priority_fee_per_gas)}; !res) {
            return res;
        }

        if (to.type == TransactionType::kAccessList) {
            to.max_fee_per_gas = to.max_priority_fee_per_gas;
        } else if (DecodingResult res{decode(from, to.max_fee_per_gas, Leftover::kAllow)}; !res) {
            return res;
        }

        if (DecodingResult res{decode(from, to.gas_limit, Leftover::kAllow)}; !res) {
            return res;
        }

        if (from.empty()) {  // `to` is peeked, which must not read past the transaction
            return std::unexpected{DecodingError::kInputTooShort};
        }
        if (from[0] == kEmptyStringCode) {
            to.to = std::nullopt;
            from.remove_prefix(1);
        } else {
            to.to = evmc::address{};
            if (DecodingResult res{decode(from, to.to->bytes, Leftover::kAllow)}; !res) {
                return res;
            }
        }

        if (DecodingResult res{decode_items(from, to.value, to.data, to.access_list)}; !res) {
            return res;
        }

        if (to.type != TransactionType::kBlob) {
            to.max_fee_per_blob_gas = 0;
            to.blob_versioned_hashes.clear();
        } else if (DecodingResult res{decode_items(from, to.max_fee_per_blob_gas, to.blob_versioned_hashes)}; !res) {
            return res;
        }

        if (to.type == TransactionType::kSetCode) {
            if (DecodingResult res{decode(from, to.authorizations, Leftover::kAllow)}; !res) {
                return res;
            }
        }

        sig = from.data();
        if (DecodingResult res{decode_items(from, to.odd_y_parity, to.r, to.s)}; !res) {
            return res;
        }
        // The items are bounded by the enclosing string only, so the list's own length is checked here.
        if (static_cast<size_t>(from.data() - items) != h->payload_length) {
            return std::unexpected{DecodingError::kUnexpectedListElements};
        }
        return {};
    }

    DecodingResult decode_transaction(ByteView& from, Transaction& to, Eip2718Wrapping accepted_typed_txn_wrapping,
                                      Leftover mode) noexcept {
        to.reset();

        if (from.empty()) {
            return std::unexpected{DecodingError::kInputTooShort};
        }
        const uint8_t* const begin{from.data()};
        const uint8_t* items{nullptr};
        const uint8_t* sig{nullptr};

        if (0 < from[0] && from[0] < kEmptyStringCode) {  // Raw serialization of a typed transaction
            if (accepted_typed_txn_wrapping == Eip2718Wrapping::kString) {
                return std::unexpected{DecodingError::kUnexpectedEip2718Serialization};
            }

            to.type = static_cast<TransactionType>(from[0]);
            from.remove_prefix(1);

#ifdef HOST_EXEC
            DecodingResult res{eip2718_decode(from, to, items, sig)};
            if (res) to.own_bytes_(begin, static_cast<size_t>(from.data() - begin));  // see Transaction::backing_
            return res;
#else
            return eip2718_decode(from, to, items, sig);
#endif
        }

        const auto h{decode_header(from)};
        if (!h) {
            return std::unexpected{h.error()};
        }

        if (h->list) {  // Legacy transaction
            to.type = TransactionType::kLegacy;
            to.access_list.clear();
            to.max_fee_per_blob_gas = 0;
            to.blob_versioned_hashes.clear();

            const uint64_t leftover{from.size() - h->payload_length};
            if (mode != Leftover::kAllow && leftover) {
                return std::unexpected{DecodingError::kInputTooLong};
            }
            items = from.data();
            if (DecodingResult res{legacy_decode_items(from, to, sig)}; !res) {
                return res;
            }
            if (from.size() != leftover) {
                return std::unexpected{DecodingError::kUnexpectedListElements};
            }
            to.rlp_encoded_ = ByteView{begin, static_cast<size_t>(from.data() - begin)};
            to.rlp_unsigned_ = ByteView{items, static_cast<size_t>(sig - items)};
#ifdef HOST_EXEC
            to.own_bytes_(begin, static_cast<size_t>(from.data() - begin));  // see Transaction::backing_
#endif
            return {};
        }

        // String-wrapped typed transaction

        if (accepted_typed_txn_wrapping == Eip2718Wrapping::kNone) {
            return std::unexpected{DecodingError::kUnexpectedEip2718Serialization};
        }

        if (h->payload_length == 0) {
            return std::unexpected{DecodingError::kInputTooShort};
        }

        const uint8_t* const typed{from.data()};
        to.type = static_cast<TransactionType>(from[0]);
        from.remove_prefix(1);

        ByteView eip2718_view{from.substr(0, h->payload_length - 1)};

        if (DecodingResult res{eip2718_decode(eip2718_view, to, items, sig)}; !res) {
            return res;
        }

        if (!eip2718_view.empty()) {
            return std::unexpected{DecodingError::kUnexpectedListElements};
        }

        from.remove_prefix(h->payload_length - 1);
        if (mode != Leftover::kAllow && !from.empty()) {
            return std::unexpected{DecodingError::kInputTooLong};
        }
        to.rlp_encoded_ = ByteView{typed, h->payload_length};
        to.rlp_unsigned_ = ByteView{items, static_cast<size_t>(sig - items)};
#ifdef HOST_EXEC
        to.own_bytes_(begin, static_cast<size_t>(from.data() - begin));  // see Transaction::backing_
#endif
        return {};
    }

}  // namespace rlp

void UnsignedTransaction::encode_for_signing(Bytes& into) const {
    if (type == TransactionType::kLegacy) {
        rlp::encode_header(into, rlp::header(*this));
        rlp::legacy_encode_base(into, *this);
        if (chain_id) {
            rlp::encode(into, *chain_id);
            rlp::encode(into, 0u);
            rlp::encode(into, 0u);
        }
    } else {
        rlp::eip2718_encode_for_signing(into, *this, rlp::header(*this), /*wrap_eip2718_into_string=*/false);
    }
}

void Transaction::signing_payload(Bytes& into) const {
    if (rlp_unsigned_.empty()) {
        encode_for_signing(into);
        return;
    }
    // The unsigned items are copied as they are: only the list header (and EIP-155's trailing
    // chain id, 0, 0) is written.
    const bool eip155{type == TransactionType::kLegacy && chain_id};
    const size_t payload{rlp_unsigned_.size() + (eip155 ? rlp::length(*chain_id) + 2 : 0)};
    size_t length_bytes{0};  // of the long form, in which `payload` follows the 0xf7 + length_bytes prefix
    if (payload >= 56) {
        for (size_t n{payload}; n != 0; n >>= 8) {
            ++length_bytes;
        }
    }
    into.reserve(into.size() + (type != TransactionType::kLegacy) + 1 + length_bytes + payload);
    if (type != TransactionType::kLegacy) {
        into.push_back(static_cast<uint8_t>(type));
    }
    if (payload < 56) {
        into.push_back(static_cast<uint8_t>(rlp::kEmptyListCode + payload));
    } else {
        into.push_back(static_cast<uint8_t>(0xf7 + length_bytes));
        for (size_t i{length_bytes}; i-- > 0;) {
            into.push_back(static_cast<uint8_t>(payload >> (8 * i)));
        }
    }
    into.append(rlp_unsigned_);
    if (eip155) {
        rlp::encode(into, *chain_id);
        into.push_back(rlp::kEmptyStringCode);
        into.push_back(rlp::kEmptyStringCode);
    }
}

std::optional<evmc::address> Transaction::sender() const {
    if (!sender_recovered_) {
        sender_recovered_ = true;
        Bytes& rlp = tl_tx_sender_scratch_;
        rlp.clear();
        signing_payload(rlp);
        ethash::hash256 hash{keccak256(rlp)};

        uint8_t signature[kHashLength * 2];
        intx::be::unsafe::store(signature, r);
        intx::be::unsafe::store(signature + kHashLength, s);

        sender_ = evmc::address{};
        if (!silkworm_recover_address(sender_->bytes, hash.bytes, signature, odd_y_parity)) {
            sender_ = std::nullopt;
        }
    }
    return sender_;
}

void Transaction::recover_senders(std::span<const Transaction> txns) {
    struct Pending {
        const Transaction* txn;
        ethash::hash256 hash;
        uint8_t rs[kHashLength * 2];
    };
    std::vector<Pending> pending;
    pending.reserve(txns.size());
    for (const auto& txn : txns) {
        if (txn.sender_recovered_) continue;
        auto& p = pending.emplace_back();
        p.txn = &txn;
        Bytes rlp{};
        txn.signing_payload(rlp);  // As in sender().
        p.hash = keccak256(rlp);
        intx::be::unsafe::store(p.rs, txn.r);
        intx::be::unsafe::store(p.rs + kHashLength, txn.s);
    }
    if (pending.empty()) return;

    using evmone::crypto::secp256k1::EcrecoverInput;
    std::vector<EcrecoverInput> in;
    in.reserve(pending.size());
    for (const auto& p : pending) {
        in.push_back(EcrecoverInput{std::span<const uint8_t, 32>{p.hash.bytes, 32},
                                    std::span<const uint8_t, 32>{p.rs, 32},
                                    std::span<const uint8_t, 32>{p.rs + kHashLength, 32},
                                    p.txn->odd_y_parity});
    }
    std::vector<std::optional<evmc::address>> out(pending.size());
    evmone::crypto::secp256k1::ecrecover_batch(in, out);  // Same mode as silkworm_recover_address.
    for (size_t i = 0; i < pending.size(); ++i) {
        pending[i].txn->sender_recovered_ = true;
        pending[i].txn->sender_ = out[i];
    }
}

void Transaction::set_sender(const evmc::address& sender) {
    sender_stamped_ = true;
    sender_recovered_ = true;
    sender_ = sender;
}

#ifdef HOST_EXEC
void Transaction::recover_senders(Transaction* const* txs, size_t n) {
    // Signing RLPs of the unrecovered transactions (a pool-stamped sender is not redone) are hashed in 4-way batches
    // (ethash::keccak256_x4; scalar where the CPU has no AVX2). A batch needs four unrecovered txs whose signing RLPs have
    // the same length (same keccak block count): unequal lanes ride the longest lane's permutations and measured 1.7-2x
    // slower than scalar, so they hash separately. The recoveries are sender()'s scalar calls, one per tx, with the same
    // results and the same cached sender_ / sender_recovered_ state.
    size_t i = 0;
    while (i < n) {
        // The stamped transactions are skipped where they sit, and the
        // unrecovered runs between them are taken in batches of four; a run's
        // tail goes to the scalar calls, as per-tx sender() would.
        while (i < n && txs[i]->sender_recovered_) ++i;
        if (i >= n) break;
        size_t j = i;
        while (j < n && !txs[j]->sender_recovered_) ++j;
        size_t k = i;
        for (; k + 4 <= j; k += 4) {
            Bytes rlp[4];
            const uint8_t* data[4];
            size_t size[4];
            ethash::hash256 hash[4];
            uint8_t signature[4][kHashLength * 2];
            for (size_t l = 0; l < 4; ++l) {
                txs[k + l]->signing_payload(rlp[l]);  // As in sender(): one definition of the bytes signed.
                data[l] = rlp[l].data();
                size[l] = rlp[l].size();
                intx::be::unsafe::store(signature[l], txs[k + l]->r);
                intx::be::unsafe::store(signature[l] + kHashLength, txs[k + l]->s);
            }
            if (size[0] == size[1] && size[1] == size[2] && size[2] == size[3]) {
                ethash::keccak256_x4(data, size, hash);
            } else {
                for (size_t l = 0; l < 4; ++l) hash[l] = ethash::keccak256(data[l], size[l]);
            }
            for (size_t l = 0; l < 4; ++l) {
                Transaction& tx{*txs[k + l]};
                tx.sender_recovered_ = true;
                tx.sender_ = evmc::address{};
                if (!silkworm_recover_address(tx.sender_->bytes, hash[l].bytes, signature[l],
                                              tx.odd_y_parity)) {
                    tx.sender_ = std::nullopt;
                }
            }
        }
        for (; k < j; ++k) (void)txs[k]->sender();
        i = j;
    }
}
#endif  // HOST_EXEC

void Transaction::reset() {
#ifdef Z6M_EEZ
    source_hash = {};
#endif
    sender_recovered_ = false;
    // The stamp went with the fields it was a claim about (set_v re-signed them; a decode over the
    // transaction replaced them): a sender() that recovers from here is a recovery, and set_data drops it.
    sender_stamped_ = false;
    data_non_zero_bytes_ = 0;
    hash_computed_.reset();
    rlp_encoded_ = {};
    rlp_unsigned_ = {};
}

intx::uint512 UnsignedTransaction::maximum_gas_cost() const {
    // See https://github.com/ethereum/EIPs/pull/3594
    intx::uint512 max_gas_cost{intx::umul(intx::uint256{gas_limit}, max_fee_per_gas)};
    // and https://eips.ethereum.org/EIPS/eip-4844#gas-accounting
    // Only blob transactions have blob gas; for the rest the product is zero and the 512-bit
    // multiply and add are skipped.
    if (const auto blob_gas = total_blob_gas(); blob_gas != 0)
        max_gas_cost += intx::umul(intx::uint256{blob_gas}, max_fee_per_blob_gas);
    return max_gas_cost;
}

uint64_t UnsignedTransaction::total_blob_gas() const {
    return protocol::kGasPerBlob * blob_versioned_hashes.size();
}

}  // namespace silkworm
