// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --payload-scan: one strict pass over an engine_newPayloadV3-V5 request body. It accepts only the
// shape a CL sends (see NpScan::run) and gives up on anything else, so the caller's full parser
// answers every body this does not take.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <cstddef>
#include <optional>
#include <string_view>
#include <vector>

#include <nlohmann/json.hpp>

#include <zilk_core/core/common/bytes.hpp>

namespace zilkworm::host {

//! "0x" + an even number of hex digits -> bytes. False on anything else (hex_data's other
//! spellings -- no prefix, "0X", odd length -- are the full parser's).
bool hex_strict(std::string_view s, silkworm::Bytes& out);

//! First byte in [p, e) a JSON string cannot carry verbatim here: '"', '\\', < 0x20, >= 0x80; e if none.
const char* np_string_end(const char* p, const char* e) noexcept;

//! The first ']' in [p, e) (nullptr if none), and the '"' before it.
const char* np_count_to_close(const char* p, const char* e, size_t& quotes) noexcept;

class NpScan {
  public:
    using Sv = std::string_view;

    //! Told the transaction count when the list opens, then each transaction's text in order.
    struct TxSink {
        virtual ~TxSink() = default;
        virtual void begin(size_t n) = 0;
        virtual void tx(size_t i, Sv hex) = 0;
    };

    //! Accepted: ws {members} ws, members = "jsonrpc": string, "method": engine_newPayloadV3|V4|V5,
    //! "id": string|number|null|bool, "params": [payload, [string...], string, [string...]] (1-4
    //! elements), each key once. payload = the 15 header strings, slotNumber/blockAccessList (V5,
    //! method already read), transactions [string...], withdrawals [{index, validatorIndex, address,
    //! amount: string}...], each key once. Strings: no escapes, no byte < 0x20 or >= 0x80.
    //! False on anything else; the sink may have been fed part of the list then.
    bool run(Sv body, TxSink* sink = nullptr);

    nlohmann::json id = nullptr;  // =, not {: braced would make it [null]
    Sv method;
    int version{0};
    size_t n_params{0};
    //! The payload's string fields, NewPayloadSax's order (engine_api.cpp).
    std::array<std::optional<Sv>, 17> f{};
    std::vector<Sv> txs;
    bool have_txs{false};
    std::vector<std::array<std::optional<Sv>, 4>> wds;  // index, validatorIndex, address, amount
    bool have_wds{false};
    std::vector<Sv> vhs;
    bool have_vhs{false};
    std::optional<Sv> pbbr;
    std::vector<Sv> requests;
    bool have_requests{false};

  private:
    const char* p_{nullptr};
    const char* e_{nullptr};
    TxSink* sink_{nullptr};

    void ws() noexcept;
    bool lit(char c) noexcept;
    bool str(Sv& out) noexcept;
    bool str_array(std::vector<Sv>& out);
    bool id_value();
    bool params();
    bool payload();
    bool transactions();
    bool withdrawals();
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
