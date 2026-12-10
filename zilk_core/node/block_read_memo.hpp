#pragma once
// --read-memo: the block's backend answers, put by its speculative workers and read by the engine thread before the
// shared flat cache (design: z6m-loop/design/loop-delta-1210.md, change 2).
//
// Invariant: an entry is what DbHostBackend answered for the key at the block's read snapshot (one mdbx txn id, no
// overlay), so it is one value per key per block. Block writes never pass DbHostBackend (DirectState, the respec
// version map and scout placeholders sit above it), so no write invalidates an entry.
//
// Lock-free: a slot's tag is gen<<2|state. A putter claims a slot of an older generation by CAS (empty|stale ->
// writing), writes, then publishes (ready, release). A slot of the current generation is never written again, so a
// reader that sees ready (acquire) reads a stable entry. Writing slots are skipped (by putters) or end the probe (the
// reader then misses, which is always safe: the flat cache answers). begin() runs with no putter alive.

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

class BlockReadMemo {
  public:
    enum class Hit : uint8_t { kMiss, kAbsent, kPresent };
    static constexpr unsigned kProbe = 16;

    //! 2^acc_log2 account slots, 2^slot_log2 storage slots, allocated once.
    explicit BlockReadMemo(unsigned acc_log2 = 14, unsigned slot_log2 = 15)
        : acc_mask_{(size_t{1} << acc_log2) - 1},
          slot_mask_{(size_t{1} << slot_log2) - 1},
          acc_{std::make_unique<AccEntry[]>(acc_mask_ + 1)},
          slot_{std::make_unique<SlotEntry[]>(slot_mask_ + 1)} {}

    //! Opens a block read at snapshot `txn_id`; drops the last block's entries. No putter may run.
    void begin(uint64_t txn_id) noexcept {
        txn_id_.store(txn_id, std::memory_order_relaxed);
        gen_.store(gen_.load(std::memory_order_relaxed) + 1, std::memory_order_release);
        open_.store(true, std::memory_order_release);
        puts_.store(0, std::memory_order_relaxed);
    }
    //! Closes the block: later puts and gets do nothing.
    void end() noexcept { open_.store(false, std::memory_order_release); }

    //! A putter's ticket: the block's generation when `txn_id` is the engine's snapshot and the block is open, else 0.
    //! Puts with a ticket of a closed block are dropped.
    uint64_t ticket(uint64_t txn_id) const noexcept {
        const uint64_t g = gen_.load(std::memory_order_acquire);
        return open_.load(std::memory_order_acquire) && txn_id != 0 && txn_id == txn_id_.load(std::memory_order_relaxed)
                   ? g
                   : 0;
    }
    bool open() const noexcept { return open_.load(std::memory_order_acquire); }
    //! Entries the block's putters wrote (each putter adds its count once, when done: no shared counter per put).
    uint64_t puts() const noexcept { return puts_.load(std::memory_order_relaxed); }
    void add_puts(uint64_t ticket, uint64_t n) noexcept {
        if (ticket != 0 && ticket == gen_.load(std::memory_order_acquire)) puts_.fetch_add(n, std::memory_order_relaxed);
    }

    //! True: an entry was written (not held already, not full, not a closed block's).
    bool put_account(uint64_t ticket, const evmc::address& a, const std::optional<AccountRow>& row) noexcept {
        return put_(ticket, acc_.get(), acc_mask_, hash_(a), [&](AccEntry& e) { return e.key == a; },
             [&](AccEntry& e) {
                 e.key = a;
                 e.present = row.has_value();
                 if (row) e.row = *row;
             });
    }
    Hit get_account(const evmc::address& a, AccountRow& out) const noexcept {
        const AccEntry* e = get_(acc_.get(), acc_mask_, hash_(a), [&](const AccEntry& x) { return x.key == a; });
        if (e == nullptr) return Hit::kMiss;
        if (!e->present) return Hit::kAbsent;
        out = e->row;
        return Hit::kPresent;
    }

    bool put_storage(uint64_t ticket, const evmc::address& a, const evmc::bytes32& k,
                     const std::optional<evmc::bytes32>& v) noexcept {
        return put_(ticket, slot_.get(), slot_mask_, hash_(a, k), [&](SlotEntry& e) { return e.addr == a && e.key == k; },
             [&](SlotEntry& e) {
                 e.addr = a;
                 e.key = k;
                 e.present = v.has_value();
                 e.value = v ? *v : evmc::bytes32{};
             });
    }
    Hit get_storage(const evmc::address& a, const evmc::bytes32& k, evmc::bytes32& out) const noexcept {
        const SlotEntry* e =
            get_(slot_.get(), slot_mask_, hash_(a, k), [&](const SlotEntry& x) { return x.addr == a && x.key == k; });
        if (e == nullptr) return Hit::kMiss;
        if (!e->present) return Hit::kAbsent;
        out = e->value;
        return Hit::kPresent;
    }

  private:
    static constexpr uint64_t kWriting = 1, kReady = 2;
    struct AccEntry {
        std::atomic<uint64_t> tag{0};
        evmc::address key{};
        bool present{false};
        AccountRow row{};
    };
    struct SlotEntry {
        std::atomic<uint64_t> tag{0};
        evmc::address addr{};
        bool present{false};
        evmc::bytes32 key{};
        evmc::bytes32 value{};
    };

    static uint64_t word_(const uint8_t* p) noexcept {
        uint64_t w;
        std::memcpy(&w, p, 8);
        return w;
    }
    static uint64_t mix_(uint64_t h) noexcept {
        h ^= h >> 33;
        h *= 0xff51afd7ed558ccdull;
        h ^= h >> 33;
        return h;
    }
    static uint64_t hash_(const evmc::address& a) noexcept {
        uint32_t t;
        std::memcpy(&t, a.bytes + 16, 4);
        return mix_(word_(a.bytes) ^ (word_(a.bytes + 8) * 0x9e3779b97f4a7c15ull) ^ t);
    }
    static uint64_t hash_(const evmc::address& a, const evmc::bytes32& k) noexcept {
        uint64_t h = hash_(a);
        for (size_t i = 0; i < 32; i += 8) h = mix_(h ^ word_(k.bytes + i));
        return h;
    }

    template <class E, class Same, class Fill>
    bool put_(uint64_t g, E* tab, size_t mask, uint64_t h, Same same, Fill fill) noexcept {
        if (g == 0 || g != gen_.load(std::memory_order_acquire) || !open_.load(std::memory_order_acquire)) return false;
        for (unsigned i = 0; i < kProbe; ++i) {
            E& e = tab[(h + i) & mask];
            uint64_t t = e.tag.load(std::memory_order_acquire);
            if ((t >> 2) == g) {
                if ((t & 3) == kReady && same(e)) return false;  // held
                continue;
            }
            if ((t >> 2) > g) return false;  // a later block's slot: this put is a closed block's
            if ((t & 3) == kWriting) continue;  // an older generation's putter (none expected): leave it
            if (!e.tag.compare_exchange_strong(t, (g << 2) | kWriting, std::memory_order_acq_rel)) continue;
            fill(e);
            e.tag.store((g << 2) | kReady, std::memory_order_release);
            return true;
        }
        return false;
    }
    template <class E, class Same>
    const E* get_(const E* tab, size_t mask, uint64_t h, Same same) const noexcept {
        if (!open_.load(std::memory_order_acquire)) return nullptr;
        const uint64_t g = gen_.load(std::memory_order_acquire);
        for (unsigned i = 0; i < kProbe; ++i) {
            const E& e = tab[(h + i) & mask];
            const uint64_t t = e.tag.load(std::memory_order_acquire);
            if (t != ((g << 2) | kReady)) return nullptr;  // empty, stale or being written: the flat cache answers
            if (same(e)) return &e;
        }
        return nullptr;
    }

    const size_t acc_mask_, slot_mask_;
    std::unique_ptr<AccEntry[]> acc_;
    std::unique_ptr<SlotEntry[]> slot_;
    // Read on every put and get, written once a block: a line of their own, apart from puts_.
    alignas(64) std::atomic<uint64_t> gen_{0};
    std::atomic<bool> open_{false};
    std::atomic<uint64_t> txn_id_{0};
    alignas(64) std::atomic<uint64_t> puts_{0};
};

}  // namespace zilkworm::host
