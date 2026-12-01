# `--db-trace <dir>`: the state store's reads, per block (`.z6t` v2)

Off by default; with it on, the node's answers do not change. Needs per-block commits (`--catchup-commit-*` is refused).
`--db-trace-level full|light` (light: no times, each (thread, key) once a block), `--db-trace-faults on` (getrusage per read).
Writes `<dir>/z6t-<pid>.z6t` and `z6t-<pid>-codes.bin` (new code bodies); a close line on stdout counts frames and events.

```
file   := "Z6T1" u16 version u16 level | u64 chain_id | u64 first_block | u8 schema u8 extent_k | u32 json_len json
frame  := "BLK1" u32 zlen zstd(block)               # one per block, opened after the previous commit landed
block  := u64 number | hash[32] | u64 gas_used | u32 txs | u64 t0_mono_ns | u32 mark_us[8]
          u16 n_addr addr[20]* | u16 n_owner owner[32]* | u16 n_streams stream* | writeset
stream := u32 tid | u64 majflt_delta | u32 n_events event*       # one per thread
event  := u8 cls u8 flags u8 role u8 plen u16 vlen u32 t_us u32 dt_ns key
key    := A: u16 addr_ix | S: u16 addr_ix slot[32] | C: hash[32] | O: u16 owner_ix | N: u16 owner_ix packed_path[(plen+1)/2]
writeset := u32 n {u16 addr_ix u8 len row[len]}  u32 n {u16 addr_ix slot[32] u8 len value[len]}  u32 n {hash[32] u32 len}
            u32 n {u16 owner_ix u8 plen packed_path u8 kind u16 len fp[8] rlp[len]}  u32 undo bal body header_bytes
```

- `cls`: 1 account, 2 storage, 3 code, 4 node (`nodes_p`), 5 node (extent region), 6 owner index. `vlen` saturates at 65535.
- `flags`: bit0 found, bit1 derived (inside `synthesize_`), bit2 raw (journal pass), bit3 write txn, bits4-6 node kind
  (1 branch, 2 extension, 3 leaf, 4 account stub, 5 storage stub), bit7 two or more major faults (`--db-trace-faults`).
- `role`: 0 other, 1 engine serial, 2 engine other, 3 spec worker, 4 respec, 5 warm queue, 6 pool prewarm, 7 prefetch,
  8 fold engine, 9 fold worker, 10 witness, 11 late work, 12 commit, 13 txpool, 14 rpc/diff/export (also in the header json).
- `marks`: spec, serial, prefetch, fold, witness, reply, commit0, commit1, in us since `t0`. `gas_used` and `txs` are the VALID line's.
- Index `0xFFFF` is the account trie (`owner_ix`) or a full 65,535-entry dictionary (counted as `dict_overflow` in the close line).
- Not traced: `NodeCursor` and `for_each_*` scans, hash-keyed nodes, raw mdbx outside `host_db.cpp`. Overlay and cache hits and a
  transaction's own pending extent rows never reach the store and are not events.
- The header json names the build (`exe_fnv64`), page sizes, role names and the store files' resident pages (`fincore`).
- A frame still open for the same block number is replaced; reads after the last frame are dropped (`events_dropped`).
- A reader: `zilk_core/node/db_trace_reader_test_util.hpp` (test-side, header-only).
