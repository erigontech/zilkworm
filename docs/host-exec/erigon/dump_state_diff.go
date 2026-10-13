package commands

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/erigontech/erigon/db/datadir"
	"github.com/erigontech/erigon/db/kv"
	"github.com/erigontech/erigon/db/kv/dbcfg"
	"github.com/erigontech/erigon/db/kv/order"
	"github.com/erigontech/erigon/db/kv/rawdbv3"
	"github.com/erigontech/erigon/execution/rlp"
	"github.com/erigontech/erigon/execution/stagedsync/stages"
	"github.com/erigontech/erigon/execution/types/accounts"
	"github.com/erigontech/erigon/node/debug"
)

// dump_state_diff writes the NET change in execution state over a block range
// (from, to]: every account, storage slot and contract code that changed, with
// its value as of the end of `to`.
//
// This is the catch-up primitive for a z6m node. Re-executing every block to
// learn what changed costs ~50-200 ms of EVM per mainnet block, and writing the
// trie per block costs ~80 MB of copy-on-write I/O per block; a node far
// behind cannot close a gap that way. A diff carries the same information, and
// the receiver (z6m_diff apply) applies the flat state, folds the trie ONCE for
// the whole range, and refuses unless the root it computes equals to_state_root.
// So the diff is verified, never trusted -- the same property the full dump has.
//
// Where the diff comes from: Erigon 3's domain history. HistoryRange(domain,
// fromTx, toTx) enumerates every key that changed in a txNum window, and
// GetAsOf(domain, key, toTx) reads its value at the end of the range. The
// window is (Max(from), Max(to)], i.e. the transactions of blocks from+1..to.
//
// Output is the z6m diff format, byte for byte:
//
//	<out>.dacct   addr[20] present[1] nonce[8 LE] balance[32 BE] code_hash[32]  (93 B)
//	<out>.dstor   addr[20] slot[32] value[32 BE]       zero value = deleted     (84 B)
//	<out>.dcode   addr[20] len[4 LE] bytecode          (only code that changed)
//	<out>.dhdrs   num[8 LE] len[4 LE] header RLP       (for every block in (from,to])
//	<out>.dmeta.json
//
// An account with no code is emitted with keccak("") as its code hash, which is
// what z6m stores and what its own export_diff writes; a zero hash there would
// change the account leaf and fail the receiver's root check.
const (
	dacctRecordLen = 20 + 1 + 8 + 32 + 32
	dstorRecordLen = 20 + 32 + 32
)

// keccak256 of the empty string: the code hash of an account with no code.
var emptyCodeHash = [32]byte{
	0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
	0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
}

var (
	dumpDiffOut   string
	dumpDiffFrom  uint64
	dumpDiffTo    uint64
	dumpDiffTip   bool
	dumpDiffServe bool
)

type dumpDiffMeta struct {
	Producer        string `json:"producer"`
	Chain           string `json:"chain"`
	FromBlock       uint64 `json:"from_block"`
	ToBlock         uint64 `json:"to_block"`
	FromStateRoot   string `json:"from_state_root"`
	ToStateRoot     string `json:"to_state_root"`
	Accounts        uint64 `json:"accounts"`
	AccountsDeleted uint64 `json:"accounts_deleted"`
	Slots           uint64 `json:"slots"`
	SlotsDeleted    uint64 `json:"slots_deleted"`
	Codes           uint64 `json:"codes"`
	Headers         uint64 `json:"headers"`
	GeneratedAt     string `json:"generated_at"`
}

func init() {
	withDataDir(dumpStateDiff)
	withChain(dumpStateDiff)
	dumpStateDiff.Flags().StringVar(&dumpDiffOut, "out", "", "output path prefix (writes .dacct/.dstor/.dcode/.dhdrs/.dmeta.json)")
	dumpStateDiff.Flags().Uint64Var(&dumpDiffFrom, "from", 0, "base block: the receiver must be at exactly this block")
	dumpStateDiff.Flags().Uint64Var(&dumpDiffTo, "to", 0, "target block (inclusive)")
	dumpStateDiff.Flags().BoolVar(&dumpDiffTip, "tip", false, "use the execution tip as --to")
	dumpStateDiff.Flags().BoolVar(&dumpDiffServe, "serve", false, "stay resident: read '<from> <to> <out>' requests from stdin, answer OK/ERR on stdout")
	rootCmd.AddCommand(dumpStateDiff)
}

var dumpStateDiff = &cobra.Command{
	Use:   "dump_state_diff",
	Short: "Dump the net state change over a block range, in z6m diff format",
	Example: `  integration dump_state_diff --datadir=... --chain=mainnet --from=26182702 --tip --out=/mnt/diff/d
  integration dump_state_diff --datadir=... --chain=mainnet --from=26182702 --to=26186400 --out=/mnt/diff/d`,
	RunE: func(cmd *cobra.Command, args []string) error {
		logger, ctx := debug.SetupCobra(cmd, "integration"), cmd.Context()

		if !dumpDiffServe && dumpDiffOut == "" {
			return errors.New("--out is required (or --serve)")
		}

		dirs := datadir.New(datadirCli)
		// applyMigrations=false: this only reads, and must not fight a running
		// node for the datadir (see dump_state_full).
		chainDb, err := openDB(ctx, dbCfg(dbcfg.ChainDB, dirs.Chaindata), false, chain, logger)
		if err != nil {
			return fmt.Errorf("opening db: %w", err)
		}
		defer chainDb.Close()

		// Snapshot-aware: under --prune.mode=minimal, headers older than the
		// retained window live in snapshot files, and rawdb.ReadHeader only
		// sees the DB. The base block of a catch-up diff is exactly that old.
		blockReader, _ := blocksIO(chainDb, logger)

		// One range per call; serve mode reuses the open datadir across many,
		// because opening it (mapping ~26 M blocks' snapshot indices) costs
		// 25-90 s against a 9-23 s dump.
		run := func(from, to uint64, tip bool, out string) error {
			if from == 0 {
				return errors.New("from block is required")
			}
			if out == "" {
				return errors.New("out prefix is required")
			}
			tx, err := chainDb.BeginTemporalRo(ctx)
			if err != nil {
				return fmt.Errorf("beginning temporal tx: %w", err)
			}
			defer tx.Rollback()

			progress, err := stages.GetStageProgress(tx, stages.Execution)
			if err != nil {
				return fmt.Errorf("reading execution progress: %w", err)
			}
			if tip {
				to = progress
			}
			if to == 0 {
				return errors.New("specify --to or --tip")
			}
			if to > progress {
				return fmt.Errorf("--to %d is beyond execution progress %d", to, progress)
			}
			if to <= from {
				return fmt.Errorf("--to %d must be after --from %d", to, from)
			}

			readRoot := func(n uint64) (string, error) {
				hdr, err := blockReader.HeaderByNumber(ctx, tx, n)
				if err != nil {
					return "", fmt.Errorf("reading header %d: %w", n, err)
				}
				if hdr == nil {
					return "", fmt.Errorf("no header for block %d", n)
				}
				return hdr.Root.String(), nil
			}
			var meta dumpDiffMeta
			meta.Producer = "erigon integration dump_state_diff"
			meta.Chain = chain
			meta.FromBlock = from
			meta.ToBlock = to
			if meta.FromStateRoot, err = readRoot(from); err != nil {
				return err
			}
			if meta.ToStateRoot, err = readRoot(to); err != nil {
				return err
			}

			// The txNum window. Max(n) is the last txNum of block n, so changes in
			// blocks from+1..to lie in (Max(from), Max(to)]; HistoryRange takes
			// [fromTs, toTs), and "state as of the end of `to`" is Max(to)+1.
			fromMax, err := rawdbv3.TxNums.Max(ctx, tx, from)
			if err != nil {
				return fmt.Errorf("resolving txNum for block %d: %w", from, err)
			}
			toMax, err := rawdbv3.TxNums.Max(ctx, tx, to)
			if err != nil {
				return fmt.Errorf("resolving txNum for block %d: %w", to, err)
			}
			fromTx, toTx := fromMax+1, toMax+1
			logger.Info("dump_state_diff: window", "from", from, "to", to, "fromTx", fromTx, "toTx", toTx,
				"blocks", to-from, "from_root", meta.FromStateRoot, "to_root", meta.ToStateRoot)

			if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
				return err
			}
			var acctF, storF, codeF, hdrF *os.File
			for _, f := range []struct {
				dst **os.File
				ext string
			}{{&acctF, ".dacct"}, {&storF, ".dstor"}, {&codeF, ".dcode"}, {&hdrF, ".dhdrs"}} {
				h, err := os.Create(out + f.ext)
				if err != nil {
					return fmt.Errorf("creating %s: %w", out+f.ext, err)
				}
				*f.dst = h
				defer h.Close()
			}

			started := time.Now()

			// Headers for every block in the range. The receiver needs at least
			// header(to) to anchor; the rest let it answer BLOCKHASH afterwards.
			{
				hdr := make([]byte, 12)
				for n := from + 1; n <= to; n++ {
					bh, err := blockReader.HeaderByNumber(ctx, tx, n)
					if err != nil {
						return fmt.Errorf("reading header %d: %w", n, err)
					}
					if bh == nil {
						continue // genuinely absent; only the anchor (readRoot) is mandatory
					}
					enc, err := rlp.EncodeToBytes(bh)
					if err != nil {
						return fmt.Errorf("encoding header %d: %w", n, err)
					}
					binary.LittleEndian.PutUint64(hdr[0:8], n)
					binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(enc)))
					if _, err := hdrF.Write(hdr); err != nil {
						return err
					}
					if _, err := hdrF.Write(enc); err != nil {
						return err
					}
					meta.Headers++
				}
				if meta.Headers == 0 {
					return errors.New("no headers in range: diff would not be anchorable")
				}
			}

			// Collect the keys a domain touched in the window, deduplicated and
			// sorted: a key changed in many blocks appears once, with its value at
			// the end -- which is what makes a range cheaper than its blocks.
			touchedKeys := func(d kv.Domain, keyLen int) ([][]byte, error) {
				it, err := tx.HistoryRange(d, int(fromTx), int(toTx), order.Asc, kv.Unlim)
				if err != nil {
					return nil, err
				}
				defer it.Close()
				seen := make(map[string]struct{})
				for it.HasNext() {
					k, _, err := it.Next()
					if err != nil {
						return nil, err
					}
					if len(k) != keyLen {
						continue
					}
					seen[string(k)] = struct{}{}
				}
				keys := make([][]byte, 0, len(seen))
				for k := range seen {
					keys = append(keys, []byte(k))
				}
				sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i], keys[j]) < 0 })
				return keys, nil
			}

			// Accounts.
			{
				keys, err := touchedKeys(kv.AccountsDomain, 20)
				if err != nil {
					return fmt.Errorf("accounts history: %w", err)
				}
				logger.Info("dump_state_diff: accounts touched", "n", len(keys),
					"elapsed", time.Since(started).Truncate(time.Second))
				buf := make([]byte, dacctRecordLen)
				for _, k := range keys {
					v, ok, err := tx.GetAsOf(kv.AccountsDomain, k, toTx)
					if err != nil {
						return fmt.Errorf("account %x at %d: %w", k, toTx, err)
					}
					for i := range buf {
						buf[i] = 0
					}
					copy(buf[0:20], k)
					if !ok || len(v) == 0 {
						buf[20] = 0 // deleted by this range
						meta.AccountsDeleted++
					} else {
						var a accounts.Account
						if err := accounts.DeserialiseV3(&a, v); err != nil {
							return fmt.Errorf("decoding account %x: %w", k, err)
						}
						buf[20] = 1
						binary.LittleEndian.PutUint64(buf[21:29], a.Nonce)
						b := a.Balance.Bytes32()
						copy(buf[29:61], b[:])
						ch := a.CodeHash.Value()
						if ch == ([32]byte{}) {
							ch = emptyCodeHash
						}
						copy(buf[61:93], ch[:])
						meta.Accounts++
					}
					if _, err := acctF.Write(buf); err != nil {
						return err
					}
				}
			}

			// Storage. Keys are the plain composite address(20) || slot(32); a slot
			// absent at the end of the range is emitted with a zero value, which is
			// how the receiver spells deletion.
			{
				keys, err := touchedKeys(kv.StorageDomain, 52)
				if err != nil {
					return fmt.Errorf("storage history: %w", err)
				}
				logger.Info("dump_state_diff: slots touched", "n", len(keys),
					"elapsed", time.Since(started).Truncate(time.Second))
				buf := make([]byte, dstorRecordLen)
				for i, k := range keys {
					v, ok, err := tx.GetAsOf(kv.StorageDomain, k, toTx)
					if err != nil {
						return fmt.Errorf("slot %x at %d: %w", k, toTx, err)
					}
					for j := range buf {
						buf[j] = 0
					}
					copy(buf[0:52], k)
					if ok && len(v) > 0 {
						if len(v) > 32 {
							return fmt.Errorf("storage value too long for %x: %d", k, len(v))
						}
						copy(buf[52+32-len(v):84], v) // zeroless big-endian, right-aligned
						meta.Slots++
					} else {
						meta.SlotsDeleted++
					}
					if _, err := storF.Write(buf); err != nil {
						return err
					}
					if i > 0 && i%5_000_000 == 0 {
						logger.Info("dump_state_diff: slots", "n", i, "elapsed",
							time.Since(started).Truncate(time.Second))
					}
				}
			}

			// Code: only bytecode that changed in the range (new contracts). Code
			// referenced by a touched account but unchanged is already on the
			// receiver, keyed by the hash the account record names.
			{
				keys, err := touchedKeys(kv.CodeDomain, 20)
				if err != nil {
					return fmt.Errorf("code history: %w", err)
				}
				hdr := make([]byte, 24)
				for _, k := range keys {
					v, ok, err := tx.GetAsOf(kv.CodeDomain, k, toTx)
					if err != nil {
						return fmt.Errorf("code %x at %d: %w", k, toTx, err)
					}
					if !ok || len(v) == 0 {
						continue // removed with its account; the .dacct record carries that
					}
					copy(hdr[0:20], k)
					binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(v)))
					if _, err := codeF.Write(hdr); err != nil {
						return err
					}
					if _, err := codeF.Write(v); err != nil {
						return err
					}
					meta.Codes++
				}
			}

			meta.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
			logger.Info("dump_state_diff: done", "accounts", meta.Accounts, "accounts_deleted", meta.AccountsDeleted,
				"slots", meta.Slots, "slots_deleted", meta.SlotsDeleted, "codes", meta.Codes, "headers", meta.Headers,
				"elapsed", time.Since(started).Truncate(time.Second))

			for _, f := range []*os.File{acctF, storF, codeF, hdrF} {
				if err := f.Sync(); err != nil {
					return err
				}
			}
			blob, err := json.MarshalIndent(meta, "", "  ")
			if err != nil {
				return err
			}
			return os.WriteFile(out+".dmeta.json", append(blob, '\n'), 0o644)
		}

		if dumpDiffServe {
			// Line protocol on stdin/stdout: "<from> <to> <out>" per request,
			// answered with "OK <from> <to>" or "ERR <message>"; "quit" ends it.
			// Log output goes to stderr, so stdout carries only these.
			in := bufio.NewScanner(os.Stdin)
			in.Buffer(make([]byte, 1<<20), 1<<20)
			w := bufio.NewWriter(os.Stdout)
			fmt.Fprintln(w, "READY")
			w.Flush()
			for in.Scan() {
				f := strings.Fields(in.Text())
				if len(f) == 0 {
					continue
				}
				if f[0] == "quit" {
					return nil
				}
				from, e1 := strconv.ParseUint(f[0], 10, 64)
				var to uint64
				var e2 error
				if len(f) == 3 {
					to, e2 = strconv.ParseUint(f[1], 10, 64)
				}
				if len(f) != 3 || e1 != nil || e2 != nil {
					fmt.Fprintln(w, "ERR usage: <from> <to> <out>")
				} else if err := run(from, to, false, f[2]); err != nil {
					fmt.Fprintf(w, "ERR %v\n", err)
				} else {
					fmt.Fprintf(w, "OK %d %d\n", from, to)
				}
				w.Flush()
			}
			return in.Err()
		}

		if dumpDiffOut == "" {
			return errors.New("--out is required")
		}
		if dumpDiffFrom == 0 {
			return errors.New("--from is required")
		}
		return run(dumpDiffFrom, dumpDiffTo, dumpDiffTip, dumpDiffOut)
	},
}
