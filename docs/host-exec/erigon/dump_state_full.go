package commands

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/erigontech/erigon/common"
	"github.com/erigontech/erigon/db/datadir"
	"github.com/erigontech/erigon/db/kv"
	"github.com/erigontech/erigon/db/kv/dbcfg"
	"github.com/erigontech/erigon/db/rawdb"
	"github.com/erigontech/erigon/db/kv/order"
	"github.com/erigontech/erigon/db/kv/rawdbv3"
	"github.com/erigontech/erigon/db/kv/stream"
	"github.com/erigontech/erigon/execution/stagedsync/stages"
	"github.com/erigontech/erigon/execution/rlp"
	"github.com/erigontech/erigon/execution/types/accounts"
	"github.com/erigontech/erigon/node/debug"
)

// dump_state_full writes the complete execution state at a block: every account,
// every storage slot and every contract's bytecode.
//
// This exists because dump_state (on main) emits only address/balance/nonce/
// has_code as TSV, which cannot rebuild a state trie. All three domains are
// plain-keyed in Erigon 3, so address and slot preimages come out for free --
// which is exactly what a receiver needs and what geth's snapshot cannot give.
//
// Deliberately NOT emitting trie nodes: kv.CommitmentDomain holds Erigon's own
// nibble-prefix-keyed BranchData, not hash-keyed RLP MPT nodes, so it is not
// portable. The receiver rebuilds the trie from flat state and checks the result
// against state_root below, so the dump is never trusted.
//
// Output is three fixed-width streams plus a JSON sidecar, rather than a
// self-describing container: the format's authority lives in the consumer, and
// duplicating a versioned layout in two languages is how the two drift.
//
//	<out>.acct   addr[20] nonce[8 LE] balance[32 BE] code_hash[32]        (92 B)
//	<out>.stor   addr[20] slot[32] value[32 BE]                           (84 B)
//	<out>.code   addr[20] len[4 LE] bytecode                              (variable)
//	<out>.hdrs   num[8 LE] len[4 LE] header RLP                          (variable)
//	<out>.meta.json
//
// Records arrive in domain order, which is plain-key order. The receiver still
// has to sort by keccak(key) to build a trie, so no ordering is promised here
// beyond what the domains happen to give.
const (
	acctRecordLen = 20 + 8 + 32 + 32
	storRecordLen = 20 + 32 + 32
	// Enough for the BLOCKHASH opcode's 256-block window, plus the anchor. A
	// receiver that starts here cannot answer BLOCKHASH for anything older, and
	// no EVM execution can ask.
	headerWindow = 257
)

var (
	dumpFullOut    string
	dumpFullLatest bool
	dumpFullDryRun bool
)

type dumpFullMeta struct {
	Producer    string `json:"producer"`
	Chain       string `json:"chain"`
	BlockNumber uint64 `json:"block_number"`
	BlockHash   string `json:"block_hash"`
	StateRoot   string `json:"state_root"`
	Accounts    uint64 `json:"accounts"`
	Slots       uint64 `json:"slots"`
	Codes       uint64 `json:"codes"`
	Headers     uint64 `json:"headers"`
	CodeBytes   uint64 `json:"code_bytes"`
	GeneratedAt string `json:"generated_at"`
}

func init() {
	withDataDir(dumpStateFull)
	withChain(dumpStateFull)
	withBlock(dumpStateFull)
	dumpStateFull.Flags().StringVar(&dumpFullOut, "out", "", "output path prefix (writes .acct/.stor/.code/.meta.json)")
	dumpStateFull.Flags().BoolVar(&dumpFullLatest, "latest", false, "dump at the execution tip instead of --block")
	dumpStateFull.Flags().BoolVar(&dumpFullDryRun, "dry-run", false, "count only, write nothing")
	rootCmd.AddCommand(dumpStateFull)
}

var dumpStateFull = &cobra.Command{
	Use:   "dump_state_full",
	Short: "Dump full execution state (accounts, storage, code) at a block",
	Example: `  integration dump_state_full --datadir=... --chain=mainnet --latest --out=/mnt/dump/state
  integration dump_state_full --datadir=... --chain=mainnet --block=25797000 --out=/mnt/dump/state`,
	RunE: func(cmd *cobra.Command, args []string) error {
		logger, ctx := debug.SetupCobra(cmd, "integration"), cmd.Context()

		if !dumpFullDryRun && dumpFullOut == "" {
			return errors.New("--out is required unless --dry-run is set")
		}

		dirs := datadir.New(datadirCli)
		// applyMigrations=false on purpose. With it set, openDB re-opens the DB in
		// EXCLUSIVE mode when any migration is pending, which would fight the
		// running node for the datadir. This command only ever reads.
		chainDb, err := openDB(ctx, dbCfg(dbcfg.ChainDB, dirs.Chaindata), false, chain, logger)
		if err != nil {
			return fmt.Errorf("opening db: %w", err)
		}
		defer chainDb.Close()

		// A full-domain scan reads files front to back, so readahead pays. Only
		// safe in a CLI tool: app-level code serves random reads and would thrash.
		defer chainDb.Debug().EnableReadAhead().DisableReadAhead()

		tx, err := chainDb.BeginTemporalRo(ctx)
		if err != nil {
			return fmt.Errorf("beginning temporal tx: %w", err)
		}
		defer tx.Rollback()

		progress, err := stages.GetStageProgress(tx, stages.Execution)
		if err != nil {
			return fmt.Errorf("reading execution progress: %w", err)
		}
		blockNumber := block
		if dumpFullLatest {
			blockNumber = progress
		}
		if blockNumber == 0 {
			return errors.New("specify --block or --latest")
		}
		if blockNumber > progress {
			return fmt.Errorf("block %d is beyond execution progress %d", blockNumber, progress)
		}
		isTip := blockNumber == progress

		blockHash, err := rawdb.ReadCanonicalHash(tx, blockNumber)
		if err != nil {
			return fmt.Errorf("reading canonical hash: %w", err)
		}
		header := rawdb.ReadHeader(tx, blockHash, blockNumber)
		if header == nil {
			return fmt.Errorf("no header for block %d", blockNumber)
		}
		logger.Info("dump_state_full: start", "block", blockNumber, "tip", isTip,
			"state_root", header.Root.String())

		var meta dumpFullMeta
		meta.Producer = "erigon integration dump_state_full"
		meta.Chain = chain
		meta.BlockNumber = blockNumber
		meta.BlockHash = blockHash.String()
		meta.StateRoot = header.Root.String()

		var acctF, storF, codeF, hdrF *os.File
		if !dumpFullDryRun {
			if err := os.MkdirAll(filepath.Dir(dumpFullOut), 0o755); err != nil {
				return err
			}
			for _, f := range []struct {
				dst **os.File
				ext string
			}{{&acctF, ".acct"}, {&storF, ".stor"}, {&codeF, ".code"}, {&hdrF, ".hdrs"}} {
				h, err := os.Create(dumpFullOut + f.ext)
				if err != nil {
					return fmt.Errorf("creating %s: %w", dumpFullOut+f.ext, err)
				}
				*f.dst = h
				defer h.Close()
			}
		}

		// Always as-of, never RangeLatest -- including at the tip.
		//
		// RangeLatest returns the current latest value for each key as the scan
		// reaches it, so on a node that is advancing the result is torn across
		// however many blocks the scan spans. That is not a subtle effect: a dump
		// taken while Erigon was staged-syncing recorded the deposit contract's
		// balance ~4000 blocks ahead of the block the dump claimed, and no
		// importer can reproduce a state root from it. Pinning to the resolved
		// block's txNum costs nothing at the tip and makes the dump mean what its
		// metadata says.
		txNum, err := rawdbv3.TxNums.Max(ctx, tx, blockNumber)
		if err != nil {
			return fmt.Errorf("resolving txNum for block %d: %w", blockNumber, err)
		}
		txNum++ // state as of the END of blockNumber
		logger.Info("dump_state_full: pinned snapshot", "block", blockNumber, "txNum", txNum)
		openDomain := func(d kv.Domain) (stream.KV, error) {
			return tx.RangeAsOf(d, nil, nil, txNum, order.Asc, kv.Unlim)
		}

		started := time.Now()

		// Headers first: they are tiny, and a dump that cannot anchor is useless
		// no matter how much state follows, so fail before spending hours.
		if !dumpFullDryRun {
			from := uint64(0)
			if blockNumber+1 > headerWindow {
				from = blockNumber + 1 - headerWindow
			}
			hdr := make([]byte, 12)
			for n := from; n <= blockNumber; n++ {
				h, err := rawdb.ReadCanonicalHash(tx, n)
				if err != nil {
					return fmt.Errorf("reading canonical hash %d: %w", n, err)
				}
				bh := rawdb.ReadHeader(tx, h, n)
				if bh == nil {
					// Under --prune.mode=minimal older headers live in snapshot
					// files, not the DB. Skip rather than fail: only the anchor
					// is mandatory, and it is checked after the loop.
					continue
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
				return errors.New("no headers available: dump would not be anchorable")
			}
			logger.Info("dump_state_full: headers", "n", meta.Headers, "from", from,
				"to", blockNumber)
		}

		// Accounts.
		{
			it, err := openDomain(kv.AccountsDomain)
			if err != nil {
				return err
			}
			defer it.Close()
			buf := make([]byte, acctRecordLen)
			for it.HasNext() {
				k, v, err := it.Next()
				if err != nil {
					return err
				}
				if len(k) != 20 || len(v) == 0 {
					continue
				}
				var a accounts.Account
				if err := accounts.DeserialiseV3(&a, v); err != nil {
					return fmt.Errorf("decoding account %x: %w", k, err)
				}
				meta.Accounts++
				if dumpFullDryRun {
					continue
				}
				for i := range buf {
					buf[i] = 0
				}
				copy(buf[0:20], k)
				binary.LittleEndian.PutUint64(buf[20:28], a.Nonce)
				b := a.Balance.Bytes32()
				copy(buf[28:60], b[:])
				// CodeHash is an interned handle, not an array; an empty account
				// yields the zero hash, which the receiver maps to kEmptyHash.
				ch := a.CodeHash.Value()
				copy(buf[60:92], ch[:])
				if _, err := acctF.Write(buf); err != nil {
					return err
				}
				if meta.Accounts%5_000_000 == 0 {
					logger.Info("dump_state_full: accounts", "n", meta.Accounts,
						"elapsed", time.Since(started).Truncate(time.Second))
				}
			}
		}

		// Storage. Keys are the plain composite address(20) || slot(32).
		{
			it, err := openDomain(kv.StorageDomain)
			if err != nil {
				return err
			}
			defer it.Close()
			buf := make([]byte, storRecordLen)
			for it.HasNext() {
				k, v, err := it.Next()
				if err != nil {
					return err
				}
				if len(k) != 52 || len(v) == 0 {
					continue
				}
				meta.Slots++
				if dumpFullDryRun {
					continue
				}
				for i := range buf {
					buf[i] = 0
				}
				copy(buf[0:52], k)
				// Domain values are zeroless big-endian; right-align to 32 bytes.
				if len(v) > 32 {
					return fmt.Errorf("storage value too long for %x: %d", k, len(v))
				}
				copy(buf[52+32-len(v):84], v)
				if _, err := storF.Write(buf); err != nil {
					return err
				}
				if meta.Slots%20_000_000 == 0 {
					logger.Info("dump_state_full: slots", "n", meta.Slots,
						"elapsed", time.Since(started).Truncate(time.Second))
				}
			}
		}

		// Code, keyed by address. The receiver checks keccak(code) against the
		// account's code_hash, so this needs no hash of its own.
		{
			it, err := openDomain(kv.CodeDomain)
			if err != nil {
				return err
			}
			defer it.Close()
			hdr := make([]byte, 24)
			for it.HasNext() {
				k, v, err := it.Next()
				if err != nil {
					return err
				}
				if len(k) != 20 || len(v) == 0 {
					continue
				}
				meta.Codes++
				meta.CodeBytes += uint64(len(v))
				if dumpFullDryRun {
					continue
				}
				copy(hdr[0:20], k)
				binary.LittleEndian.PutUint32(hdr[20:24], uint32(len(v)))
				if _, err := codeF.Write(hdr); err != nil {
					return err
				}
				if _, err := codeF.Write(v); err != nil {
					return err
				}
			}
		}

		meta.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
		logger.Info("dump_state_full: done", "accounts", meta.Accounts, "slots", meta.Slots,
			"codes", meta.Codes, "code_bytes", meta.CodeBytes,
			"elapsed", time.Since(started).Truncate(time.Second))

		if dumpFullDryRun {
			return nil
		}
		for _, f := range []*os.File{acctF, storF, codeF, hdrF} {
			if err := f.Sync(); err != nil {
				return err
			}
		}
		blob, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(dumpFullOut+".meta.json", append(blob, '\n'), 0o644)
	},
}

var _ = common.Hash{}
