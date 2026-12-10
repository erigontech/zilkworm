#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""The only process that reads the settlement poster key. Has foundry (`cast mktx --interactive`) sign deploys of
the settlement contracts (ZisK, Airbender, range verifiers) and submitRange on the configured settlement chain, after the chain-id, spend and balance
guards. The key reaches cast through a pty, never argv or the environment. Prints one JSON line."""
import argparse
import ctypes
import fcntl
import hashlib
import json
import os
import re
import resource
import select
import shutil
import stat
import subprocess
import sys
import termios
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ethtx  # noqa: E402

# Sepolia for real settlement, anvil 31337 for local tests; nothing else.
ALLOWED_CHAIN_IDS = (11155111, 31337)
CHAINS_JSON = str(Path(__file__).resolve().parent / "settlement_chains.json")
FAMILIES = ("blake3", "poseidon1")
CREATES = {"ZiskVerifier": "lib/zisk-contracts/%s/ZiskVerifier.sol:ZiskVerifier",
           "ZiskVerifierAdapter": "src/ZiskVerifierAdapter.sol:ZiskVerifierAdapter",
           "GnosisRangeVerifier": "src/GnosisRangeVerifier.sol:GnosisRangeVerifier",
           "AirbenderSetupData": "airbender/setup.json",
           "AirbenderNullRegistry": "src/AirbenderNullRegistry.sol:AirbenderNullRegistry",
           "GkrWhirVerifier": "airbender/src/GkrWhirVerifier.sol:GkrWhirVerifier",
           "AirbenderVerifierAdapter": "src/AirbenderVerifierAdapter.sol:AirbenderVerifierAdapter",
           "GnosisRangeVerifierMulti": "src/GnosisRangeVerifierMulti.sol:GnosisRangeVerifierMulti"}
# Built under their own foundry profile, whatever the ZisK family.
CREATE_PROFILES = {"GkrWhirVerifier": "airbender"}
ERRORS = ("InvalidProof", "BadProofLength", "BadMockProof", "AnchorMismatch", "ChainIdMismatch", "NotAscending",
          "NotPoster", "BadLength", "BadSchema", "NonZeroPadding", "NoVerifierCode", "ZeroVerifier", "ZeroPoster",
          "DuplicateKeys", "ZeroChainId", "ZeroKey", "ProgramKeysEqual", "BelowThreshold", "ProgramMismatch",
          "PublicValuesMismatch", "ProofRejected", "BadPublicValuesLength", "WrapVerifierMismatch",
          "BadVerifierReturn", "ProofCountMismatch", "BadAggregateMask", "NoAggregateKey", "BadLegCount",
          "BadThreshold", "DuplicateVerifier", "DuplicateProofSystem")
ERROR_SEL = {"0x" + ethtx.selector(e + "()").hex(): e for e in ERRORS}
EXIT = {"ok": 0, "revert": 1, "reverted": 1, "usage": 2, "chain_id": 3, "fee_cap": 4, "cost_cap": 4,
        "low_balance": 5, "stuck": 6, "pending_other": 7, "refused": 7, "rpc": 8}
RPC_BACKOFF = (1, 2, 4, 8)
LOCAL_CHAIN_ID = 31337
GWEI, ETH = 10 ** 9, 10 ** 18
# Owner ceilings on every chain but 31337: flags may tighten, never loosen.
CEILINGS = {"maxFeeWei": 5 * GWEI, "maxCostWei": 5 * ETH // 100, "minBalanceWei": 2 * ETH}
ADDRESS = re.compile(r"^0x[0-9a-f]{40}$")
LOOPBACK = ("127.0.0.1", "localhost", "::1")
CHILD_ENV = ("PATH", "HOME", "LANG")
ALREADY_SENT = ("already known", "known transaction", "already imported", "already exists", "alreadyknown")
PR_SET_DUMPABLE = 4
_TOOLS = {}


class Stop(Exception):
    def __init__(self, error, message, **extra):
        super().__init__(message)
        self.error, self.message, self.extra = error, message, extra


class Rpc:
    def __init__(self, url, timeout=15, backoff=RPC_BACKOFF):
        self.url, self.timeout, self.backoff = url, timeout, backoff

    def __call__(self, method, *params):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode()
        last = None
        for wait in (0,) + tuple(self.backoff):
            time.sleep(wait)
            try:
                req = urllib.request.Request(self.url, data=body, headers={"content-type": "application/json"})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    j = json.loads(r.read())
            except urllib.error.HTTPError as ex:
                last = "HTTP %d" % ex.code
                if ex.code < 500 and ex.code != 429:
                    break
                continue
            except (urllib.error.URLError, OSError, ValueError) as ex:
                last = str(getattr(ex, "reason", ex))
                continue
            if "error" in j:
                raise RpcError(method, j["error"])
            return j["result"]
        raise Stop("rpc", "%s failed after retries: %s" % (method, last))


class RpcError(Exception):
    def __init__(self, method, err):
        self.method, self.err = method, err if isinstance(err, dict) else {"message": str(err)}
        super().__init__("%s: %s" % (method, self.err.get("message")))

    def reason(self):
        data = self.err.get("data")
        if isinstance(data, dict):
            data = data.get("data")
        if isinstance(data, str) and data[:10] in ERROR_SEL:
            return ERROR_SEL[data[:10]]
        msg = str(self.err.get("message", ""))
        for sel, name in ERROR_SEL.items():
            if sel in msg or name in msg:
                return name
        return msg[:200]


def no_dumps():
    """No core file and no ptrace attach for a process that holds the key."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE, 0) failed")


def tool(name):
    """Absolute path of cast or forge, resolved once; owned by us or root and not group/world-writable."""
    if name not in _TOOLS:
        found = shutil.which(name)
        if not found:
            raise Stop("refused", "%s is not on PATH" % name)
        real = os.path.realpath(found)
        st = os.stat(real)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in (os.geteuid(), 0) or st.st_mode & 0o022:
            raise Stop("refused", "%s (%s) must be a file owned by this user or root, not group/world-writable" % (name, real))
        if os.stat(os.path.dirname(real)).st_mode & 0o002:
            raise Stop("refused", "%s is in a world-writable directory" % real)
        _TOOLS[name] = real
    return _TOOLS[name]


def read_key(path):
    """Returns the key as 0x-prefixed hex bytes; never echoes it."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as ex:
        raise Stop("refused", "cannot open key file %s without following links: %s" % (path, ex.strerror))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise Stop("refused", "key file %s must be a regular file owned by this user" % path)
        if st.st_mode & 0o077:
            raise Stop("refused", "key file %s is readable by group or others; chmod 600" % path)
        with os.fdopen(fd, "r", closefd=False) as f:
            s = f.read().strip()
    finally:
        os.close(fd)
    s = s[2:] if s.startswith(("0x", "0X")) else s
    if len(s) != 64 or any(c not in "0123456789abcdefABCDEF" for c in s):
        raise Stop("refused", "key file %s is not one 32-byte hex line" % path)
    return ("0x" + s.lower()).encode()


def child_env():
    return {k: os.environ[k] for k in CHILD_ENV if k in os.environ}


def _child_setup():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    no_dumps()


def cast_with_key(args, key, timeout=120):
    """Runs `cast <args>` (args hold --interactive) on a pty; types the key once echo is off; returns the output."""
    master, slave = os.openpty()
    env = child_env()
    try:
        cast = tool("cast")
        p = subprocess.Popen([cast] + args, stdin=slave, stdout=slave, stderr=slave, env=env,
                             start_new_session=True, preexec_fn=_child_setup, close_fds=True)
    except (OSError, Stop) as ex:
        os.close(master)
        os.close(slave)
        raise Stop("refused", "cannot run cast: %s" % ex)
    out, sent, deadline = b"", False, time.time() + timeout
    try:
        while True:
            if not sent and b"private key" in out.lower() and not termios.tcgetattr(slave)[3] & termios.ECHO:
                os.write(master, key + b"\n")
                sent = True
            r, _, _ = select.select([master], [], [], 0.02)
            if r:
                out += os.read(master, 65536)
            elif p.poll() is not None:
                break
            if time.time() > deadline:
                p.kill()
                p.wait()
                raise Stop("refused", "cast %s timed out" % args[0])
    finally:
        os.close(master)
        os.close(slave)
    if key[2:].lower() in out.lower():
        raise Stop("refused", "cast echoed the key; its output was discarded")
    text = out.decode("utf-8", "replace")
    if p.returncode != 0 or not sent:
        raise Stop("refused", "cast %s failed (exit %s): %s" % (args[0], p.returncode, text.strip()[-300:]))
    return text


def key_address(key):
    text = cast_with_key(["wallet", "address", "--interactive"], key)
    addr = [w for w in text.split() if w.startswith("0x") and len(w) == 42]
    if not addr:
        raise Stop("refused", "cast wallet address printed no address")
    return addr[-1].lower()


# Linux caps one argv string at 128 KiB; larger hex goes through stdin.
ARG_LIMIT = 120000


def cast_stdin(args, text):
    return subprocess.run([tool("cast")] + args, input=text, capture_output=True, text=True, timeout=60,
                          env=child_env())


def decode_tx(raw_hex):
    p = cast_stdin(["decode-transaction"], raw_hex)
    if p.returncode != 0:
        raise Stop("refused", "cast decode-transaction failed: %s" % p.stderr.strip()[-300:])
    return json.loads(p.stdout)


def sign_hashed(key, chain_id, nonce, prio, max_fee, gas_limit, to, data):
    """EIP-1559 call whose calldata is too long for cast mktx: cast hashes the envelope and signs the digest."""
    fields = ethtx.eip1559_fields(chain_id, nonce, prio, max_fee, gas_limit, to, data)
    p = cast_stdin(["keccak"], "0x" + (b"\x02" + ethtx.rlp(fields)).hex())
    digest = p.stdout.strip()
    if p.returncode != 0 or not re.match(r"^0x[0-9a-f]{64}$", digest):
        raise Stop("refused", "cast keccak failed: %s" % p.stderr.strip()[-300:])
    text = cast_with_key(["wallet", "sign", "--no-hash", "--interactive", digest], key)
    sig = [w for w in text.split() if re.match(r"^0x[0-9a-fA-F]{130}$", w)]
    if not sig:
        raise Stop("refused", "cast wallet sign printed no signature")
    sig = ethtx.hexb(sig[-1])
    y = sig[64] - 27 if sig[64] >= 27 else sig[64]
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
    return "0x" + (b"\x02" + ethtx.rlp(fields + [y, r, s])).hex()


def sign_tx(key, rpc_url, chain_id, nonce, prio, max_fee, gas_limit, to, data, sender):
    """cast mktx with every field given; the decoded tx must match before it is returned as (raw hex, hash)."""
    if to and 2 * len(data) > ARG_LIMIT:
        raw = [sign_hashed(key, chain_id, nonce, prio, max_fee, gas_limit, to, data)]
    else:
        args = ["mktx", "--interactive", "--rpc-url", rpc_url, "--chain", str(chain_id), "--nonce", str(nonce),
                "--gas-limit", str(gas_limit), "--gas-price", str(max_fee), "--priority-gas-price", str(prio)]
        args += [to, "0x" + data.hex()] if to else ["--create", "0x" + data.hex()]
        text = cast_with_key(args, key)
        raw = [w for w in text.split() if w.startswith("0x02")]
    if not raw:
        raise Stop("refused", "cast mktx printed no signed transaction")
    d = decode_tx(raw[-1])
    want = {"signer": sender, "chainId": chain_id, "nonce": nonce, "gas": gas_limit, "maxFeePerGas": max_fee,
            "maxPriorityFeePerGas": prio, "value": 0, "to": to, "input": "0x" + data.hex()}
    got = {k: (int(d[k], 16) if k in ("chainId", "nonce", "gas", "maxFeePerGas", "maxPriorityFeePerGas", "value")
               else (d.get(k) or None) if k == "to" else str(d.get(k)).lower()) for k in want}
    if got != want:
        bad = sorted(k for k in want if got[k] != want[k])
        raise Stop("refused", "cast signed a transaction that differs in %s" % ", ".join(bad))
    return raw[-1], d["hash"].lower()


def load_chain(name, path=CHAINS_JSON):
    """The named settlement chain entry; refuses chain ids outside ALLOWED_CHAIN_IDS and entries without a wallet."""
    with open(path) as f:
        cfg = json.load(f)
    if name not in cfg:
        raise ValueError("settlement chain %r is not in %s" % (name, path))
    c = dict(cfg[name], name=name)
    if c.get("chainId") not in ALLOWED_CHAIN_IDS:
        raise ValueError("settlement chain %s has chain id %r; only %s are allowed" % (
            name, c.get("chainId"), ", ".join(map(str, ALLOWED_CHAIN_IDS))))
    c["wallet"] = str(c.get("wallet", "")).lower()
    if not ADDRESS.match(c["wallet"]):
        raise ValueError("settlement chain %s pins no wallet address" % name)
    c["loopbackOnly"] = bool(c.get("loopbackOnly")) or c["chainId"] == LOCAL_CHAIN_ID
    return c


def check_rpc_host(chain, url):
    if chain["loopbackOnly"] and urllib.parse.urlsplit(url).hostname not in LOOPBACK:
        raise Stop("chain_id", "refusing: %s (chain id %d) is local only and %s is not loopback" % (
            chain["name"], chain["chainId"], url), chainId=chain["chainId"])


def apply_ceilings(a):
    """Clamps the caps to the owner ceilings on every chain but 31337."""
    if a.chain_id == LOCAL_CHAIN_ID:
        return {}
    a.max_fee_wei = min(a.max_fee_wei, CEILINGS["maxFeeWei"])
    a.max_cost_wei = min(a.max_cost_wei, CEILINGS["maxCostWei"])
    a.min_balance_wei = max(a.min_balance_wei, CEILINGS["minBalanceWei"])
    return {"maxFeeWei": a.max_fee_wei, "maxCostWei": a.max_cost_wei, "minBalanceWei": a.min_balance_wei}


def check_chain(rpc, want):
    if want not in ALLOWED_CHAIN_IDS:
        raise Stop("chain_id", "refusing: chain id %d is not allowed" % want, chainId=want)
    cid = int(rpc("eth_chainId"), 16)
    if cid != want:
        raise Stop("chain_id", "refusing: RPC chain id is %d, the configured chain is %d" % (cid, want), chainId=cid)


def call(rpc, to, sig):
    return rpc("eth_call", {"to": to, "data": "0x" + ethtx.selector(sig).hex()}, "latest")


def initcode(contracts_dir, name, family="blake3"):
    target = CREATES[name].replace("%s", family)
    if target.endswith(".json"):
        # Upstream's setup data contract: initcode recorded in the vendored manifest.
        with open(os.path.join(contracts_dir, target)) as f:
            return ethtx.hexb(json.load(f)["contract"]["initcode"])
    env = child_env()
    profile = CREATE_PROFILES.get(name, family)
    if profile != "blake3":
        env["FOUNDRY_PROFILE"] = profile
    p = subprocess.run([tool("forge"), "inspect", target, "bytecode"], cwd=contracts_dir, capture_output=True,
                       text=True, timeout=600, env=env)
    code = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""
    if p.returncode != 0 or not code.startswith("0x") or len(code) < 4:
        raise Stop("refused", "forge inspect %s failed: %s" % (target, (p.stderr or p.stdout)[-300:]))
    return ethtx.hexb(code)


def check_target(a, rpc, data, sender):
    if a.create:
        if a.create not in CREATES:
            raise Stop("refused", "create of %s is not allowed" % a.create)
        if not data.startswith(initcode(a.contracts_dir, a.create, a.hash_family)):
            raise Stop("refused", "initcode is not the %s artifact" % a.create)
        return
    multi = data[:4] == ethtx.selector(ethtx.SUBMIT_MULTI_SIG)
    if data[:4] != ethtx.selector(ethtx.SUBMIT_SIG) and not multi:
        raise Stop("refused", "only %s or %s may be called" % (ethtx.SUBMIT_SIG, ethtx.SUBMIT_MULTI_SIG))
    # public RPC backends can lag a block
    if rpc("eth_getCode", a.to, "latest") in ("0x", "", None):
        raise Stop("rpc", "no code at %s (yet)" % a.to)
    raw = call(rpc, a.to, "poster()")
    if len(raw) < 42:
        raise Stop("rpc", "poster() of %s read empty" % a.to)
    poster = "0x" + raw[-40:]
    if poster.lower() != sender.lower():
        raise Stop("refused", "contract poster %s is not this wallet %s" % (poster, sender))
    if multi:
        legs, threshold = (int(call(rpc, a.to, s), 16) for s in ("legCount()", "threshold()"))
        if not 2 <= threshold <= legs:
            raise Stop("refused", "contract is not a k of n range verifier with k >= 2 (%d of %d)" % (threshold, legs))
        return
    ps = ethtx.hexb(call(rpc, a.to, "proofSystem()")).rstrip(b"\0").decode("ascii", "replace")
    if not ps.startswith("zisk"):
        raise Stop("refused", "contract proofSystem %r is not zisk" % ps)


def fees(a, rpc):
    base = int(rpc("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
    if a.priority_fee_wei is not None:
        prio = a.priority_fee_wei
    else:
        try:
            prio = int(rpc("eth_maxPriorityFeePerGas"), 16)
        except RpcError:
            prio = 10 ** 9
    prio = min(prio, max(0, a.max_fee_wei - base))
    if base + prio > a.max_fee_wei:
        raise Stop("fee_cap", "base fee %d + priority %d wei exceeds the cap %d wei" % (base, prio, a.max_fee_wei),
                   baseFee=base, priorityFee=prio, maxFeeCap=a.max_fee_wei)
    return base, prio, min(2 * base + prio, a.max_fee_wei)


def guards(a, rpc, sender, to, data):
    """Estimate, then the fee, balance and cost guards; returns (gas limit, max fee, priority)."""
    tx = {"from": sender, "data": "0x" + data.hex(), "value": "0x0"}
    if to:
        tx["to"] = to
    try:
        gas = int(rpc("eth_estimateGas", tx), 16)
    except RpcError as ex:
        raise Stop("revert", "estimate reverted: %s" % ex.reason(), reason=ex.reason())
    base, prio, max_fee = fees(a, rpc)
    block_limit = int(rpc("eth_getBlockByNumber", "latest", False)["gasLimit"], 16)
    if gas > block_limit:
        raise Stop("refused", "estimate %d gas is above the block gas limit %d" % (gas, block_limit))
    gas_limit = min(gas * a.gas_multiplier_pct // 100, block_limit)
    bal = int(rpc("eth_getBalance", sender, "latest"), 16)
    est_cost = gas * (base + prio)
    need = max(a.min_balance_wei, a.min_balance_multiple * est_cost)
    if bal < need:
        raise Stop("low_balance", "balance %d wei is below %d wei (minimum %d wei, %d x the estimated cost %d wei)" % (
            bal, need, a.min_balance_wei, a.min_balance_multiple, est_cost), balance=bal, minBalance=a.min_balance_wei,
            estimatedCost=est_cost, multiple=a.min_balance_multiple)
    if gas_limit * max_fee > a.max_cost_wei:
        raise Stop("cost_cap", "gas %d x max fee %d wei exceeds the cost cap %d wei" % (gas_limit, max_fee, a.max_cost_wei),
                   gasLimit=gas_limit, maxFeePerGas=max_fee, maxCostCap=a.max_cost_wei)
    return gas_limit, max_fee, prio


def resume_guards(a, rpc, sender, gas_limit, max_fee):
    """A journaled tx is rebroadcast only within today's caps and balance floor."""
    if max_fee > a.max_fee_wei:
        raise Stop("fee_cap", "journaled tx max fee %d wei exceeds the cap %d wei" % (max_fee, a.max_fee_wei),
                   maxFeePerGas=max_fee, maxFeeCap=a.max_fee_wei)
    if gas_limit * max_fee > a.max_cost_wei:
        raise Stop("cost_cap", "journaled tx gas %d x max fee %d wei exceeds the cost cap %d wei" % (
            gas_limit, max_fee, a.max_cost_wei), gasLimit=gas_limit, maxFeePerGas=max_fee, maxCostCap=a.max_cost_wei)
    bal = int(rpc("eth_getBalance", sender, "latest"), 16)
    if bal < a.min_balance_wei:
        raise Stop("low_balance", "balance %d wei is below %d wei" % (bal, a.min_balance_wei), balance=bal,
                   minBalance=a.min_balance_wei, estimatedCost=gas_limit * max_fee, multiple=0)


def load_journal(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_journal(path, j):
    if not path:
        return
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(j, f)
    os.replace(tmp, path)


def receipt_of(rpc, hashes):
    for h in hashes:
        r = rpc("eth_getTransactionReceipt", h)
        if r:
            return r
    return None


def result(r, j, extra=None):
    ok = int(r["status"], 16) == 1
    out = {"ok": ok, "error": None if ok else "reverted", "txHash": r["transactionHash"], "status": int(r["status"], 16),
           "gasUsed": int(r["gasUsed"], 16), "effectiveGasPrice": int(r.get("effectiveGasPrice") or "0x0", 16),
           "blockNumber": int(r["blockNumber"], 16), "contractAddress": r.get("contractAddress"), "from": j["from"],
           "nonce": j["nonce"], "chainId": j["chainId"], "sent": len(j["txs"]), "bumps": max(0, len(j["txs"]) - 1)}
    out.update(extra or {})
    return out


def broadcast(rpc, raw, hashes):
    """Sends raw; "already known" counts as sent, "nonce too low" only if a journaled tx has a receipt."""
    try:
        rpc("eth_sendRawTransaction", "0x" + raw.hex())
    except RpcError as ex:
        m = str(ex.err.get("message", "")).lower()
        if any(p in m for p in ALREADY_SENT):
            return
        if "nonce too low" in m and receipt_of(rpc, hashes):
            return
        raise


def send(a):
    t_start = time.time()
    try:
        chain = load_chain(a.chain)
    except (OSError, ValueError) as ex:
        raise Stop("chain_id", "refusing: %s" % ex)
    a.chain_id = chain["chainId"]
    a.rpc = a.rpc or chain["rpc"]
    check_rpc_host(chain, a.rpc)
    caps = apply_ceilings(a)
    rpc = Rpc(a.rpc)
    check_chain(rpc, a.chain_id)
    with open(a.data_file) as f:
        data = ethtx.hexb(f.read().strip())
    data_hash = hashlib.sha256(data).hexdigest()
    to = None if a.create else a.to.lower()
    if to is not None and not ADDRESS.match(to):
        raise Stop("refused", "--to %r is not an address" % a.to)
    sender = chain["wallet"]
    check_target(a, rpc, data, sender)

    j = load_journal(a.journal) if a.journal else None
    prev_fees, replacing = None, None
    latest = int(rpc("eth_getTransactionCount", sender, "latest"), 16)
    pending = int(rpc("eth_getTransactionCount", sender, "pending"), 16)
    if j:
        mined = receipt_of(rpc, [t["hash"] for t in j["txs"]])
        if j.get("chainId") != a.chain_id or j.get("from") != sender:
            raise Stop("refused", "journal is for chain %s wallet %s, not %d %s" % (
                j.get("chainId"), j.get("from"), a.chain_id, sender))
        if mined and j["dataHash"] == data_hash and j["to"] == to:
            return result(mined, j, {"resumed": True})
        if mined or latest > j["nonce"]:
            j = None
        elif j["dataHash"] != data_hash or j["to"] != to:
            known = latest == j["nonce"] and any(rpc("eth_getTransactionByHash", t["hash"]) for t in j["txs"])
            if latest != j["nonce"] or (known and not a.replace_pending):
                raise Stop("pending_other", "journal holds pending tx %s for other calldata" % j["txs"][-1]["hash"])
            prev_fees = (j["txs"][-1]["maxFeePerGas"], j["txs"][-1]["priorityFeePerGas"])
            replacing = j["txs"][-1]["hash"] if known else None
            j = None
    if j is None and pending > latest and not (replacing and pending == latest + 1):
        raise Stop("pending_other", "wallet has %d pending tx not in the journal" % (pending - latest))

    if j is None:
        gas_limit, max_fee, prio = guards(a, rpc, sender, to, data)
        if prev_fees:
            max_fee = min(max(max_fee, prev_fees[0] * (100 + a.bump_pct) // 100 + 1), a.max_fee_wei)
            prio = min(max(prio, prev_fees[1] * (100 + a.bump_pct) // 100 + 1), max_fee)
        if replacing and (max_fee * 100 < prev_fees[0] * 110 or prio * 100 < prev_fees[1] * 110
                          or gas_limit * max_fee > a.max_cost_wei):
            raise Stop("pending_other", "replacing pending tx %s would pass the caps; it stays pending" % replacing,
                       txHash=replacing, maxFeePerGas=prev_fees[0])
    else:
        gas_limit, max_fee, prio = j["gasLimit"], j["txs"][-1]["maxFeePerGas"], j["txs"][-1]["priorityFeePerGas"]
        resume_guards(a, rpc, sender, gas_limit, max_fee)
    key = read_key(a.key_file)
    if key_address(key) != sender:
        raise Stop("refused", "key file address is not the %s wallet %s" % (chain["name"], sender))
    if j is None:
        j = {"chainId": a.chain_id, "to": to, "dataHash": data_hash, "nonce": latest, "from": sender, "txs": [],
             "gasLimit": gas_limit}
    else:
        broadcast(rpc, ethtx.hexb(j["txs"][-1]["raw"]), [t["hash"] for t in j["txs"]])
    bumps = rounds = 0
    resign = not j["txs"]
    t_hash = time.time() if j["txs"] else None
    submit_ms = prep_ms = None
    while True:
        if resign:
            resign = False
            t0 = time.time()
            prep_ms = int((t0 - t_start) * 1000) if prep_ms is None else prep_ms
            check_chain(rpc, a.chain_id)
            raw, h = sign_tx(key, a.rpc, a.chain_id, j["nonce"], prio, max_fee, gas_limit, to, data, sender)
            j["txs"].append({"hash": h, "raw": raw, "maxFeePerGas": max_fee, "priorityFeePerGas": prio,
                             "sentAt": time.time()})
            save_journal(a.journal, j)
            broadcast(rpc, ethtx.hexb(raw), [t["hash"] for t in j["txs"]])
            if t_hash is None:
                t_hash, submit_ms = time.time(), int((time.time() - t0) * 1000)
        deadline = time.time() + a.receipt_timeout_s
        while time.time() < deadline:
            r = receipt_of(rpc, [t["hash"] for t in j["txs"]])
            if r:
                return result(r, j, {"gasLimit": gas_limit, "maxFeePerGas": max_fee, "priorityFeePerGas": prio,
                                     "submitMs": submit_ms, "confirmMs": int((time.time() - t_hash) * 1000), "prepMs": prep_ms,
                                     "caps": caps})
            time.sleep(a.poll_s)
        if rounds >= a.max_bumps:
            raise Stop("stuck", "tx %s not mined after %d bumps" % (j["txs"][-1]["hash"], bumps), txHash=j["txs"][-1]["hash"],
                       bumps=bumps)
        rounds += 1
        base_now = int(rpc("eth_getBlockByNumber", "latest", False)["baseFeePerGas"], 16)
        new_prio = prio * (100 + a.bump_pct) // 100 + 1
        new_max = min(max(max_fee * (100 + a.bump_pct) // 100 + 1, 2 * base_now + new_prio), a.max_fee_wei)
        new_prio = min(new_prio, new_max)
        if new_max * 100 < max_fee * 110 or new_prio * 100 < prio * 110 or gas_limit * new_max > a.max_cost_wei:
            # Bump would pass the caps: resend it.
            broadcast(rpc, ethtx.hexb(j["txs"][-1]["raw"]), [t["hash"] for t in j["txs"]])
            continue
        max_fee, prio, bumps, resign = new_max, new_prio, bumps + 1, True


def wei(s):
    s = str(s).strip().lower()
    for unit, mul in (("gwei", 10 ** 9), ("ether", 10 ** 18), ("eth", 10 ** 18), ("wei", 1)):
        if s.endswith(unit):
            return int(round(float(s[: -len(unit)]) * mul))
    return int(s)


def parse(argv):
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    ad = sub.add_parser("address", help="print the key file's address")
    ad.add_argument("--key-file", required=True)
    s = sub.add_parser("send")
    s.add_argument("--chain", required=True, help="entry of settlement_chains.json; pins chain id and wallet")
    s.add_argument("--rpc", default="", help="override of the entry's RPC; eth_chainId must equal its chain id")
    s.add_argument("--key-file", required=True)
    s.add_argument("--data-file", required=True, help="hex calldata or initcode")
    tgt = s.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--to", help="the GnosisRangeVerifier or GnosisRangeVerifierMulti; only submitRange is signed")
    tgt.add_argument("--create", choices=sorted(CREATES))
    s.add_argument("--contracts-dir", help="for --create: forge project to check the initcode against")
    s.add_argument("--hash-family", choices=FAMILIES, default="blake3", help="for --create: foundry profile of the artifact")
    s.add_argument("--max-fee-wei", type=wei, required=True)
    s.add_argument("--max-cost-wei", type=wei, required=True)
    s.add_argument("--priority-fee-wei", type=wei)
    s.add_argument("--min-balance-wei", type=wei, default=0, help="stop with low_balance below this balance")
    s.add_argument("--min-balance-multiple", type=int, default=1, help="and below this many estimated costs")
    s.add_argument("--gas-multiplier-pct", type=int, default=120)
    s.add_argument("--journal", default="")
    s.add_argument("--receipt-timeout-s", type=float, default=180)
    s.add_argument("--poll-s", type=float, default=2)
    s.add_argument("--max-bumps", type=int, default=3)
    s.add_argument("--bump-pct", type=int, default=25)
    s.add_argument("--replace-pending", action="store_true",
                   help="replace the journal's pending tx for other calldata at its nonce, if the bump stays under the caps")
    a = p.parse_args(argv)
    if a.cmd == "send":
        if a.create and not a.contracts_dir:
            p.error("--create needs --contracts-dir")
        if a.bump_pct < 10:
            p.error("--bump-pct must be at least 10")
    return a


def main(argv=None):
    try:
        a = parse(sys.argv[1:] if argv is None else argv)
    except SystemExit as ex:
        return ex.code
    try:
        no_dumps()
        if a.cmd == "address":
            out = {"ok": True, "address": key_address(read_key(a.key_file))}
        else:
            out = send(a)
    except Stop as ex:
        out = dict({"ok": False, "error": ex.error, "message": ex.message}, **ex.extra)
    except (OSError, ValueError, RpcError) as ex:
        out = {"ok": False, "error": "rpc" if isinstance(ex, RpcError) else "refused", "message": str(ex)}
    print(json.dumps(out), flush=True)
    return 0 if out["ok"] else EXIT.get(out["error"], 1)


if __name__ == "__main__":
    sys.exit(main())
