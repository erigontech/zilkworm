"""The /api/sources body: repo, guest program, zkVM pins and contracts, all from the running configuration."""
import os
import re

GH = "https://github.com/"
GUEST_TEXT = ("One Zilkworm guest program re-executes each block with its witness and outputs the public values of a range "
              "(Gnosis range input) or of a batch (EEZ batch profiles). It is built once for ZisK as an ELF and once for Airbender as a .bin.")
GUEST_DIRS = (("ZisK guest source", "prover/guest_zisk"), ("Airbender guest source", "prover/guest_airbender"), ("rollup input", "rollup/guest"))
ZISK_TEXT = "Block proofs are folded into one range proof, then wrapped in a pairing-based SNARK for L1."
AIRBENDER_TEXT = "Batch proofs are joined inside the proof, then wrapped with a hash-based proof for L1: post-quantum safe."
GIP_153 = "https://forum.gnosis.io/t/gip-153-should-gnosis-chain-transition-into-the-ethereum-economic-zone/12397"
SHA = re.compile(r"^[0-9a-f]{7,64}$")


def read_deployed(path):
    try:
        with open(path) as f:
            v = f.read().strip().lower()
    except OSError:
        return None
    return v if SHA.match(v) else None


def deployed_path(here):
    return os.path.join(os.path.dirname(here), "DEPLOYED")


def _s(v):
    return v if isinstance(v, str) and v.strip() else None


def _put(d, **kw):
    d.update({k: v for k, v in kw.items() if v is not None})
    return d


def address_url(cfg, chain_id, addr):
    for c in cfg.get("settlement_chains", []):
        t = _s(c.get("explorer_address"))
        if c.get("chain_id") == chain_id and t and "<addr>" in t:
            return t.replace("<addr>", addr)
    return None


def build(cfg, deployed, cur, loop):
    pins = cfg.get("pins") or {}
    keys = cfg.get("settlement_keys") or {}
    repo_name = _s(pins.get("repo"))
    commit = deployed or _s(pins.get("commit"))
    tree = (lambda d=None: GH + repo_name + "/tree/" + commit + ("/" + d if d else "")) if repo_name and commit else None
    repo = _put({}, name=repo_name, commit=commit, commit_url=tree() if tree else None)
    guest = {"text": GUEST_TEXT}
    if tree:
        guest["dirs"] = [{"label": lb, "url": tree(d)} for lb, d in GUEST_DIRS]
    _put(guest, zisk_elf_sha256=_s(keys.get("guest_elf_sha256")), airbender_bin_sha256=_s(keys.get("airbender_guest_sha256")))
    zkvms = []
    z = pins.get("zisk") or {}
    zrepo = _s(z.get("repo"))
    zver = _s(keys.get("zisk_version"))
    zrel = (lambda p: GH + zrepo + "/" + p) if zrepo else None
    zkvms.append(_put({"name": "ZisK", "text": ZISK_TEXT}, version=zver, commit=_s(z.get("commit")), pq=False,
                      version_url=zrel("releases/tag/" + z["tag"]) if zrel and _s(z.get("tag")) else None,
                      commit_url=zrel("tree/" + z["commit"]) if zrel and _s(z.get("commit")) else None,
                      repo_url=GH + zrepo if zrepo else None))
    a = pins.get("airbender") or {}
    arepo, arev = _s(a.get("repo")), _s(a.get("rev"))
    prs = [{"label": p["label"], "url": GH + arepo + "/pull/" + str(p["number"])}
           for p in a.get("prs") or [] if arepo and isinstance(p, dict) and p.get("number") is not None and _s(p.get("label"))]
    zkvms.append(_put({"name": "Airbender", "text": AIRBENDER_TEXT}, commit=arev, pq=True,
                      commit_url=GH + arepo + "/tree/" + arev if arepo and arev else None, prs=prs or None,
                      patches_url=tree(a["patches_dir"]) if tree and _s(a.get("patches_dir")) else None,
                      repo_url=GH + arepo if arepo else None))
    contracts = []
    cur = cur or {}
    ps = loop.get("publicSettle") or {}
    addr = _s(cur.get("address")) or _s(loop.get("rangeVerifier")) or _s(ps.get("contract"))
    if addr:
        two = cur.get("threshold") == 2
        contracts.append(_put({"label": "Range verifier (2 of 2)" if two else "Range verifier", "address": addr},
                              url=_s(cur.get("url")) or _s(ps.get("contractUrl"))))
    ver = _s(cur.get("verifier")) or _s(loop.get("verifier"))
    if ver:
        contracts.append(_put({"label": "ZisK verifier adapter", "address": ver},
                              url=address_url(cfg, cur.get("chain_id") or loop.get("settleChainId"), ver)))
    eez = [_put({"name": e["name"]}, url=GH + e["repo"] if _s(e.get("repo")) else None, rev=_s(e.get("rev")),
                rev_url=GH + e["repo"] + "/tree/" + e["rev"] if _s(e.get("repo")) and _s(e.get("rev")) else None)
           for e in pins.get("eez") or [] if isinstance(e, dict) and _s(e.get("name"))]
    return {"repo": repo, "guest": guest, "zkvms": zkvms, "contracts": contracts, "eez": eez, "docs": {"gip_153": GIP_153}}
