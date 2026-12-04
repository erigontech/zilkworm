#!/usr/bin/env python3
"""Runs fold vectors through the circom C++ and wasm witness generators."""
import json, subprocess, sys, struct, os, resource
from concurrent.futures import ThreadPoolExecutor

P = 18446744069414584321

def sections(b):
    pos, secs = 12, {}
    while pos < len(b):
        t, ln = struct.unpack_from("<IQ", b, pos)
        secs[t] = b[pos + 12:pos + 12 + ln]
        pos += 12 + ln
    return secs

def read_wtns(path):
    b = open(path, "rb").read()
    assert b[:4] == b"wtns"
    secs = sections(b)
    n8, = struct.unpack_from("<I", secs[1], 0)
    assert n8 == 8
    assert int.from_bytes(secs[1][4:12], "little") == P
    n, = struct.unpack_from("<I", secs[1], 12)
    return [int.from_bytes(secs[2][i * 8:i * 8 + 8], "little") for i in range(n)]

def read_r1cs(path):
    b = open(path, "rb").read()
    assert b[:4] == b"r1cs"
    secs = sections(b)
    h = secs[1]
    n8, = struct.unpack_from("<I", h, 0)
    assert n8 == 8 and int.from_bytes(h[4:12], "little") == P
    nconstr, = struct.unpack_from("<I", h, 4 + 8 + 4 * 4 + 8)
    s, p, cons = secs[2], 0, []
    for _ in range(nconstr):
        row = []
        for _ in range(3):
            nnz, = struct.unpack_from("<I", s, p); p += 4
            lc = []
            for _ in range(nnz):
                w, = struct.unpack_from("<I", s, p)
                lc.append((w, int.from_bytes(s[p + 4:p + 12], "little")))
                p += 12
            row.append(lc)
        cons.append(row)
    return cons

def copy_classes(cons):
    """Union-find over pure copy rows."""
    par = {}
    def find(x):
        while par.setdefault(x, x) != x:
            par[x] = par[par[x]]; x = par[x]
        return x
    for a, b, c in cons:
        if not a and not b and len(c) == 2 and (c[0][1] + c[1][1]) % P == 0 and c[0][0] and c[1][0]:
            par[find(c[0][0])] = find(c[1][0])
    classes = {}
    for x in list(par):
        classes.setdefault(find(x), []).append(x)
    return {x: ws for ws in classes.values() for x in ws}

def satisfied(cons, w):
    ev = lambda lc: sum(c * w[i] for i, c in lc) % P
    return all(ev(a) * ev(b) % P == ev(c) for a, b, c in cons)

def nocore():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

def gen(cmd, wtns):
    r = subprocess.run(cmd, capture_output=True, text=True, preexec_fn=nocore)
    return r.returncode == 0 and os.path.exists(wtns), r.stdout + r.stderr

GENUINE = {"cpp": "Failed assert", "wasm": "Assert Failed"}

class Gens:
    def __init__(self, build, stem, tag):
        self.cpp = os.path.join(build, f"{stem}_cpp", stem)
        self.js = os.path.join(build, f"{stem}_js")
        self.stem = stem
        self.r1cs = read_r1cs(os.path.join(build, f"{stem}.r1cs"))
        self.build, self.tag = build, tag

    def run(self, a, b, key):
        d = os.path.join(self.build, "cases")
        os.makedirs(d, exist_ok=True)
        inp = os.path.join(d, f"{self.tag}_{key}.json")
        json.dump({"a_publics": [str(x) for x in a], "b_publics": [str(x) for x in b]}, open(inp, "w"))
        res = {}
        for g, cmd in (("cpp", [self.cpp, inp]),
                       ("wasm", ["node", os.path.join(self.js, "generate_witness.js"),
                                 os.path.join(self.js, self.stem + ".wasm"), inp])):
            o = os.path.join(d, f"{self.tag}_{key}.{g}.wtns")
            if os.path.exists(o):
                os.remove(o)
            ok, text = gen(cmd + [o], o)
            res[g] = (ok, text, o)
        return res

def judge_accept(m, res, exp):
    if not (res["cpp"][0] and res["wasm"][0]):
        return False, f"witness failed cpp={res['cpp'][0]} wasm={res['wasm'][0]}"
    wc, ww = read_wtns(res["cpp"][2]), read_wtns(res["wasm"][2])
    if wc != ww:
        return False, "cpp and wasm witnesses differ"
    if wc[1:65] != exp:
        return False, "outputs differ from expected.slots"
    if not satisfied(m.r1cs, wc):
        return False, "r1cs not satisfied"
    return True, ""

def judge_reject(res):
    """Exits 2 unless failure is a genuine assert."""
    for g in ("cpp", "wasm"):
        if res[g][0]:
            return False, f"witness succeeded in {g}"
    for g in ("cpp", "wasm"):
        if GENUINE[g] not in res[g][1]:
            print(f"HARNESS ERROR: {g} failed without '{GENUINE[g]}':\n{res[g][1][:600]}")
            sys.exit(2)
    return True, ""

def fold_expected(r):
    a, b = r["a_slots"], r["b_slots"]
    return a[:21] + b[21:39] + ["0"] * 25

def sweep_cases(a, b):
    """Each range slot set to 2^32 and p-1."""
    out = []
    for side in "ab":
        for k in range(39):
            for v in (2**32, P - 1):
                x, y = list(a), list(b)
                tgt, oth = (x, y) if side == "a" else (y, x)
                tgt[k] = str(v)
                if side == "a" and 21 <= k <= 38:
                    oth[k - 18] = str(v)
                if side == "b" and 3 <= k <= 20:
                    oth[k + 18] = str(v)
                out.append((f"{side}{k}_{'2p32' if v == 2**32 else 'pm1'}", x, y))
    return out

def main():
    chiado_path, gnosis_path, build = sys.argv[1:4]
    docs = {"chiado": json.load(open(chiado_path)), "gnosis": json.load(open(gnosis_path))}
    for name, want in (("chiado", 10200), ("gnosis", 100)):
        c = docs[name]["constants"]
        assert c["chain_name"] == name and c["chain_id"] == want, f"{name}: wrong vector file"
    m = Gens(build, "fold_test_main", "c")
    m0 = Gens(build, "fold_test_main_O0", "o")
    fails = []
    def report(good, kind, which, name, why=""):
        print(("PASS " if good else "FAIL ") + f"{kind} [{which}] {name}" + ("" if good else f": {why}"))
        if not good:
            fails.append(name)
        return good

    n_main = npass = 0
    for name, d in docs.items():
        folds = d["folds"]
        rejects = [r for r in d["fold_rejects"] if "circuit" in r["layers"]]
        assert folds and rejects, f"{name}: vector file has no fold accepts or circuit rejects"
        n_main += len(folds) + len(rejects)
        for i, f in enumerate(folds):
            res = m.run(f["a"]["slots"], f["b"]["slots"], f"{name[0]}f{i}")
            good, why = judge_accept(m, res, [int(x) for x in f["expected"]["slots"]])
            npass += report(good, "accept", name, f["name"], why)
        for i, r in enumerate(rejects):
            good, why = judge_reject(m.run(r["a_slots"], r["b_slots"], f"{name[0]}r{i}"))
            npass += report(good, "reject", name, r["name"], why)
        # the circuit accepts what only the C++ rule rejects
        for i, r in enumerate(x for x in d["fold_rejects"] if "circuit" not in x["layers"] and "cpp" in x["layers"]
                              and not {"slot_range_a", "slot_range_b"} & set(x["failed_rules"])):
            res = m.run(r["a_slots"], r["b_slots"], f"{name[0]}c{i}")
            good, why = judge_accept(m, res, [int(x) for x in fold_expected(r)])
            npass += report(good, "accept", name, "cpp-only reject " + r["name"], why)
            n_main += 1

    # a pair with one input per chain: links hold, only the chain slots differ
    ca, ga = docs["chiado"]["folds"][0], docs["gnosis"]["folds"][0]
    mixed = [("chiado_a+gnosis_b", ca["a"]["slots"], ga["b"]["slots"]),
             ("gnosis_a+chiado_b", ga["a"]["slots"], ca["b"]["slots"])]
    extra = 0
    for n, a_, b_ in mixed:
        assert a_[21:39] == b_[3:21], "mixed pair is not linked"
        good, why = judge_reject(m.run(a_, b_, "x" + n[0]))
        extra += report(good, "reject", "mixed", n, why)

    f0 = docs["chiado"]["folds"][0]
    bases = [(n, f) for n, d in docs.items() for f in [d["folds"][0]] + [x for x in d["folds"] if "limb_cross" in x["name"]]]
    sw = [(n + ":" + f["name"] + ":" + k, x, y) for n, f in bases for k, x, y in sweep_cases(f["a"]["slots"], f["b"]["slots"])]
    def one(t):
        idx, (n, x, y) = t
        return n, judge_reject(m.run(x, y, f"s{idx}"))
    with ThreadPoolExecutor(16) as ex:
        results = list(ex.map(one, enumerate(sw)))
    nsw = sum(1 for _, (ok, _) in results if ok)
    for n, (ok, why) in results:
        if not ok:
            report(False, "reject", "sweep", n, why)
    print(f"range sweep: {nsw}/{len(sw)} pass over {len(bases)} base folds")

    tam_bases = [f for d in docs.values() for f in [d["folds"][0], d["folds"][-1]] + [x for x in d["folds"] if "limb_cross" in x["name"]]]
    ntam = ntam_pass = 0
    for ti, f in enumerate(tam_bases):
        res = m0.run(f["a"]["slots"], f["b"]["slots"], f"t{ti}")
        assert res["cpp"][0], "O0 honest witness failed"
        w = read_wtns(res["cpp"][2])
        assert satisfied(m0.r1cs, w), "O0 honest witness unsatisfied"
        assert w[1:65] == [int(x) for x in f["expected"]["slots"]]
        cls = copy_classes(m0.r1cs)
        for j in range(64):
            t = list(w)
            for x in cls.get(1 + j, [1 + j]):
                t[x] = 1 if j >= 39 else (w[1 + j] + 1) % P
            ntam += 1
            if satisfied(m0.r1cs, t):
                report(False, "tamper", "O0", f"{f['name']} output {j}", "tampered witness satisfies r1cs")
            else:
                ntam_pass += 1
    print(f"r1cs tamper (O0): {ntam_pass}/{ntam} unsatisfied")

    assert n_main > 0 and len(sw) > 0 and ntam > 0
    print(f"main vectors: {npass}/{n_main} pass (cpp and wasm identical, r1cs checked in Python)")
    print(f"chain-parameter checks: {extra}/{len(mixed)} mixed-chain pairs rejected")
    sys.exit(1 if fails or npass != n_main or extra != len(mixed) or nsw != len(sw) or ntam_pass != ntam else 0)

if __name__ == "__main__":
    main()
