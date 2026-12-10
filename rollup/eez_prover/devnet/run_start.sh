#!/usr/bin/env bash
# Start the enclave: blob profile, signer plus two real Zilkworm proof systems. Images must exist (RUNBOOK.md, Build).
D=$(cd "$(dirname "$0")" && pwd); source "$D/common.sh"
ip -4 addr | grep -q "inet $GW/" || { echo "gateway is not $GW (create the enclave network first, RUNBOOK.md step 2)"; exit 1; }
python3 -I - "$D/args.yaml.tmpl" "$STATE/args.yaml" <<'PY'
import os, string, sys
open(sys.argv[2], "w").write(string.Template(open(sys.argv[1]).read()).substitute(os.environ))
PY
cd "$EEZ_ROLLUP0"
KURTOSIS_ENCLAVE=$ENC EEZ_SKIP_NODE_BUILD=1 EEZ_SKIP_PROOF_SIGNER_BUILD=1 EEZ_SKIP_DEPLOY_BUILD=1 \
  bash testing/kurtosis/start.sh "$STATE/args.yaml"
