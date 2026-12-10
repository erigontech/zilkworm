#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""The ops templates: config renders from the env template, the loop knows every key, the health check, script syntax."""
import json
import os
import re
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import check_health  # noqa: E402
import render_config  # noqa: E402


def env_example():
    env = {}
    with open(os.path.join(HERE, "ops.env.example")) as f:
        for line in f:
            m = re.match(r"^(\w+)=(\S*)", line)
            if m:
                env[m.group(1)] = m.group(2)
    return env


def rendered():
    with open(os.path.join(HERE, "config.example.json")) as f:
        return json.loads(render_config.render(f.read(), env_example()))


class OpsTest(unittest.TestCase):
    def test_config_renders_with_the_2of2_test_mode_keys(self):
        c = rendered()
        self.assertEqual((c["mode"], c["legs"], c["airbender_batch_blocks"], c["range_align"]), ("test", "zisk,airbender", 5, 10))
        for k in ("airbender_program_vk", "airbender_elf_sha256", "settle_reuse", "poster_key_file", "prover_url"):
            self.assertTrue(c[k], k)
        self.assertNotIn("${", json.dumps(c))

    def test_unset_variable_is_refused(self):
        env = env_example()
        del env["GUEST_ELF"]
        with self.assertRaises(SystemExit) as cm:
            render_config.render('{"elf": "${GUEST_ELF}"}', env)
        self.assertIn("GUEST_ELF", str(cm.exception))

    def test_loop_accepts_every_config_key(self):
        with open(os.path.join(REPO, "rollup", "live", "z6m_live.py")) as f:
            src = f.read()
        for k in rendered():
            self.assertIn('"--%s"' % k.replace("_", "-"), src, k)

    def test_health_check(self):
        keys = {"programVK": "0xAA", "rootC": "0xbb", "recurserVK": "0xcc"}
        h = {"keys": {"programVK": "0xaa", "rootC": "0xbb", "recurserVK": "0xcc"}, "guestElfSha256": "0x" + "1" * 64,
             "provers": [{"name": "airbender", "rangeProofs": True, "rangeGuestSha256": "0x" + "2" * 64}]}
        self.assertEqual(check_health.problems(h, keys, "1" * 64, "2" * 64), [])
        h["provers"][0]["sharedResident"] = True
        h["keys"]["rootC"] = "0xdd"
        self.assertEqual(check_health.problems(h, keys, "3" * 64, "2" * 64),
                         ["rootC", "guestElfSha256", "airbender shared resident"])

    def test_scripts_parse(self):
        for name in ("env.sh", "start.sh", "stop.sh", "status.sh", "supervise_loop.sh", "deploy.sh", "box/run_server.sh"):
            r = subprocess.run(["bash", "-n", os.path.join(HERE, name)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, name + r.stderr)


if __name__ == "__main__":
    unittest.main()
