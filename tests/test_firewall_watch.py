import importlib.util
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("corpus_sandbox", ROOT / "ops/isolation/corpus_sandbox.py")
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

LOADED = """table inet corpus {
	chain input {
		type filter hook input priority filter; policy drop;
		iif "lo" accept
		ct state established,related accept
		ct state invalid drop
		icmp type echo-request ip saddr 192.0.2.0/24 accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept
		ip saddr 192.0.2.0/24 tcp dport 22 accept
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
	}

	chain output {
		type filter hook output priority filter; policy drop;
		meta skuid 61184-65519 counter log prefix "corpus-sandbox-out " flags skuid reject
		oif "lo" accept
		ct state established,related accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
		udp sport 68 udp dport 67 accept
		ip daddr 192.0.2.0/24 tcp sport 22 accept
		limit rate 30/minute burst 30 packets log prefix "corpus-out " flags skuid
		counter reject with icmpx admin-prohibited
	}
}
"""


class FirewallRuleTests(unittest.TestCase):
    def test_the_installed_rules_are_accepted(self):
        self.assertEqual(helper.firewall_problems(LOADED), [])

    def test_anything_more_open_is_a_problem(self):
        first = '\t\toif "lo" accept\n'
        for bad in (
                LOADED.replace(first, first + "\t\tip daddr 198.51.100.1 meta l4proto { tcp, udp } th dport 53 accept\n"),
                LOADED.replace(first, first + "\t\ttcp dport { 80, 443 } accept\n"),
                LOADED.replace(first, first + "\t\taccept\n"),
                LOADED.replace(first, first + "\t\tjump other\n"),
                LOADED.replace("output priority filter; policy drop", "output priority filter; policy accept"),
                LOADED.replace("meta skuid 61184-65519 counter log", "counter log"),
                LOADED.replace("ip saddr 192.0.2.0/24 tcp dport 22 accept", "tcp dport 22 accept"),
                LOADED.replace("chain forward", "chain elsewhere"),
                "table inet corpus {\n}\n", ""):
            self.assertTrue(helper.firewall_problems(bad), bad)


class FirewallLossTests(unittest.TestCase):
    def test_loss_ends_the_run_with_its_own_code_and_writes_no_verdict(self):
        with tempfile.TemporaryDirectory() as directory:
            code = textwrap.dedent("""
                import sys, time, contextlib
                sys.path[:0] = [%r, %r]
                import label_malware_types as lmt, runlock
                answers = iter([None, None, "gone"])
                lmt.FIREWALL_SECONDS = 0.1
                lmt.preflight = lambda: None
                lmt.sandbox.firewall_problem = lambda: next(answers)
                lmt.reap_orphans = lambda: print("guests stopped")
                lmt.sweep_scratch = lambda: None
                runlock.hold = lambda label: contextlib.nullcontext()
                def work():
                    time.sleep(20)
                    print("verdict written")
                lmt._cmd_run_locked = work
                lmt.cmd_run()
            """) % (str(ROOT / "ops/qemu"), str(ROOT / "ops/isolation"))
            done = subprocess.run([sys.executable, "-u", "-c", code], capture_output=True, text=True,
                                  timeout=15, cwd=directory, env={**os.environ, "CORPUS_SANDBOX": "1"})
            self.assertEqual(done.returncode, 4, done.stderr)
            self.assertIn("FIREWALL LOST", done.stdout)
            self.assertIn("guests stopped", done.stdout)
            self.assertNotIn("verdict written", done.stdout)


if __name__ == "__main__":
    unittest.main()
