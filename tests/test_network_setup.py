import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "ops/isolation/network.sh"
NEW = ["--address", "192.0.2.10/24", "--gateway", "192.0.2.1", "--dns", "198.51.100.1", "--mtu", "1496"]


@unittest.skipUnless(shutil.which("netplan"), "netplan is not installed")
class NetworkSetupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.netplan = self.root / "etc/netplan"
        self.netplan.mkdir(parents=True)
        (self.root / "etc/cloud/cloud.cfg.d").mkdir(parents=True)
        (self.netplan / "60-old.yaml").write_text("old route\n")

    def run_script(self, *args):
        return subprocess.run([str(SCRIPT), *args], capture_output=True, text=True,
                              env={**os.environ, "NETWORK_ROOT": str(self.root)})

    def test_stage_replaces_old_files_and_undo_restores_them(self):
        for _ in range(2):
            done = self.run_script(*NEW)
            self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual([p.name for p in self.netplan.iterdir()], ["90-corpus.yaml"])
        text = (self.netplan / "90-corpus.yaml").read_text()
        self.assertIn("mtu: 1496", text)
        self.assertIn("via: 192.0.2.1", text)
        self.assertEqual(self.run_script("--undo").returncode, 0)
        self.assertEqual((self.netplan / "60-old.yaml").read_text(), "old route\n")
        self.assertEqual(len(list(self.netplan.iterdir())), 1)

    def test_bad_values_change_nothing(self):
        for args in (["--address", "192.0.2.10/24"], ["--address", "x; id", "--gateway", "192.0.2.1"],
                     [*NEW[:-1], "20"]):
            self.assertNotEqual(self.run_script(*args).returncode, 0)
        self.assertEqual((self.netplan / "60-old.yaml").read_text(), "old route\n")


if __name__ == "__main__":
    unittest.main()
