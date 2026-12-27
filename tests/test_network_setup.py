import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "ops/isolation/network.sh"
NEW = ["--address", "192.0.2.10/24", "--gateway", "192.0.2.1", "--dns", "198.51.100.1",
       "--mac", "02:00:00:00:00:01", "--mtu", "1496"]
TAGGED = [*NEW, "--vlan", "30", "--vlan-protocol", "802.1ad"]


class NetworkSetupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        self.netplan = self.root / "etc/netplan"
        self.networkd = self.root / "etc/systemd/network"
        for path in (self.netplan, self.networkd):
            path.mkdir(parents=True)
        (self.netplan / "60-old.yaml").write_text("old route\n")
        (self.networkd / "05-old.network").write_text("old\n")

    def run_script(self, *args):
        return subprocess.run([str(SCRIPT), *args], capture_output=True, text=True,
                              env={**os.environ, "NETWORK_ROOT": str(self.root)})

    def names(self, path):
        return sorted(p.name for p in path.iterdir())

    def test_tagged_network_second_run_changes_nothing_and_undo_restores(self):
        self.assertIn("changed", self.run_script(*TAGGED).stdout)
        before = {p: p.stat().st_mtime_ns for p in self.root.rglob("*") if p.is_file()}
        self.assertIn("unchanged", self.run_script(*TAGGED).stdout)
        self.assertEqual(before, {p: p.stat().st_mtime_ns for p in self.root.rglob("*") if p.is_file()})
        self.assertEqual(self.names(self.netplan), [])
        self.assertEqual(self.names(self.networkd),
                         ["20-typer-nic.network", "21-typer30.netdev", "22-typer30.network"])
        netdev = (self.networkd / "21-typer30.netdev").read_text()
        self.assertIn("Protocol=802.1ad", netdev)
        self.assertIn("MTUBytes=1496", netdev)
        self.assertEqual(self.run_script("--undo").returncode, 0)
        self.assertEqual(self.names(self.netplan), ["60-old.yaml"])
        self.assertEqual(self.names(self.networkd), ["05-old.network"])

    def test_untagged_network_puts_the_address_on_the_card(self):
        self.assertEqual(self.run_script(*NEW).returncode, 0)
        self.assertEqual(self.names(self.networkd), ["20-typer-nic.network"])
        text = (self.networkd / "20-typer-nic.network").read_text()
        for line in ("Address=192.0.2.10/24", "Gateway=192.0.2.1", "MTUBytes=1496"):
            self.assertIn(line, text)

    def test_bad_values_change_nothing(self):
        for args in (["--address", "192.0.2.10/24"], ["--address", "x; id", "--gateway", "192.0.2.1"],
                     [*NEW, "--mtu", "20"], [*NEW, "--vlan", "5000"], [*NEW, "--mac", "x"]):
            self.assertNotEqual(self.run_script(*args).returncode, 0, args)
        self.assertEqual(self.names(self.netplan), ["60-old.yaml"])
        self.assertEqual(self.names(self.networkd), ["05-old.network"])


if __name__ == "__main__":
    unittest.main()
