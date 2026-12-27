import fcntl
import importlib.util
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops/qemu"))
sys.path.insert(0, str(ROOT / "ops/isolation"))

import run_trace  # noqa: E402
import sandbox  # noqa: E402

from empirical_types import nas_config  # noqa: E402


def load(env=None):
    spec = importlib.util.spec_from_file_location("lmt_control",
                                                  ROOT / "ops/qemu/label_malware_types.py")
    module = importlib.util.module_from_spec(spec)
    with mock.patch.dict(os.environ, env or {}):
        spec.loader.exec_module(module)
    return module


class StopTests(unittest.TestCase):
    def test_stopping_ends_grandchildren_and_blocks_new_ones(self):
        lmt = load()
        started = threading.Event()

        def worker():
            with lmt.spawned(["sh", "-c", "sleep 300 & wait"]) as proc:
                self.proc = proc
                started.set()
                proc.wait()

        thread = threading.Thread(target=worker)
        thread.start()
        started.wait(5)
        lmt.stop_children(grace=5)
        thread.join(10)
        self.assertFalse(thread.is_alive())
        with self.assertRaises(ProcessLookupError):
            for _ in range(50):
                os.killpg(self.proc.pid, 0)
                time.sleep(0.1)
        with self.assertRaises(RuntimeError):
            with lmt.spawned(["true"]):
                pass

    def test_process_owned_by_another_account_is_still_stopped(self):
        process = subprocess.Popen(["sleep", "300"])
        denied = mock.Mock(wraps=process)
        denied.returncode = None
        denied.terminate.side_effect = PermissionError
        denied.kill.side_effect = PermissionError
        killed = run_trace._end_process(denied, lambda: os.kill(process.pid, signal.SIGKILL))
        self.assertEqual(killed, -signal.SIGKILL)


class ArchiveTests(unittest.TestCase):
    def test_only_selected_failures_are_archived_and_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            lmt = load({"MALWARE_VERDICTS": f"{directory}/verdicts"})
            lmt.VERDICTS.mkdir()
            for attempt in ("first", "second"):
                for name in ("a", "b"):
                    (lmt.VERDICTS / f"{name}.json").write_text(json.dumps(
                        {"n": attempt, "sample_file": f"{name}.exe"}))
                lmt.archive_failed([{"sample_file": "a.exe"}])
            self.assertTrue((lmt.VERDICTS / "b.json").exists())
            archive = Path(f"{directory}/verdicts.rerun-failed")
            self.assertEqual([json.loads(p.read_text())["n"] for p in
                              (archive / "a.json", archive / "a.1.json")], ["first", "second"])


class SandboxClientTests(unittest.TestCase):
    def test_default_is_on_and_missing_sandbox_is_a_problem(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("CORPUS_SANDBOX", None)
            self.assertTrue(sandbox.enabled())
            os.environ["CORPUS_SANDBOX"] = "yes"
            with self.assertRaises(sandbox.SandboxError):
                sandbox.enabled()
        with mock.patch.object(sandbox, "HELPER", "/nonexistent/corpus-sandbox"):
            self.assertTrue(sandbox.problems(Path("/tmp")))

    def test_untrusted_files_are_never_followed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "real").write_text("{}")
            (root / "link").symlink_to(root / "real")
            os.mkfifo(root / "fifo")
            self.assertEqual(sandbox.read_json(root / "real"), {})
            for name in ("link", "fifo"):
                with self.assertRaises((OSError, sandbox.SandboxError)):
                    sandbox.read_json(root / name)
            (root / "deep").write_text("[" * 200_000)
            with self.assertRaises(ValueError):
                sandbox.read_json(root / "deep")

    def test_secrets_are_not_passed_to_children(self):
        lmt = load()
        with mock.patch.dict(os.environ, {"PACKER_NAS_PASSWORD": "x", "MALWARE_SUDO_PW": "x",
                                          "MALWAREBAZAAR_AUTH_KEY": "x", "MALWARE_JOBS": "2"}):
            env = lmt.clean_env()
        self.assertEqual(env["MALWARE_JOBS"], "2")
        self.assertFalse({"PACKER_NAS_PASSWORD", "MALWARE_SUDO_PW", "MALWAREBAZAAR_AUTH_KEY"} & set(env))


class BudgetTierTests(unittest.TestCase):
    def test_only_budget_bound_untyped_samples_get_a_higher_tier(self):
        script = ROOT / "ops/campaign_scripts/budget_tier.py"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "low").mkdir()
            (root / "high").mkdir()

            def verdict(where, name, source, end, kind=None):
                (root / where / f"{name}.json").write_text(json.dumps({
                    "sample_file": f"{name}.exe", "zip_file": "z", "packer_type": kind,
                    "type_source": source, "rep_diag": [{"termination": end}]}))

            verdict("low", "bound", "unresolved", "instruction_budget")
            verdict("low", "retry", "unresolved", "guest_instruction_budget")
            verdict("low", "typed", "dynamic", "instruction_budget", "TYPE_I")
            verdict("low", "exited", "unresolved", "all_monitored_processes_exited")
            verdict("low", "broken", "failed:no_trace", "instruction_budget")
            verdict("high", "bound", "dynamic", "instruction_budget", "TYPE_III")
            verdict("high", "retry", "failed:classify_failed", "instruction_budget")
            subprocess.run([sys.executable, script, "select", root / "low", root / "work"],
                           check=True, stdout=subprocess.DEVNULL)
            rows = [json.loads(line) for line in (root / "work").read_text().splitlines()]
            self.assertEqual(rows, [{"sample_file": f"{n}.exe", "zip_file": "z"}
                                    for n in ("bound", "retry")])
            subprocess.run([sys.executable, script, "merge", root / "low", root / "high",
                            root / "out"], check=True, stdout=subprocess.DEVNULL)
            merged = {p.stem: json.loads(p.read_text())["type_source"]
                      for p in (root / "out").glob("*.json")}
            self.assertEqual(merged, {"bound": "dynamic", "retry": "unresolved", "typed": "dynamic",
                                      "exited": "unresolved", "broken": "failed:no_trace"})


class QemuRuntimeTests(unittest.TestCase):
    def test_links_stored_as_text_are_repaired_and_the_build_is_untouched(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            share = root / "build/qemu-bundle/usr/local/share/qemu"
            share.mkdir(parents=True)
            (root / "build/qemu-system-x86_64").write_bytes(b"binary")
            (root / "src.bin").write_bytes(b"\xeaBIOS")
            (share / "bios.bin").write_text(str(root / "src.bin"))
            (share / "linked.bin").symlink_to(root / "src.bin")
            (share / "plain.bin").write_bytes(b"rom")
            script = ROOT / "ops/qemu/copy_qemu_runtime.py"
            subprocess.run([sys.executable, script, root / "build", root / "new"], check=True,
                           stdout=subprocess.DEVNULL)
            out = root / "new/qemu-bundle/usr/local/share/qemu"
            self.assertEqual([(out / n).read_bytes() for n in ("bios.bin", "linked.bin", "plain.bin")],
                             [b"\xeaBIOS", b"\xeaBIOS", b"rom"])
            self.assertEqual((share / "bios.bin").read_text(), str(root / "src.bin"))


class NoPushTests(unittest.TestCase):
    def test_no_script_pushes(self):
        pattern = re.compile(r"git\b[^\n;|&]*\bpush\b|[\"']push[\"']")
        found = [str(path.relative_to(ROOT)) for folder in ("ops", "empirical_types")
                 for path in (ROOT / folder).rglob("*") if path.suffix in (".py", ".sh")
                 and pattern.search(path.read_text(errors="replace"))]
        self.assertEqual(found, [])


class RunLockTests(unittest.TestCase):
    def test_lock_is_private_exclusive_and_refuses_links(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state/lock"
            env = {**os.environ, "CORPUS_RUNLOCK": str(path)}
            script = ("import sys; sys.path.insert(0, sys.argv[1]); import runlock\n"
                      "with runlock.hold('test'): print('held')")
            argv = [sys.executable, "-c", script, str(ROOT / "ops/qemu")]
            first = subprocess.run(argv, env=env, capture_output=True, text=True)
            self.assertEqual(first.stdout, "held\n", first.stderr)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with path.open("r+") as holder:
                fcntl.flock(holder, fcntl.LOCK_EX)
                refused = subprocess.run(argv, env=env, capture_output=True, text=True)
                self.assertIn("REFUSING TO START", refused.stderr)
            path.unlink()
            victim = Path(directory) / "victim"
            victim.write_text("keep")
            path.symlink_to(victim)
            linked = subprocess.run(argv, env=env, capture_output=True, text=True)
            self.assertNotEqual(linked.returncode, 0)
            self.assertEqual(victim.read_text(), "keep")


class NasConfigTests(unittest.TestCase):
    def test_server_has_no_default_and_stored_addresses_move(self):
        with mock.patch.dict(os.environ), mock.patch.object(nas_config, "ENV_FILE", Path("/nonexistent")):
            os.environ.pop("PACKER_NAS_SERVER", None)
            with self.assertRaises(SystemExit):
                nas_config.server()
            os.environ["PACKER_NAS_SERVER"] = "nas.example"
            self.assertEqual(nas_config.relocate("//old/samples/benign_packed/a/b.exe"),
                             "//nas.example/samples/benign_packed/a/b.exe")


if __name__ == "__main__":
    unittest.main()
