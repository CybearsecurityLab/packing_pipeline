import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "ops/qemu"))

import run_trace  # noqa: E402
import trace_tap  # noqa: E402
from empirical_types import paper  # noqa: E402


def lines(n_exec=50_000):
    c = (",", ":")
    out = [json.dumps({"event": "marker", "action": 1}, separators=c),
           json.dumps({"event": "sample_start"}, separators=c)]
    out += [json.dumps({"event": "exec", "seq": i, "pc": i * 16}, separators=(",", ":"))
            for i in range(n_exec)]
    out += [json.dumps({"event": "write", "seq": n_exec}, separators=(",", ":")),
            json.dumps({"event": "marker", "action": 3}, separators=(",", ":")),
            json.dumps({"event": "summary", "exec_events": n_exec, "root_pid": 7},
                       separators=(",", ":"))]
    return ("\n".join(out) + "\n").encode()


class TraceTapTests(unittest.TestCase):
    def run_tap(self, data: bytes, piece: int):
        d = Path(tempfile.mkdtemp())
        fifo, output, status = run_trace.tap_paths(d / "trace.jsonl")
        os.mkfifo(fifo)
        tap = subprocess.Popen([sys.executable, str(REPO / "ops/qemu/trace_tap.py"),
                                str(fifo), str(output), str(status)])

        def write():
            with fifo.open("wb", buffering=0) as w:
                for i in range(0, len(data), piece):
                    w.write(data[i:i + piece])

        t = threading.Thread(target=write)
        t.start()
        t.join()
        self.assertEqual(tap.wait(timeout=60), 0)
        raw = subprocess.run(["zstd", "-dc", str(output)], capture_output=True, check=True).stdout
        return raw, json.loads(status.read_text()), status

    def test_round_trip_hash_summary_and_markers(self):
        data = lines()
        for piece in (7, 4096, 1 << 20):
            raw, state, status = self.run_tap(data, piece)
            self.assertEqual(raw, data)
            self.assertEqual(state["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(state["events_sha256"],
                             hashlib.sha256(data[:data.rindex(b"{")]).hexdigest())
            self.assertEqual(state["raw_bytes"], len(data))
            self.assertTrue(state["complete"] and state["sample_start"] and state["stop_marker"])
            self.assertEqual(state["summary"]["exec_events"], 50_000)
            self.assertEqual(run_trace._tap_activity(status, 0)[:2], (1, 1))
            self.assertEqual(run_trace._tap_activity(status, len(data))[:2], (0, 0))

    def test_events_hash_ignores_what_follows_the_stop_marker(self):
        data = lines()
        cut = data.rindex(b'{"event":"summary"')
        late = data[:cut] + b'{"event":"descendant_debug","pid":9}\n' + data[cut:]
        for piece in (7, 1 << 20):
            self.assertEqual(self.run_tap(late, piece)[1]["events_sha256"],
                             self.run_tap(data, piece)[1]["events_sha256"])

    def test_stop_marker_is_published_while_the_writer_stays_silent(self):
        d = Path(tempfile.mkdtemp())
        fifo, output, status = run_trace.tap_paths(d / "trace.jsonl")
        os.mkfifo(fifo)
        tap = subprocess.Popen([sys.executable, str(REPO / "ops/qemu/trace_tap.py"),
                                str(fifo), str(output), str(status)])
        with fifo.open("wb", buffering=0) as writer:
            writer.write(b'{"event":"sample_start"}\n')
            writer.write(b'{"event":"marker","action":3}\n')
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                state = run_trace._tap_state(status)
                if state.get("stop_marker"):
                    break
                time.sleep(0.1)
            self.assertTrue(state.get("stop_marker"))
            self.assertFalse(state["complete"])
        self.assertEqual(tap.wait(timeout=60), 0)

    def test_marker_counted_only_when_it_ends_in_fresh_bytes(self):
        carry = b'xx"event":"exec"'
        self.assertFalse(trace_tap.fresh_marker(carry + b"zzzz", trace_tap.EXEC, len(carry)))
        split = b'xxxx"event":"ex'
        self.assertTrue(trace_tap.fresh_marker(split + b'ec"', trace_tap.EXEC, len(split)))

    def test_writer_that_never_opens_is_released(self):
        d = Path(tempfile.mkdtemp())
        fifo, output, status = run_trace.tap_paths(d / "trace.jsonl")
        os.mkfifo(fifo)
        tap = subprocess.Popen([sys.executable, str(REPO / "ops/qemu/trace_tap.py"),
                                str(fifo), str(output), str(status)])
        run_trace._release_tap(fifo, tap)
        self.assertEqual(tap.returncode, 0)
        self.assertEqual(json.loads(status.read_text())["raw_bytes"], 0)


class SinglePassStreamTests(unittest.TestCase):
    @unittest.skipUnless(paper._paper_core_binary(), "paper_core is not built")
    def test_classifier_error_on_a_fifo_fails_instead_of_rereading(self):
        from empirical_types.paper import analyze_paper_jsonl
        d = Path(tempfile.mkdtemp())
        fifo = d / "t.fifo"
        os.mkfifo(fifo)

        def write():
            with fifo.open("wb") as handle:
                handle.write(b'{"event":"exec","garbage\n')

        threading.Thread(target=write, daemon=True).start()
        with self.assertRaises(RuntimeError):
            analyze_paper_jsonl(fifo, "x")

    @unittest.skipUnless(paper._paper_core_binary(), "paper_core is not built")
    def test_core_opens_a_fifo_only_once(self):
        d = Path(tempfile.mkdtemp())
        fifo = d / "t.fifo"
        os.mkfifo(fifo)
        for _ in range(200):
            writer = subprocess.Popen(["sh", "-c", 'printf "garbage\n" > "$1"', "sh", str(fifo)])
            subprocess.run([str(paper._paper_core_binary()), str(fifo)],
                           capture_output=True, timeout=10)
            self.assertEqual(writer.wait(timeout=10), 0)


if __name__ == "__main__":
    unittest.main()
