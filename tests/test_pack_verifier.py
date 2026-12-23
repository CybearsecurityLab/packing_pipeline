"""Verdict, label and deletion rules of utils.pack_verifier."""

from __future__ import annotations

import json
import os
from types import SimpleNamespace

import pytest

from utils import pack_verifier as pv


@pytest.fixture
def detectors(monkeypatch):
    verdicts = {d: (False, "clean") for d in ("die", "manalyze", "yara", "entropy", "peid", "capa")}
    monkeypatch.setattr(pv, "_FAST_DETECTORS", [
        (d, lambda _p, d=d: verdicts[d]) for d in ("die", "manalyze", "yara", "entropy", "peid")
    ])
    monkeypatch.setattr(pv, "detect_capa", lambda _p: verdicts["capa"])
    return verdicts


def _sample(root, rel="upx_1/CASE/a.exe", data=b"MZ one"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def test_deletes_only_when_every_core_detector_is_negative(tmp_path, detectors):
    sample = _sample(tmp_path)
    detectors["peid"] = (None, "peid not installed")
    detectors["die"] = (None, "DIE binary not found")
    pv.verify_all_files(str(tmp_path))
    assert sample.exists()
    detectors["die"] = (False, "clean")
    pv.verify_all_files(str(tmp_path))
    assert not sample.exists()


def test_quarantine_and_audit_dirs_are_never_touched(tmp_path, detectors):
    kept = [_sample(tmp_path, "_quarantine/upx_1/a.exe"), _sample(tmp_path, "_audit/a.exe")]
    pv.verify_all_files(str(tmp_path))
    assert all(p.exists() for p in kept)


def test_wrapper_temp_copies_are_not_samples(tmp_path, detectors, monkeypatch):
    monkeypatch.setattr(pv, "PACKED_OUTPUT_DIR", str(tmp_path))
    _sample(tmp_path, "mew_11/temp/a.exe")
    assert pv.verify_all_files(str(tmp_path)) == []


def test_repacked_file_is_verified_again(tmp_path, detectors):
    state_path = str(tmp_path / "s.json")
    sample = _sample(tmp_path)
    pv.verify_all_files(str(tmp_path), dry_run=True, state=pv.VerifyState(state_path))
    sample.write_bytes(b"MZ repacked")
    detectors["die"] = (True, "Detected: packer:UPX")
    rows = pv.verify_all_files(str(tmp_path), state=pv.VerifyState(state_path))
    assert rows[0]["overall_packed"] == "yes"
    assert sample.exists()


def test_state_reuses_results_and_retries_missing_detectors(tmp_path, detectors):
    state_path = str(tmp_path / "s.json")
    _sample(tmp_path)
    detectors["die"] = (None, "DIE binary not found")
    detectors["capa"] = (None, "Timeout (>45s)")
    pv.verify_all_files(str(tmp_path), dry_run=True, state=pv.VerifyState(state_path))
    detectors.update(die=(True, "Detected: packer:UPX"), capa=(True, "x"), yara=(True, "x"))
    row = pv.verify_all_files(
        str(tmp_path), dry_run=True, state=pv.VerifyState(state_path))[0]
    assert row["die_verdict"] == "positive"
    assert row["capa_verdict"] == "error"
    assert row["yara_verdict"] == "negative"


def test_state_without_signatures_is_trusted_for_older_files_only(tmp_path):
    sample = _sample(tmp_path)
    state_path = tmp_path / "s.json"
    state_path.write_text(json.dumps(
        {os.path.abspath(sample): {"die": {"verdict": False, "detail": "clean"}}}))
    old = state_path.stat().st_mtime - 100
    os.utime(sample, (old, old))
    assert pv.VerifyState(str(state_path)).get(str(sample), "die") == (False, "clean")
    os.utime(sample, (old + 200, old + 200))
    assert pv.VerifyState(str(state_path)).get(str(sample), "die") is None


def test_name_comes_only_from_positive_detectors(tmp_path, detectors):
    _sample(tmp_path)
    detectors["entropy"] = (True, "High entropy ratio (2/3): .text(entropy=7.10)")
    detectors["yara"] = (False, "YARA matches (non-packer): Crypto_Constants")
    row = pv.verify_all_files(str(tmp_path), dry_run=True)[0]
    assert row["overall_packed"] == "yes"
    assert row["detected_packer_name"] == ""


@pytest.mark.parametrize("detail,name", [
    ("Unusual section name found: .aliases", ""),
    ("The file is unpacked", ""),
    ("Packer sections: UPX0(suspicious_name)", "upx"),
    ("Detected: MEW11 SE", "mew"),
])
def test_known_packer_names_match_whole_words(detail, name):
    assert pv._extract_packer_name(("manalyze", detail)) == name


def test_crypto_library_rules_are_not_packers(monkeypatch):
    def rules(*names):
        return SimpleNamespace(match=lambda *_a, **_k: [
            SimpleNamespace(rule=r, namespace=n) for r, n in names])

    monkeypatch.setattr(pv, "HAS_YARA", True)
    monkeypatch.setattr(pv, "yara", SimpleNamespace(TimeoutError=TimeoutError), raising=False)
    monkeypatch.setattr(pv, "_YARA_RULES", rules(("DCP_DES_EncryptECB", "crypto_signature")))
    assert pv.detect_yara("x")[0] is False
    monkeypatch.setattr(pv, "_YARA_RULES", rules(("FSGv13", "packer")))
    assert pv.detect_yara("x")[0] is True


def _fake_tool(tmp_path, monkeypatch, attr, stdout, code=0):
    tool = tmp_path / attr
    tool.write_text(f"#!/bin/sh\ncat <<'X'\n{stdout}\nX\nexit {code}\n")
    tool.chmod(0o755)
    monkeypatch.setattr(pv, attr, str(tool))


@pytest.mark.skipif(os.name == "nt", reason="uses a shell script as the detector")
def test_capa_stackstrings_and_crashes(tmp_path, monkeypatch):
    _fake_tool(tmp_path, monkeypatch, "CAPA_BIN",
               json.dumps({"rules": {"contain obfuscated stackstrings": {}}}))
    assert pv.detect_capa("x")[0] is False
    _fake_tool(tmp_path, monkeypatch, "CAPA_BIN", json.dumps({"rules": {"packed with UPX": {}}}))
    assert pv.detect_capa("x")[0] is True
    _fake_tool(tmp_path, monkeypatch, "CAPA_BIN", "", 1)
    assert pv.detect_capa("x")[0] is None
    _fake_tool(tmp_path, monkeypatch, "DIE_BIN", "", 1)
    assert pv.detect_die("x")[0] is None
