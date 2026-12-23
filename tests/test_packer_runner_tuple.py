"""The job tuple of pack_single_file must carry a SHA gate."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# packer_runner.py lives in utils/ and imports sibling modules by bare name.
_UTILS = Path(__file__).resolve().parent.parent / "utils"
if str(_UTILS) not in sys.path:
    sys.path.insert(0, str(_UTILS))

import packer_runner as pr  # noqa: E402


def _args(n: int, tmp: Path):
    """Build an args tuple of length n pointing at a missing source so the
    call returns cleanly (False, msg) without needing a real packer."""
    base = [
        str(tmp / "missing_src.exe"),   # src_path
        str(tmp),                        # output_dir
        str(tmp / "nobin.exe"),          # packer_bin
        "{bin} {in} {out}",             # cmd_template
        0,                               # max_size_kb
        5,                               # timeout
        "explicit",                      # output_behavior
        [],                              # dependencies
        {},                              # config
        "",                              # project_file
        "upx",                           # packer_name (11th, required)
        None,
        "upx",                           # packer_dir_name (13th, optional)
    ]
    return tuple(base[:n])


@pytest.mark.parametrize("fields", [11, 12, 13])
def test_no_gate_means_nothing_runs(tmp_path: Path, fields):
    with pytest.raises(pr.GateError):
        pr.pack_single_file(_args(fields, tmp_path))


def test_run_packing_needs_a_gate():
    with pytest.raises(TypeError):
        pr.run_packing("upx")
    with pytest.raises(pr.GateError):
        pr.run_packing("upx", sha_gate=None)


def test_intermediate_output_only_goes_to_staging_folders(tmp_path: Path):
    source = tmp_path / "x.exe"
    source.write_bytes(b"x")
    for folder in ("", "upx_1/CASE", "temperature"):
        with pytest.raises(pr.GateError):
            pr._keep_staged(source=source, destination=tmp_path / folder / "y.exe")
    assert source.exists()
