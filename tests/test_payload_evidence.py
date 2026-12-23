"""Wrong payloads are refused by size and by raw parts, right ones never are."""

from __future__ import annotations

import io
import random
import struct

import pytest

from pe_helper import pe
from utils import size_report
from utils.payload_evidence import (
    FingerprintIndex, SizeLimit, SizeLimits, fingerprints, loaded_size, read_payload)
from utils.sha_gate import ShaGate

DEFINITIONS = [
    {"packer_name": "fake", "output_size_limit": {"ratio": 1.0, "extra_mb": 1}},
    {"packer_name": "fake_big", "output_size_limit": {"ratio": 3, "extra_mb": 0}},
    {"packer_name": "plain"},
]


def noise(seed, size=600_000):
    return random.Random(seed).randbytes(size)


@pytest.fixture
def corpus(tmp_path):
    benign = tmp_path / "benign_sources" / "x86"
    benign.mkdir(parents=True)
    for name in ("a.exe", "b.exe"):
        (benign / name).write_bytes(pe(noise(name)))
    gate = ShaGate(tmp_path / "packed_sources", pipeline="t", size_limits=SizeLimits(DEFINITIONS))

    def publish(data, packer="fake_1"):
        source = tmp_path / "out.exe"
        source.write_bytes(data)
        return gate.publish(
            source=source, destination=tmp_path / "packed_sources" / packer / "a.exe",
            packer_dir=packer, app="a.exe", input_sha256=gate.add_input(benign / "a.exe"))

    publish.root = tmp_path
    return publish


def test_raw_parts_are_found_at_any_offset(tmp_path):
    (tmp_path / "x").write_bytes(noise(1))
    (tmp_path / "y").write_bytes(b"123" + noise(1)[70_001:])
    whole, part = fingerprints(tmp_path / "x"), fingerprints(tmp_path / "y")
    assert len(whole) > 15 and part < whole and len(part) > 10


def test_an_output_with_parts_of_another_payload_is_refused(corpus):
    result = corpus(pe(noise("b.exe")[100_000:]))
    assert (result.accepted, result.code) == (False, "PACK_WRONG_PAYLOAD")


def test_a_mix_of_two_payloads_is_refused(corpus):
    result = corpus(pe(noise("a.exe")[:300_000] + noise("b.exe")[300_000:]))
    assert result.code == "PACK_WRONG_PAYLOAD"


@pytest.mark.parametrize("data", [
    noise("a.exe")[50_000:], noise("stub") + noise("a.exe"), b"compressed", noise("encrypted")])
def test_own_parts_or_no_evidence_are_accepted(corpus, data):
    assert corpus(pe(data)).accepted


def test_a_part_shared_by_two_payloads_is_no_evidence(corpus):
    common = noise("common")
    for name in ("c.exe", "d.exe"):
        (corpus.root / "benign_sources" / "x86" / name).write_bytes(pe(noise(name) + common))
    gate = ShaGate(corpus.root / "packed_sources", pipeline="t")
    sample = corpus.root / "s.exe"
    sample.write_bytes(pe(common))
    assert gate._fingerprints.examine(sample, "other").foreign == 0


def test_an_output_much_bigger_than_its_payload_is_refused(corpus):
    big = pe(noise("a.exe")) + bytes(1_100_000)
    assert corpus(big).code == "PACK_IMPLAUSIBLE_SIZE"
    assert corpus(big, "fake_big_1").accepted
    assert corpus(big + b"1", "plain_1").accepted


def test_the_longest_packer_name_decides_the_limit():
    limits = SizeLimits(DEFINITIONS)
    assert limits.of("FAKE_BIG_2.0") == SizeLimit(3, 0)
    assert limits.of("fake_2.0") == SizeLimit(1.0, 1)
    assert limits.of("fakeother_1") == limits.of("plain_1") == SizeLimit()


def test_every_limit_in_the_manifest_is_valid():
    assert SizeLimits.from_manifest().of("themida_v3.2.4.34_3.2.4.34").extra_mb == 8


def test_fingerprints_are_cached_and_a_broken_cache_is_rebuilt(tmp_path):
    payload = tmp_path / "p.exe"
    payload.write_bytes(noise(3))
    index = FingerprintIndex(tmp_path / "cache")
    first = index.load("ab", payload)
    assert index.load("ab", None) == first == read_payload(payload)
    assert first.assets | first.code == fingerprints(payload)
    (tmp_path / "cache" / "ab.fp").write_bytes(b"broken")
    assert index.load("ab", payload) == first


def test_the_report_lists_wrong_sizes_and_wrong_payloads(corpus):
    out = corpus.root / "packed_sources" / "fake_1" / "T1"
    out.mkdir(parents=True)
    (out / "a.exe").write_bytes(pe(noise("b.exe")[5_000:]))
    (out / "b.exe").write_bytes(pe(noise("b.exe")) + bytes(1_200_000))
    (out / "zz.exe").write_bytes(pe(b"?"))
    benign = corpus.root / "benign_sources" / "x86"

    def report(**kw):
        rows = list(size_report.examine(
            corpus.root / "packed_sources", benign, SizeLimits(DEFINITIONS), **kw))
        text = io.StringIO()
        count = size_report.print_report(rows, text)
        return {r.path[-6:]: r.status for r in rows}, count, text.getvalue()

    statuses, count, text = report()
    assert statuses == {"/a.exe": "ok", "/b.exe": "too_big", "zz.exe": "payload_unknown"}
    assert count == 1 and "1 files have no known payload" in text
    statuses, count, text = report(content=True, cache_dir=corpus.root / "c")
    assert statuses["/a.exe"] == "wrong_payload" and count == 2 and "parts of b.exe" in text


def test_the_report_warns_before_the_limit():
    limit = SizeLimit(1.0, 1)
    assert size_report.size_status(limit, 100, 400_000) == "ok"
    assert size_report.size_status(limit, 100, 700_000) == "near_limit"
    assert size_report.size_status(limit, 100, 1_100_000) == "too_big"


def program(code, resources=b"", overlay=b"", image_size=0x900000):
    """A PE file with a code section, a resource section and an overlay."""
    head = bytearray(1024)
    head[:2], head[60:64] = b"MZ", (64).to_bytes(4, "little")
    optional = bytearray(224)
    struct.pack_into("<H", optional, 0, 0x10B)
    struct.pack_into("<I", optional, 56, image_size)
    struct.pack_into("<II", optional, 112, 0x800000, len(resources))
    table = b"".join(
        name.ljust(8, b"\0") + struct.pack("<IIII", len(data), address, len(data), raw) + bytes(16)
        for name, data, address, raw in (
            (b".text", code, 0x1000, 1024), (b".rsrc", resources, 0x800000, 1024 + len(code))))
    coff = struct.pack("<HHIIIHH", 0x14C, 2, 0, 0, 0, 224, 0x102)
    block = b"PE\0\0" + coff + bytes(optional) + table
    head[64:64 + len(block)] = block
    return bytes(head) + code + resources + overlay


@pytest.fixture
def examine(tmp_path):
    index = FingerprintIndex(tmp_path / "cache")

    def run(others, output):
        for name, data in others.items():
            (tmp_path / name).write_bytes(data)
            index.add(name, index.load(name, tmp_path / name))
        (tmp_path / "out").write_bytes(output)
        return index.examine(tmp_path / "out", "own")

    return run


def test_a_library_in_the_packer_stub_is_not_another_payload(examine):
    library = noise("library", 250_000)
    go_program = program(library + noise("its own code", 9_000_000))
    result = examine({"own": program(noise("own")), "go": go_program}, program(library))
    assert result.foreign >= 4 and result.foreign_sha is None


def test_a_large_part_of_other_code_is_another_payload(examine):
    code = noise("code", 2_000_000)
    result = examine({"own": program(noise("own")), "b": program(code)}, program(code[:300_000]))
    assert result.foreign_sha == "b"


@pytest.mark.parametrize("place", ["resources", "overlay"])
def test_few_parts_of_resources_or_overlay_are_enough(examine, place):
    content = noise("content", 4_000_000)
    other = program(noise("code", 5_000), **{place: content})
    result = examine({"own": program(noise("own")), "b": other}, program(content[:250_000]))
    assert result.foreign_sha == "b" and result.foreign < 40


def test_resources_and_image_size_are_read_from_the_header(tmp_path):
    (tmp_path / "p").write_bytes(program(noise(1), noise(2), noise(3), image_size=0x1234000))
    payload = read_payload(tmp_path / "p")
    for name, seeds in (("assets", (2, 3)), ("code", (1,))):
        expected = set()
        for seed in seeds:
            (tmp_path / "x").write_bytes(noise(seed))
            expected |= fingerprints(tmp_path / "x")
        assert expected <= getattr(payload, name)
    assert payload.image_size == loaded_size(tmp_path / "p") == 0x1234000


def test_a_packer_that_writes_the_loaded_payload_is_measured_against_that():
    limit = SizeLimit(1.1, 2, loaded=True)
    assert limit.allows(31_735_432, 70_511_616, 70_340_608)
    assert not SizeLimit().allows(31_735_432, 70_511_616, 70_340_608)
    assert not limit.allows(1000, 70_511_616, 5000)
    assert size_report.size_status(limit, 31_735_432, 70_511_616, 70_340_608) == "ok"
