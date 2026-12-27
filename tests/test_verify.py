import json
import tempfile
import unittest
from pathlib import Path

import yaml

from empirical_types.audit import audit_matrix
from empirical_types.finalize import finalize_labels
from empirical_types.verify import (
    LABEL_PATTERN,
    _type_group_conflicts,
    verify_artifacts,
)

from test_finalize import FinalizeTests as _Finalize


class VerifyTests(unittest.TestCase):
    def test_detects_type_spans_within_packer_group(self):
        rows = [
            {
                "packer_family": "p",
                "packer_version": "1",
                "label": "PROVISIONAL_TYPE_I",
            },
            {
                "packer_family": "p",
                "packer_version": "1",
                "label": "HYPOTHESIS_ONLY_TYPE_III",
            },
        ]
        conflicts = _type_group_conflicts(
            rows, ("packer_family", "packer_version")
        )
        self.assertEqual(conflicts, {("p", "1"): {"TYPE_I", "TYPE_III"}})

    def test_exact_granularity_suffix_is_limited_to_types_v_and_vi(self):
        self.assertIsNotNone(LABEL_PATTERN.fullmatch("TYPE_I"))
        self.assertIsNotNone(LABEL_PATTERN.fullmatch("TYPE_V-P"))
        self.assertIsNotNone(LABEL_PATTERN.fullmatch("PROVISIONAL_TYPE_V"))
        self.assertIsNone(LABEL_PATTERN.fullmatch("TYPE_I-P"))
        self.assertIsNone(LABEL_PATTERN.fullmatch("TYPE_V"))
        self.assertIsNone(LABEL_PATTERN.fullmatch("PROVISIONAL_TYPE_I-P"))

    def _verify(self, runs, previous=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan = root / "plan.json"
            plan.write_text(json.dumps({"conditions": [{
                "packer_family": "p", "packer_version": "1", "configuration_id": "c",
                "test_case_id": "CASE", "source": "yaml_test_case", "status": "planned",
                "available_samples": 2}]}), encoding="utf-8")
            (root / "runs").mkdir()
            for sample, repetition in runs:
                _Finalize._write_run(root, sample, repetition)
            if previous:
                (root / "out.yaml").write_text(yaml.safe_dump({"conditions": [{
                    "configuration_id": "c", **previous}]}), encoding="utf-8")
            finalize_labels(plan, root / "runs", 3, 2, root / "out.json",
                            root / "out.yaml", root / "out.csv")
            (root / "audit.json").write_text(
                json.dumps(audit_matrix(plan, root / "runs", 3, 2)), encoding="utf-8")
            return verify_artifacts(plan, root / "audit.json", root / "out.json",
                                    root / "out.yaml", root / "out.csv")

    def test_accepts_every_outcome_finalize_writes(self):
        both = [(s, r) for s in ("sample-a", "sample-b") for r in (1, 2, 3)]
        for runs, previous in (
                ([], None),
                ([("sample-a", 1)], None),
                (both, None),
                ([], {"label": "TYPE_0", "label_status": "empirical_dynamic_type0",
                      "confidence": 1.0})):
            with self.subTest(runs=len(runs), previous=previous):
                self.assertEqual(self._verify(runs, previous)["errors"], [])

    def test_unknown_status_is_still_an_error(self):
        report = self._verify([], {"label": "TYPE_0", "label_status": "guess", "confidence": 1.0})
        self.assertTrue(any("unknown label status" in e for e in report["errors"]))


if __name__ == "__main__":
    unittest.main()
