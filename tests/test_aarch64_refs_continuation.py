"""aarch64-refs spill manifests are runner-consumable; native results stay unsupported (#546)."""
from __future__ import annotations

import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "skills/auto-re/scripts/run_next_action.py"
SPEC = importlib.util.spec_from_file_location("aarch64_refs_action_runner", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)

ARGV = ["auto-re-cli", "aarch64-refs", "input.bin", "--limit", "1", "--instruction-limit", "1",
        "--format", "json", "--json-profile", "ai"]
# Shape of `auto-re-cli aarch64-refs --spill-dir` output for a page with both stop reasons.
MANIFEST = {
    "schema_version": "0.1.0", "kind": "agent_spill_manifest", "owner": "auto-re-cli",
    "surface_id": "aarch64_refs_ai", "spill_root": "spill", "manifest_path": "manifest.json",
    "files": [{"ownership": "command", "path": "aarch64_refs_ai.json", "section_id": "aarch64_refs_ai",
               "sha256": "0" * 64, "bytes": 3180}],
    "selector": {"kind": "all"},
    "budget": {"instruction_limit": 1, "instruction_limit_max": 64, "offset": 0,
               "record_limit": 1, "record_limit_max": 2048},
    "warnings": [],
    "completion": {"state": "truncated", "complete": False, "truncated": True,
                   "stop_reasons": [{"omitted_count": 1, "reason": "record_limit"},
                                    {"omitted_count": 1, "reason": "instruction_limit"}]},
    "next_actions": [
        {"stage": "aarch64_refs.page", "reason": "record_limit",
         "argv": ARGV + ["--offset", "1"],
         "expected_output": "a bounded AArch64 reference-slice page",
         "stop_condition": "stop at the finite page or hard budget; do not promote unresolved evidence"},
        {"stage": "aarch64_refs.instruction_limit", "reason": "instruction_limit",
         "argv": ARGV[:6] + ["2"] + ARGV[7:],
         "expected_output": "a bounded AArch64 reference-slice page",
         "stop_condition": "stop at the finite page or hard budget; do not promote unresolved evidence"},
    ],
    "stdout_budget_bytes": 32768, "payload_bytes": 3180,
}


class Aarch64RefsContinuationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def prepare(self, value, stage):
        path = self.root / "manifest.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        return runner.prepare_action(path, stage, self.root / "next.json")

    def test_staged_spill_manifest_prepares_both_actions(self):
        for stage, flag in (("aarch64_refs.page", "--offset"),
                            ("aarch64_refs.instruction_limit", "--instruction-limit")):
            with self.subTest(stage=stage):
                prepared = self.prepare(MANIFEST, stage)
                self.assertEqual(prepared["action_stage"], stage)
                self.assertEqual(prepared["argv"][:2], ["auto-re-cli", "aarch64-refs"])
                self.assertIn(flag, prepared["argv"])

    def test_missing_or_duplicate_stage_still_rejects_the_manifest(self):
        for mutate in (lambda a: a[0].pop("stage"),
                       lambda a: a[1].update(stage="aarch64_refs.page")):
            value = copy.deepcopy(MANIFEST)
            mutate(value["next_actions"])
            with self.subTest(), self.assertRaisesRegex(runner.ActionError, "invalid_result_boundary"):
                self.prepare(value, "aarch64_refs.page")

    def test_native_result_is_not_supported_by_the_runner(self):
        native = {"schema_version": "0.1.0", "kind": "aarch64_reference_slices", "profile": "ai",
                  "selector": {}, "budget": {}, "summary": {}, "records": [], "stop_reasons": [],
                  "warnings": [], "next_actions": copy.deepcopy(MANIFEST["next_actions"])}
        with self.assertRaisesRegex(runner.ActionError, "unsupported_result_kind"):
            self.prepare(native, "aarch64_refs.page")


if __name__ == "__main__":
    unittest.main()
