import unittest

from bsca.assessment import (
    _build_assessment_payload,
    _extract_json,
    validate_assessment,
)
from bsca.schemas import EvidenceItem, VulnerabilityAssessment


class AssessmentValidationTests(unittest.TestCase):
    def setUp(self):
        self.ghidra = {
            "decompiled_functions": [
                {"address": "00401000", "decompilation": {"code": "int f(void) { return 1; }"}}
            ]
        }

    def test_vulnerable_verdict_requires_observed_address(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="vulnerable",
                confidence=0.8,
                vulnerable_code_present=True,
                summary="Observed vulnerable branch.",
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="00401000",
                        description="Function contains the relevant unchecked operation.",
                        excerpt="return 1;",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertEqual(result.status, "vulnerable")
        self.assertEqual(result.evidence[0].address, "0x401000")

    def test_address_with_different_zero_padding_matches_function(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="vulnerable",
                confidence=0.8,
                vulnerable_code_present=True,
                summary="Observed decompiled function.",
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="0x401000",
                        description="Address uses shorter zero padding.",
                        excerpt="return 1;",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertEqual(result.status, "vulnerable")
        self.assertEqual(result.evidence[0].address, "0x401000")

    def test_invented_address_forces_unknown(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="vulnerable",
                confidence=0.9,
                vulnerable_code_present=True,
                summary="Claimed vulnerable code.",
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="0xdeadbeef",
                        description="Unobserved address.",
                        excerpt="return 1;",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertEqual(result.status, "unknown")

    def test_excerpt_must_match_decompilation(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="vulnerable",
                confidence=0.8,
                vulnerable_code_present=True,
                summary="Claimed an unobserved code excerpt.",
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="00401000",
                        description="Excerpt is fabricated.",
                        excerpt="strcpy(dst, src);",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertEqual(result.status, "unknown")

    def test_reachability_is_not_proven_by_one_level_callers(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="vulnerable",
                confidence=0.8,
                vulnerable_code_present=True,
                reachable=True,
                summary="Observed code with a caller.",
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="00401000",
                        description="Function decompilation evidence.",
                        excerpt="return 1;",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertIsNone(result.reachable)

    def test_absence_without_fixed_code_does_not_prove_safe(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="not_vulnerable",
                confidence=0.8,
                fixed_code_present=False,
                summary="No vulnerable pattern seen.",
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="00401000",
                        description="A function was inspected.",
                        excerpt="return 1;",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertEqual(result.status, "unknown")


class AssessmentPayloadTests(unittest.TestCase):
    def test_tool_call_log_is_not_sent_to_the_model(self):
        evidence = {
            "decompiled_functions": [
                {"address": "0x401000", "decompilation": {"code": "int f(void) { return 1; }"}}
            ],
            "tool_calls": [{"tool": "list_strings", "arguments": {"offset": 0}, "status": "ok"}],
            "imports": {"items": [{"name": "sqlite3_open"}]},
            "matched_strings": [{"address": "0x402000", "value": "sqlite_master"}],
        }
        payload = _build_assessment_payload(
            {"file_name": "sample.so", "sha256": "abc", "strings": ["ignored"]},
            [{"name": "SQLite", "match_score": 2, "matched_strings": ["sqlite_master"]}],
            {"records": [{"id": "CVE-1", "description": "Example advisory"}]},
            evidence,
            {"application": "sample", "target_cve": "CVE-1"},
        )
        self.assertNotIn("tool_calls", payload["ghidra_observations"])
        self.assertEqual(payload["ghidra_observations"]["imports"], ["sqlite3_open"])
        self.assertEqual(
            payload["ghidra_observations"]["decompiled_functions"][0]["decompilation"],
            "int f(void) { return 1; }",
        )

    def test_target_function_is_prioritized_within_function_limit(self):
        evidence = {
            "decompiled_functions": [
                {"address": f"0x40100{i}", "function": {"name": f"helper_{i}"}, "decompilation": {"code": "return 0;"}}
                for i in range(5)
            ] + [
                {"address": "0x0151f4e0", "function": {"name": "FUN_0151f4e0"}, "decompilation": {"code": "return 1;"}}
            ],
            "tool_calls": [],
        }
        payload = _build_assessment_payload(
            {}, [], {}, evidence,
            {
                "ghidra": {"function_name_hints": ["FUN_0151f4e0"]},
                "max_assessment_functions": 1,
            },
        )
        self.assertEqual(
            payload["ghidra_observations"]["decompiled_functions"][0]["address"],
            "0x0151f4e0",
        )

    def test_empty_model_content_is_reported_as_empty(self):
        with self.assertRaisesRegex(ValueError, "empty content"):
            _extract_json("   ")

    def test_truncated_model_json_is_reported(self):
        with self.assertRaisesRegex(ValueError, "incomplete or invalid JSON"):
            _extract_json('{"status": "unknown", "confidence": 0.1')

    def test_qualitative_confidence_is_rejected_by_schema(self):
        with self.assertRaises(Exception):
            VulnerabilityAssessment.model_validate({
                "status": "unknown",
                "confidence": "medium",
                "summary": "Invalid output",
            })


if __name__ == "__main__":
    unittest.main()
