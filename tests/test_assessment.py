import unittest

from bsca.assessment import (
    _build_assessment_payload,
    _compact_decompiled_functions,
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

    def test_validation_keeps_limitations_within_schema_bound(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="vulnerable",
                confidence=0.8,
                vulnerable_code_present=False,
                summary="Insufficient evidence.",
                limitations=[f"limit {index}" for index in range(8)],
                evidence=[
                    EvidenceItem(
                        kind="decompilation",
                        address="0xdeadbeef",
                        description="Unobserved function.",
                        excerpt="return 1;",
                    )
                ],
            ),
            self.ghidra,
        )
        self.assertEqual(result.status, "unknown")
        self.assertLessEqual(len(result.limitations), 8)


    def test_search_signature_must_be_observed_verbatim_code(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="unknown",
                summary="Insufficient evidence.",
                search_signature="int f(void) { return 1; }",
            ),
            self.ghidra,
        )
        self.assertEqual(result.search_signature, "int f(void) { return 1; }")

    def test_invented_search_signature_is_discarded(self):
        result = validate_assessment(
            VulnerabilityAssessment(
                status="unknown",
                summary="Insufficient evidence.",
                search_signature="sqlite3KeyInfoFromExprList(sqlite3 *db)",
            ),
            self.ghidra,
        )
        self.assertIsNone(result.search_signature)
        self.assertTrue(any("search signature" in item.lower() for item in result.limitations))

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
            {
                "application": "sample",
                "target_cve": "CVE-1",
                "analyst_context": "must not be forwarded",
            },
        )
        self.assertNotIn("tool_calls", payload["ghidra_observations"])
        self.assertNotIn("analyst_context", payload)
        self.assertEqual(payload["ghidra_observations"]["imports"], ["sqlite3_open"])
        self.assertEqual(
            payload["ghidra_observations"]["decompiled_functions"][0]["decompilation"],
            "int f(void) { return 1; }",
        )

    def test_collection_order_is_preserved_without_target_specific_hints(self):
        evidence = {
            "decompiled_functions": [
                {
                    "address": "0x00401000",
                    "function": {"name": "parse_record"},
                    "decompilation": {"code": "return 0;"},
                },
                {
                    "address": "0x00402000",
                    "function": {"name": "helper"},
                    "decompilation": {"code": "return 1;"},
                },
            ]
        }
        payload = _build_assessment_payload(
            {}, [], {}, evidence,
            {"max_assessment_functions": 2},
        )
        addresses = [
            item["address"]
            for item in payload["ghidra_observations"]["decompiled_functions"]
        ]
        self.assertEqual(addresses, ["0x00401000", "0x00402000"])

    def test_priority_function_gets_larger_share_of_fixed_context_budget(self):
        compact = _compact_decompiled_functions(
            {
                "decompiled_functions": [
                    {
                        "address": "0x2000",
                        "decompilation": {"code": "N" * 8000},
                    },
                    {
                        "address": "0x1000",
                        "priority": True,
                        "decompilation": {"code": "P" * 8000},
                    },
                ]
            },
            {
                "max_assessment_functions": 2,
                "max_assessment_function_chars": 3500,
                "max_assessment_priority_function_chars": 6500,
                "max_assessment_code_chars": 10000,
            },
        )

        self.assertEqual(compact[0]["address"], "0x1000")
        self.assertEqual(len(compact[0]["decompilation"].split("\n")[0]), 6500)
        self.assertTrue(compact[0]["priority"])
        self.assertEqual(compact[1]["address"], "0x2000")
        self.assertEqual(len(compact[1]["decompilation"].split("\n")[0]), 3500)
        self.assertNotIn("priority", compact[1])


    def test_bounded_call_graph_is_forwarded_to_assessment(self):
        evidence = {
            "decompiled_functions": [
                {
                    "address": "0x401000",
                    "decompilation": {"code": "int f(void) { return 1; }"},
                }
            ],
            "call_graph": {
                "roots": ["0x401000"],
                "edges": [
                    {
                        "source_address": "0x401000",
                        "target_address": "0x402000",
                        "target_name": "helper",
                        "call_site": "0x401020",
                        "reference_type": "UNCONDITIONAL_CALL",
                        "direct": True,
                        "external": False,
                        "depth": 1,
                    }
                ],
                "visited_function_count": 2,
                "max_depth": 2,
                "truncated": False,
            },
        }
        payload = _build_assessment_payload({}, [], {}, evidence, {})
        graph = payload["ghidra_observations"]["call_graph"]
        self.assertEqual(graph["edges"][0]["target_address"], "0x402000")
        self.assertEqual(
            payload["ghidra_observations"]["collection_summary"]["call_graph_edge_count"],
            1,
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
