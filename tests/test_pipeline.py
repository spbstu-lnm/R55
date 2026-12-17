import unittest

from bsca.pipeline import (
    _exception_details,
    _llm_response_format,
    _llm_timeout,
    _merge_call_graphs,
    _merge_decompiled_functions,
    _merge_unique_records,
    _should_refine_assessment,
    httpx_transport,
)


class RefinementRoutingTests(unittest.TestCase):
    def test_valid_unknown_assessment_can_refine(self):
        self.assertTrue(_should_refine_assessment({
            "assessment": {"status": "unknown"},
            "ghidra_evidence": {"has_more_functions": True, "status": "ok"},
            "refinement_iteration": 1,
            "config": {"max_refinement_iterations": 3},
        }))

    def test_model_or_schema_error_stops_refinement(self):
        self.assertFalse(_should_refine_assessment({
            "assessment": {"status": "unknown"},
            "assessment_error": "ValueError: malformed JSON",
            "ghidra_evidence": {"has_more_functions": True, "status": "ok"},
            "refinement_iteration": 1,
            "config": {"max_refinement_iterations": 3},
        }))

    def test_unavailable_ghidra_does_not_refine(self):
        self.assertFalse(_should_refine_assessment({
            "assessment": {"status": "unknown"},
            "ghidra_evidence": {"has_more_functions": True, "status": "unavailable"},
            "refinement_iteration": 1,
            "config": {"max_refinement_iterations": 3},
        }))


class CallGraphAggregationTests(unittest.TestCase):
    def test_graph_counts_are_unique_across_refinement_passes(self):
        merged = _merge_call_graphs(
            {
                "roots": ["0x1000"],
                "edges": [
                    {"source_address": "0x1000", "target_address": "0x2000", "call_site": "0x1004"}
                ],
                "visited_function_addresses": ["0x1000", "0x2000"],
                "visited_function_count": 2,
                "collection_passes": 1,
                "max_depth": 2,
                "truncated": False,
            },
            {
                "roots": ["1000", "0x3000"],
                "edges": [
                    {"source_address": "0x1000", "target_address": "0x2000", "call_site": "0x1004"},
                    {"source_address": "0x2000", "target_address": "0x3000", "call_site": "0x2004"},
                ],
                "visited_function_addresses": ["0x2000", "0x3000"],
                "visited_function_count": 2,
                "collection_passes": 1,
                "max_depth": 1,
                "truncated": True,
            },
        )

        self.assertEqual(merged["visited_function_count"], 3)
        self.assertEqual(
            {address.removeprefix("0x") for address in merged["visited_function_addresses"]},
            {"1000", "2000", "3000"},
        )
        self.assertEqual(len(merged["roots"]), 2)
        self.assertEqual(len(merged["edges"]), 2)
        self.assertEqual(merged["collection_passes"], 2)
        self.assertEqual(merged["max_depth"], 2)
        self.assertTrue(merged["truncated"])

    def test_decompilation_errors_are_merged_without_duplicates(self):
        merged = _merge_unique_records(
            [{"address": "0x1000", "error": "FUNCTION_NOT_FOUND"}],
            [
                {"address": "0x1000", "error": "FUNCTION_NOT_FOUND"},
                {"address": "0x2000", "error": "TIMEOUT"},
            ],
            ("address", "error"),
        )
        self.assertEqual(len(merged), 2)

    def test_late_priority_decompilation_replaces_earlier_wrapper_result(self):
        merged = _merge_decompiled_functions(
            [{
                "address": "0x1000",
                "decompilation": {"code": "old" * 100},
            }],
            [{
                "address": "1000",
                "priority": True,
                "decompilation": {"code": "new" * 20},
            }],
        )
        self.assertEqual(len(merged), 1)
        self.assertTrue(merged[0]["priority"])
        self.assertEqual(merged[0]["decompilation"]["code"], "new" * 20)


class LLMRequestConfigurationTests(unittest.TestCase):
    def test_model_generation_has_no_read_timeout(self):
        timeout = _llm_timeout({
            "llm_connect_timeout_seconds": 10,
            "llm_read_timeout_seconds": None,
            "llm_write_timeout_seconds": 60,
            "llm_pool_timeout_seconds": 10,
        })
        self.assertIsInstance(timeout, httpx_transport.Timeout)
        self.assertEqual(timeout.connect, 10)
        self.assertIsNone(timeout.read)
        self.assertEqual(timeout.write, 60)
        self.assertEqual(timeout.pool, 10)

    def test_read_timeout_can_be_configured(self):
        timeout = _llm_timeout({
            "llm_connect_timeout_seconds": 5,
            "llm_read_timeout_seconds": 900,
            "llm_write_timeout_seconds": 30,
            "llm_pool_timeout_seconds": 5,
        })
        self.assertEqual(timeout.read, 900)

    def test_json_mode_uses_lm_studio_json_schema_format(self):
        response_format = _llm_response_format({"llm_json_mode": True})
        self.assertEqual(response_format["type"], "json_schema")
        self.assertEqual(
            response_format["json_schema"]["name"],
            "vulnerability_assessment",
        )
        schema = response_format["json_schema"]["schema"]
        self.assertEqual(schema["type"], "object")
        self.assertIn("status", schema["properties"])
        self.assertIn("evidence", schema["properties"])

    def test_json_schema_can_be_disabled(self):
        self.assertIsNone(_llm_response_format({"llm_json_mode": False}))

    def test_provider_error_body_is_preserved(self):
        class FakeError(Exception):
            body = {"error": "Unsupported response format"}

        details = _exception_details(FakeError("Error code: 400"))
        self.assertIn("Unsupported response format", details)


if __name__ == "__main__":
    unittest.main()
