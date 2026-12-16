import unittest

from bsca.pipeline import _exception_details, _llm_response_format, _should_refine_assessment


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


class LLMRequestConfigurationTests(unittest.TestCase):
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
