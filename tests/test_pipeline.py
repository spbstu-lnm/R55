import unittest

from bsca.pipeline import _should_refine_assessment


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


if __name__ == "__main__":
    unittest.main()
