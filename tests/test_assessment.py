import unittest

from bsca.assessment import validate_assessment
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
        from bsca.assessment import validate_assessment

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
        self.assertTrue(result.reachable)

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


if __name__ == "__main__":
    unittest.main()
