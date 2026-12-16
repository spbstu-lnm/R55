import unittest

from bsca.cve import _parse_cve_item


class CVEParsingTests(unittest.TestCase):
    def test_extracts_cve_description_and_cpe_version_bounds(self):
        item = {
            "cve": {
                "id": "CVE-2026-12345",
                "published": "2026-01-01T00:00:00.000",
                "lastModified": "2026-01-02T00:00:00.000",
                "descriptions": [
                    {"lang": "en", "value": "Example out-of-bounds read."}
                ],
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-125"}]}],
                "metrics": {"cvssMetricV31": [{"type": "Primary"}]},
                "configurations": [
                    {
                        "nodes": [
                            {
                                "operator": "OR",
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:vendor:example:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "1.0",
                                        "versionEndExcluding": "2.0",
                                    }
                                ],
                            }
                        ]
                    }
                ],
                "references": [{"url": "https://example.invalid/advisory"}],
            }
        }

        parsed = _parse_cve_item(item)
        self.assertEqual(parsed["id"], "CVE-2026-12345")
        self.assertEqual(parsed["description"], "Example out-of-bounds read.")
        self.assertEqual(parsed["cpe_matches"][0]["versionEndExcluding"], "2.0")
        self.assertIn("metrics", parsed)
        self.assertIn("weaknesses", parsed)


if __name__ == "__main__":
    unittest.main()
