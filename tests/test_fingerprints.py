import unittest

from bsca.fingerprints import identify_components


class FingerprintTests(unittest.TestCase):
    def test_component_and_version_match(self):
        binary = {
            "strings": ["Example Library 1.2.3", "Copyright Example"],
            "imports": ["example_init", "system_call"],
        }
        config = {
            "components": [
                {
                    "name": "Example",
                    "ecosystem": "native",
                    "match_any_strings": ["Copyright Example"],
                    "match_any_imports": ["example_init"],
                    "version_signatures": [
                        {
                            "version": "1.2.3",
                            "strings": ["Example Library 1.2.3"],
                            "imports": [],
                            "require_all": True,
                        }
                    ],
                }
            ]
        }
        candidates = identify_components(binary, config)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["name"], "Example")
        self.assertEqual(candidates[0]["version_candidates"], ["1.2.3"])
        self.assertEqual(candidates[0]["match_score"], 2)

    def test_library_name_can_identify_elf_component(self):
        binary = {
            "strings": [],
            "imports": [],
            "libraries": ["libexample.so.2"],
        }
        config = {
            "components": [
                {
                    "name": "Example",
                    "match_any_libraries": ["libexample.so"],
                    "version_signatures": [
                        {
                            "version": "2.x",
                            "libraries": ["libexample.so.2"],
                            "require_all": True,
                        }
                    ],
                }
            ]
        }
        candidates = identify_components(binary, config)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["version_candidates"], ["2.x"])

    def test_pe_metadata_can_identify_version(self):
        binary = {
            "strings": [],
            "imports": [],
            "version_metadata": {
                "ProductName": "Example Library",
                "ProductVersion": "1.2.3",
            },
        }
        config = {
            "components": [
                {
                    "name": "Example",
                    "match_any_metadata": ["ProductName=Example Library"],
                    "version_signatures": [
                        {
                            "version": "1.2.3",
                            "metadata": ["ProductVersion=1.2.3"],
                            "require_all": True,
                        }
                    ],
                }
            ]
        }
        candidates = identify_components(binary, config)
        self.assertEqual(len(candidates), 1)
        self.assertEqual(candidates[0]["version_candidates"], ["1.2.3"])

    def test_generic_component_bound_version_pattern(self):
        config = {
            "components": [
                {
                    "name": "SQLite",
                    "match_any_strings": ["sqlite_master"],
                    "version_patterns": [
                        {
                            "regex": r"(?i)sqlite(?:\s+version)?[^0-9]{0,16}(\d+\.\d+\.\d+)",
                            "group": 1,
                        }
                    ],
                }
            ]
        }
        unrelated = identify_components(
            {"strings": ["sqlite_master", "2.4.1"]}, config
        )
        self.assertEqual(unrelated[0]["version_candidates"], [])

        identified = identify_components(
            {"strings": ["sqlite_master", "SQLite version 2.4.1"]}, config
        )
        self.assertEqual(identified[0]["version_candidates"], ["2.4.1"])

    def test_no_match_does_not_guess(self):
        candidates = identify_components(
            {"strings": ["unrelated"], "imports": []},
            {"components": [{"name": "Example", "match_any_strings": ["not present"]}]},
        )
        self.assertEqual(candidates, [])


if __name__ == "__main__":
    unittest.main()
