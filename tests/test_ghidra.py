import unittest

from bsca.ghidra import GhidraEvidenceCollector


class GhidraResultTests(unittest.TestCase):
    def test_decode_json_text_result(self):
        result = GhidraEvidenceCollector._decode_result(
            '{"name": "sample.exe", "sha256": "abc123"}'
        )
        self.assertEqual(result["name"], "sample.exe")
        self.assertEqual(result["sha256"], "abc123")

    def test_decode_mcp_content_block(self):
        result = GhidraEvidenceCollector._decode_result(
            {"content": [{"type": "text", "text": '{"sha256": "abc123"}'}]}
        )
        self.assertEqual(result, {"sha256": "abc123"})

    def test_function_entry_address_prefers_ghidra_function_info(self):
        address = GhidraEvidenceCollector._function_entry_address(
            {"name": "FUN_0151eeb8", "address": "0151eeb8"},
            {"function": {"name": "FUN_0151eeb8", "address": "0151eeb8"}, "code": "return;"},
            "0151eec4",
        )
        self.assertEqual(address, "0x0151eeb8")

    def test_function_entry_address_reads_decompilation_reference(self):
        address = GhidraEvidenceCollector._function_entry_address(
            {},
            {"function": {"name": "FUN_0151eeb8", "address": "0151eeb8"}, "code": "return;"},
            "0151eec4",
        )
        self.assertEqual(address, "0x0151eeb8")

    def test_xref_source_address(self):
        address = GhidraEvidenceCollector._address_from(
            {
                "from": "00401020",
                "type": "DATA",
                "from_function": {"name": "parse_input", "address": "00401000"},
            }
        )
        self.assertEqual(address, "0x00401020")

    def test_nested_function_address(self):
        address = GhidraEvidenceCollector._address_from(
            {"from_function": {"name": "parse_input", "address": "00401000"}}
        )
        self.assertEqual(address, "0x00401000")


if __name__ == "__main__":
    unittest.main()
