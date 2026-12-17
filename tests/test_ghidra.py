import unittest
from types import SimpleNamespace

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

    def test_decode_ghidra_success_envelope(self):
        result = GhidraEvidenceCollector._decode_result(
            {
                "success": True,
                "data": {"name": "libtmessages.49.so", "sha256": "abc123"},
            }
        )
        self.assertEqual(result["name"], "libtmessages.49.so")
        self.assertEqual(result["sha256"], "abc123")

    def test_decode_nested_mcp_text_and_ghidra_envelope(self):
        result = GhidraEvidenceCollector._decode_result(
            {
                "content": [
                    {
                        "type": "text",
                        "text": (
                            '{"success": true, "data": '
                            '{"sha256": "abc123"}}'
                        ),
                    }
                ]
            }
        )
        self.assertEqual(result, {"sha256": "abc123"})

    def test_decode_structured_content(self):
        result = GhidraEvidenceCollector._decode_result(
            {"structuredContent": {"sha256": "abc123"}}
        )
        self.assertEqual(result, {"sha256": "abc123"})

    def test_decode_error_envelope(self):
        with self.assertRaisesRegex(RuntimeError, "GhidraMCP request failed"):
            GhidraEvidenceCollector._decode_result(
                {"success": False, "error": {"message": "No open program"}}
            )

    def test_decode_mcp_error_result(self):
        with self.assertRaisesRegex(RuntimeError, "MCP tool returned an error"):
            GhidraEvidenceCollector._decode_result({"isError": True, "content": []})

    def test_decode_langchain_tool_message_structured_artifact(self):
        message = SimpleNamespace(
            content=[{"type": "text", "text": "Program information loaded."}],
            artifact={
                "structured_content": {
                    "name": "libtmessages.49.so",
                    "sha256": "abc123",
                }
            },
            status="success",
        )
        result = GhidraEvidenceCollector._decode_result(message)
        self.assertEqual(result["name"], "libtmessages.49.so")
        self.assertEqual(result["sha256"], "abc123")

    def test_decode_langchain_tool_message_text_fallback(self):
        message = SimpleNamespace(
            content=[
                {
                    "type": "text",
                    "text": '{"name": "libtmessages.49.so", "sha256": "abc123"}',
                }
            ],
            artifact=None,
            status="success",
        )
        result = GhidraEvidenceCollector._decode_result(message)
        self.assertEqual(result["sha256"], "abc123")

    def test_decode_langchain_tool_message_error(self):
        message = SimpleNamespace(
            content="No open Ghidra program",
            artifact=None,
            status="error",
        )
        with self.assertRaisesRegex(RuntimeError, "MCP tool returned an error"):
            GhidraEvidenceCollector._decode_result(message)


    def test_decode_tool_error_content_block(self):
        with self.assertRaisesRegex(RuntimeError, "FUNCTION_NOT_FOUND"):
            GhidraEvidenceCollector._decode_result(
                [{
                    "type": "text",
                    "text": (
                        "Error executing tool get_function_by_address: "
                        "[FUNCTION_NOT_FOUND] No function at address"
                    ),
                }]
            )

    def test_decode_nested_tool_error_content_block(self):
        with self.assertRaisesRegex(RuntimeError, "FUNCTION_NOT_FOUND"):
            GhidraEvidenceCollector._decode_result(
                {
                    "content": [{
                        "type": "text",
                        "text": (
                            "Error executing tool decompile_function_by_address: "
                            "[FUNCTION_NOT_FOUND] No function at address"
                        ),
                    }]
                }
            )

    def test_function_entry_address_prefers_ghidra_function_info(self):
        address = GhidraEvidenceCollector._function_entry_address(
            {"name": "FUN_00401000", "address": "00401000"},
            {"function": {"name": "FUN_00401000", "address": "00401000"}, "code": "return;"},
            "00401004",
        )
        self.assertEqual(address, "0x00401000")

    def test_function_entry_address_reads_decompilation_reference(self):
        address = GhidraEvidenceCollector._function_entry_address(
            {},
            {"function": {"name": "FUN_00401000", "address": "00401000"}, "code": "return;"},
            "00401004",
        )
        self.assertEqual(address, "0x00401000")

    def test_search_hints_are_derived_from_component_and_cve_data(self):
        strings, functions = GhidraEvidenceCollector._search_hints(
            [{"name": "SQLite", "matched_strings": ["sqlite_master"]}],
            {
                "records": [
                    {
                        "description": (
                            "SQLite integer overflow in sqlite3ExampleFunction "
                            "while handling DISTINCT expressions."
                        )
                    }
                ]
            },
        )
        self.assertIn("sqlite_master", strings)
        self.assertIn("sqlite3ExampleFunction", functions)
        self.assertNotIn("0x00401000", functions)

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
