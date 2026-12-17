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
                "data": {"name": "sample.so", "sha256": "abc123"},
            }
        )
        self.assertEqual(result["name"], "sample.so")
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
                    "name": "sample.so",
                    "sha256": "abc123",
                }
            },
            status="success",
        )
        result = GhidraEvidenceCollector._decode_result(message)
        self.assertEqual(result["name"], "sample.so")
        self.assertEqual(result["sha256"], "abc123")

    def test_decode_langchain_tool_message_text_fallback(self):
        message = SimpleNamespace(
            content=[
                {
                    "type": "text",
                    "text": '{"name": "sample.so", "sha256": "abc123"}',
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
        self.assertNotIn("ORDER", functions)
        self.assertNotIn("DISTINCT", functions)
        self.assertNotIn("0x00401000", functions)

    def test_cve_function_identifiers_are_extracted_without_sql_keywords(self):
        identifiers = GhidraEvidenceCollector._function_identifiers_from_cve({
            "records": [{
                "description": (
                    "SQLite issue in sqlite3KeyInfoFromExprList when processing "
                    "SELECT and ORDER BY DISTINCT clauses."
                )
            }]
        })
        self.assertEqual(identifiers, ["sqlite3KeyInfoFromExprList"])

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

    def test_xref_uses_containing_function_not_instruction_address(self):
        xref = {
            "from": "00401020",
            "type": "DATA",
            "fromFunction": {
                "name": "parse_input",
                "address": "00401000",
            },
        }
        self.assertEqual(
            GhidraEvidenceCollector._address_from(xref),
            "0x00401020",
        )
        self.assertEqual(
            GhidraEvidenceCollector._function_address_from_xref(xref),
            "0x00401000",
        )

    def test_xref_without_function_metadata_is_not_a_function_root(self):
        self.assertIsNone(
            GhidraEvidenceCollector._function_address_from_xref(
                {"from": "00401020", "type": "DATA"}
            )
        )

    def test_search_hints_match_complete_identifiers_and_keywords(self):
        matches = GhidraEvidenceCollector._contains_hint
        self.assertFalse(
            matches("Java_org_telegram_utils_recorder_AudioRecorderNative_nCreate", "order")
        )
        self.assertFalse(
            matches("selectedCandidatePairId", "select")
        )
        self.assertTrue(
            matches("SELECT * FROM sqlite_master ORDER BY name", "select")
        )
        self.assertTrue(
            matches("SELECT * FROM sqlite_master ORDER BY name", "order")
        )
        self.assertTrue(matches("sqlite_master", "sqlite_master"))
        self.assertTrue(
            matches("sqlite3KeyInfoFromExprList", "sqlite3keyinfofromexprlist")
        )

class GhidraTraversalTests(unittest.IsolatedAsyncioTestCase):
    async def test_xref_results_are_cached_across_refinement_rounds(self):
        requests = []

        async def get_xrefs(arguments):
            requests.append(arguments)
            return {"items": [{"from": "0x401020", "type": "DATA"}]}

        tool = SimpleNamespace(name="get_xrefs_to", ainvoke=get_xrefs)
        collector = GhidraEvidenceCollector(None, [tool])

        first = await collector._cached_xrefs_to("0x00401000")
        second = await collector._cached_xrefs_to("00401000")

        self.assertEqual(first, second)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["address"], "0x00401000")

    async def test_call_graph_follows_internal_callees_with_a_depth_bound(self):
        calls = []

        async def get_function(arguments):
            address = arguments["address"]
            return {"name": f"FUN_{address[-4:]}", "address": address}

        async def get_function_calls(arguments):
            calls.append(arguments)
            address = arguments["address"]
            targets = {
                "0x1000": [
                    {
                        "callSite": "0x1004", "target": "0x2000",
                        "name": "FUN_2000", "direct": True, "external": False,
                    },
                    {
                        "callSite": "0x1008", "target": "0x9000",
                        "name": "external_api", "direct": True, "external": True,
                    },
                ],
                "0x2000": [
                    {
                        "callSite": "0x2004", "target": "0x3000",
                        "name": "FUN_3000", "direct": True, "external": False,
                    }
                ],
            }
            return {
                "function": {"address": address},
                "callees": {
                    "items": targets.get(address, []),
                    "has_more": address == "0x1000",
                },
            }

        tools = [
            SimpleNamespace(name="get_function_by_address", ainvoke=get_function),
            SimpleNamespace(name="get_function_calls", ainvoke=get_function_calls),
        ]
        collector = GhidraEvidenceCollector(None, tools)

        graph, candidates = await collector._collect_call_graph(
            ["0x1000"], max_depth=2, max_functions=10,
            max_callees_per_function=10,
        )

        self.assertEqual(
            [edge["target_address"] for edge in graph["edges"]],
            ["0x2000", "0x9000", "0x3000"],
        )
        self.assertEqual(candidates, ["0x2000", "0x3000"])
        self.assertEqual([item["direction"] for item in calls], ["callees", "callees"])
        self.assertEqual(graph["max_depth"], 2)
        # Depth-two destinations are represented by edges but are not expanded.
        self.assertEqual(graph["visited_function_count"], 2)
        self.assertEqual(
            set(graph["visited_function_addresses"]),
            {"0x1000", "0x2000"},
        )
        self.assertEqual(graph["collection_passes"], 1)
        self.assertTrue(graph["truncated"])

    async def test_decompilation_errors_are_deduplicated(self):
        async def get_function(arguments):
            return {"name": "FUN_1000", "address": arguments["address"]}

        async def decompile(_arguments):
            raise RuntimeError("FUNCTION_NOT_FOUND")

        tools = [
            SimpleNamespace(name="get_function_by_address", ainvoke=get_function),
            SimpleNamespace(name="decompile_function_by_address", ainvoke=decompile),
        ]
        collector = GhidraEvidenceCollector(None, tools)

        await collector._decompile_addresses(["0x1000"], 1, 1000)
        await collector._decompile_addresses(["0x1000"], 1, 1000)

        self.assertEqual(len(collector.decompilation_errors), 1)
        self.assertEqual(
            collector.decompilation_errors[0]["error"],
            "RuntimeError: FUNCTION_NOT_FOUND",
        )

    async def test_priority_function_receives_larger_decompilation_limit(self):
        async def get_function(arguments):
            return {"name": "sqlite3ExampleFunction", "address": arguments["address"]}

        async def decompile(_arguments):
            return {"code": "x" * 100}

        async def get_function_calls(_arguments):
            return {"callers": []}

        tools = [
            SimpleNamespace(name="get_function_by_address", ainvoke=get_function),
            SimpleNamespace(name="decompile_function_by_address", ainvoke=decompile),
            SimpleNamespace(name="get_function_calls", ainvoke=get_function_calls),
        ]
        collector = GhidraEvidenceCollector(None, tools)

        result = await collector._decompile_addresses(
            ["0x1000"],
            1,
            10,
            priority_addresses=["0x1000"],
            priority_max_chars=80,
        )

        self.assertTrue(result[0]["priority"])
        self.assertEqual(
            len(result[0]["decompilation"]["code"].split("\n")[0]),
            80,
        )
        self.assertIn("[TRUNCATED]", result[0]["decompilation"]["code"])

    def test_decompilation_budget_prioritizes_advisory_function_match(self):
        ordered = GhidraEvidenceCollector._ordered_decompile_addresses(
            xref_addresses=["0x1000", "0x2000"],
            callee_addresses=["0x3000", "0x4000"],
            named_function_addresses=["0x5000", "0x6000"],
            limit=4,
            priority_function_addresses=["0x7000"],
        )
        self.assertEqual(ordered[:4], ["0x7000", "0x3000", "0x1000", "0x5000"])

    def test_decompilation_budget_prioritizes_xrefs_and_callees_over_roots(self):
        ordered = GhidraEvidenceCollector._ordered_decompile_addresses(
            xref_addresses=["0x1000", "0x2000"],
            callee_addresses=["0x3000", "0x4000"],
            named_function_addresses=["0x5000", "0x6000"],
            limit=4,
        )
        self.assertEqual(ordered[:4], ["0x3000", "0x1000", "0x4000", "0x5000"])
        self.assertNotEqual(ordered[0], "0x5000")


if __name__ == "__main__":
    unittest.main()
