from __future__ import annotations

import json
import re
from typing import Any

from langchain_mcp_adapters.client import MultiServerMCPClient


_ADDRESS_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{5,16}$")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]{5,16}")


class GhidraEvidenceCollector:
    """Read-only adapter over the GhidraMCP tools exposed through MCP."""

    def __init__(self, client: MultiServerMCPClient, tools: list[Any]):
        self.client = client
        self.tools = {tool.name: tool for tool in tools}
        self.calls: list[dict[str, Any]] = []

    async def call(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        tool = self.tools.get(name)
        if tool is None:
            raise RuntimeError(f"Required GhidraMCP tool is not available: {name}")
        args = arguments or {}
        result = await tool.ainvoke(args)
        self.calls.append({"tool": name, "arguments": args, "status": "ok"})
        return result

    @staticmethod
    def _items(value: Any) -> list[dict[str, Any]]:
        if isinstance(value, dict):
            if isinstance(value.get("items"), list):
                return [item for item in value["items"] if isinstance(item, dict)]
            if isinstance(value.get("content"), list):
                items: list[dict[str, Any]] = []
                for block in value["content"]:
                    text = block.get("text") if isinstance(block, dict) else None
                    if text:
                        try:
                            parsed = json.loads(text)
                            items.extend(GhidraEvidenceCollector._items(parsed))
                        except ValueError:
                            continue
                return items
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
        if isinstance(value, str):
            try:
                return GhidraEvidenceCollector._items(json.loads(value))
            except ValueError:
                return []
        return []

    @staticmethod
    def _address_from(item: dict[str, Any]) -> str | None:
        for key in (
            "address", "entry", "entry_point", "function_address", "start_address",
            "from", "to", "from_address", "fromAddress",
        ):
            value = item.get(key)
            if isinstance(value, str) and _ADDRESS_RE.fullmatch(value):
                return value if value.lower().startswith("0x") else f"0x{value}"
        for key in ("from_function", "fromFunction", "function", "caller"):
            nested = item.get(key)
            if isinstance(nested, dict):
                address = GhidraEvidenceCollector._address_from(nested)
                if address:
                    return address
        return None

    async def _decompile_addresses(self, addresses: list[str], limit: int) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        seen: set[str] = set()
        for address in addresses:
            if address in seen or len(result) >= limit:
                continue
            seen.add(address)
            try:
                function = await self.call("get_function_by_address", {"address": address})
                pseudocode = await self.call(
                    "decompile_function_by_address", {"address": address}
                )
                result.append(
                    {
                        "address": address,
                        "function": function,
                        "decompilation": pseudocode,
                    }
                )
            except Exception as exc:
                self.calls.append(
                    {
                        "tool": "decompile_function_by_address",
                        "arguments": {"address": address},
                        "status": "error",
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                )
        return result

    async def collect(
        self,
        config: dict[str, Any],
        component_candidates: list[dict[str, Any]],
        offset: int = 0,
    ) -> dict[str, Any]:
        call_start = len(self.calls)
        ghidra_config = config.get("ghidra", {})
        batch_size = int(ghidra_config.get("functions_per_batch", 12))
        decompile_limit = int(ghidra_config.get("max_decompiled_functions", 8))

        program = await self.call("get_program_info")
        functions_page = await self.call(
            "list_functions", {"offset": offset, "limit": batch_size}
        )
        imports = await self.call("list_imports", {"offset": 0, "limit": 500})
        strings_page = await self.call("list_strings", {"offset": 0, "limit": 1000})

        function_items = self._items(functions_page)
        string_items = self._items(strings_page)
        function_hints = [str(x).casefold() for x in ghidra_config.get("function_name_hints", [])]
        string_hints = [str(x).casefold() for x in ghidra_config.get("string_hints", [])]

        # Component fingerprint markers are also used as search terms, never as conclusions.
        for candidate in component_candidates:
            string_hints.extend(str(x).casefold() for x in candidate.get("matched_strings", []))

        relevant_addresses: list[str] = []
        matched_strings: list[dict[str, Any]] = []
        for item in string_items:
            text = str(item.get("value", item.get("string", item.get("text", ""))))
            if string_hints and any(hint in text.casefold() for hint in string_hints):
                matched_strings.append(item)
                address = self._address_from(item)
                if address:
                    try:
                        xrefs = await self.call("get_xrefs_to", {"address": address})
                        for ref in self._items(xrefs):
                            ref_address = self._address_from(ref)
                            if ref_address:
                                relevant_addresses.append(ref_address)
                        if not self._items(xrefs):
                            raw = json.dumps(xrefs, ensure_ascii=False)
                            relevant_addresses.extend(_HEX_RE.findall(raw))
                    except Exception as exc:
                        self.calls.append(
                            {
                                "tool": "get_xrefs_to",
                                "arguments": {"address": address},
                                "status": "error",
                                "error": f"{type(exc).__name__}: {exc}",
                            }
                        )

        selected_functions: list[dict[str, Any]] = []
        heuristic_terms = (
            "parse", "decode", "encode", "read", "write", "copy", "alloc",
            "process", "handle", "verify", "validate", "check", "load", "init",
        )
        for item in function_items:
            name = str(item.get("name", ""))
            address = self._address_from(item)
            name_match = any(hint in name.casefold() for hint in function_hints)
            heuristic_match = not function_hints and any(
                term in name.casefold() for term in heuristic_terms
            )
            if address and (name_match or heuristic_match):
                selected_functions.append(item)
                relevant_addresses.append(address)

        relevant_addresses = list(dict.fromkeys(relevant_addresses))
        decompiled = await self._decompile_addresses(relevant_addresses, decompile_limit)

        return {
            "program_info": program,
            "function_page": function_items,
            "imports": imports,
            "matched_strings": matched_strings[:100],
            "decompiled_functions": decompiled,
            "next_offset": offset + len(function_items),
            "has_more_functions": bool(
                isinstance(functions_page, dict) and functions_page.get("has_more")
            ),
            "tool_calls": list(self.calls[call_start:]),
            "available_tools": sorted(self.tools),
        }
