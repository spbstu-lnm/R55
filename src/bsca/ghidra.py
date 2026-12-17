from __future__ import annotations

import json
import re
from typing import Any

from langchain_mcp_adapters.client import MultiServerMCPClient


_ADDRESS_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{1,16}$")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]{5,16}")


class GhidraEvidenceCollector:
    """Read-only adapter over the GhidraMCP tools exposed through MCP."""

    def __init__(
        self,
        client: MultiServerMCPClient,
        tools: list[Any],
        initialization_error: str | None = None,
    ):
        self.client = client
        self.tools = {tool.name: tool for tool in tools}
        self.initialization_error = initialization_error
        self.calls: list[dict[str, Any]] = []
        self.decompilation_errors: list[dict[str, str]] = []

    @staticmethod
    def _decode_result(value: Any) -> Any:
        """Normalize MCP results, including LangChain ToolMessage artifacts."""
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
            except ValueError:
                return value
            return GhidraEvidenceCollector._decode_result(parsed)

        if isinstance(value, list):
            decoded = []
            for block in value:
                text = block.get("text") if isinstance(block, dict) else None
                if isinstance(text, str):
                    if text.startswith("Error executing tool"):
                        raise RuntimeError(f"GhidraMCP tool execution failed: {text}")
                    parsed = GhidraEvidenceCollector._decode_result(text)
                    if parsed is not text:
                        decoded.append(parsed)
            if len(decoded) == 1:
                return decoded[0]
            if decoded:
                return decoded
            return value

        if not isinstance(value, dict):
            # langchain-mcp-adapters returns a LangChain ToolMessage when a
            # StructuredTool uses response_format="content_and_artifact".
            # Machine-readable MCP structuredContent is placed in .artifact,
            # while the user-visible text is placed in .content.
            status = getattr(value, "status", None)
            if status == "error":
                content = getattr(value, "content", "")
                raise RuntimeError(f"MCP tool returned an error: {content}")

            artifact = getattr(value, "artifact", None)
            if artifact is not None:
                if isinstance(artifact, dict):
                    for key in ("structured_content", "structuredContent"):
                        structured = artifact.get(key)
                        if structured is not None:
                            return GhidraEvidenceCollector._decode_result(structured)
                return GhidraEvidenceCollector._decode_result(artifact)

            content = getattr(value, "content", None)
            if content is not None:
                return GhidraEvidenceCollector._decode_result(content)
            return value

        if value.get("isError") is True:
            raise RuntimeError(f"MCP tool returned an error: {value}")

        if value.get("success") is False:
            raise RuntimeError(
                f"GhidraMCP request failed: {value.get('error', value)}"
            )
        if value.get("success") is True and "data" in value:
            return GhidraEvidenceCollector._decode_result(value["data"])

        for key in ("structuredContent", "structured_content"):
            structured = value.get(key)
            if structured is not None:
                return GhidraEvidenceCollector._decode_result(structured)

        if "content" in value:
            decoded = GhidraEvidenceCollector._decode_result(value["content"])
            if decoded is not value["content"]:
                return decoded

        return value

    async def call(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        tool = self.tools.get(name)
        if tool is None:
            matches = [
                candidate for tool_name, candidate in self.tools.items()
                if tool_name.endswith("_" + name)
            ]
            if len(matches) == 1:
                tool = matches[0]
        if tool is None:
            detail = (
                f"; MCP initialization failed: {self.initialization_error}"
                if self.initialization_error else ""
            )
            self.calls.append(
                {
                    "tool": name,
                    "arguments": arguments or {},
                    "status": "error",
                    "error": f"Required GhidraMCP tool is not available: {name}{detail}",
                }
            )
            raise RuntimeError(
                f"Required GhidraMCP tool is not available: {name}{detail}"
            )
        args = arguments or {}
        raw_result: Any = None
        try:
            raw_result = await tool.ainvoke(args)
            result = self._decode_result(raw_result)
        except Exception as exc:
            self.calls.append(
                {
                    "tool": name,
                    "arguments": args,
                    "status": "error",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
            raise

        call_record = {"tool": name, "arguments": args, "status": "ok"}
        if name == "get_program_info":
            call_record.update(
                {
                    "raw_result_type": type(raw_result).__name__,
                    "decoded_result_type": type(result).__name__,
                    "decoded_fields": sorted(result) if isinstance(result, dict) else [],
                    "sha256_present": bool(
                        isinstance(result, dict) and result.get("sha256")
                    ),
                }
            )
        self.calls.append(call_record)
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

    @staticmethod
    def _bound_result(value: Any, max_chars: int, depth: int = 0) -> Any:
        if depth > 8:
            return "[nested result omitted]"
        if isinstance(value, str):
            return value if len(value) <= max_chars else value[:max_chars] + "\n[TRUNCATED]"
        if isinstance(value, dict):
            return {
                str(key): GhidraEvidenceCollector._bound_result(
                    child,
                    max_chars if str(key).casefold() in {"code", "pseudocode", "decompilation", "text"} else min(max_chars, 2000),
                    depth + 1,
                )
                for key, child in value.items()
            }
        if isinstance(value, list):
            return [
                GhidraEvidenceCollector._bound_result(child, max_chars, depth + 1)
                for child in value[:100]
            ]
        return value

    @staticmethod
    def _function_entry_address(
        function: Any, decompilation: Any, fallback: str
    ) -> str:
        for value in (function, decompilation):
            if isinstance(value, dict):
                candidate = value.get("address")
                if isinstance(candidate, str) and _ADDRESS_RE.fullmatch(candidate):
                    return candidate if candidate.lower().startswith("0x") else f"0x{candidate}"
                nested = value.get("function")
                if isinstance(nested, dict):
                    candidate = nested.get("address")
                    if isinstance(candidate, str) and _ADDRESS_RE.fullmatch(candidate):
                        return candidate if candidate.lower().startswith("0x") else f"0x{candidate}"
        return fallback if fallback.lower().startswith("0x") else f"0x{fallback}"

    async def _decompile_addresses(
        self, addresses: list[str], limit: int, max_chars: int
    ) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        seen_requests: set[str] = set()
        seen_functions: set[str] = set()
        for address in addresses:
            if address in seen_requests or len(result) >= limit:
                continue
            seen_requests.add(address)
            try:
                function = await self.call("get_function_by_address", {"address": address})
                pseudocode = await self.call(
                    "decompile_function_by_address", {"address": address}
                )
                entry_address = self._function_entry_address(function, pseudocode, address)
                normalized_entry = entry_address.casefold()
                if normalized_entry in seen_functions:
                    continue
                seen_functions.add(normalized_entry)

                callers: Any = {"status": "unavailable"}
                try:
                    callers = await self.call(
                        "get_function_calls",
                        {"address": entry_address, "direction": "callers", "offset": 0, "limit": 100},
                    )
                except Exception:
                    # Reachability can remain unknown when the MCP server lacks this tool.
                    pass
                result.append(
                    {
                        "address": entry_address,
                        "requested_address": address,
                        "function": self._bound_result(function, max_chars),
                        "decompilation": self._bound_result(pseudocode, max_chars),
                        "callers": self._bound_result(callers, 3000),
                    }
                )
            except Exception as exc:
                self.decompilation_errors.append(
                    {"address": address, "error": f"{type(exc).__name__}: {exc}"}
                )
                continue
        return result
    @staticmethod
    def _search_hints(
        component_candidates: list[dict[str, Any]],
        cve_lookup: dict[str, Any] | None,
    ) -> tuple[list[str], list[str]]:
        """Derive Ghidra search terms from reusable fingerprints and fetched CVE data."""
        string_hints: list[str] = []
        function_hints: list[str] = []

        def add_unique(target: list[str], value: Any) -> None:
            if not isinstance(value, str):
                return
            value = value.strip()
            if value and value.casefold() not in {item.casefold() for item in target}:
                target.append(value)

        for candidate in component_candidates:
            add_unique(function_hints, candidate.get("name"))
            for marker in candidate.get("matched_strings", []):
                add_unique(string_hints, marker)

        for record in (cve_lookup or {}).get("records", []):
            if not isinstance(record, dict):
                continue
            description = str(record.get("description", ""))
            # Function-like identifiers come from the public CVE description, not
            # from a previously analyzed binary or a hand-maintained address list.
            for identifier in re.findall(r"\\b[A-Za-z_][A-Za-z0-9_]{5,}\\b", description):
                if "_" in identifier or any(char.isupper() for char in identifier[1:]):
                    add_unique(function_hints, identifier)
                    add_unique(string_hints, identifier)

            # Also search distinctive capitalized/SQL terms occurring in the advisory.
            for term in re.findall(r"\\b[A-Za-z][A-Za-z0-9_]{4,}\\b", description):
                if term.isupper() or "_" in term:
                    add_unique(string_hints, term)

        return string_hints[:16], function_hints[:10]

    async def collect(
        self,
        config: dict[str, Any],
        component_candidates: list[dict[str, Any]],
        offset: int = 0,
        expected_sha256: str | None = None,
        cve_lookup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        call_start = len(self.calls)
        decompilation_error_start = len(self.decompilation_errors)
        ghidra_config = config.get("ghidra", {})
        batch_size = int(ghidra_config.get("functions_per_batch", 12))
        decompile_limit = int(ghidra_config.get("max_decompiled_functions", 4))
        max_function_chars = int(ghidra_config.get("max_function_chars", 6000))

        program = await self.call("get_program_info")
        if expected_sha256:
            if not isinstance(program, dict) or not program.get("sha256"):
                raise RuntimeError(
                    "GhidraMCP did not provide the open program SHA-256; refusing to analyze "
                    "an unverified Ghidra project."
                )
            actual_hash = str(program["sha256"]).lower()
            if actual_hash != expected_sha256.lower():
                raise RuntimeError(
                    "Ghidra program hash mismatch: "
                    f"input={expected_sha256.lower()}, ghidra={actual_hash}"
                )
        functions_page = await self.call(
            "list_functions", {"offset": offset, "limit": batch_size}
        )
        imports = await self.call("list_imports", {"offset": 0, "limit": 500})
        strings_page = await self.call("list_strings", {"offset": 0, "limit": 1000})

        function_items = self._items(functions_page)
        string_items = self._items(strings_page)
        string_hints, function_hints = self._search_hints(
            component_candidates,
            cve_lookup,
        )
        string_hints = [value.casefold() for value in string_hints]
        function_hints = [value.casefold() for value in function_hints]

        # Component fingerprint markers are also used as search terms, never as conclusions.
        for candidate in component_candidates:
            string_hints.extend(str(x).casefold() for x in candidate.get("matched_strings", []))

        # Query the server-side filters as well as the first string page so relevant markers
        # are not missed merely because they occur after the first page in a large binary.
        for hint in string_hints:
            if hint:
                try:
                    filtered = await self.call(
                        "list_strings", {"offset": 0, "limit": 100, "filter": hint}
                    )
                    string_items.extend(self._items(filtered))
                except Exception:
                    pass

        # Search function names server-side; the ordinary list page remains the fallback.
        for hint in function_hints:
            if hint:
                try:
                    searched = await self.call(
                        "search_functions_by_name", {"query": hint, "offset": 0, "limit": 100}
                    )
                    function_items.extend(self._items(searched))
                except Exception:
                    pass

        xref_addresses: list[str] = []
        matched_strings: list[dict[str, Any]] = []
        xref_matches: list[dict[str, Any]] = []
        for item in string_items:
            text = str(item.get("value", item.get("string", item.get("text", ""))))
            if string_hints and any(hint in text.casefold() for hint in string_hints):
                matched_strings.append(item)
                address = self._address_from(item)
                if address:
                    try:
                        xrefs = await self.call("get_xrefs_to", {"address": address})
                        xref_matches.append(
                            {
                                "target_address": address,
                                "references": self._bound_result(xrefs, 3000),
                            }
                        )
                        for ref in self._items(xrefs):
                            ref_address = self._address_from(ref)
                            if ref_address:
                                xref_addresses.append(ref_address)
                        if not self._items(xrefs):
                            raw = json.dumps(xrefs, ensure_ascii=False)
                            xref_addresses.extend(_HEX_RE.findall(raw))
                    except Exception:
                        continue

        selected_functions: list[dict[str, Any]] = []
        named_function_addresses: list[str] = []
        heuristic_terms = (
            "parse", "decode", "encode", "read", "write", "copy", "alloc",
            "process", "handle", "verify", "validate", "check", "load", "init",
        )
        for item in function_items:
            name = str(item.get("name", ""))
            address = self._address_from(item)
            name_match = any(hint in name.casefold() for hint in function_hints)
            heuristic_match = any(
                term in name.casefold() for term in heuristic_terms
            )
            if address and (name_match or heuristic_match):
                selected_functions.append(item)
                named_function_addresses.append(address)

        # Prioritize runtime-derived function-name matches and Xref sources.
        relevant_addresses = list(dict.fromkeys(
            named_function_addresses + xref_addresses
        ))
        decompiled = await self._decompile_addresses(
        decompiled = await self._decompile_addresses(
            relevant_addresses, decompile_limit, max_function_chars
        )

        return {
            "program_info": program,
            "function_page": function_items,
            "imports": imports,
            "matched_strings": matched_strings[:100],
            "matched_functions": selected_functions[:100],
            "xref_matches": xref_matches[:100],
            "decompiled_functions": decompiled,
            "next_offset": offset + len(self._items(functions_page)),
            "has_more_functions": bool(
                isinstance(functions_page, dict) and functions_page.get("has_more")
            ),
            "tool_calls": list(self.calls[call_start:]),
            "decompilation_errors": self.decompilation_errors[decompilation_error_start:],
            "available_tools": sorted(self.tools),
        }
