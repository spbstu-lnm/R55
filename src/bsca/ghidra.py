from __future__ import annotations

import json
import re
from collections import deque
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
        self.call_graph_errors: list[dict[str, str]] = []
        # These caches live for the complete pipeline run, including refinement rounds.
        self.xref_cache: dict[str, Any] = {}
        self.function_cache: dict[str, Any] = {}
        self.decompilation_cache: dict[str, Any] = {}
        self.function_calls_cache: dict[tuple[str, str, int], Any] = {}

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
            "target", "target_address", "to_address", "from", "to",
            "from_address", "fromAddress",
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
    def _function_address_from_xref(item: dict[str, Any]) -> str | None:
        """Return the containing function entry from a Ghidra Xref record.

        XrefTo.from is an instruction address. The nested fromFunction.address
        is the function entry and is the only safe value to use as a graph root.
        """
        for key in ("fromFunction", "from_function"):
            nested = item.get(key)
            if isinstance(nested, dict):
                address = GhidraEvidenceCollector._address_from(nested)
                if address:
                    return address
        for key in ("fromFunctionAddress", "from_function_address"):
            value = item.get(key)
            if isinstance(value, str) and _ADDRESS_RE.fullmatch(value):
                return value if value.lower().startswith("0x") else f"0x{value}"
        return None

    @staticmethod
    def _address_key(address: str) -> str:
        return address.strip().lower().removeprefix("0x")

    @staticmethod
    def _dedupe_items(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        unique: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        for item in items:
            address = GhidraEvidenceCollector._address_from(item) or ""
            name = str(item.get("name", "")).casefold()
            value = str(
                item.get("value", item.get("string", item.get("text", "")))
            ).casefold()
            key = (address.casefold(), name, value)
            if key not in seen:
                seen.add(key)
                unique.append(item)
        return unique

    @staticmethod
    def _interleave_addresses(
        first: list[str], second: list[str]
    ) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        for index in range(max(len(first), len(second))):
            for values in (first, second):
                if index >= len(values):
                    continue
                address = values[index]
                key = GhidraEvidenceCollector._address_key(address)
                if key and key not in seen:
                    seen.add(key)
                    result.append(address)
        return result

    @staticmethod
    def _ordered_decompile_addresses(
        xref_addresses: list[str],
        callee_addresses: list[str],
        named_function_addresses: list[str],
        limit: int,
        priority_function_addresses: list[str] | None = None,
    ) -> list[str]:
        # A function matched by an identifier from the CVE advisory is the
        # strongest dynamic candidate. Keep a slot for it before spending the
        # remaining budget on Xref/callee context and generic wrapper functions.
        priority_addresses = GhidraEvidenceCollector._dedupe_addresses(
            priority_function_addresses or []
        )
        evidence_order = GhidraEvidenceCollector._interleave_addresses(
            callee_addresses, xref_addresses
        )
        priority_slots = (
            min(len(priority_addresses), max(1, limit // 4))
            if priority_addresses and limit > 0
            else 0
        )
        root_slots = (
            min(2, max(1, limit // 4))
            if named_function_addresses and limit > 1
            else 0
        )
        evidence_slots = max(0, limit - priority_slots - root_slots)
        ordered = (
            priority_addresses[:priority_slots]
            + evidence_order[:evidence_slots]
            + named_function_addresses[:root_slots]
            + evidence_order[evidence_slots:]
            + priority_addresses[priority_slots:]
            + named_function_addresses[root_slots:]
        )
        return GhidraEvidenceCollector._dedupe_addresses(ordered)

    @staticmethod
    def _dedupe_addresses(addresses: list[str]) -> list[str]:
        result: list[str] = []
        seen: set[str] = set()
        for address in addresses:
            key = GhidraEvidenceCollector._address_key(address)
            if key and key not in seen:
                seen.add(key)
                result.append(address)
        return result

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

    async def _cached_xrefs_to(self, address: str) -> Any:
        key = self._address_key(address)
        if key not in self.xref_cache:
            self.xref_cache[key] = await self.call(
                "get_xrefs_to", {"address": address, "offset": 0, "limit": 100}
            )
        return self.xref_cache[key]

    async def _cached_function(self, address: str) -> Any:
        key = self._address_key(address)
        if key not in self.function_cache:
            result = await self.call("get_function_by_address", {"address": address})
            entry = self._function_entry_address(result, {}, address)
            self.function_cache[key] = result
            self.function_cache[self._address_key(entry)] = result
        return self.function_cache[key]

    async def _cached_decompilation(self, address: str) -> Any:
        key = self._address_key(address)
        if key not in self.decompilation_cache:
            self.decompilation_cache[key] = await self.call(
                "decompile_function_by_address", {"address": address}
            )
        return self.decompilation_cache[key]

    async def _cached_function_calls(
        self, address: str, direction: str, limit: int
    ) -> Any:
        key = (self._address_key(address), direction, limit)
        if key not in self.function_calls_cache:
            self.function_calls_cache[key] = await self.call(
                "get_function_calls",
                {
                    "address": address,
                    "direction": direction,
                    "offset": 0,
                    "limit": limit,
                },
            )
        return self.function_calls_cache[key]

    async def _collect_call_graph(
        self,
        seed_addresses: list[str],
        max_depth: int,
        max_functions: int,
        max_callees_per_function: int,
    ) -> tuple[dict[str, Any], list[str]]:
        """Collect a bounded, runtime-derived call graph from matched functions/Xrefs."""
        roots = self._dedupe_addresses(seed_addresses)
        queue = deque((address, 0) for address in roots)
        queued = {self._address_key(address) for address in roots}
        visited: set[str] = set()
        edges: dict[tuple[str, str, str], dict[str, Any]] = {}
        callee_addresses: list[str] = []
        callee_pages_truncated = False

        while queue and len(visited) < max_functions:
            requested_address, depth = queue.popleft()
            try:
                function = await self._cached_function(requested_address)
                entry_address = self._function_entry_address(
                    function, {}, requested_address
                )
            except Exception as exc:
                self.call_graph_errors.append({
                    "address": requested_address,
                    "error": f"{type(exc).__name__}: {exc}",
                })
                continue

            source_key = self._address_key(entry_address)
            if source_key in visited:
                continue
            visited.add(source_key)
            if depth >= max_depth:
                continue

            try:
                calls = await self._cached_function_calls(
                    entry_address, "callees", max_callees_per_function
                )
            except Exception as exc:
                self.call_graph_errors.append({
                    "address": entry_address,
                    "error": f"{type(exc).__name__}: {exc}",
                })
                continue

            callee_page = (
                calls.get("callees", calls)
                if isinstance(calls, dict)
                else calls
            )
            if isinstance(callee_page, dict) and callee_page.get("has_more"):
                callee_pages_truncated = True
            callees = self._items(callee_page)
            # Direct, internal destinations are more useful starting points than
            # indirect or external calls, without relying on target-specific names.
            callees.sort(
                key=lambda item: (
                    bool(item.get("external", False)),
                    not bool(item.get("direct", False)),
                )
            )
            for callee in callees[:max_callees_per_function]:
                target_address = self._address_from(callee)
                external = bool(callee.get("external", False))
                call_site = callee.get("callSite", callee.get("call_site"))
                target_name = callee.get("name")
                if not target_address:
                    continue

                edge_key = (
                    source_key,
                    self._address_key(target_address),
                    str(call_site or ""),
                )
                edges.setdefault(
                    edge_key,
                    {
                        "source_address": entry_address,
                        "target_address": target_address,
                        "target_name": target_name,
                        "call_site": call_site,
                        "reference_type": callee.get("refType", callee.get("ref_type")),
                        "direct": bool(callee.get("direct", False)),
                        "external": external,
                        "depth": depth + 1,
                    },
                )
                if external:
                    continue

                callee_addresses.append(target_address)
                target_key = self._address_key(target_address)
                if depth + 1 < max_depth and target_key not in queued:
                    queued.add(target_key)
                    queue.append((target_address, depth + 1))

        graph = {
            "roots": roots,
            "edges": list(edges.values())[:200],
            "visited_function_addresses": sorted(
                (f"0x{address}" for address in visited),
                key=str.casefold,
            ),
            "visited_function_count": len(visited),
            "collection_passes": 1,
            "max_depth": max_depth,
            "truncated": bool(queue) or callee_pages_truncated or len(edges) > 200,
        }
        return graph, self._dedupe_addresses(callee_addresses)

    async def _decompile_addresses(
        self,
        addresses: list[str],
        limit: int,
        max_chars: int,
        priority_addresses: list[str] | None = None,
        priority_max_chars: int | None = None,
    ) -> list[dict[str, Any]]:
        result: list[dict[str, Any]] = []
        seen_requests: set[str] = set()
        seen_functions: set[str] = set()
        priority_keys = {
            self._address_key(address) for address in (priority_addresses or [])
        }
        expanded_priority_chars = max_chars if priority_max_chars is None else max(
            max_chars, priority_max_chars
        )
        for address in addresses:
            if address in seen_requests or len(result) >= limit:
                continue
            seen_requests.add(address)
            try:
                function = await self._cached_function(address)
                entry_address = self._function_entry_address(function, {}, address)
                pseudocode = await self._cached_decompilation(entry_address)
                normalized_entry = entry_address.casefold()
                if normalized_entry in seen_functions:
                    continue
                seen_functions.add(normalized_entry)

                is_priority = (
                    self._address_key(address) in priority_keys
                    or self._address_key(entry_address) in priority_keys
                )
                function_char_limit = (
                    expanded_priority_chars if is_priority else max_chars
                )

                callers: Any = {"status": "unavailable"}
                try:
                    callers = await self._cached_function_calls(
                        entry_address, "callers", 100
                    )
                except Exception:
                    # Reachability can remain unknown when the MCP server lacks this tool.
                    pass
                result.append(
                    {
                        "address": entry_address,
                        "requested_address": address,
                        "function": self._bound_result(function, function_char_limit),
                        "decompilation": self._bound_result(pseudocode, function_char_limit),
                        "callers": self._bound_result(callers, 3000),
                        "priority": is_priority,
                    }
                )
            except Exception as exc:
                error_record = {
                    "address": address,
                    "error": f"{type(exc).__name__}: {exc}",
                }
                if error_record not in self.decompilation_errors:
                    self.decompilation_errors.append(error_record)
                continue
        return result
    @staticmethod
    def _contains_hint(value: str, hint: str) -> bool:
        """Match a whole identifier/keyword, not an arbitrary substring."""
        candidate = str(hint).strip()
        if not candidate:
            return False
        pattern = (
            r"(?<![A-Za-z0-9_])"
            + re.escape(candidate)
            + r"(?![A-Za-z0-9_])"
        )
        return re.search(pattern, str(value), flags=re.IGNORECASE) is not None

    @staticmethod
    def _function_identifiers_from_cve(
        cve_lookup: dict[str, Any] | None,
    ) -> list[str]:
        """Extract function-like identifiers from the live CVE advisory text."""
        identifiers: list[str] = []
        for record in (cve_lookup or {}).get("records", []):
            if not isinstance(record, dict):
                continue
            description = str(record.get("description", ""))
            for identifier in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{5,}\b", description):
                mixed_case = (
                    identifier != identifier.upper()
                    and any(char.isupper() for char in identifier[1:])
                )
                if "_" in identifier or mixed_case:
                    if identifier.casefold() not in {
                        item.casefold() for item in identifiers
                    }:
                        identifiers.append(identifier)
        return identifiers[:10]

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

        for identifier in GhidraEvidenceCollector._function_identifiers_from_cve(
            cve_lookup
        ):
            # These identifiers are obtained from the advisory at runtime.
            add_unique(function_hints, identifier)
            add_unique(string_hints, identifier)

        for record in (cve_lookup or {}).get("records", []):
            if not isinstance(record, dict):
                continue
            description = str(record.get("description", ""))
            # Also search distinctive capitalized/SQL terms occurring in the advisory.
            for term in re.findall(r"\b[A-Za-z][A-Za-z0-9_]{4,}\b", description):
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
        max_priority_function_chars = max(
            max_function_chars,
            min(
                24000,
                int(
                    ghidra_config.get(
                        "max_priority_function_chars",
                        max_function_chars * 2,
                    )
                ),
            ),
        )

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

        function_items = self._dedupe_items(self._items(functions_page))
        string_items = self._dedupe_items(self._items(strings_page))
        string_hints, function_hints = self._search_hints(
            component_candidates,
            cve_lookup,
        )
        string_hints = [value.casefold() for value in string_hints]
        function_hints = [value.casefold() for value in function_hints]
        priority_function_hints = [
            value.casefold()
            for value in self._function_identifiers_from_cve(cve_lookup)
        ]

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

        function_items = self._dedupe_items(function_items)
        string_items = self._dedupe_items(string_items)

        xref_addresses: list[str] = []
        matched_strings: list[dict[str, Any]] = []
        xref_matches_by_address: dict[str, dict[str, Any]] = {}
        for item in string_items:
            text = str(item.get("value", item.get("string", item.get("text", ""))))
            if string_hints and any(
                self._contains_hint(text, hint) for hint in string_hints
            ):
                matched_strings.append(item)
                address = self._address_from(item)
                if address:
                    try:
                        xrefs = await self._cached_xrefs_to(address)
                        xref_matches_by_address.setdefault(
                            self._address_key(address),
                            {
                                "target_address": address,
                                "references": self._bound_result(xrefs, 3000),
                            },
                        )
                        for ref in self._items(xrefs):
                            function_address = self._function_address_from_xref(ref)
                            if function_address:
                                xref_addresses.append(function_address)
                    except Exception:
                        continue

        selected_functions: list[dict[str, Any]] = []
        named_function_addresses: list[str] = []
        priority_function_addresses: list[str] = []
        heuristic_terms = (
            "parse", "decode", "encode", "read", "write", "copy", "alloc",
            "process", "handle", "verify", "validate", "check", "load", "init",
        )
        for item in function_items:
            name = str(item.get("name", ""))
            address = self._address_from(item)
            name_match = any(
                self._contains_hint(name, hint) for hint in function_hints
            )
            priority_name_match = any(
                self._contains_hint(name, hint)
                for hint in priority_function_hints
            )
            heuristic_match = any(
                term in name.casefold() for term in heuristic_terms
            )
            if address and (name_match or heuristic_match):
                selected_functions.append(item)
                if priority_name_match:
                    priority_function_addresses.append(address)
                else:
                    named_function_addresses.append(address)

        priority_function_addresses = self._dedupe_addresses(
            priority_function_addresses
        )
        named_function_addresses = self._dedupe_addresses(named_function_addresses)
        xref_addresses = self._dedupe_addresses(xref_addresses)
        roots_limit = max(1, min(32, int(ghidra_config.get("max_call_graph_roots", 16))))
        max_depth = max(0, min(4, int(ghidra_config.get("call_graph_max_depth", 2))))
        max_graph_functions = max(
            1, min(128, int(ghidra_config.get("max_call_graph_functions", 64)))
        )
        max_callees = max(
            1, min(100, int(ghidra_config.get("max_callees_per_function", 24)))
        )
        seed_addresses = self._interleave_addresses(
            priority_function_addresses,
            self._interleave_addresses(named_function_addresses, xref_addresses),
        )[:roots_limit]
        call_graph, callee_addresses = await self._collect_call_graph(
            seed_addresses,
            max_depth,
            max_graph_functions,
            max_callees,
        )

        relevant_addresses = self._ordered_decompile_addresses(
            xref_addresses,
            callee_addresses,
            named_function_addresses,
            decompile_limit,
            priority_function_addresses,
        )
        decompiled = await self._decompile_addresses(
            relevant_addresses,
            decompile_limit,
            max_function_chars,
            priority_addresses=priority_function_addresses,
            priority_max_chars=max_priority_function_chars,
        )

        return {
            "program_info": program,
            "function_page": function_items,
            "imports": imports,
            "matched_strings": self._dedupe_items(matched_strings)[:100],
            "matched_functions": self._dedupe_items(selected_functions)[:100],
            "xref_matches": list(xref_matches_by_address.values())[:100],
            "call_graph": call_graph,
            "call_graph_errors": self.call_graph_errors[:50],
            "decompiled_functions": decompiled,
            "next_offset": offset + len(self._items(functions_page)),
            "has_more_functions": bool(
                isinstance(functions_page, dict) and functions_page.get("has_more")
            ),
            "tool_calls": list(self.calls[call_start:]),
            "decompilation_errors": self.decompilation_errors[decompilation_error_start:],
            "available_tools": sorted(self.tools),
        }
