from __future__ import annotations

import json
import re
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage

from .schemas import VulnerabilityAssessment


SYSTEM_PROMPT = """You are an assistant performing static binary security analysis.
You are not a disassembler or a formal verifier. Analyze only the supplied binary facts,
CVE advisory data, and Ghidra tool observations.

Rules:
- Separate observed facts from interpretations.
- Do not invent addresses, function names, instructions, imports, versions, or patch details.
- Affected-version ranges alone do not prove that vulnerable code is present.
- Distinguish vulnerable code presence, fixed code presence, and reachability.
- A backport can contain a fix despite an old version label.
- If the relevant code or enough context is missing, return status "unknown".
- Every decisive evidence item must use the exact function entry address of a decompiled function.
- Every decisive evidence item must include an excerpt copied verbatim from that function's decompilation.
- Do not cite Xrefs alone as proof of the vulnerable/fixed implementation; use them to explain references/reachability only.
- GhidraMCP call-graph edges are bounded observations, not proof of a complete call graph.
- The collector's graph roots are matched functions and Xref sources, not an exhaustive set of program entry points; leave reachable null.
- search_signature must be null or a short, exact verbatim substring of supplied decompiled code (<=512 characters).
- Never invent a function prototype, symbol, or signature that does not occur in the supplied observations.
- A search signature is a reusable code marker, not a substitute for address-validated vulnerability evidence.
- Return exactly one JSON object and no Markdown or prose outside it.
- confidence MUST be a JSON number from 0.0 to 1.0, never a label such as "low", "medium", or "high".
- limitations MUST be an array of strings, including when empty.
- vulnerable_code_present, fixed_code_present, and reachable must be true, false, or null.
- status must be vulnerable, not_vulnerable, or unknown.
- Each evidence item must have kind, address (or null), description, and excerpt (or null).
- Keep confidence conservative. Empty evidence means status must be unknown.
- Do not provide hidden chain-of-thought or lengthy internal deliberation.
- Keep summary at or below 500 characters and reasoning at or below 1500 characters.
- Return no more than 4 evidence items, with descriptions at or below 300 characters.
- Each code excerpt must be verbatim and at or below 500 characters.
- Return no more than 8 concise limitation items.
"""


def _content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return json.dumps(content, ensure_ascii=False)


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if not cleaned:
        raise ValueError(
            "LLM response has empty content; no JSON answer was returned"
        )
    if cleaned.startswith("\x60\x60\x60"):
        cleaned = re.sub(r"^\x60\x60\x60(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*\x60\x60\x60$", "", cleaned)

    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0:
        candidate = cleaned[start : end + 1] if end > start else cleaned[start:]
        try:
            value = json.loads(candidate)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"LLM response contains incomplete or invalid JSON ({len(cleaned)} chars)"
            ) from exc
        if isinstance(value, dict):
            return value

    raise ValueError(
        f"LLM response does not contain a complete JSON object ({len(cleaned)} chars)"
    )

def _normalize_address(value: str) -> str:
    raw = value.strip().lower().removeprefix("0x")
    try:
        return format(int(raw, 16), "x")
    except ValueError:
        return raw


def _normalize_code(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def _decompiled_code_map(ghidra_evidence: dict[str, Any]) -> dict[str, str]:
    result: dict[str, str] = {}
    for entry in ghidra_evidence.get("decompiled_functions", []):
        if not isinstance(entry, dict):
            continue
        address = entry.get("address")
        if not isinstance(address, str):
            function = entry.get("function")
            if isinstance(function, dict):
                address = function.get("address")
        if not isinstance(address, str):
            continue

        decompilation = entry.get("decompilation")
        code: str | None = None
        if isinstance(decompilation, str):
            code = decompilation
        elif isinstance(decompilation, dict):
            for key in ("code", "pseudocode", "decompilation"):
                candidate = decompilation.get(key)
                if isinstance(candidate, str):
                    code = candidate
                    break
        if code:
            result[_normalize_address(address)] = code
    return result


def _observed_addresses(ghidra_evidence: dict[str, Any]) -> set[str]:
    addresses: set[str] = set()
    address_keys = {
        "address", "from", "to", "entry", "entry_point", "entry_points",
        "start_address", "body_start", "body_end", "function_address",
        "from_address", "call_site", "min_address", "max_address", "image_base",
    }

    def visit(value: Any, key_hint: str = "") -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                visit(child, str(key).casefold())
        elif isinstance(value, list):
            for child in value:
                visit(child, key_hint)
        elif isinstance(value, str):
            if ("address" in key_hint or key_hint in address_keys) and re.fullmatch(
                r"(?:0x)?[0-9a-fA-F]{1,16}", value
            ):
                addresses.add(_normalize_address(value))

    visit(ghidra_evidence)
    return addresses

def validate_assessment(
    assessment: VulnerabilityAssessment,
    ghidra_evidence: dict[str, Any],
) -> VulnerabilityAssessment:
    observed = _observed_addresses(ghidra_evidence)
    code_by_function = _decompiled_code_map(ghidra_evidence)
    validated_evidence = []
    invalid_addresses: list[str] = []

    for item in assessment.evidence:
        if item.address:
            address = _normalize_address(item.address)
            if address not in observed:
                invalid_addresses.append(item.address)
                continue
            if address not in code_by_function:
                invalid_addresses.append(item.address)
                continue
            observed_code = _normalize_code(code_by_function[address])
            excerpt = _normalize_code(item.excerpt or "")
            if not excerpt or excerpt not in observed_code:
                invalid_addresses.append(item.address)
                continue
            item.address = f"0x{address}"
        validated_evidence.append(item)

    assessment.evidence = validated_evidence
    if invalid_addresses:
        assessment.limitations.append(
            "Discarded LLM evidence with addresses not present in the Ghidra observations: "
            + ", ".join(invalid_addresses)
        )

    signature = (assessment.search_signature or "").strip()
    if signature:
        normalized_signature = _normalize_code(signature)
        signature_observed = any(
            normalized_signature in _normalize_code(code)
            for code in code_by_function.values()
            if code
        )
        if not signature_observed:
            assessment.search_signature = None
            assessment.limitations.append(
                "Discarded a search signature that was not a verbatim substring of observed decompilation."
            )

    decisive_evidence = [item for item in assessment.evidence if item.address]
    if assessment.status != "unknown" and not decisive_evidence:
        assessment.status = "unknown"
        assessment.confidence = min(assessment.confidence, 0.2)
        assessment.summary = (
            "The model proposed a verdict, but no address-validated code evidence was available; "
            "the result is unknown."
        )
        assessment.limitations.append("No independently address-validated code evidence.")

    if assessment.status == "vulnerable" and assessment.vulnerable_code_present is not True:
        assessment.status = "unknown"
        assessment.confidence = min(assessment.confidence, 0.3)
        assessment.limitations.append(
            "The model did not establish the presence of the vulnerable code pattern."
        )

    if assessment.status == "not_vulnerable" and assessment.fixed_code_present is not True:
        assessment.status = "unknown"
        assessment.confidence = min(assessment.confidence, 0.3)
        assessment.limitations.append(
            "Absence of the vulnerable pattern alone is insufficient to prove a fixed implementation."
        )

    if assessment.reachable is not None:
        assessment.reachable = None
        assessment.limitations.append(
            "The bounded graph is rooted at matched functions/Xrefs and does not prove or disprove entry-point reachability."
        )

    # Validation may add limitations after parsing; preserve the schema's maxItems bound.
    assessment.limitations = assessment.limitations[:8]
    return assessment



def _first_string(value: Any, keys: tuple[str, ...]) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in keys:
            candidate = value.get(key)
            if isinstance(candidate, str) and candidate:
                return candidate
    return None


def _decompilation_text(entry: dict[str, Any]) -> str:
    value = entry.get("decompilation")
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        for key in ("code", "pseudocode", "decompilation"):
            candidate = value.get(key)
            if isinstance(candidate, str):
                return candidate
    return ""


def _function_name(entry: dict[str, Any]) -> str | None:
    for value in (entry.get("function"), entry.get("decompilation")):
        if isinstance(value, dict):
            nested = value.get("function")
            if isinstance(nested, dict) and isinstance(nested.get("name"), str):
                return nested["name"]
            if isinstance(value.get("name"), str):
                return value["name"]
    return None


def _record_items(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("items", "imports", "entries", "results"):
            candidate = value.get(key)
            if isinstance(candidate, list):
                return candidate
    return []


def _compact_imports(value: Any, limit: int = 40) -> list[str]:
    result: list[str] = []
    for item in _record_items(value):
        if isinstance(item, str):
            result.append(item)
        elif isinstance(item, dict):
            name = _first_string(
                item,
                ("name", "symbol", "import", "function", "library", "value"),
            )
            if name:
                result.append(name)
        if len(result) >= limit:
            break
    return result


def _compact_strings(value: Any, limit: int = 40) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    for item in _record_items(value):
        if not isinstance(item, dict):
            continue
        address = _first_string(item, ("address", "location"))
        marker = _first_string(item, ("value", "string", "text"))
        if marker:
            entry = {"value": marker[:300]}
            if address:
                entry["address"] = address
            result.append(entry)
        if len(result) >= limit:
            break
    return result


def _compact_cve_records(records: Any, limit: int = 2) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        compact = {
            key: record[key]
            for key in ("id", "published", "last_modified")
            if key in record
        }
        description = record.get("description")
        if isinstance(description, str):
            compact["description"] = description[:3000]
        cpe_matches = record.get("cpe_matches")
        if isinstance(cpe_matches, list):
            compact["cpe_matches"] = cpe_matches[:12]
        references = record.get("references")
        if isinstance(references, list):
            compact["references"] = references[:8]
        result.append(compact)
        if len(result) >= limit:
            break
    return result


def _compact_decompiled_functions(
    evidence: dict[str, Any],
    config: dict[str, Any],
) -> list[dict[str, Any]]:
    """Preserve runtime relevance order without target-specific address hints."""
    functions = evidence.get("decompiled_functions", [])
    if not isinstance(functions, list):
        return []
    # Keep advisory-matched functions first even when refinement upgraded an
    # entry that originally appeared later in the collection order.
    functions = [
        entry for entry in functions
        if isinstance(entry, dict) and entry.get("priority") is True
    ] + [
        entry for entry in functions
        if isinstance(entry, dict) and entry.get("priority") is not True
    ]

    max_functions = max(1, int(config.get("max_assessment_functions", 4)))
    per_function_chars = max(500, int(config.get("max_assessment_function_chars", 3500)))
    priority_function_chars = max(
        per_function_chars,
        int(config.get("max_assessment_priority_function_chars", 6500)),
    )
    total_chars = max(2000, int(config.get("max_assessment_code_chars", 10000)))
    result: list[dict[str, Any]] = []

    for entry in functions:
        if not isinstance(entry, dict) or len(result) >= max_functions or total_chars <= 0:
            continue
        code = _decompilation_text(entry)
        if not code:
            continue

        function_char_limit = (
            priority_function_chars if entry.get("priority") is True
            else per_function_chars
        )
        size = min(len(code), function_char_limit, total_chars)
        selected = code[:size]
        if size < len(code):
            selected += "\n[DECOMPILATION TRUNCATED FOR CONTEXT BUDGET]"
        total_chars -= size

        compact: dict[str, Any] = {
            "address": str(entry.get("address", "")),
            "decompilation": selected,
        }
        if entry.get("priority") is True:
            compact["priority"] = True
        name = _function_name(entry)
        if name:
            compact["name"] = name
        result.append(compact)

    return result


def _build_assessment_payload(
    binary_info: dict[str, Any],
    component_candidates: list[dict[str, Any]],
    cve_lookup: dict[str, Any],
    ghidra_evidence: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    binary_keys = (
        "file_name", "file_size", "sha256", "format", "architecture",
        "entry_point", "entry_point_rva", "elf_type", "image_base",
        "libraries", "version_metadata", "string_count", "import_count",
        "metadata_error", "file_description",
    )
    compact_binary = {
        key: binary_info[key]
        for key in binary_keys
        if key in binary_info
    }
    compact_binary["libraries"] = list(compact_binary.get("libraries", []))[:40]

    compact_candidates = []
    for candidate in component_candidates[:8]:
        if not isinstance(candidate, dict):
            continue
        compact_candidates.append({
            key: candidate[key]
            for key in (
                "name", "ecosystem", "match_score", "version_candidates",
                "matched_strings", "matched_imports", "matched_libraries",
                "matched_metadata", "evidence",
            )
            if key in candidate
        })

    program = ghidra_evidence.get("program_info")
    program_keys = (
        "name", "program_name", "sha256", "language", "compiler",
        "image_base", "executable_format", "executable_path",
        "entryPoints", "entry_points",
    )
    compact_program = (
        {key: program[key] for key in program_keys if key in program}
        if isinstance(program, dict) else None
    )

    tool_calls = ghidra_evidence.get("tool_calls", [])
    tool_counts: dict[str, int] = {}
    tool_errors = 0
    if isinstance(tool_calls, list):
        for call in tool_calls:
            if not isinstance(call, dict):
                continue
            name = str(call.get("tool", "unknown"))
            tool_counts[name] = tool_counts.get(name, 0) + 1
            if call.get("status") == "error":
                tool_errors += 1

    raw_call_graph = ghidra_evidence.get("call_graph", {})
    compact_call_graph = None
    if isinstance(raw_call_graph, dict):
        compact_call_graph = {
            "roots": raw_call_graph.get("roots", [])[:16],
            "edges": [
                {
                    key: edge[key]
                    for key in (
                        "source_address", "target_address", "target_name",
                        "call_site", "reference_type", "direct", "external", "depth",
                    )
                    if key in edge
                }
                for edge in raw_call_graph.get("edges", [])[:40]
                if isinstance(edge, dict)
            ],
            "visited_function_count": raw_call_graph.get("visited_function_count", 0),
            "max_depth": raw_call_graph.get("max_depth", 0),
            "truncated": bool(raw_call_graph.get("truncated", False)),
        }

    observations = {
        "program_info": compact_program,
        "call_graph": compact_call_graph,
        "imports": _compact_imports(ghidra_evidence.get("imports")),
        "matched_strings": _compact_strings(ghidra_evidence.get("matched_strings")),
        "matched_functions": [
            {
                key: item[key]
                for key in ("name", "address")
                if key in item
            }
            for item in ghidra_evidence.get("matched_functions", [])[:30]
            if isinstance(item, dict)
        ],
        "decompiled_functions": _compact_decompiled_functions(ghidra_evidence, config),
        "collection_summary": {
            "decompiled_function_count": len(ghidra_evidence.get("decompiled_functions", [])),
            "matched_string_count": len(ghidra_evidence.get("matched_strings", [])),
            "matched_function_count": len(ghidra_evidence.get("matched_functions", [])),
            "xref_match_count": len(ghidra_evidence.get("xref_matches", [])),
            "call_graph_edge_count": len(raw_call_graph.get("edges", []))
            if isinstance(raw_call_graph, dict) else 0,
            "call_graph_error_count": len(ghidra_evidence.get("call_graph_errors", [])),
            "tool_call_counts": tool_counts,
            "tool_error_count": tool_errors,
        },
    }

    return {
        "application": config.get("application"),
        "target_cve": config.get("target_cve"),
        "binary": compact_binary,
        "component_candidates": compact_candidates,
        "cve_records": _compact_cve_records(cve_lookup.get("records", [])),
        "ghidra_observations": observations,
    }


def _serialize_bounded_payload(payload: dict[str, Any], max_chars: int) -> str:
    functions = payload["ghidra_observations"]["decompiled_functions"]

    def serialize() -> str:
        return json.dumps(payload, ensure_ascii=False, default=str)

    result = serialize()
    while len(result) > max_chars and functions:
        last = functions[-1]
        code = last.get("decompilation", "")
        excess = len(result) - max_chars
        if len(code) > 1200:
            keep = max(1000, len(code) - excess - 64)
            last["decompilation"] = code[:keep] + "\n[DECOMPILATION TRUNCATED FOR CONTEXT BUDGET]"
        else:
            functions.pop()
        result = serialize()

    if len(result) > max_chars:
        raise ValueError(
            f"Assessment payload exceeds max_assessment_payload_chars "
            f"({len(result)} > {max_chars}) after evidence compaction"
        )
    return result


async def assess_with_llm(
    llm: Any,
    binary_info: dict[str, Any],
    component_candidates: list[dict[str, Any]],
    cve_lookup: dict[str, Any],
    ghidra_evidence: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    if not ghidra_evidence.get("decompiled_functions"):
        return VulnerabilityAssessment(
            status="unknown",
            summary="No relevant function pseudocode was obtained from GhidraMCP.",
            limitations=[
                "Search terms are derived automatically from the runtime CVE record and matched component fingerprints.",
                "No semantic conclusion can be derived from binary metadata alone.",
            ],
        ).model_dump()

    user_payload = _build_assessment_payload(
        binary_info,
        component_candidates,
        cve_lookup,
        ghidra_evidence,
        config,
    )
    payload_text = _serialize_bounded_payload(
        user_payload,
        max(10000, int(config.get("max_assessment_payload_chars", 40000))),
    )

    response = await llm.ainvoke(
        [
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(
                content=(
                    "Assess whether the selected CVE's vulnerable or fixed implementation "
                    "is present in this binary. Return one concise JSON object only. Do not "
                    "write step-by-step chain-of-thought. Keep summary <=500 characters, "
                    "reasoning <=1500 characters, evidence to at most 4 items, each description "
                    "<=300 characters, each verbatim excerpt <=500 characters, and limitations "
                    "to at most 8 items. Set search_signature to null unless you can copy a short "
                    "exact substring from supplied decompiled code; do not invent a prototype. "
                    "Use status unknown when observations are insufficient.\n\n"
                    + payload_text
                )
            ),
        ]
    )
    raw = _content_to_text(response.content)
    parsed = _extract_json(raw)
    assessment = validate_assessment(
        VulnerabilityAssessment.model_validate(parsed),
        ghidra_evidence,
    )
    reachability_note = (
        "The bounded graph is rooted at matched functions/Xrefs and does not prove or disprove entry-point reachability."
    )
    if reachability_note not in assessment.limitations:
        if len(assessment.limitations) >= 8:
            assessment.limitations[-1] = reachability_note
        else:
            assessment.limitations.append(reachability_note)
    return assessment.model_dump()
