from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import httpx2 as httpx_transport
except ImportError:
    # Compatibility with OpenAI SDK releases that still use legacy HTTPX.
    import httpx as httpx_transport

from dotenv import load_dotenv
from langchain_mcp_adapters.client import MultiServerMCPClient
from langchain_openai import ChatOpenAI
from langgraph.graph import END, START, StateGraph

from .assessment import assess_with_llm
from .cve import lookup_cves
from .extract import extract_binary
from .fingerprints import identify_components
from .ghidra import GhidraEvidenceCollector
from .schemas import BSCAState, VulnerabilityAssessment


def _read_json(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return value


def _merge_unique_records(
    old_records: Any,
    new_records: Any,
    key_fields: tuple[str, ...],
) -> list[dict[str, Any]]:
    """Merge record lists while preserving first-seen order."""
    result: list[dict[str, Any]] = []
    seen_records: set[tuple[str, ...]] = set()
    for item in list(old_records or []) + list(new_records or []):
        if not isinstance(item, dict):
            continue
        key = tuple(str(item.get(field, "")).casefold() for field in key_fields)
        if key not in seen_records:
            seen_records.add(key)
            result.append(item)
    return result


def _decompilation_length(entry: dict[str, Any]) -> int:
    value = entry.get("decompilation")
    if isinstance(value, str):
        return len(value)
    if isinstance(value, dict):
        for key in ("code", "pseudocode", "decompilation"):
            code = value.get(key)
            if isinstance(code, str):
                return len(code)
    return 0


def _merge_decompiled_functions(
    old_functions: Any,
    new_functions: Any,
) -> list[dict[str, Any]]:
    """Preserve order while upgrading entries with targeted priority evidence."""
    result = [
        item for item in list(old_functions or []) if isinstance(item, dict)
    ]
    positions: dict[str, int] = {}
    for index, item in enumerate(result):
        address = str(item.get("address", "")).strip().casefold().removeprefix("0x")
        if address:
            positions.setdefault(address, index)

    for item in list(new_functions or []):
        if not isinstance(item, dict):
            continue
        address = str(item.get("address", "")).strip().casefold().removeprefix("0x")
        if not address or address not in positions:
            if address:
                positions[address] = len(result)
            result.append(item)
            continue

        index = positions[address]
        previous = result[index]
        new_priority = item.get("priority") is True
        old_priority = previous.get("priority") is True
        if (
            (new_priority and not old_priority)
            or (
                new_priority == old_priority
                and _decompilation_length(item) > _decompilation_length(previous)
            )
        ):
            result[index] = item
    return result


def _merge_addresses(old_addresses: Any, new_addresses: Any) -> list[str]:
    """Merge hexadecimal address lists, ignoring case and optional 0x prefixes."""
    result: list[str] = []
    seen: set[str] = set()
    for address in list(old_addresses or []) + list(new_addresses or []):
        if not isinstance(address, str) or not address.strip():
            continue
        key = address.strip().casefold().removeprefix("0x")
        if key not in seen:
            seen.add(key)
            result.append(address)
    return result


def _merge_call_graphs(
    old_graph: dict[str, Any] | None,
    new_graph: dict[str, Any] | None,
) -> dict[str, Any]:
    """Aggregate graph evidence across refinement passes without misreporting counts."""
    old = old_graph if isinstance(old_graph, dict) else {}
    new = new_graph if isinstance(new_graph, dict) else {}
    merged = dict(old)
    merged["roots"] = _merge_addresses(old.get("roots", []), new.get("roots", []))
    merged["edges"] = _merge_unique_records(
        old.get("edges", []),
        new.get("edges", []),
        ("source_address", "target_address", "call_site"),
    )

    has_visited_addresses = (
        "visited_function_addresses" in old
        or "visited_function_addresses" in new
    )
    if has_visited_addresses:
        visited = _merge_addresses(
            old.get("visited_function_addresses", []),
            new.get("visited_function_addresses", []),
        )
        merged["visited_function_addresses"] = visited
        merged["visited_function_count"] = len(visited)
    else:
        merged["visited_function_count"] = max(
            int(old.get("visited_function_count", 0)),
            int(new.get("visited_function_count", 0)),
        )

    merged["collection_passes"] = (
        int(old.get("collection_passes", 0))
        + int(new.get("collection_passes", 0))
    )
    merged["max_depth"] = max(
        int(old.get("max_depth", 0)),
        int(new.get("max_depth", 0)),
    )
    merged["truncated"] = bool(
        old.get("truncated", False) or new.get("truncated", False)
    )
    return merged


def _should_refine_assessment(state: BSCAState) -> bool:
    """Refine only a valid unknown verdict, never an LLM/API/schema failure."""
    if state.get("assessment_error"):
        return False
    assessment = state.get("assessment", {})
    evidence = state.get("ghidra_evidence", {})
    iteration = state.get("refinement_iteration", 0)
    config = state.get("config", {})
    max_iterations = int(config.get("max_refinement_iterations", 2))
    return bool(
        assessment.get("status") == "unknown"
        and evidence.get("has_more_functions")
        and iteration <= max_iterations
        and evidence.get("status") != "unavailable"
    )


def _llm_timeout(config: dict[str, Any]) -> Any:
    """Allow long model generation while bounding other HTTP operations.

    Use the same HTTPX family as the installed OpenAI SDK. Newer SDK releases
    use HTTPX2, while older releases still use the original HTTPX package.
    """
    read_timeout = config.get("llm_read_timeout_seconds")
    return httpx_transport.Timeout(
        timeout=None,
        connect=float(config.get("llm_connect_timeout_seconds", 10)),
        read=None if read_timeout is None else float(read_timeout),
        write=float(config.get("llm_write_timeout_seconds", 60)),
        pool=float(config.get("llm_pool_timeout_seconds", 10)),
    )


def _llm_response_format(config: dict[str, Any]) -> dict[str, Any] | None:
    """Build the JSON Schema response format supported by LM Studio."""
    if not config.get("llm_json_mode", True):
        return None
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "vulnerability_assessment",
            "schema": VulnerabilityAssessment.model_json_schema(),
        },
    }


def _exception_details(exc: Exception) -> str:
    """Preserve provider error details that may be omitted from str(exc)."""
    details = str(exc)
    body = getattr(exc, "body", None)
    if body is not None and str(body) not in details:
        details = f"{details}; body={body}"

    response = getattr(exc, "response", None)
    if response is not None:
        status = getattr(response, "status_code", None)
        try:
            response_text = response.text
        except Exception:
            response_text = None
        if status is not None:
            details = f"{details}; http_status={status}"
        if response_text and response_text not in details:
            details = f"{details}; response={response_text[:2000]}"

    return details[:4000]


async def build_pipeline(
    config_path: str,
    fingerprints_path: str,
) -> tuple[Any, Any]:
    load_dotenv()
    config = _read_json(config_path)
    fingerprint_config = _read_json(fingerprints_path)

    base_url = os.getenv("LMSTUDIO_BASE_URL", "http://127.0.0.1:1234/v1")
    model_name = os.getenv("LMSTUDIO_MODEL", "local-model")
    api_key = os.getenv("LMSTUDIO_API_KEY", "lm-studio")
    ghidra_url = os.getenv("GHIDRA_MCP_URL", "http://127.0.0.1:8081/mcp")

    llm = ChatOpenAI(
        model=model_name,
        base_url=base_url,
        api_key=api_key,
        temperature=0,
        timeout=_llm_timeout(config),
        max_retries=int(config.get("llm_max_retries", 0)),
        max_tokens=int(config.get("llm_max_output_tokens", 16384)),
    )
    response_format = _llm_response_format(config)
    if response_format is not None:
        llm = llm.bind(response_format=response_format)

    mcp_client = MultiServerMCPClient(
        {
            "ghidra": {
                "transport": "http",
                "url": ghidra_url,
            }
        }
    )
    mcp_initialization_error: str | None = None
    try:
        mcp_tools = await mcp_client.get_tools()
    except Exception as exc:
        mcp_tools = []
        mcp_initialization_error = f"{type(exc).__name__}: {exc}"

    collector = GhidraEvidenceCollector(
        mcp_client,
        mcp_tools,
        initialization_error=mcp_initialization_error,
    )

    async def extract_node(state: BSCAState) -> dict[str, Any]:
        return {"binary_info": extract_binary(state["binary_path"]), "errors": []}

    async def identify_node(state: BSCAState) -> dict[str, Any]:
        candidates = identify_components(
            state["binary_info"],
            state["fingerprint_config"],
        )
        return {"component_candidates": candidates}

    async def cve_node(state: BSCAState) -> dict[str, Any]:
        result = await lookup_cves(
            state.get("component_candidates", []),
            state.get("config", {}).get("target_cve"),
        )
        return {"cve_lookup": result}

    async def ghidra_node(state: BSCAState) -> dict[str, Any]:
        try:
            evidence = await collector.collect(
                state["config"],
                state.get("component_candidates", []),
                offset=state.get("ghidra_offset", 0),
                expected_sha256=state.get("binary_info", {}).get("sha256"),
                cve_lookup=state.get("cve_lookup", {}),
            )
            return {"ghidra_evidence": evidence}
        except Exception as exc:
            errors = list(state.get("errors", []))
            errors.append(f"GhidraMCP: {type(exc).__name__}: {exc}")
            return {
                "ghidra_evidence": {
                    "status": "unavailable",
                    "error": f"{type(exc).__name__}: {exc}",
                    "tool_calls": list(collector.calls),
                    "decompiled_functions": [],
                },
                "errors": errors,
            }

    async def assessment_node(state: BSCAState) -> dict[str, Any]:
        iteration = state.get("refinement_iteration", 0) + 1
        assessment_error: str | None = None
        errors = list(state.get("errors", []))
        try:
            assessment = await assess_with_llm(
                llm,
                state["binary_info"],
                state.get("component_candidates", []),
                state.get("cve_lookup", {}),
                state.get("ghidra_evidence", {}),
                state["config"],
            )
        except Exception as exc:
            assessment_error = f"{type(exc).__name__}: {_exception_details(exc)}"
            errors.append(f"LLM assessment: {assessment_error}")
            assessment = {
                "status": "unknown",
                "confidence": 0.0,
                "vulnerable_code_present": None,
                "fixed_code_present": None,
                "reachable": None,
                "summary": "LLM assessment failed; no vulnerability verdict was produced.",
                "reasoning": "",
                "evidence": [],
                "limitations": [assessment_error],
                "search_signature": None,
            }
        return {
            "assessment": assessment,
            "refinement_iteration": iteration,
            "assessment_error": assessment_error,
            "errors": errors,
        }

    async def refine_node(state: BSCAState) -> dict[str, Any]:
        previous = state.get("ghidra_evidence", {})
        next_offset = int(previous.get("next_offset", state.get("ghidra_offset", 0)))
        try:
            evidence = await collector.collect(
                state["config"],
                state.get("component_candidates", []),
                offset=next_offset,
                expected_sha256=state.get("binary_info", {}).get("sha256"),
                cve_lookup=state.get("cve_lookup", {}),
            )
        except Exception as exc:
            errors = list(state.get("errors", []))
            errors.append(f"GhidraMCP refinement: {type(exc).__name__}: {exc}")
            merged = dict(previous)
            merged["has_more_functions"] = False
            merged["refinement_error"] = f"{type(exc).__name__}: {exc}"
            return {"ghidra_evidence": merged, "errors": errors}

        merged = dict(previous)
        merged["function_page"] = evidence.get("function_page", [])
        merged["decompiled_functions"] = _merge_decompiled_functions(
            previous.get("decompiled_functions", []),
            evidence.get("decompiled_functions", []),
        )
        merged["next_offset"] = evidence.get("next_offset", next_offset)
        merged["has_more_functions"] = evidence.get("has_more_functions", False)
        merged["tool_calls"] = list(previous.get("tool_calls", [])) + evidence.get("tool_calls", [])

        merged["matched_strings"] = _merge_unique_records(
            previous.get("matched_strings", []),
            evidence.get("matched_strings", []),
            ("address", "value"),
        )
        merged["matched_functions"] = _merge_unique_records(
            previous.get("matched_functions", []),
            evidence.get("matched_functions", []),
            ("address", "name"),
        )
        merged["xref_matches"] = _merge_unique_records(
            previous.get("xref_matches", []),
            evidence.get("xref_matches", []),
            ("target_address",),
        )
        old_graph = previous.get("call_graph", {})
        new_graph = evidence.get("call_graph", {})
        if isinstance(old_graph, dict) or isinstance(new_graph, dict):
            merged["call_graph"] = _merge_call_graphs(old_graph, new_graph)
        merged["call_graph_errors"] = _merge_unique_records(
            previous.get("call_graph_errors", []),
            evidence.get("call_graph_errors", []),
            ("address", "error"),
        )
        merged["decompilation_errors"] = _merge_unique_records(
            previous.get("decompilation_errors", []),
            evidence.get("decompilation_errors", []),
            ("address", "error"),
        )
        return {
            "ghidra_evidence": merged,
            "ghidra_offset": next_offset,
        }

    def should_refine(state: BSCAState) -> str:
        return "refine" if _should_refine_assessment(state) else "report"

    async def report_node(state: BSCAState) -> dict[str, Any]:
        report = {
            "schema_version": 1,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "binary": state.get("binary_info", {}),
            "application": state.get("config", {}).get("application"),
            "target_cve": state.get("config", {}).get("target_cve"),
            "component_candidates": state.get("component_candidates", []),
            "cve_lookup": state.get("cve_lookup", {}),
            "ghidra": state.get("ghidra_evidence", {}),
            "assessment": state.get("assessment", {
                "status": "unknown",
                "summary": "Assessment was not completed.",
            }),
            "errors": state.get("errors", []),
            "assessment_error": state.get("assessment_error"),
            "iterations": state.get("refinement_iteration", 0),
        }
        output_dir = Path(state.get("output_path", "reports"))
        output_dir.mkdir(parents=True, exist_ok=True)
        sha = state.get("binary_info", {}).get("sha256", "unknown")
        destination = output_dir / f"{sha}.json"
        destination.write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str),
            encoding="utf-8",
        )
        return {"report": report, "output_path": str(destination)}

    graph = StateGraph(BSCAState)
    graph.add_node("extract", extract_node)
    graph.add_node("identify", identify_node)
    graph.add_node("cve_lookup", cve_node)
    graph.add_node("ghidra", ghidra_node)
    graph.add_node("assess", assessment_node)
    graph.add_node("refine", refine_node)
    graph.add_node("report", report_node)

    graph.add_edge(START, "extract")
    graph.add_edge("extract", "identify")
    graph.add_edge("identify", "cve_lookup")
    graph.add_edge("cve_lookup", "ghidra")
    graph.add_edge("ghidra", "assess")
    graph.add_conditional_edges(
        "assess",
        should_refine,
        {"refine": "refine", "report": "report"},
    )
    graph.add_edge("refine", "assess")
    graph.add_edge("report", END)

    return graph.compile(), mcp_client
