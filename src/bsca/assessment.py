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
- GhidraMCP get_function_calls returns a one-level caller list in this pipeline, not a complete path from an entry point.
- Do not set reachable=true from a one-level caller list alone. Use null unless an explicit entry-point path is provided in the observations.
- Return one JSON object with keys: status, confidence, vulnerable_code_present,
  fixed_code_present, reachable, summary, reasoning, evidence, limitations,
  search_signature. status must be vulnerable, not_vulnerable, or unknown.
- Each evidence item must have kind, address (or null), description, and excerpt (or null).
- Keep confidence conservative. Empty evidence means status must be unknown.
"""


def _content_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    return json.dumps(content, ensure_ascii=False)


def _extract_json(text: str) -> dict[str, Any]:
    cleaned = text.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        value = json.loads(cleaned)
        if isinstance(value, dict):
            return value
    except json.JSONDecodeError:
        pass

    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start >= 0 and end > start:
        value = json.loads(cleaned[start : end + 1])
        if isinstance(value, dict):
            return value
    raise ValueError("LLM response does not contain a valid JSON object")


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

    if assessment.reachable is True:
        assessment.reachable = None
        assessment.limitations.append(
            "A one-level caller list does not prove a path from a program entry point."
        )

    return assessment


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
                "Configure CVE-specific string/function hints or verify that the target is open in Ghidra.",
                "No semantic conclusion can be derived from binary metadata alone.",
            ],
        ).model_dump()

    user_payload = {
        "application": config.get("application"),
        "analyst_context": config.get("analyst_context", ""),
        "target_cve": config.get("target_cve"),
        "binary": {
            key: value
            for key, value in binary_info.items()
            if key not in {"strings"}
        },
        "component_candidates": component_candidates,
        "cve_records": cve_lookup.get("records", []),
        "ghidra_observations": {
            "program_info": ghidra_evidence.get("program_info"),
            "imports": ghidra_evidence.get("imports", {}),
            "matched_strings": ghidra_evidence.get("matched_strings", []),
            "decompiled_functions": ghidra_evidence.get("decompiled_functions", []),
            "tool_calls": ghidra_evidence.get("tool_calls", []),
        },
    }

    response = await llm.ainvoke(
        [
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(
                content=(
                    "Assess whether the selected CVE's vulnerable or fixed implementation "
                    "is present in this binary. Return JSON only.\n\n"
                    + json.dumps(user_payload, ensure_ascii=False, default=str)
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
    assessment.limitations.append(
        "GhidraMCP caller data is one level deep; full reachability from a program entry point "
        "was not established by this workflow."
    )
    return assessment.model_dump()
