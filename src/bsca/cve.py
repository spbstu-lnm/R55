from __future__ import annotations

import os
from typing import Any

import httpx


def _cpe_matches(configurations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    fields = (
        "criteria", "vulnerable", "versionStartIncluding", "versionStartExcluding",
        "versionEndIncluding", "versionEndExcluding",
    )
    matches: dict[tuple[Any, ...], dict[str, Any]] = {}

    def visit(value: Any) -> None:
        if isinstance(value, list):
            for child in value:
                visit(child)
        elif isinstance(value, dict):
            for entry in value.get("cpeMatch", []):
                if isinstance(entry, dict):
                    selected = {key: entry[key] for key in fields if key in entry}
                    if selected:
                        matches[tuple(selected.items())] = selected
            for key, child in value.items():
                if key != "cpeMatch":
                    visit(child)

    visit(configurations)
    return list(matches.values())


def _parse_cve_item(item: dict[str, Any]) -> dict[str, Any]:
    cve = item.get("cve", item)
    descriptions = cve.get("descriptions", [])
    description = next(
        (entry.get("value", "") for entry in descriptions if entry.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "",
    )
    references = [
        entry.get("url")
        for entry in cve.get("references", [])
        if entry.get("url")
    ]
    return {
        "id": cve.get("id"),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": description,
        "weaknesses": cve.get("weaknesses", []),
        "metrics": cve.get("metrics", {}),
        "cpe_matches": _cpe_matches(cve.get("configurations", [])),
        "references": references[:20],
    }


async def lookup_cves(
    candidates: list[dict[str, Any]],
    target_cve: str | None,
) -> dict[str, Any]:
    base_url = os.getenv(
        "NVD_API_URL",
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
    )
    api_key = os.getenv("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    queries: list[tuple[str, dict[str, str]]] = []

    if target_cve:
        queries.append(("target", {"cveId": target_cve}))
    else:
        for candidate in candidates[:3]:
            queries.append(
                (
                    f"component:{candidate['name']}",
                    {"keywordSearch": candidate["name"]},
                )
            )

    if not queries:
        return {
            "status": "not_queried",
            "records": [],
            "reason": "No target CVE or identified component candidate.",
        }

    records: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    async with httpx.AsyncClient(timeout=20.0, headers=headers) as client:
        for label, params in queries:
            try:
                response = await client.get(base_url, params=params)
                response.raise_for_status()
                payload = response.json()
                for item in payload.get("vulnerabilities", []):
                    parsed = _parse_cve_item(item)
                    cve_id = parsed.get("id")
                    if cve_id:
                        records[cve_id] = parsed
            except (httpx.HTTPError, ValueError) as exc:
                errors.append(f"{label}: {type(exc).__name__}: {exc}")

    return {
        "status": "ok" if records else ("error" if errors else "empty"),
        "records": list(records.values()),
        "queries": [{"label": label, "parameters": params} for label, params in queries],
        "errors": errors,
    }
