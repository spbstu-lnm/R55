from __future__ import annotations

from typing import Any

from .schemas import ComponentCandidate


def _matches(patterns: list[str], values: list[str]) -> list[str]:
    normalized_values = [(value, value.casefold()) for value in values]
    hits: list[str] = []
    for pattern in patterns:
        needle = str(pattern).casefold()
        if not needle:
            continue
        if any(needle in value for _, value in normalized_values):
            hits.append(str(pattern))
    return hits


def identify_components(
    binary_info: dict[str, Any],
    fingerprint_config: dict[str, Any],
) -> list[dict[str, Any]]:
    strings = [str(value) for value in binary_info.get("strings", [])]
    imports = [str(value) for value in binary_info.get("imports", [])]
    candidates: list[ComponentCandidate] = []

    for fingerprint in fingerprint_config.get("components", []):
        name = str(fingerprint.get("name", "")).strip()
        if not name:
            continue

        matched_strings = _matches(
            list(fingerprint.get("match_any_strings", [])), strings
        )
        matched_imports = _matches(
            list(fingerprint.get("match_any_imports", [])), imports
        )
        score = len(matched_strings) + len(matched_imports)
        if score == 0:
            continue

        versions: list[str] = []
        version_evidence: list[str] = []
        for signature in fingerprint.get("version_signatures", []):
            version = str(signature.get("version", "")).strip()
            if not version:
                continue
            version_strings = _matches(list(signature.get("strings", [])), strings)
            version_imports = _matches(list(signature.get("imports", [])), imports)
            require_all = bool(signature.get("require_all", False))
            marker_count = len(signature.get("strings", [])) + len(signature.get("imports", []))
            hits = len(version_strings) + len(version_imports)
            matched = hits == marker_count if require_all and marker_count else hits > 0
            if matched:
                versions.append(version)
                version_evidence.extend(
                    [f"version:{version}:string:{value}" for value in version_strings]
                    + [f"version:{version}:import:{value}" for value in version_imports]
                )

        candidates.append(
            ComponentCandidate(
                name=name,
                ecosystem=fingerprint.get("ecosystem"),
                match_score=score,
                version_candidates=sorted(set(versions)),
                matched_strings=matched_strings,
                matched_imports=matched_imports,
                evidence=[
                    *[f"string:{value}" for value in matched_strings],
                    *[f"import:{value}" for value in matched_imports],
                    *version_evidence,
                ],
            )
        )

    return [candidate.model_dump() for candidate in sorted(candidates, key=lambda item: item.match_score, reverse=True)]
