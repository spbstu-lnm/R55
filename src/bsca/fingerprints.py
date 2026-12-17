from __future__ import annotations

import re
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
    libraries = [str(value) for value in binary_info.get("libraries", [])]
    version_metadata = binary_info.get("version_metadata", {})
    metadata_values = [
        f"{key}={value}" for key, value in version_metadata.items()
    ] if isinstance(version_metadata, dict) else []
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
        matched_libraries = _matches(
            list(fingerprint.get("match_any_libraries", [])), libraries
        )
        matched_metadata = _matches(
            list(fingerprint.get("match_any_metadata", [])), metadata_values
        )
        score = (
            len(matched_strings) + len(matched_imports)
            + len(matched_libraries) + len(matched_metadata)
        )
        if score == 0:
            continue

        versions: list[str] = []
        version_evidence: list[str] = []

        # A version is a candidate only when it appears in a component-specific
        # context, not merely because an unrelated semver-like string exists.
        for pattern in fingerprint.get("version_patterns", []):
            expression = str(pattern.get("regex", ""))
            group = int(pattern.get("group", 1))
            if not expression:
                continue
            compiled = re.compile(expression)
            for value in strings:
                match = compiled.search(value)
                if not match:
                    continue
                try:
                    version = match.group(group)
                except IndexError as exc:
                    raise ValueError(
                        f"Invalid version pattern group {group}: {expression}"
                    ) from exc
                if version:
                    versions.append(version)
                    version_evidence.append(
                        f"version:{version}:pattern:{expression}:string:{value}"
                    )

        for signature in fingerprint.get("version_signatures", []):
            version = str(signature.get("version", "")).strip()
            if not version:
                continue
            version_strings = _matches(list(signature.get("strings", [])), strings)
            version_imports = _matches(list(signature.get("imports", [])), imports)
            version_libraries = _matches(list(signature.get("libraries", [])), libraries)
            version_metadata = _matches(list(signature.get("metadata", [])), metadata_values)
            require_all = bool(signature.get("require_all", False))
            marker_count = (
                len(signature.get("strings", []))
                + len(signature.get("imports", []))
                + len(signature.get("libraries", []))
                + len(signature.get("metadata", []))
            )
            hits = (
                len(version_strings) + len(version_imports)
                + len(version_libraries) + len(version_metadata)
            )
            matched = hits == marker_count if require_all and marker_count else hits > 0
            if matched:
                versions.append(version)
                version_evidence.extend(
                    [f"version:{version}:string:{value}" for value in version_strings]
                    + [f"version:{version}:import:{value}" for value in version_imports]
                    + [f"version:{version}:library:{value}" for value in version_libraries]
                    + [f"version:{version}:metadata:{value}" for value in version_metadata]
                )

        candidates.append(
            ComponentCandidate(
                name=name,
                ecosystem=fingerprint.get("ecosystem"),
                match_score=score,
                version_candidates=sorted(set(versions)),
                matched_strings=matched_strings,
                matched_imports=matched_imports,
                matched_libraries=matched_libraries,
                matched_metadata=matched_metadata,
                evidence=[
                    *[f"string:{value}" for value in matched_strings],
                    *[f"import:{value}" for value in matched_imports],
                    *[f"library:{value}" for value in matched_libraries],
                    *[f"metadata:{value}" for value in matched_metadata],
                    *version_evidence,
                ],
            )
        )

    return [candidate.model_dump() for candidate in sorted(candidates, key=lambda item: item.match_score, reverse=True)]
