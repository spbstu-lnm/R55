from __future__ import annotations

from typing import Any, Literal, TypedDict

from pydantic import BaseModel, Field


class ComponentCandidate(BaseModel):
    name: str
    ecosystem: str | None = None
    match_score: int = 0
    version_candidates: list[str] = Field(default_factory=list)
    matched_strings: list[str] = Field(default_factory=list)
    matched_imports: list[str] = Field(default_factory=list)
    matched_libraries: list[str] = Field(default_factory=list)
    matched_metadata: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)


class EvidenceItem(BaseModel):
    kind: str
    address: str | None = None
    description: str
    excerpt: str | None = None


class VulnerabilityAssessment(BaseModel):
    status: Literal["vulnerable", "not_vulnerable", "unknown"] = "unknown"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    vulnerable_code_present: bool | None = None
    fixed_code_present: bool | None = None
    reachable: bool | None = None
    summary: str
    reasoning: str = ""
    evidence: list[EvidenceItem] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    search_signature: str | None = None


class BSCAState(TypedDict, total=False):
    binary_path: str
    config: dict[str, Any]
    fingerprint_config: dict[str, Any]
    binary_info: dict[str, Any]
    component_candidates: list[dict[str, Any]]
    cve_lookup: dict[str, Any]
    ghidra_evidence: dict[str, Any]
    ghidra_offset: int
    refinement_iteration: int
    assessment: dict[str, Any]
    assessment_error: str | None
    report: dict[str, Any]
    output_path: str
    errors: list[str]
