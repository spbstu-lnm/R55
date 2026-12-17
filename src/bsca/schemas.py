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
    kind: str = Field(max_length=40)
    address: str | None = None
    description: str = Field(max_length=300)
    excerpt: str | None = Field(default=None, max_length=500)


class VulnerabilityAssessment(BaseModel):
    status: Literal["vulnerable", "not_vulnerable", "unknown"] = "unknown"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    vulnerable_code_present: bool | None = None
    fixed_code_present: bool | None = None
    reachable: bool | None = None
    summary: str = Field(max_length=500)
    reasoning: str = Field(default="", max_length=1500)
    evidence: list[EvidenceItem] = Field(default_factory=list, max_length=4)
    limitations: list[str] = Field(default_factory=list, max_length=8)
    search_signature: str | None = Field(default=None, max_length=512)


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
