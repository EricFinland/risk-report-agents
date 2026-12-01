"""Input and output models.

Input: the approved-findings document handed over after the human approval
gate (classification output plus each analyst decision). Output: the
prioritized-findings document that the reporting agent reads.

Models are strict: wrong types are rejected rather than coerced, unknown keys
are rejected, and every free-text field has a length cap.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

INPUT_SCHEMA_VERSION = "0.1.0"
OUTPUT_SCHEMA_VERSION = "0.1.0"

MAX_TEXT = 2000
MAX_SHORT = 256

Criticality = Literal["critical", "high", "medium", "low"]
Exposure = Literal["internet", "internal", "isolated"]
DataSensitivity = Literal["regulated", "confidential", "internal", "public"]
Confidence = Literal["high", "medium", "low"]
ExploitMaturity = Literal["active", "poc", "none", "unknown"]
ApprovalStatus = Literal["approved", "rejected", "pending"]
EvidenceSource = Literal["recon_summary", "analyst_note", "classification"]

Tier = Literal["Critical", "High", "Medium", "Low", "Needs more info"]
TIER_ORDER: tuple[Tier, ...] = ("Critical", "High", "Medium", "Low", "Needs more info")
GRADED_TIERS: tuple[Tier, ...] = ("Critical", "High", "Medium", "Low")

TextFlag = Literal["possible_prompt_injection", "truncated"]

_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CWE = re.compile(r"^CWE-\d{1,5}$")
_REF = re.compile(r"^[A-Za-z0-9_.\[\]-]{1,128}$")


class _Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


def _check_id(value: str) -> str:
    if not _ID.match(value):
        raise ValueError(f"invalid identifier {value!r}")
    return value


# --------------------------------------------------------------------------
# Input: approved findings (from classification, after the human gate)
# --------------------------------------------------------------------------


class Engagement(_Strict):
    id: str
    name: str = Field(max_length=MAX_SHORT)
    client: str = Field(max_length=MAX_SHORT)
    window_start: str = Field(max_length=32)
    window_end: str = Field(max_length=32)
    in_scope: list[str] = Field(max_length=256)
    out_of_scope: list[str] = Field(default_factory=list, max_length=256)
    rules_of_engagement: str = Field(max_length=MAX_TEXT)
    data_classification: Literal["synthetic"]

    _id = field_validator("id")(_check_id)

    @field_validator("in_scope", "out_of_scope")
    @classmethod
    def _networks(cls, values: list[str]) -> list[str]:
        for value in values:
            ipaddress.ip_network(value, strict=False)
        return values


class Source(_Strict):
    recon_summary: str = Field(max_length=MAX_SHORT)
    scan_id: str = Field(max_length=MAX_SHORT)
    classification_run_id: str = Field(max_length=MAX_SHORT)


class Asset(_Strict):
    id: str
    ip: str
    hostname: str | None = Field(default=None, max_length=MAX_SHORT)
    role: str = Field(max_length=MAX_SHORT)
    business_owner: str = Field(max_length=MAX_SHORT)
    criticality: Criticality
    exposure: Exposure
    data_sensitivity: DataSensitivity
    data_types: list[str] = Field(default_factory=list, max_length=32)

    _id = field_validator("id")(_check_id)

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        ipaddress.ip_address(value)
        return value


class Cvss(_Strict):
    version: Literal["3.1"]
    base_score: float = Field(ge=0.0, le=10.0)
    vector: str = Field(max_length=MAX_SHORT)


class Evidence(_Strict):
    source: EvidenceSource
    ref: str
    text: str = Field(max_length=MAX_TEXT)

    @field_validator("ref")
    @classmethod
    def _ref(cls, value: str) -> str:
        # References are identifiers or paths like hosts[1].open_ports[0], never prose.
        if not _REF.match(value):
            raise ValueError(f"invalid evidence ref {value!r}")
        return value


class Approval(_Strict):
    status: ApprovalStatus
    approver: str | None = Field(default=None, max_length=MAX_SHORT)
    decided_at: str | None = Field(default=None, max_length=64)
    comment: str | None = Field(default=None, max_length=MAX_TEXT)
    escalation_reason: str | None = Field(default=None, max_length=MAX_TEXT)

    @model_validator(mode="after")
    def _decided(self) -> Approval:
        if self.status != "pending" and not (self.approver and self.decided_at):
            raise ValueError("an approved or rejected finding needs approver and decided_at")
        if self.escalation_reason is not None and self.status != "approved":
            raise ValueError("escalation_reason is only allowed on approved findings")
        return self


class Finding(_Strict):
    id: str
    title: str = Field(max_length=MAX_SHORT)
    description: str = Field(max_length=MAX_TEXT)
    category: str = Field(max_length=MAX_SHORT)
    cwe: str | None = None
    asset_id: str
    port: int | None = Field(default=None, ge=0, le=65535)
    protocol: Literal["tcp", "udp"] | None = None
    service: str | None = Field(default=None, max_length=MAX_SHORT)
    cvss: Cvss | None
    cve_ids: list[str] = Field(default_factory=list, max_length=64)
    classification_confidence: Confidence
    confidence_note: str | None = Field(default=None, max_length=MAX_TEXT)
    exploit_maturity: ExploitMaturity
    evidence: list[Evidence] = Field(max_length=64)
    approval: Approval

    _id = field_validator("id")(_check_id)

    @field_validator("cwe")
    @classmethod
    def _cwe(cls, value: str | None) -> str | None:
        if value is not None and not _CWE.match(value):
            raise ValueError(f"invalid CWE id {value!r}")
        return value

    @field_validator("cve_ids")
    @classmethod
    def _cves(cls, values: list[str]) -> list[str]:
        for value in values:
            if not _CVE.match(value):
                raise ValueError(f"invalid CVE id {value!r}")
        return values


class ApprovedFindings(_Strict):
    schema_version: Literal["0.1.0"]
    engagement: Engagement
    source: Source
    assets: list[Asset] = Field(max_length=4096)
    findings: list[Finding] = Field(max_length=4096)

    @model_validator(mode="after")
    def _references(self) -> ApprovedFindings:
        asset_ids = [asset.id for asset in self.assets]
        if len(asset_ids) != len(set(asset_ids)):
            raise ValueError("asset ids must be unique")
        finding_ids = [finding.id for finding in self.findings]
        if len(finding_ids) != len(set(finding_ids)):
            raise ValueError("finding ids must be unique")
        known = set(asset_ids)
        for finding in self.findings:
            if finding.asset_id not in known:
                raise ValueError(
                    f"finding {finding.id} references unknown asset {finding.asset_id}"
                )
        return self

    def asset(self, asset_id: str) -> Asset:
        for asset in self.assets:
            if asset.id == asset_id:
                return asset
        raise KeyError(asset_id)


# --------------------------------------------------------------------------
# Output: prioritized findings
# --------------------------------------------------------------------------


class RationaleItem(_Strict):
    factor: str
    effect: str
    detail: str
    evidence: list[str]


class BusinessImpact(_Strict):
    level: Literal["severe", "significant", "moderate", "limited"]
    impact_types: list[Literal["confidentiality", "integrity", "availability"]]
    summary: str


class AssetRef(_Strict):
    id: str
    ip: str
    hostname: str | None
    role: str
    business_owner: str
    criticality: Criticality
    exposure: Exposure
    data_sensitivity: DataSensitivity
    data_types: list[str]


class EvidenceOut(_Strict):
    source: EvidenceSource
    ref: str
    text: str
    flags: list[TextFlag]


class PrioritizedFinding(_Strict):
    rank: int = Field(ge=1)
    finding_id: str
    title: str
    title_flags: list[TextFlag]
    description: str
    description_flags: list[TextFlag]
    category: str
    cwe: str | None
    cve_ids: list[str]
    asset: AssetRef
    port: int | None
    protocol: Literal["tcp", "udp"] | None
    service: str | None
    tier: Tier
    computed_tier: Tier | None
    base_score: float | None
    priority_score: float | None
    classification_confidence: Confidence
    confidence_note: str | None
    exploit_maturity: ExploitMaturity
    needs_more_info: list[str]
    escalation: str | None
    rationale: list[RationaleItem]
    business_impact: BusinessImpact
    evidence: list[EvidenceOut]
    approved_by: str
    approved_at: str


class ExcludedFinding(_Strict):
    finding_id: str
    status: Literal["rejected", "pending"]
    reason: str


class TierCount(_Strict):
    tier: Tier
    count: int


class PrioritizedFindings(_Strict):
    schema_version: Literal["0.1.0"]
    generated_at: str
    rubric_version: str
    input_sha256: str
    engagement: Engagement
    source: Source
    tier_counts: list[TierCount]
    findings: list[PrioritizedFinding]
    excluded: list[ExcludedFinding]
