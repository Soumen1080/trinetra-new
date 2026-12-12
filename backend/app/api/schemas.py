"""Request and response contracts generated into the Phase-9 client."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from app.models.enums import (
    BusinessCriticality,
    DataClassification,
    ExposureLevel,
    ResourceScenario,
    ScannerKind,
    ScanStatus,
    ScanTargetKind,
    UserRole,
)
from app.schemas.common import TrinetraModel
from app.schemas.context import RetentionEvidence
from app.schemas.scan import CoverageStats


class TokenRequest(TrinetraModel):
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(TrinetraModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    csrf_token: str
    user: UserResponse


class SessionResponse(TrinetraModel):
    """Cookie-session restoration without exposing a long-lived access token."""

    csrf_token: str
    user: UserResponse


class UserResponse(TrinetraModel):
    id: str
    username: str
    email: str | None = None
    role: UserRole
    is_active: bool


class UserProvisionRequest(TrinetraModel):
    username: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=1024)
    email: str | None = Field(default=None, max_length=320)
    role: UserRole = UserRole.VIEWER
    project_ids: list[str] = Field(default_factory=list)


class UserUpdateRequest(TrinetraModel):
    role: UserRole | None = None
    is_active: bool | None = None


class ProjectCreateRequest(TrinetraModel):
    name: str = Field(min_length=1, max_length=255)
    tenant_id: str = Field(min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=10_000)


class ProjectResponse(TrinetraModel):
    id: str
    tenant_id: str
    name: str
    description: str | None = None


class ScanCreateRequest(TrinetraModel):
    target_kind: ScanTargetKind
    target_identifier: str = Field(min_length=1, max_length=1024)
    target_reference: str | None = Field(default=None, max_length=255)
    display_name: str | None = Field(default=None, max_length=255)
    application_id: str | None = None
    scanners: list[ScannerKind] = Field(default_factory=list)

    @field_validator("target_identifier")
    @classmethod
    def _reject_control_characters(cls, value: str) -> str:
        if any(ord(character) < 32 for character in value):
            raise ValueError("target_identifier contains control characters")
        if not value.strip():
            raise ValueError("Choose a target.")
        return value.strip()


class ScanResponse(TrinetraModel):
    coverage: CoverageStats | None = None
    engines: list[str] = Field(default_factory=list)
    engine_versions: dict[str, str] = Field(default_factory=dict)
    application_id: str | None = None
    id: str
    project_id: str | None = None
    target_kind: ScanTargetKind
    target_identifier: str
    target_reference: str | None = None
    display_name: str | None = None
    status: ScanStatus
    started_at: datetime | None = None
    finished_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    artefact_count: int = 0
    errors: list[dict[str, Any]] = Field(default_factory=list)


class PageMeta(TrinetraModel):
    offset: int = Field(ge=0)
    limit: int = Field(ge=1)
    total: int = Field(ge=0)


class ScanListResponse(TrinetraModel):
    items: list[ScanResponse]
    page: PageMeta


class ScanProgressResponse(TrinetraModel):
    sequence: int
    percent: float = Field(ge=0, le=100)
    stage: str
    counts: dict[str, int] = Field(default_factory=dict)
    message: str | None = None
    created_at: datetime


class ArtefactListItem(TrinetraModel):
    confidentiality_years: int | None = None
    data_classification: str | None = None
    exposure: str | None = None
    context_reason: str | None = None
    id: str
    scan_id: str
    application_id: str | None = None
    name: str
    type: str
    algorithm: str | None = None
    key_size_bits: int | None = None
    location: str | None = None
    discovered_by: str
    quantum_vulnerability: str
    risk_score: float | None = None
    priority: str = "none"
    assessment_status: str | None = None
    recommendation: str | None = None
    review_status: str | None = None
    review_owner: str | None = None
    review_reason: str | None = None


class ArtefactFacets(TrinetraModel):
    type: dict[str, int] = Field(default_factory=dict)
    priority: dict[str, int] = Field(default_factory=dict)
    application: dict[str, int] = Field(default_factory=dict)
    algorithm: dict[str, int] = Field(default_factory=dict)
    quantum_status: dict[str, int] = Field(default_factory=dict)
    scanner: dict[str, int] = Field(default_factory=dict)


class ArtefactListResponse(TrinetraModel):
    items: list[ArtefactListItem]
    page: PageMeta
    facets: ArtefactFacets
    scan_status: ScanStatus | None = None
    partial_results: bool = False


class BulkReviewRequest(TrinetraModel):
    artefact_ids: list[str] = Field(min_length=1, max_length=1_000)
    action: Literal["accept_risk", "assign_owner", "false_positive", "clear"]
    owner: str | None = Field(default=None, max_length=255)
    reason: str | None = Field(default=None, max_length=10_000)

    @field_validator("artefact_ids")
    @classmethod
    def _unique_ids(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("artefact_ids must not contain duplicates")
        return value

    @field_validator("reason")
    @classmethod
    def _reason_for_disposition(cls, value: str | None, info: Any) -> str | None:
        if info.data.get("action") in {"accept_risk", "false_positive"} and not value:
            raise ValueError(
                "A reason is required for accepting risk or a false positive"
            )
        return value


class BulkReviewResponse(TrinetraModel):
    updated: int = Field(ge=0)


class ContextPatchRequest(TrinetraModel):
    application_id: str | None = None
    business_criticality: BusinessCriticality | None = None
    data_classification: DataClassification | None = None
    exposure: ExposureLevel | None = None
    data_category: str | None = Field(default=None, max_length=128)
    data_lifetime_years: int | None = Field(default=None, ge=0)
    migration_time_years: float | None = Field(default=None, ge=0)
    retention_evidence: list[RetentionEvidence] | None = None


class ApplicationRequest(TrinetraModel):
    name: str = Field(min_length=1, max_length=255)
    description: str | None = Field(default=None, max_length=10_000)
    owner: str | None = Field(default=None, max_length=255)
    owner_email: str | None = Field(default=None, max_length=320)
    business_criticality: BusinessCriticality = BusinessCriticality.UNKNOWN
    data_classification: DataClassification = DataClassification.UNKNOWN
    exposure: ExposureLevel = ExposureLevel.UNKNOWN
    data_retention_years: int | None = Field(default=None, ge=0)
    migration_time_years: float | None = Field(default=None, ge=0)
    tags: list[str] = Field(default_factory=list)


class ApplicationResponse(ApplicationRequest):
    id: str
    project_id: str | None = None


class CsvImportRequest(TrinetraModel):
    """CMDB export body.  CSV is explicit rather than inferred from a file name."""

    csv_content: str = Field(min_length=1, max_length=10_000_000)


class ImportResponse(TrinetraModel):
    created: int = Field(ge=0)
    updated: int = Field(ge=0)
    skipped: int = Field(ge=0)
    errors: list[str] = Field(default_factory=list)


class RiskPresetRequest(TrinetraModel):
    planning_horizon_years: float | None = Field(default=None, ge=0, le=100)
    scenario: ResourceScenario = ResourceScenario.BASELINE
    rule_pack_toggles: dict[str, bool] = Field(default_factory=dict)


class RiskPresetResponse(RiskPresetRequest):
    version: str
    policy_version: str
    weights_version: str
    quantum_forecast_profile_version: str
    artefacts_rescored: int = Field(ge=0)
    recommendations_created: int = Field(ge=0)


class ReportCreateRequest(TrinetraModel):
    format: str = Field(min_length=1, max_length=32)


class ReportResponse(TrinetraModel):
    id: str
    scan_id: str
    format: str
    size_bytes: int | None = None
    checksum_sha256: str | None = None


class WhatIfRequest(TrinetraModel):
    y_years: float | None = Field(default=None, ge=0, le=100)
    z_years: float | None = Field(default=None, ge=0, le=100)
    x_years: int | None = Field(default=None, ge=0, le=100)
    scenario: ResourceScenario | None = None


class MigrationWorkRequest(TrinetraModel):
    version: int = Field(default=0, ge=0)
    owner: str = Field(default="", max_length=255)
    target_system: str = Field(default="", max_length=512)
    replacement: str = Field(default="", max_length=255)
    compatibility_test: str = Field(default="", max_length=2000)
    compatibility_result: Literal["untested", "passed", "failed", "fallback"] = "untested"
    evidence: str = Field(default="", max_length=5000)
    rollback: str = Field(default="", max_length=2000)
    effort: str = Field(default="", max_length=512)
    status: Literal["planned", "in_progress", "blocked", "complete"] = "planned"
    followup_scan_id: str = Field(default="", max_length=64)

    @model_validator(mode="after")
    def verify_completion(self):
        if self.compatibility_result != "untested" and not (
            self.evidence.strip() and self.compatibility_test.strip()
        ):
            raise ValueError("Record the compatibility test and its evidence.")
        if self.status == "complete" and (
            self.compatibility_result != "passed"
            or not all(
                v.strip()
                for v in (
                    self.owner,
                    self.target_system,
                    self.replacement,
                    self.rollback,
                    self.effort,
                    self.followup_scan_id,
                )
            )
        ):
            raise ValueError(
                "Completion requires an owner, system, replacement, effort, rollback, passing test and follow-up scan."
            )
        return self


class DashboardSummary(TrinetraModel):
    scan_count: int
    priority_counts: dict[str, int]
    needs_context_count: int
    worst_offenders: list[ArtefactListItem]
    # These are deliberately derived by the server rather than guessed from a
    # paginated client result: executive tiles must describe the full project.
    total_artefacts: int = 0
    quantum_vulnerable_count: int = 0
    quantum_safe_percent: float | None = None
    nearest_mosca_deadline_year: int | None = None
    artefact_type_counts: dict[str, int] = Field(default_factory=dict)
    top_applications: list[DashboardApplication] = Field(default_factory=list)
    trend: list[DashboardTrendPoint] = Field(default_factory=list)


class DashboardApplication(TrinetraModel):
    id: str | None = None
    name: str
    at_risk_count: int


class DashboardTrendPoint(TrinetraModel):
    scan_id: str
    created_at: datetime
    artefact_count: int
    critical_count: int


__all__ = [
    "ApplicationRequest",
    "ApplicationResponse",
    "ArtefactFacets",
    "ArtefactListItem",
    "ArtefactListResponse",
    "BulkReviewRequest",
    "BulkReviewResponse",
    "ContextPatchRequest",
    "CsvImportRequest",
    "DashboardApplication",
    "DashboardSummary",
    "DashboardTrendPoint",
    "ImportResponse",
    "PageMeta",
    "ProjectCreateRequest",
    "ProjectResponse",
    "ReportCreateRequest",
    "ReportResponse",
    "RiskPresetRequest",
    "RiskPresetResponse",
    "ScanCreateRequest",
    "ScanListResponse",
    "ScanProgressResponse",
    "ScanResponse",
    "SessionResponse",
    "TokenRequest",
    "TokenResponse",
    "UserProvisionRequest",
    "UserResponse",
    "UserUpdateRequest",
    "WhatIfRequest",
]
