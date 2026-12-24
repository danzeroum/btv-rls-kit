"""Pydantic v2 mirrors of the four BTV-RLS JSON Schemas (Draft 2020-12)."""

from __future__ import annotations

import re
from typing import Annotated, Any, Literal, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StringConstraints,
    model_validator,
)

from .canonical import sha256_hex

IDENTIFIER_PATTERN = r"^[a-z_][a-z0-9_]{0,62}$"
GUC_PATTERN = r"^[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*$"
CONTEXT_FUNCTION_PATTERN = r"^[a-z_][a-z0-9_]{0,62}\.[a-z_][a-z0-9_]{0,62}$"
DEFAULT_CONTEXT_FUNCTION = "btv_rls.current_tenant_id"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

Identifier = Annotated[str, StringConstraints(pattern=IDENTIFIER_PATTERN)]
GucName = Annotated[str, StringConstraints(pattern=GUC_PATTERN)]
ContextFunction = Annotated[str, StringConstraints(pattern=CONTEXT_FUNCTION_PATTERN)]
ManifestId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.-]{0,63}$")]
TenantValue = Annotated[
    str, StringConstraints(min_length=1, max_length=128, pattern=r"^\S(.*\S)?$")
]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
Timestamp = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z$"
    ),
]
Count = Annotated[int, Field(ge=0, strict=True)]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=300)]

TenantIdType = Literal["text", "uuid"]
Severity = Literal["critical", "high", "medium", "low", "info"]
Classification = Literal[
    "tenant_scoped", "tenant_append_only", "global_reference", "explicitly_exempt"
]
ProbeClassification = Literal["tenant_scoped", "tenant_append_only", "global_reference"]
FindingCode = Literal[
    "MISSING_RLS",
    "MISSING_FORCE_RLS",
    "MISSING_POLICY",
    "MISSING_WITH_CHECK",
    "PERMISSIVE_WILDCARD_POLICY",
    "ROLE_BYPASSRLS",
    "ROLE_SUPERUSER",
    "PUBLIC_GRANT",
    "EXCESSIVE_APP_GRANT",
    "UNCLASSIFIED_TABLE",
    "WEAK_AUTH_METHOD",
    "AUTH_CHECK_UNAVAILABLE",
    "POOL_BLEED_DETECTED",
    "MISSING_CONTEXT_FUNCTION",
    "INSECURE_SEARCH_PATH",
    "APPEND_ONLY_MUTABLE",
]
FINDING_CODES: tuple[str, ...] = get_args(FindingCode)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, populate_by_name=True)

    def to_dict(self) -> dict[str, Any]:
        """JSON-compatible dict with schema field names, without null fields."""
        return self.model_dump(mode="json", by_alias=True, exclude_none=True)


class ExpectedRoles(_Model):
    owner_role: Identifier
    app_role: Identifier
    service_role: Identifier | None = None


class TableSpec(_Model):
    schema_name: Identifier = Field(alias="schema")
    table: Identifier
    classification: Classification
    tenant_column: Identifier = "tenant_id"
    exempt_reason: Annotated[str, StringConstraints(min_length=10, max_length=500)] | None = None
    require_force_rls: StrictBool

    @model_validator(mode="after")
    def _exempt_needs_reason(self) -> TableSpec:
        if self.classification == "explicitly_exempt" and self.exempt_reason is None:
            raise ValueError("explicitly_exempt requires exempt_reason")
        return self


class Manifest(_Model):
    schema_version: Literal[1]
    manifest_id: ManifestId
    guc_name: GucName
    tenant_id_type: TenantIdType
    expected_roles: ExpectedRoles
    schemas: Annotated[tuple[Identifier, ...], Field(min_length=1)]
    tables: tuple[TableSpec, ...]
    context_function: ContextFunction = DEFAULT_CONTEXT_FUNCTION

    @model_validator(mode="after")
    def _schemas_unique(self) -> Manifest:
        if len(set(self.schemas)) != len(self.schemas):
            raise ValueError("schemas must be unique")
        return self

    @property
    def context_parts(self) -> tuple[str, str]:
        """``(schema, function_name)`` of the tenant context function."""
        schema, _, name = self.context_function.partition(".")
        return schema, name

    def manifest_hash(self) -> str:
        payload = self.model_dump(mode="json", by_alias=True, exclude_unset=True, exclude_none=True)
        return sha256_hex(payload)


class FindingTarget(_Model):
    schema_name: Identifier | None = Field(default=None, alias="schema")
    table: Identifier | None = None
    role: Identifier | None = None

    @model_validator(mode="after")
    def _not_empty(self) -> FindingTarget:
        if self.schema_name is None and self.table is None and self.role is None:
            raise ValueError("target needs at least one of schema, table, role")
        return self


class Finding(_Model):
    schema_version: Literal[1] = 1
    code: FindingCode
    severity: Severity
    target: FindingTarget
    message: ShortText
    remediation: ShortText


class RlsAuditReport(_Model):
    schema_version: Literal[1] = 1
    manifest_id: ManifestId
    manifest_hash: Sha256Hex
    verdict: Literal["pass", "fail"]
    checked_at: Timestamp
    tables_inspected: Count
    findings_count: Count
    critical_or_high_count: Count
    probes_executed: StrictBool
    limitations: tuple[ShortText, ...]
    findings: tuple[Finding, ...]

    @model_validator(mode="after")
    def _consistent(self) -> RlsAuditReport:
        serious = sum(f.severity in ("critical", "high") for f in self.findings)
        if self.findings_count != len(self.findings):
            raise ValueError("findings_count mismatch")
        if self.critical_or_high_count != serious:
            raise ValueError("critical_or_high_count mismatch")
        if (self.verdict == "pass") != (serious == 0):
            raise ValueError("verdict does not match findings")
        has_auth_gap = any(f.code == "AUTH_CHECK_UNAVAILABLE" for f in self.findings)
        if has_auth_gap and not self.limitations:
            raise ValueError("AUTH_CHECK_UNAVAILABLE requires limitations")
        return self


class ProbeTarget(_Model):
    schema_name: Identifier = Field(alias="schema")
    table: Identifier
    classification: ProbeClassification
    tenant_column: Identifier


class ProbePlan(_Model):
    schema_version: Literal[1]
    tenant_id_type: TenantIdType
    tenant_a: TenantValue
    tenant_b: TenantValue
    guc_name: GucName
    test_pool_bleed: StrictBool
    targets: Annotated[tuple[ProbeTarget, ...], Field(min_length=1)]

    @model_validator(mode="after")
    def _tenants(self) -> ProbePlan:
        if self.tenant_a == self.tenant_b:
            raise ValueError("tenant_a must differ from tenant_b")
        if self.tenant_id_type == "uuid":
            for value in (self.tenant_a, self.tenant_b):
                if not UUID_RE.match(value):
                    raise ValueError("tenant ids must be lowercase uuid text")
        return self


MODELS: dict[str, type[_Model]] = {
    "manifest": Manifest,
    "finding": Finding,
    "audit": RlsAuditReport,
    "probe_plan": ProbePlan,
}
