"""btv-rls-kit: reference implementation of BTV-RLS-STD-001."""

from .auditor import audit_database
from .canonical import canonical_json, sha256_hex
from .evaluator import CatalogSnapshot, evaluate
from .models import Finding, Manifest, ProbePlan, RlsAuditReport
from .probes import default_plan
from .protocols import AuditSink, CatalogInspector, RlsProbeRunner
from .render import render_sql
from .session import bind_tenant, tenant_transaction

__version__ = "0.1.0.dev0"

__all__ = [
    "AuditSink",
    "CatalogInspector",
    "CatalogSnapshot",
    "Finding",
    "Manifest",
    "ProbePlan",
    "RlsAuditReport",
    "RlsProbeRunner",
    "audit_database",
    "bind_tenant",
    "canonical_json",
    "default_plan",
    "evaluate",
    "render_sql",
    "sha256_hex",
    "tenant_transaction",
]
