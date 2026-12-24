"""Ports (structural interfaces). Implementations live outside the pure core."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from .evaluator import CatalogSnapshot
from .models import Finding, Manifest, ProbePlan, RlsAuditReport


@runtime_checkable
class CatalogInspector(Protocol):
    """Reads catalog state (read-only) for the schemas listed in a manifest."""

    def snapshot(self, manifest: Manifest) -> CatalogSnapshot: ...


@runtime_checkable
class RlsProbeRunner(Protocol):
    """Runs adversarial probes and reports findings."""

    def run(self, plan: ProbePlan) -> Sequence[Finding]: ...


@runtime_checkable
class AuditSink(Protocol):
    """Receives a finished audit report."""

    def emit(self, report: RlsAuditReport) -> None: ...
