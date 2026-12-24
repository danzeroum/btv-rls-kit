"""Command line: ``btv-rls render | audit | probe``.

Exit codes: 0 pass (no findings), 1 fail (findings), 2 usage or runtime error. The database DSN is
read from an environment variable (default ``BTV_RLS_DSN``), never from the command line.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import Any

from .models import Manifest, ProbePlan
from .render import render_sql

DEFAULT_DSN_ENV = "BTV_RLS_DSN"


def _load(path: str) -> Any:
    return json.loads(pathlib.Path(path).read_text(encoding="utf-8"))


def _dump(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False)


def _emit(text: str, out: str | None) -> None:
    print(text)
    if out:
        pathlib.Path(out).write_text(text + "\n", encoding="utf-8")


def _dsn(var: str) -> str:
    value = os.environ.get(var)
    if not value:
        raise ValueError(f"environment variable {var} is not set")
    return value


def _manifest(args: argparse.Namespace) -> Manifest:
    return Manifest.model_validate(_load(args.manifest))


def _plan(args: argparse.Namespace, manifest: Manifest) -> ProbePlan:
    from .probes import default_plan

    if args.plan:
        return ProbePlan.model_validate(_load(args.plan))
    return default_plan(manifest)


def cmd_render(args: argparse.Namespace) -> int:
    sql = render_sql(_manifest(args))
    if args.out:
        pathlib.Path(args.out).write_text(sql, encoding="utf-8")
    print(sql, end="")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    from .auditor import audit_database

    manifest = _manifest(args)
    plan = _plan(args, manifest) if (args.probe or args.plan) else None
    report = audit_database(_dsn(args.dsn_env), manifest, plan=plan, bind_mode=args.bind_mode)
    _emit(_dump(report.to_dict()), args.out)
    return 0 if report.verdict == "pass" else 1


def cmd_probe(args: argparse.Namespace) -> int:
    from ._driver import load_psycopg
    from .probes import run_probes

    manifest = _manifest(args)
    plan = _plan(args, manifest)
    pg = load_psycopg()
    with pg.connect(_dsn(args.dsn_env), autocommit=True) as conn:
        findings, notes = run_probes(
            conn, plan, manifest.expected_roles.app_role, bind_mode=args.bind_mode
        )
    payload = {
        "probes_executed": True,
        "findings": [f.to_dict() for f in findings],
        "limitations": notes,
    }
    _emit(_dump(payload), args.out)
    return 1 if findings else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="btv-rls", description="Render, audit and probe RLS.")
    sub = parser.add_subparsers(dest="command", required=True)

    render = sub.add_parser("render", help="print the SQL for a manifest")
    render.add_argument("--manifest", required=True)
    render.add_argument("--out")
    render.set_defaults(func=cmd_render)

    for name, func, help_text in (
        ("audit", cmd_audit, "audit a database against a manifest"),
        ("probe", cmd_probe, "run adversarial probes only"),
    ):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("--manifest", required=True)
        cmd.add_argument("--dsn-env", default=DEFAULT_DSN_ENV)
        cmd.add_argument("--plan", help="probe plan JSON (default: derived from the manifest)")
        cmd.add_argument("--bind-mode", choices=("local", "session"), default="local")
        cmd.add_argument("--out")
        if name == "audit":
            cmd.add_argument("--probe", action="store_true", help="also run adversarial probes")
        cmd.set_defaults(func=func)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
