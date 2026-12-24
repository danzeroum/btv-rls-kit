"""Validate schemas and examples for btv-rls-kit (Draft 2020-12)."""

import hashlib
import json
import pathlib
import re
import sys
import unicodedata

from jsonschema import Draft202012Validator

root = pathlib.Path(".")
KINDS = {"manifest", "finding", "audit", "probe_plan"}
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
schemas = {}
for path in sorted((root / "schemas").glob("btv.rls.*.v1.schema.json")):
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    if schema.get("additionalProperties") is not False:
        sys.exit(f"{path}: additionalProperties must be false")
    schemas[path.name.split(".")[2]] = schema
if set(schemas) != KINDS:
    sys.exit(f"schemas found {sorted(schemas)}, expected {sorted(KINDS)}")

finding_body = {k: v for k, v in schemas["finding"].items() if k not in ("$schema", "$id")}
if schemas["audit"]["$defs"]["finding"] != finding_body:
    sys.exit("audit $defs.finding drifted from btv.rls.finding.v1")

failures = 0


def normalize(value):
    if isinstance(value, float):
        raise TypeError("float is not allowed in canonical JSON")
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        return {normalize(k): normalize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [normalize(v) for v in value]
    return value


def canonical_hash(doc):
    raw = json.dumps(normalize(doc), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check(folder, expect_valid):
    global failures
    files = sorted(folder.glob("*.json"))
    if not files:
        sys.exit(f"no examples in {folder}")
    for path in files:
        kind = path.name.split(".")[0]
        if kind not in schemas:
            sys.exit(f"{path}: file name must start with one of {sorted(schemas)}")
        errors = list(Draft202012Validator(schemas[kind]).iter_errors(load(path)))
        ok = (not errors) == expect_valid
        print("PASS" if ok else "FAIL", path)
        failures += 0 if ok else 1


def semantic(folder):
    """Cross-field rules that JSON Schema cannot express."""
    global failures
    manifests = {}
    for path in sorted(folder.glob("manifest.*.json")):
        doc = load(path)
        manifests[doc["manifest_id"]] = doc
    for path in sorted(folder.glob("*.json")):
        kind = path.name.split(".")[0]
        doc = load(path)
        problems = []
        if kind == "probe_plan":
            if doc["tenant_a"] == doc["tenant_b"]:
                problems.append("tenant_a equals tenant_b")
            if doc["tenant_id_type"] == "uuid":
                for key in ("tenant_a", "tenant_b"):
                    if not UUID_RE.match(doc[key]):
                        problems.append(f"{key} is not a uuid")
        elif kind == "audit":
            findings = doc["findings"]
            if doc["findings_count"] != len(findings):
                problems.append("findings_count mismatch")
            serious = sum(f["severity"] in ("critical", "high") for f in findings)
            if doc["critical_or_high_count"] != serious:
                problems.append("critical_or_high_count mismatch")
            if (doc["verdict"] == "pass") != (serious == 0):
                problems.append("verdict does not match findings")
            if any(f["code"] == "AUTH_CHECK_UNAVAILABLE" for f in findings) and not doc[
                "limitations"
            ]:
                problems.append("AUTH_CHECK_UNAVAILABLE requires limitations")
            manifest = manifests.get(doc["manifest_id"])
            if manifest is None:
                problems.append("manifest_id has no example manifest")
            elif canonical_hash(manifest) != doc["manifest_hash"]:
                problems.append("manifest_hash does not match the example manifest")
        print("PASS" if not problems else "FAIL", "semantic", path, *problems)
        failures += 1 if problems else 0


check(root / "examples", True)
check(root / "examples" / "invalid", False)
semantic(root / "examples")
sys.exit(1 if failures else 0)
