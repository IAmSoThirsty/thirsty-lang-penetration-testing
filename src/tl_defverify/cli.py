"""Read a local configuration fixture and evaluate it with a pinned guest."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
CAP = 16384
FIXTURE_SCHEMA = "DFV-CONFIG-1"
REPORT_SCHEMA = "DFV-REPORT-1"
CONTROLS = {
    "DFV-001": "Default authorization to deny.",
    "DFV-002": "Replace wildcard grants with named operations and resources.",
    "DFV-003": "Require a separate grant for writes.",
    "DFV-004": "Enable auditing and refuse writes if audit recording fails.",
    "DFV-005": "Disable sensitive fields in diagnostics.",
    "DFV-006": "Limit configuration input to 16384 bytes or fewer.",
}
SCHEMA = {
    "schema": str,
    "authorization": {"default_action": str, "wildcard_grants": bool,
                      "separate_write_grant": bool},
    "audit": {"enabled": bool, "fail_closed": bool},
    "diagnostics": {"include_sensitive_fields": bool},
    "limits": {"max_input_bytes": int},
}


class VerificationError(Exception):
    """An invalid input or failed evidence run, not a control finding."""


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def constant(_):
    raise ValueError("non-finite number")


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=constant)


def shape(value, spec):
    if isinstance(spec, dict):
        return (type(value) is dict and value.keys() == spec.keys()
                and all(shape(value[k], t) for k, t in spec.items()))
    return type(value) is spec


def validate(raw):
    try:
        if not raw or len(raw) > CAP:
            raise ValueError
        value = decode(raw)
        if not shape(value, SCHEMA):
            raise ValueError
        if (value["schema"] != FIXTURE_SCHEMA
                or value["authorization"]["default_action"] not in ("allow", "deny")
                or not 1 <= value["limits"]["max_input_bytes"] <= 16_777_216):
            raise ValueError
        return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    except (ValueError, RecursionError) as exc:
        raise VerificationError("invalid_fixture") from exc


def checksum(raw):
    return hashlib.sha256(raw).hexdigest()


def run(exe, arguments, data=b""):
    try:
        return subprocess.run([exe, *arguments], input=data, capture_output=True,
                              timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VerificationError("runtime_unavailable") from exc


def verified_runtime():
    exe = shutil.which("thirsty")
    if exe is None:
        raise VerificationError("runtime_unavailable")
    check = run(exe, ["--version"])
    if check.returncode or check.stderr or check.stdout != b"Thirsty-Lang 0.9.25\n":
        raise VerificationError("runtime_version_mismatch")
    return exe


def guest(exe, source, policy, data=b""):
    return run(exe, ["run", "--policy", str(ROOT / policy),
                     "--authority", "local-defensive-fixture",
                     "--max-stdin-bytes", str(CAP), "--max-stdout-bytes", "1024",
                     "--max-steps", "12000", str(ROOT / source)], data)


def probe(exe):
    permitted = guest(exe, "probe.thirsty", "probe-allow.tarl")
    denied = guest(exe, "probe.thirsty", "probe-deny.tarl")
    if (permitted.returncode or permitted.stderr
            or permitted.stdout != b"fixture-output\n"
            or denied.returncode != 2 or denied.stdout
            or b"proof: verdict=DENY" not in denied.stderr):
        raise VerificationError("runtime_denial_unverified")
    return {"allowed_exit": 0, "denied_exit": 2, "denied_emitted_bytes": 0}


def audit(raw):
    payload = validate(raw)
    exe = verified_runtime()
    result = guest(exe, "rules.thirsty", "check.tarl", payload + b"\n")
    try:
        if result.returncode or result.stderr:
            raise ValueError
        checks = decode(result.stdout)
        if not shape(checks, dict.fromkeys(CONTROLS, bool)):
            raise ValueError
    except (ValueError, RecursionError) as exc:
        raise VerificationError("runtime_evaluation_failed") from exc
    proof = probe(exe)
    verdict = "PASS" if all(checks.values()) else "FAIL"
    return {"schema": REPORT_SCHEMA, "runtime": "0.9.25", "corpus": "TL0925-C1",
            "verdict": verdict, "fixture_sha256": checksum(raw),
            "rules_sha256": checksum((ROOT / "rules.thirsty").read_bytes()),
            "policy_sha256": {name: checksum((ROOT / name).read_bytes()) for name in
                              ("check.tarl", "probe-allow.tarl", "probe-deny.tarl")},
            "enforcement": proof,
            "controls": [{"id": code, "status": "PASS" if checks[code] else "FAIL",
                          "remediation": None if checks[code] else remedy}
                         for code, remedy in CONTROLS.items()]}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline defensive fixture verification only.")
    parser.add_argument("command", choices=["check"], help="Read a local JSON fixture from stdin.")
    parser.parse_args(argv)
    try:
        report = audit(sys.stdin.buffer.read(CAP + 1))
    except (VerificationError, OSError) as exc:
        reason = str(exc) if isinstance(exc, VerificationError) else "io_unavailable"
        print(json.dumps({"schema": REPORT_SCHEMA, "verdict": "ERROR", "reason": reason},
                         sort_keys=True, separators=(",", ":")))
        return 2
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
