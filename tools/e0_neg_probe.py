"""End-to-end negative fault-injection probe for CI (B-50.5).

Verifies on a temporary copy of the real build/e0/ gate record (never
mutating the published record) that:
1. A poisoned test result reddens e0_gate.verdict_from().
2. Tampering a byte in e0-gate.jsonl causes qcsim.gate.preflight() to refuse.
3. JUnit XML with status='fail' is recorded as failed by parse_junit_cases().
"""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "sim"))
sys.path.insert(0, str(REPO / "tools"))

import e0_gate  # noqa: E402
from qcsim import gate as qgate  # noqa: E402


def run_probe(build_dir: Path | None = None, repo_dir: Path | None = None) -> tuple[bool, str]:
    build = build_dir or (REPO / "build")
    repo = repo_dir or REPO

    # 1. Poisoned test result must redden verdict_from
    verdict, passed, total = e0_gate.verdict_from({"c_kem": True, "c_dsa": False})
    if verdict == "pass" or passed != 1 or total != 2:
        return False, f"verdict_from failed to go red on False: {(verdict, passed, total)}"

    # 2. status='fail' JUnit case must parse as failed=True
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        junit = tmp / "neg.xml"
        junit.write_text(
            '<testsuite tests="1" failures="1" errors="0" skipped="0">'
            '<testcase name="c_kem" classname="c" time="0.1" status="fail"/>'
            '</testsuite>',
            encoding="utf-8",
        )
        cases = e0_gate.parse_junit_cases(junit)
        if not cases["c_kem"]["failed"]:
            return False, "parse_junit_cases failed to mark status='fail' as failed"

        # 3. Real build/e0/ copy: verify green first, then tamper jsonl and assert refusal
        latest = build / "e0" / "latest-gate.json"
        if latest.is_file():
            manifest = json.loads(latest.read_text(encoding="utf-8"))
            gid = manifest["gate_id"]
            ok, why = qgate.preflight(gid, build, repo)
            if not ok:
                return False, f"baseline preflight unexpectedly failed: {why}"

            tmp_build = tmp / "build"
            shutil.copytree(build / "e0", tmp_build / "e0")
            tmp_latest = json.loads((tmp_build / "e0" / "latest-gate.json").read_text(encoding="utf-8"))
            rec_path = tmp_build / "e0" / gid / "e0-gate.jsonl"
            if rec_path.is_file():
                rec_path.write_text(rec_path.read_text(encoding="utf-8") + '{"tamper":true}\n',
                                    encoding="utf-8")
                bad_ok, _ = qgate.preflight(tmp_latest["gate_id"], tmp_build, repo)
                if bad_ok:
                    return False, "preflight accepted tampered e0-gate.jsonl copy!"

    return True, "E0 negative fault-injection probe passed"


def main() -> int:
    ok, msg = run_probe()
    print(f"e0_neg_probe: {msg}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
