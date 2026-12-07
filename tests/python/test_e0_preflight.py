"""Runner E0-gate preflight tests (plan B-50.4 interface requirement).

B-50.4 requires experiment harnesses to preflight the gate ID and refuse on
red or missing, with a logged refusal. These tests prove the refusal is
real (a gate-less run cannot silently succeed), that it is typed (never a
silent empty result set), and that every manifest discloses whether the
preflight ran - so a run that skipped it is visible in its own output.
"""
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "sim"))

from qcsim import GateRefusal, ExperimentRunner, generate_traces  # noqa: E402
from qcsim import gate as gate_mod                 # noqa: E402

SEED = "abcdef0123456789abcdef0123456789"
SYS = [
    {"system_id": "S2", "controller": False, "floor_bypass": False,
     "backend": "mlkem-native-2.0.0"},
    {"system_id": "S5", "controller": True, "floor_bypass": False,
     "backend": "mlkem-native-2.0.0"},
]


def _traces():
    return generate_traces("E7gen", SEED, n=10)


def _row(i=0, gate_id="e0-0123456789abcdef", commit="head-sha"):
    """A real per-test retention row -- the shape tools/e0_gate.py writes.

    A4: these tests used to stand a junk row (`{"schema_version": 1}`) in for
    the artifact, so preflight's row-content check could not be added without
    breaking them -- the tests depended on junk being accepted. Every field
    here is one the writer actually emits.
    """
    return {"schema_version": 1, "test_name": "c_sha256", "level": None,
            "vector_count": 1, "pass_count": 1, "fail_count": 0,
            "duration_s": 0.1, "gate_commit": commit, "gate_id": gate_id}


def _green_gate(build: Path, monkeypatch, head="head-sha"):
    d = build / "e0"
    d.mkdir(parents=True, exist_ok=True)
    rec = {"commit": head, "verdict": "pass", "timestamp": "T",
           "gate_id": gate_mod.mint_gate_id(head, "pass", "T"),
           "total_tests": 1, "passed_tests": 1}
    # preflight now verifies the manifest against the artifact it names, so a
    # green record needs a real JSONL whose digest the manifest carries, whose
    # rows are real gate records.
    jsonl = d / "e0-gate.jsonl"
    jsonl.write_text(json.dumps(_row(gate_id=rec["gate_id"], commit=head))
                     + "\n", encoding="utf-8")
    rec["records_sha256"] = gate_mod._records_sha256(jsonl)
    (d / "latest-gate.json").write_text(json.dumps(rec), encoding="utf-8")
    monkeypatch.setattr(gate_mod, "git_commit", lambda repo: head)
    return rec["gate_id"]


@pytest.fixture
def fake_build(tmp_path, monkeypatch):
    """Point the runner's build-dir lookup at a temp tree."""
    monkeypatch.setattr("qcsim.runner._build_dir", lambda: tmp_path)
    monkeypatch.setattr("qcsim.runner._repo_root", lambda: REPO)
    return tmp_path


def test_require_gate_refuses_when_no_record(fake_build):
    r = ExperimentRunner(SEED, output_tag="SIM-preflight")
    with pytest.raises(GateRefusal) as exc:
        r.run(SYS, _traces(), runs=10, require_gate=True)
    assert "no gate record" in str(exc.value)


def test_require_gate_refuses_on_red(fake_build, monkeypatch):
    d = fake_build / "e0"
    d.mkdir(parents=True, exist_ok=True)
    (d / "latest-gate.json").write_text(json.dumps({
        "commit": "head-sha", "verdict": "fail", "timestamp": "T",
        "gate_id": gate_mod.mint_gate_id("head-sha", "fail", "T"),
    }), encoding="utf-8")
    monkeypatch.setattr(gate_mod, "git_commit", lambda repo: "head-sha")
    r = ExperimentRunner(SEED, output_tag="SIM-preflight")
    with pytest.raises(GateRefusal) as exc:
        r.run(SYS, _traces(), runs=10, require_gate=True)
    assert "verdict" in str(exc.value)


def test_require_gate_refuses_on_build_mismatch(fake_build, monkeypatch):
    # Record minted for one commit, HEAD pinned to a DIFFERENT one: a green
    # gate for another build is not a green gate for this build.
    _green_gate(fake_build, monkeypatch, head="gate-sha")
    monkeypatch.setattr(gate_mod, "git_commit", lambda repo: "head-sha")
    r = ExperimentRunner(SEED, output_tag="SIM-preflight")
    with pytest.raises(GateRefusal) as exc:
        r.run(SYS, _traces(), runs=10, require_gate=True)
    assert "build-ID binding" in str(exc.value)


def test_require_gate_passes_and_records_id(fake_build, monkeypatch):
    gid = _green_gate(fake_build, monkeypatch)
    r = ExperimentRunner(SEED, output_tag="SIM-preflight")
    manifests, _ = r.run(SYS, _traces(), runs=10, require_gate=True)
    assert manifests
    for m in manifests:
        assert m["gate_preflight"] == "verified"
        assert m["e0_gate_id"] == gid


def test_named_gate_id_mismatch_refuses(fake_build, monkeypatch):
    _green_gate(fake_build, monkeypatch)
    r = ExperimentRunner(SEED, output_tag="SIM-preflight")
    with pytest.raises(GateRefusal) as exc:
        r.run(SYS, _traces(), runs=10, gate_id="e0-somethingelse000")
    assert "caller expects" in str(exc.value)


def test_manifest_discloses_skipped_preflight(fake_build, monkeypatch):
    """Without a gate, the run still works (the runner is also the sim's own
    unit-test subject) but every manifest says so explicitly."""
    monkeypatch.setattr(gate_mod, "git_commit", lambda repo: "head-sha")
    r = ExperimentRunner(SEED, output_tag="SIM-preflight")
    manifests, _ = r.run(SYS, _traces(), runs=10)
    for m in manifests:
        assert m["gate_preflight"] == "not-required"
        assert m["e0_gate_id"] is None

# ---------------------------------------------------------------------------
# Artifact-identity binding (blind audit C1, 2026-10-22)
#
# The digest binds BYTES. A manifest that names its run directory could
# therefore be satisfied by a RELOCATED COPY of the artifact -- identical
# bytes, identical digest -- once the original was gone, and preflight
# reported "gate green and bound to this build" over evidence the run did
# not produce. Both the digest and the path came from the same untrusted
# file, so the manifest was verifying itself.
#
# The writer now stamps the run directory it actually wrote into
# (`records_dir_written`), the pointer carries that stamp unchanged, and
# preflight requires `records_dir` to name either the gate-id directory or
# the stamped one. A forgery has to reproduce a value it cannot derive.
# ---------------------------------------------------------------------------


def _ident_build(tmp_path, monkeypatch, sub="e0/sub", real="e0/real"):
    """A green record whose artifact lives in a run dir, + a same-byte copy."""
    build = tmp_path
    head = "head-sha"
    gid = gate_mod.mint_gate_id(head, "pass", "T")
    real_dir = build / real
    real_dir.mkdir(parents=True, exist_ok=True)
    jsonl = real_dir / "e0-gate.jsonl"
    jsonl.write_text(
        json.dumps(_row(gate_id=gid, commit=head)) + "\n", encoding="utf-8")
    digest = gate_mod._records_sha256(jsonl)

    decoy_dir = build / sub
    decoy_dir.mkdir(parents=True, exist_ok=True)
    (decoy_dir / "e0-gate.jsonl").write_bytes(jsonl.read_bytes())

    pointer = build / "e0" / "latest-gate.json"
    monkeypatch.setattr(gate_mod, "git_commit", lambda repo: head)
    return build, head, gid, digest, pointer


def _write_pointer(pointer, head, gid, digest, records_dir, written=None,
                   records_file="e0-gate.jsonl"):
    rec = {"commit": head, "verdict": "pass", "timestamp": "T",
           "gate_id": gid, "total_tests": 1, "passed_tests": 1,
           "records_sha256": digest, "records_file": records_file,
           "records_dir": records_dir}
    if written is not None:
        rec["records_dir_written"] = written
    pointer.parent.mkdir(parents=True, exist_ok=True)
    pointer.write_text(json.dumps(rec), encoding="utf-8")


def test_substituted_artifact_in_another_dir_is_refused(tmp_path,
                                                        monkeypatch):
    """C1: a same-digest COPY at a different in-tree path must not pass.

    The copy is byte-identical, so the digest matches exactly; only the
    recorded run directory distinguishes it from the artifact the gate
    wrote. Before the stamp, this returned (True, 'gate green and bound to
    this build').
    """
    build, head, gid, digest, pointer = _ident_build(tmp_path, monkeypatch)
    # Manifest names the DECOY directory, and stamps that same directory as
    # the one it was written into -- i.e. a self-consistent forgery.
    _write_pointer(pointer, head, gid, digest, records_dir="e0/sub",
                   written=str((build / "e0/sub").resolve()))
    ok, why = gate_mod.preflight(gid, build, REPO)
    assert ok is False, "a relocated copy must not satisfy the gate: %r" % why
    assert "run directory" in why or "gate-id" in why


def test_gate_id_directory_is_accepted(tmp_path, monkeypatch):
    """The standard layout still verifies: the id names the run dir."""
    build, head, gid, digest, pointer = _ident_build(
        tmp_path, monkeypatch, sub="e0/sub", real="e0/" + "x")
    # Real layout: build/e0/<gid>/
    real_dir = build / "e0" / gid
    real_dir.mkdir(parents=True, exist_ok=True)
    (real_dir / "e0-gate.jsonl").write_text(
        json.dumps(_row(gate_id=gid, commit=head)) + "\n", encoding="utf-8")
    digest = gate_mod._records_sha256(real_dir / "e0-gate.jsonl")
    _write_pointer(pointer, head, gid, digest, records_dir=gid)
    ok, why = gate_mod.preflight(gid, build, REPO)
    assert ok is True, why


def test_run_dir_stamp_must_match_the_named_dir(tmp_path, monkeypatch):
    """A manifest naming dir A while stamped with dir B is refused.

    The stamp alone is forgeable (a self-consistent forgery sets both), which
    is why the gate-id anchor is the load-bearing check -- but a manifest that
    does not even manage self-consistency is refused earlier.
    """
    build, head, gid, digest, pointer = _ident_build(tmp_path, monkeypatch)
    _write_pointer(pointer, head, gid, digest, records_dir="e0/sub",
                   written=str((build / "e0/real").resolve()))
    ok, why = gate_mod.preflight(gid, build, REPO)
    assert ok is False, why
    assert "run directory" in why or "gate-id" in why


def test_a_run_dir_not_named_by_the_gate_id_is_refused(tmp_path,
                                                       monkeypatch):
    """The writer stamps `records_dir_written`, but the stamp is forgeable --
    so the gate id is the load-bearing anchor: preflight accepts a run dir
    only when the verified id names it. The writer refuses to publish into a
    --run-dir the id does not name, so a record that fails this check cannot
    have come from the writer."""
    build, head, gid, digest, pointer = _ident_build(tmp_path, monkeypatch)
    # Self-consistent forgery: names the decoy dir AND stamps the decoy dir.
    _write_pointer(pointer, head, gid, digest, records_dir="e0/sub",
                   written=str((build / "e0/sub").resolve()))
    ok, why = gate_mod.preflight(gid, build, REPO)
    assert ok is False, (
        "a self-consistent forgery must still be refused by the gate-id "
        "anchor: %r" % why)
    assert "gate-id" in why


def test_an_arbitrary_records_file_basename_is_refused(tmp_path,
                                                       monkeypatch):
    """The artifact is always e0-gate.jsonl; any other name is not a gate
    record, however well-formed the rest of the manifest is."""
    build, head, gid, digest, pointer = _ident_build(tmp_path, monkeypatch)
    alt = build / "e0/sub" / "not-the-real-name.jsonl"
    alt.write_bytes((build / "e0/sub/e0-gate.jsonl").read_bytes())
    _write_pointer(pointer, head, gid, gate_mod._records_sha256(alt),
                   records_dir="e0/sub",
                   written=str((build / "e0/sub").resolve()),
                   records_file="not-the-real-name.jsonl")
    ok, why = gate_mod.preflight(gid, build, REPO)
    assert ok is False, why
    assert "artifact" in why or "e0-gate.jsonl" in why


def test_embedded_null_byte_in_records_dir_returns_false_not_valueerror(
        tmp_path, monkeypatch):
    """preflight() must return (False, reason), never raise ValueError on \\x00."""
    build, head, gid, digest, pointer = _ident_build(tmp_path, monkeypatch)
    _write_pointer(pointer, head, gid, digest,
                   records_dir="e0/\x00evil",
                   written="e0/sub")
    ok, why = gate_mod.preflight(gid, build, REPO)
    assert ok is False
    assert "records_dir" in why
