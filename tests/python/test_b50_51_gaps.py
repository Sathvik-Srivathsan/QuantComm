"""Tests closing B-50.5, B-10.6/B-11.6, and B-51 remaining gaps."""
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))

import pytest

from analysis import vector_schema
import e0_neg_probe


def test_per_vector_from_c_jsonl_validates_and_stamps_provenance(tmp_path):
    p = tmp_path / "vectors.jsonl"
    p.write_text(
        '{"schema_version":1,"vector_id":"fuzz512-0000","level":"fuzz512","passed":true,"input_sha256":null,"output_sha256":null,"gate_commit":null,"gate_id":null}\n'
        '{"schema_version":1,"vector_id":"fuzz44-0000","level":"fuzz44","passed":true,"input_sha256":null,"output_sha256":null,"gate_commit":null,"gate_id":null}\n',
        encoding="utf-8",
    )
    rows = vector_schema.per_vector_from_c_jsonl(p, gate_commit="abc1234", gate_id="e0-0123456789abcdef")
    assert len(rows) == 2
    assert rows[0]["gate_commit"] == "abc1234"
    assert rows[1]["gate_id"] == "e0-0123456789abcdef"


def test_per_vector_from_c_jsonl_refuses_bad_rows(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text('{"schema_version":1,"vector_id":"fuzz512-0000","passed":"yes"}\n', encoding="utf-8")
    with pytest.raises(vector_schema.SchemaError):
        vector_schema.per_vector_from_c_jsonl(p, gate_commit="abc1234", gate_id="e0-0123456789abcdef")


def test_e0_neg_probe_passes_with_tamper_detection(tmp_path):
    ok, msg = e0_neg_probe.run_probe(build_dir=tmp_path / "nobuild", repo_dir=REPO)
    assert ok is True, msg
