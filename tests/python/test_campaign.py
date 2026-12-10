"""B-52 items 1-4 + manifest/model-pin surface. Every test drives a
production function; each gate has a POSITIVE CONTROL so it cannot pass
by refusing everything (B-52.5)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sim"))

import pytest

from qcsim import (CampaignError, CampaignManifest, ModelPinChanged, check_split,
                   e5_cells, h3_comparator, register_e6, run_count)


class T:
    def __init__(self, serial, split):
        self.serial = serial
        self.split = split


def _traces(n=4, split="calibration"):
    return [T(i, split) for i in range(n)]


# ---- B-52.4 item 1: matrix ----
def test_matrix_is_a_product_not_a_list():
    """Asserted as a PRODUCT so a dropped axis is caught."""
    cells = e5_cells()
    assert len(cells) == 15
    assert len(cells) == len({c.rate_hz for c in cells}) * len(
        {c.attestation for c in cells})


def test_matrix_ids_unique_and_deterministic():
    a, b = e5_cells(), e5_cells()
    assert [c.cell_id for c in a] == [c.cell_id for c in b]
    assert len({c.cell_id for c in a}) == 15


def test_every_cell_carries_systems_and_anchor():
    for c in e5_cells():
        assert c.system_ids, c.cell_id
        assert c.anchor_id == "S0", c.cell_id
        assert "S5" in c.system_ids, c.cell_id


# ---- B-52.4 item 2: pre-registration ----
def _design():
    return (("level", "Tpq", "Ta", "Nb", "conn", "rate"), (2, 2, 2, 2, 2, 2), 4, (("level*Tpq",),))


def test_freeze_yields_hex_hash_and_verifies():
    f, lv, res, alias = _design()
    r = register_e6(f, lv, res, alias, "a" * 64)
    assert len(r) == 64 and int(r, 16) >= 0


def test_identical_designs_hash_identically():
    f, lv, res, alias = _design()
    a = register_e6(f, lv, res, alias, "b" * 64)
    b = register_e6(f, lv, res, alias, "b" * 64)
    assert a == b


def test_editing_the_design_breaks_verification():
    f, lv, res, alias = _design()
    r = register_e6(f, lv, res, alias, "c" * 64)
    from qcsim import Registration
    live = Registration(f, lv, res, alias)
    live.analysis_script_sha256 = "c" * 64
    live._frozen = r
    assert live.verify()
    live.resolution = 5
    assert not live.verify(), "silent re-freeze is the defect"


def test_analysis_script_hash_participates():
    f, lv, res, alias = _design()
    a = register_e6(f, lv, res, alias, "d" * 64)
    b = register_e6(f, lv, res, alias, "e" * 64)
    assert a != b, "script hash must change the registration"


def test_unfrozen_registration_refused():
    from qcsim import Registration
    f, lv, res, alias = _design()
    with pytest.raises(CampaignError):
        Registration(f, lv, res, alias).verify()


def test_underpowered_design_refused_naming_the_floor():
    with pytest.raises(CampaignError) as e:
        register_e6(("level",), (2,), 3, (), "f" * 64)
    assert "floor" in str(e.value)


def test_center_points_are_in_the_run_count():
    """B-52.3: 2^(6-p) + CENTER POINTS."""
    six = (2, 2, 2, 2, 2, 2)
    assert run_count(4, six) == 2 ** 3 + 6
    assert run_count(4, six, include_center_points=False) == 2 ** 3


# ---- B-52.4 item 3: discipline ----
def test_calibration_only_admitted_positive_control():
    """The gate must not pass by refusing everything."""
    assert check_split(_traces(split="calibration"), "tuning") is True


def test_tuning_on_holdout_refused_naming_the_trace():
    ts = _traces(2, "holdout")
    with pytest.raises(CampaignError) as e:
        check_split(ts, "tuning")
    assert "0" in str(e.value) and "hold-out" in str(e.value)


def test_unrecorded_split_refused_never_assumed():
    ts = [T(0, None)]
    with pytest.raises(CampaignError):
        check_split(ts, "tuning")


def test_holdout_mode_sees_both():
    ts = _traces(2, "calibration") + _traces(2, "holdout")
    assert check_split(ts, "holdout") is True


def test_empty_admission_refused():
    with pytest.raises(CampaignError):
        check_split([], "tuning")


# ---- B-52.4 item 4: H3 ----
def test_h3_comparator_is_s1():
    assert h3_comparator(["S0", "S1", "S5"]) == "S1"


def test_campaign_without_s1_refused_naming_s0():
    with pytest.raises(CampaignError) as e:
        h3_comparator(["S0", "S5"])
    assert "S0" in str(e.value) and "never the comparator" in str(e.value)


def test_s0_is_not_the_comparator_constant():
    from qcsim import campaign
    assert campaign.H3_NEVER_COMPARATOR != campaign.H3_COMPARATOR


# ---- manifest + model pin ----
def _manifest():
    return CampaignManifest(model_pin="m1", assumption_log_version="v1",
                            code_hash="c" * 8, gate_preflight="g-1")


def test_manifest_records_fields():
    m = _manifest()
    d = m.as_dict()
    for k in ("model_pin", "assumption_log_version", "code_hash",
              "gate_preflight", "rows"):
        assert k in d, k


def test_mid_campaign_pin_change_invalidates():
    """B-52.3: restart with a new pin, never change mid-campaign."""
    m = _manifest()
    m.add_row({"cell_id": "e5-x"})
    with pytest.raises(ModelPinChanged):
        m.set_model_pin("m2")


def test_pin_change_before_rows_is_allowed():
    m = _manifest()
    m.set_model_pin("m2")
    assert m.model_pin == "m2"


# ---- B-52 items 5-7 drivers + ANOVA/Holm seam ----

def _make_systems(ids=("S0", "S1", "S2L2", "S2L3", "S5", "S6")):
    return [{"system_id": sid, "backend": "sim", "controller": "cadence",
             "crypto_backend": "sim", "floor_bypass": sid in ("S0", "S1", "S4"),
             "floor_profile": sid} for sid in ids]


def _make_traces_30(with_c2=True):
    traces = []
    for i in range(30):
        split = "calibration" if i < 15 else "holdout"
        traces.append({
            "trace_id": f"tr-{i:02d}",
            "split": split,
            "has_c2": (with_c2 and (i % 3 == 0)),
            "idx": i,
        })
    return traces


def _varied_step_fn(system, trace, streams, clock):
    """Deterministic, non-constant step_fn so percentiles and ANOVA discriminate."""
    sid = system["system_id"]
    idx = trace.get("idx", 0)
    base_e = {"S0": 50.0, "S1": 100.0, "S2L2": 110.0, "S2L3": 120.0, "S5": 88.0, "S6": 80.0}.get(sid, 95.0)
    e = base_e + (idx % 7) * 1.5
    lat = 10.0 + (idx % 5) * 2.0 + (0.0 if sid == "S5" else 3.0)
    return {
        "energy_j": e,
        "energy_per_msg_uj": e * 10.0,
        "latency_ms": lat,
        "latency_p50_ms": lat,
        "latency_p95_ms": lat * 1.4,
        "c2_latency_ms": lat * 0.8,
        "lifetime_s": 36000.0 / (e / 50.0),
        "floor_violations": 0,
        "switches": 2 if sid == "S5" else 0,
    }


def test_e5_driver_completes_15_cells_and_c2_latencies():
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner
    runner = ExperimentRunner("01" * 16, mode="E5", output_tag="SIM-e5", step_fn=_varied_step_fn)
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", seeds=["01" * 16])
    traces = _make_traces_30(with_c2=True)[:6]
    res = campaign.run_e5_campaign(runner, traces, man, _make_systems(), runs=10, require_gate=False)
    assert res["cells_completed"] == 15
    assert len(res["manifest"]["rows"]) == 15 * 5
    first_s5 = res["cells"][0]["systems"]["S5"]
    assert first_s5["energy_per_msg_uj"] > 0
    assert first_s5["latency_p95_ms"] > first_s5["latency_p50_ms"]
    assert first_s5["c2_latency_p50_ms"] is not None
    assert "SIM-e5" in res["manifest"]["sim_tags"]


def test_e5_driver_refuses_unverified_gate_manifest():
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner
    runner = ExperimentRunner("01" * 16, mode="E5", output_tag="SIM-e5", step_fn=_varied_step_fn)
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "not-required")
    with pytest.raises(CampaignError, match="gate_preflight"):
        campaign.run_e5_campaign(runner, _make_traces_30()[:4], man, _make_systems(), runs=10, require_gate=False)


def test_e6_driver_and_anova_holm_seam():
    import hashlib
    from pathlib import Path
    from analysis import anova_e6
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner

    script_hash = hashlib.sha256(Path(campaign.E6_ANALYSIS_SCRIPT).read_bytes()).hexdigest()
    reg = campaign.Registration(*_design())
    h = reg.freeze(analysis_script_sha256=script_hash)

    runner = ExperimentRunner("02" * 16, mode="E6", output_tag="SIM-e6", step_fn=_varied_step_fn)
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", doe_registration_hash=h)
    res = campaign.run_e6_campaign(runner, reg, _make_traces_30()[:6], man, _make_systems(("S1", "S5")), runs=10, require_gate=False)

    assert res["prereg_hash"] == h
    assert res["design_run_count"] == reg.run_count
    assert res["b32_doe"]["separate_design"] is True
    assert res["b32_doe"]["shared_runs"] is False
    for factor in reg.factors:
        a = res["anova"][factor]
        assert a["omnibus_fwer_self_contained"] is True
        assert a["in_b54_holm_family"] is False
        assert a["df_between"] == 1
        assert a["df_within"] > 0
        assert a["f_stat"] >= 0.0

    # Post-hoc pairwise contrasts DO enter B-54 Holm-Bonferroni family
    posthoc = anova_e6.posthoc_pairwise_contrasts("level", {"L1_vs_L2": 0.01, "L2_vs_L3": 0.04}, "H2")
    assert posthoc["in_b54_holm_family"] is True
    assert posthoc["adjusted_p_values"]["L1_vs_L2"] == pytest.approx(0.02)
    assert posthoc["adjusted_p_values"]["L2_vs_L3"] == pytest.approx(0.04)


def test_e6_driver_refuses_tampered_or_mismatched_registration():
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner
    reg = campaign.Registration(*_design())
    h = reg.freeze(analysis_script_sha256="a" * 64)
    runner = ExperimentRunner("02" * 16, mode="E6", output_tag="SIM-e6", step_fn=_varied_step_fn)

    # 1. Mismatched doe_registration_hash on manifest
    bad_man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", doe_registration_hash="0" * 64)
    with pytest.raises(CampaignError, match="doe_registration_hash"):
        campaign.run_e6_campaign(runner, reg, _make_traces_30()[:4], bad_man, _make_systems(("S1", "S5")), runs=10, require_gate=False)

    # 2. Tampered registration after freeze
    reg.resolution = 3
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", doe_registration_hash=h)
    with pytest.raises(CampaignError, match="verification"):
        campaign.run_e6_campaign(runner, reg, _make_traces_30()[:4], man, _make_systems(("S1", "S5")), runs=10, require_gate=False)


def test_e7_driver_tunes_on_calibration_only_and_emits_h3_records():
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner

    tuning_trace_splits = set()
    full_trace_splits = set()
    runner = ExperimentRunner("03" * 16, mode="E7", output_tag="SIM-e7", step_fn=_varied_step_fn)
    orig_run = runner.run

    def _recording_run(systems, traces, runs=10, scenario=None, gate_id=None, require_gate=False):
        splits = {t["split"] for t in traces}
        if str(scenario).startswith("E7-tune-"):
            tuning_trace_splits.update(splits)
        elif scenario == "E7-full":
            full_trace_splits.update(splits)
        return orig_run(systems, traces, runs=runs, scenario=scenario, gate_id=gate_id, require_gate=require_gate)

    runner.run = _recording_run
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", seeds=["03" * 16])
    traces = _make_traces_30()
    res = campaign.run_e7_campaign(runner, traces, man, _make_systems(), lambda_grid=(0.1, 0.5), runs=30, require_gate=False)
    assert res["trace_count"] == 30
    assert tuning_trace_splits == {"calibration"}, f"holdout leaked into tuning: {tuning_trace_splits}"
    assert full_trace_splits == {"calibration", "holdout"}
    assert res["tuned_lambda"] in (0.1, 0.5)
    assert len(res["h3_records"]) == 1
    assert res["h3_records"][0]["anchor_id"] == "S1"
    assert res["h3_records"][0]["violations"] == 0


def test_e7_driver_enforces_e0_gate_by_default():
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner, GateRefusal
    runner = ExperimentRunner("03" * 16, mode="E7", output_tag="SIM-e7", step_fn=_varied_step_fn)
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", seeds=["03" * 16])
    # require_gate=True (default) must refuse when build/e0 has no verified gate
    with pytest.raises(GateRefusal):
        campaign.run_e7_campaign(runner, _make_traces_30(), man, _make_systems())


def test_assert_no_verdicts_refuses_verdict_tokens():
    from qcsim import campaign
    with pytest.raises(CampaignError, match="B-52.7"):
        campaign._assert_no_verdicts({"h3_verdict": "H3-go"})
    with pytest.raises(CampaignError, match="B-52.7"):
        campaign._assert_no_verdicts({"note": "H3-go"})


def test_e5_and_e7_refusals_and_anova_errors():
    from analysis import anova_e6
    from qcsim import campaign
    from qcsim.runner import ExperimentRunner

    runner = ExperimentRunner("04" * 16, mode="E7", output_tag="SIM-ref", step_fn=_varied_step_fn)
    man = CampaignManifest("pin-v1", "v1", "c" * 16, "e0-0123456789abcdef", seeds=["04" * 16])

    # E5 refusals
    with pytest.raises(CampaignError, match="non-empty traces"):
        campaign.run_e5_campaign(runner, [], man, _make_systems(), runs=10, require_gate=False)
    with pytest.raises(CampaignError, match="15 cells"):
        campaign.run_e5_campaign(runner, _make_traces_30()[:4], man, _make_systems(), cells=e5_cells()[:3], runs=10, require_gate=False)
    with pytest.raises(CampaignError, match="missing systems"):
        campaign.run_e5_campaign(runner, _make_traces_30()[:4], man, _make_systems(("S1",)), runs=10, require_gate=False)

    # E7 refusals
    with pytest.raises(CampaignError, match="30 traces"):
        campaign.run_e7_campaign(runner, _make_traces_30()[:10], man, _make_systems(), require_gate=False)
    bad_split = _make_traces_30()
    bad_split[0]["split"] = None
    with pytest.raises(CampaignError, match="valid split"):
        campaign.run_e7_campaign(runner, bad_split, man, _make_systems(), require_gate=False)
    holdout_only = [dict(t, split="holdout") for t in _make_traces_30()]
    with pytest.raises(CampaignError, match="calibration split"):
        campaign.run_e7_campaign(runner, holdout_only, man, _make_systems(), require_gate=False)
    with pytest.raises(CampaignError, match="S0 is never the comparator"):
        campaign.run_e7_campaign(runner, _make_traces_30(), man, _make_systems(("S0", "S5")), require_gate=False)

    # Nonzero S5 floor_violations refused by h3_input_record
    def _viol_step(system, trace, streams, clock):
        m = _varied_step_fn(system, trace, streams, clock)
        if system["system_id"] == "S5":
            m["floor_violations"] = 1
        return m
    viol_runner = ExperimentRunner("04" * 16, mode="E7", output_tag="SIM-viol", step_fn=_viol_step)
    with pytest.raises(ValueError, match="S5 violations must be zero"):
        campaign.run_e7_campaign(viol_runner, _make_traces_30(), man, _make_systems(), lambda_grid=(0.1,), runs=30, require_gate=False)

    # S5 beating S6 oracle bound refused by validity.check_oracle_bound
    def _oracle_beat_step(system, trace, streams, clock):
        m = _varied_step_fn(system, trace, streams, clock)
        if system["system_id"] == "S5":
            m["energy_j"] = 10.0  # lower than S6 (~80.0)
        return m
    oracle_runner = ExperimentRunner("04" * 16, mode="E7", output_tag="SIM-orc", step_fn=_oracle_beat_step)
    with pytest.raises(ValueError, match="oracle bound violated"):
        campaign.run_e7_campaign(oracle_runner, _make_traces_30(), man, _make_systems(), lambda_grid=(0.1,), runs=30, require_gate=False)

    # analysis/anova_e6.py refusals
    with pytest.raises(anova_e6.AnovaError, match="factor_name"):
        anova_e6.anova_omnibus("", {"L1": [1.0, 2.0], "L2": [2.0, 3.0]})
    for bad in (float("nan"), float("inf"), True):
        with pytest.raises(anova_e6.AnovaError, match="non-finite"):
            anova_e6.anova_omnibus("level", {"L1": [1.0, bad], "L2": [2.0, 3.0]})
    with pytest.raises(anova_e6.AnovaError, match="non-empty"):
        anova_e6.anova_omnibus("level", {"L1": [], "L2": [2.0, 3.0]})
    with pytest.raises(anova_e6.AnovaError, match="at least 2 levels"):
        anova_e6.anova_omnibus("level", {"L1": [1.0, 2.0]})
    with pytest.raises(anova_e6.AnovaError, match="df_within"):
        anova_e6.anova_omnibus("level", {"L1": [1.0], "L2": [2.0]})
    with pytest.raises(anova_e6.AnovaError, match="h_claim_id"):
        anova_e6.posthoc_pairwise_contrasts("level", {"a": 0.01}, "")
    with pytest.raises(anova_e6.AnovaError, match="non-empty mapping"):
        anova_e6.posthoc_pairwise_contrasts("level", {}, "H2")