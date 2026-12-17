"""E11 One-Factor Ablation Arm Tests (B-53)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sim"))

import pytest

from qcsim.ablate import REQUIRED_PRIMITIVES, run_E11
from qcsim.attacks import AttackError, E11_ARMS
from qcsim.runner import ExperimentRunner, GateRefusal


def _systems(extra=()):
    ids = ("S5",) + tuple(extra)
    return [{"system_id": sid, "backend": "sim", "controller": "cadence",
             "crypto_backend": "sim", "floor_bypass": False, "floor_profile": sid}
            for sid in ids]


def _traces():
    return [{"trace_id": f"tr-{i:02d}", "split": "holdout", "idx": i} for i in range(4)]


def _step(system, trace, streams, clock):
    return {"energy_J_per_h": 12.0 + trace.get("idx", 0) * 0.5, "floor_violations": 0}


def _baseline_cfg():
    return {
        "risk state machine": True,
        "token bucket": True,
        "floor upper bound": True,
        "primitive track": "reference",
        "trust placement": "E2E",
        "primitives": list(REQUIRED_PRIMITIVES),
    }


def test_all_five_e11_arms_vary_one_factor_and_complete():
    assert len(E11_ARMS) == 5
    base = _baseline_cfg()
    runner = ExperimentRunner("11" * 16, mode="E11", output_tag="SIM-e11", step_fn=_step)

    arm_overrides = {
        "no-risk-hysteresis": ("risk state machine", False, ()),
        "no-governor": ("token bucket", False, ()),
        "no-floor-upper-bound": ("floor upper bound", False, ()),
        "reference-vs-optimized": ("primitive track", "optimized", ()),
        "E2E-vs-gateway": ("trust placement", "gateway", ("S2-mid",)),
    }

    for arm_name, (key, val, extra_sys) in arm_overrides.items():
        cfg = dict(base)
        cfg[key] = val
        res = run_E11(arm_name, runner, _systems(extra_sys), _traces(), base, cfg,
                      runs=10, require_gate=False)
        d = res.as_dict()
        assert d["name"] == arm_name
        assert d["factor_removed"] == key
        assert d["energy_J_per_h"] > 0
        assert d["floor_violations"] == 0
        assert "SIM-e11" in d["manifest"]["sim_tags"]
        assert "verdict" not in d


def test_e11_refuses_zero_or_multiple_factor_changes():
    base = _baseline_cfg()
    runner = ExperimentRunner("22" * 16, mode="E11", output_tag="SIM-e11-bad", step_fn=_step)

    # Zero factors changed
    with pytest.raises(AttackError, match="exactly 1 factor"):
        run_E11("no-governor", runner, _systems(), _traces(), base, dict(base),
                runs=10, require_gate=False)

    # Two factors changed
    two_changed = dict(base)
    two_changed["token bucket"] = False
    two_changed["risk state machine"] = False
    with pytest.raises(AttackError, match="exactly 1 factor"):
        run_E11("no-governor", runner, _systems(), _traces(), base, two_changed,
                runs=10, require_gate=False)


def test_e11_reference_vs_optimized_requires_all_four_primitives():
    base = _baseline_cfg()
    cfg = dict(base)
    cfg["primitive track"] = "optimized"
    cfg["primitives"] = ["KEM", "DSA"]  # missing AEAD and HASH
    # Also test that changing 2 keys is refused, and changing only primitives when track is varied
    base_same_track = dict(base, **{"primitive track": "optimized"})
    runner = ExperimentRunner("33" * 16, mode="E11", output_tag="SIM-e11-prim", step_fn=_step)
    with pytest.raises(AttackError, match="primitives"):
        run_E11("reference-vs-optimized", runner, _systems(), _traces(),
                dict(base, primitives=["KEM", "DSA"]),
                dict(base, **{"primitive track": "optimized", "primitives": ["KEM", "DSA"]}),
                runs=10, require_gate=False)


def test_e11_e2e_vs_gateway_requires_s5_and_s2_mid_and_gate():
    base = _baseline_cfg()
    cfg = dict(base)
    cfg["trust placement"] = "gateway"
    runner = ExperimentRunner("44" * 16, mode="E11", output_tag="SIM-e11-gw", step_fn=_step)

    with pytest.raises(AttackError, match="S5 and S2-mid"):
        run_E11("E2E-vs-gateway", runner, _systems(), _traces(), base, cfg,
                runs=10, require_gate=False)

    with pytest.raises(GateRefusal):
        run_E11("E2E-vs-gateway", runner, _systems(("S2-mid",)), _traces(), base, cfg,
                runs=10, require_gate=True)
