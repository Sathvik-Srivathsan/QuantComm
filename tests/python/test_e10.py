"""B-53 data surface: TOutcome, energy capture, epsilon pre-registration.

Every test drives a production function. E10's per-T EXECUTORS are TO
BUILD (they need the servant runner); this module covers the surface
they write into, and says so rather than implying coverage it lacks.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sim"))

import pytest

from qcsim.attacks import (AttackError, EpsilonRegistration, MANIFEST_FORGERY_TYPES,
                           TAMPER_POSITIONS, T_TESTS, T_ATTACK_PER_CLASS_S,
                           TOwncome, epsilon, excess_energy, excess_rate_J_per_h,
                           h4_input)


def _out(t, accept=True, path="dropped", energy=1.0, base=0.4):
    return TOwncome(t, "sc-%s" % t, 1, accept, path, energy, base,
                    {"drops": 3}, {"gate_preflight": "g-1"}, (1, 2))


def test_t_matrix_covers_t1_to_t13():
    assert len(T_TESTS) == 13
    assert sorted(T_TESTS) == sorted("T%d" % i for i in range(1, 14))


def test_tamper_positions_are_the_wire_regions():
    assert set(TAMPER_POSITIONS) == {"header", "plen", "ct", "tag"}
    from qcsim import attacks
    assert attacks.FRAME_PLEN_OFF == 74
    assert attacks.FRAME_CT_OFF == 78


def test_manifest_forgery_has_four_types():
    assert len(MANIFEST_FORGERY_TYPES) == 4
    assert len(set(MANIFEST_FORGERY_TYPES)) == 4


def test_outcome_carries_every_spec_field():
    d = _out("T1").as_dict()
    for k in ("t_id", "scenario_id", "scenario_version", "accept",
              "accept_path", "energy_J_per_h", "baseline_J_per_h",
              "excess_J_per_h", "counters"):
        assert k in d, k
    assert "verdict" not in d, "B-64 owns verdicts"


def test_excess_is_attack_minus_baseline():
    assert excess_energy(2.5, 0.5) == 2.0


def test_rate_is_not_accumulated():
    """A rate over the window, never summed."""
    assert excess_rate_J_per_h(2.0, 1.0, 3600) == 1.0
    assert excess_rate_J_per_h(2.0, 1.0, 60) == 1.0


def test_rate_rejects_nonpositive_window():
    with pytest.raises(AttackError):
        excess_rate_J_per_h(1.0, 0.0, 0)


def test_epsilon_computed_from_live_values():
    v = epsilon(10, 0.001, 120.0, 300.0)
    assert v > 0


def test_epsilon_rejects_nonpositive_inputs():
    with pytest.raises(AttackError):
        epsilon(0, 0.001, 120.0, 300.0)


def _eps():
    e = EpsilonRegistration(epsilon(10, 0.001, 120.0, 300.0),
                            10, 0.001, 120.0, 300.0)
    e.epsilon_at = 100
    return e


def test_epsilon_order_holds_when_registered_first():
    e = _eps()
    e.record_first_run(200)
    assert e.check_order() is True


def test_epsilon_after_first_run_is_refused():
    e = _eps()
    e.record_first_run(50)
    with pytest.raises(AttackError):
        e.check_order()


def test_no_run_recorded_is_refused():
    with pytest.raises(AttackError):
        _eps().check_order()


def test_h4_input_requires_t3_t4_t5():
    with pytest.raises(AttackError):
        h4_input([_out("T3")], _eps())


def test_h4_input_is_inputs_only_never_a_verdict():
    ins = h4_input([_out("T3"), _out("T4"), _out("T5"), _out("T6")], _eps())
    for k in ("T3_accept", "T4_accept", "T5_accept", "T6_excess_rate",
              "T7_excess_rate", "epsilon_snapshot", "T_attack_per_class"):
        assert k in ins, k
    assert not any(k.startswith("verdict") or k == "h4" for k in ins)


def test_t_attack_is_stated_per_class():
    assert T_ATTACK_PER_CLASS_S == 86400


# ---- E10 T1-T13 executor tests + negative controls ----

def _e10_systems():
    return [{"system_id": "S5", "backend": "sim", "controller": "cadence",
             "crypto_backend": "sim", "floor_bypass": False, "floor_profile": "S5"}]


def _e10_traces():
    return [{"trace_id": f"tr-{i:02d}", "split": "calibration" if i < 2 else "holdout", "idx": i}
            for i in range(4)]


def _e10_scenarios():
    return {
        f"T{i}": {
            "scenario_id": f"E10-T{i}",
            "version": 1,
            "adversary": "Dolev-Yao",
            "baseline_rationale": "S5 no-attack baseline on identical trace",
        }
        for i in range(1, 14)
    }


def _e10_step_fn(system, trace, streams, clock):
    """Deterministic step_fn producing real per-T counters and energy_J_per_h."""
    idx = trace.get("idx", 0)
    base_e = 10.0 + idx * 0.5
    return {
        "energy_J_per_h": base_e + 0.4,
        "dropped_pre_kem": True, "cache_hit": True, "drops": 3, "accepted_replays": 0,
        "dropped_positions": list(TAMPER_POSITIONS), "accepted_tampers": 0,
        "downgrade_refused": True, "downgraded": 0,
        "rollback_rejected": True, "accepted_rollbacks": 0,
        "rejected_forgery_types": list(MANIFEST_FORGERY_TYPES),
        "current_manifest_kept": True, "accepted_forgeries": 0,
        "hmax_cap_held": True, "bucket_cap_held": True,
        "bounded_handshakes": True, "no_epoch_reuse": True,
        "recovered_no_compromise": True,
        "confidentiality_held": True, "availability_only": True,
        "no_deescalation": True, "bounded_escalation": True,
        "nonce_reuse_rejected": True, "accepted_reuses": 0,
        "session_unaffected": True,
        "c2_buffered_no_loss": True, "stale_labelled": True,
        "silence_flagged": True, "delivered_on_reconnect": True,
        "audit_trail_present": True,
    }


def test_run_all_e10_executes_t1_to_t13_and_builds_h4_input():
    from qcsim import attacks
    from qcsim.runner import ExperimentRunner

    runner = ExperimentRunner("aa" * 16, mode="E10", output_tag="SIM-e10", step_fn=_e10_step_fn)
    eps_reg = _eps()
    outcomes, h4 = attacks.run_all_e10(
        runner, _e10_systems(), _e10_traces(), _e10_scenarios(), eps_reg,
        runs=10, require_gate=False
    )
    assert len(outcomes) == 13
    assert [o.t_id for o in outcomes] == [f"T{i}" for i in range(1, 14)]
    for o in outcomes:
        assert o.accept is True, f"{o.t_id} failed: {o.accept_path}"
        assert o.manifest["scenario_version"] == 1
        assert o.manifest["baseline_rationale"]
        assert "SIM-e10" in o.manifest["sim_tags"]
        assert o.excess_J_per_h == pytest.approx(o.energy_J_per_h - o.baseline_J_per_h)
        assert "verdict" not in o.as_dict()
    assert h4["T3_accept"] is True
    assert h4["T4_accept"] is True
    assert h4["T5_accept"] is True
    assert eps_reg.check_order() is True


def test_e10_negative_controls_fail_loudly_on_broken_defenses():
    from qcsim import attacks
    from qcsim.runner import ExperimentRunner

    def _broken_replay_step(system, trace, streams, clock):
        m = _e10_step_fn(system, trace, streams, clock)
        m["dropped_pre_kem"] = False
        m["accepted_replays"] = 1
        return m

    runner1 = ExperimentRunner("bb" * 16, mode="E10", output_tag="SIM-neg1", step_fn=_broken_replay_step)
    out1 = attacks.run_T("T1", runner1, _e10_systems(), _e10_traces(), _e10_scenarios()["T1"],
                         eps_reg=_eps(), runs=10, require_gate=False)
    assert out1.accept is False
    assert out1.accept_path == "replay-accepted"

    def _missing_tag_tamper_step(system, trace, streams, clock):
        m = _e10_step_fn(system, trace, streams, clock)
        m["dropped_positions"] = ["header", "plen", "ct"]  # missing 'tag'
        return m

    runner2 = ExperimentRunner("cc" * 16, mode="E10", output_tag="SIM-neg2", step_fn=_missing_tag_tamper_step)
    out2 = attacks.run_T("T2", runner2, _e10_systems(), _e10_traces(), _e10_scenarios()["T2"],
                         eps_reg=_eps(), runs=10, require_gate=False)
    assert out2.accept is False
    assert out2.accept_path == "tamper-accepted"

    def _forged_manifest_step(system, trace, streams, clock):
        m = _e10_step_fn(system, trace, streams, clock)
        m["accepted_forgeries"] = 1
        return m

    runner5 = ExperimentRunner("dd" * 16, mode="E10", output_tag="SIM-neg5", step_fn=_forged_manifest_step)
    out5 = attacks.run_T("T5", runner5, _e10_systems(), _e10_traces(), _e10_scenarios()["T5"],
                         eps_reg=_eps(), runs=10, require_gate=False)
    assert out5.accept is False
    with pytest.raises(AttackError, match="T5 did not hold"):
        h4_input([
            _out("T3"), _out("T4"), out5
        ], _eps())


def test_e10_refuses_unregistered_epsilon_and_enforces_gate():
    from qcsim import attacks
    from qcsim.runner import ExperimentRunner, GateRefusal

    runner = ExperimentRunner("ee" * 16, mode="E10", output_tag="SIM-gate", step_fn=_e10_step_fn)
    unreg = EpsilonRegistration(0.1, 10, 0.001, 120.0, 300.0)
    with pytest.raises(AttackError, match="pre-registered"):
        attacks.run_T("T1", runner, _e10_systems(), _e10_traces(), _e10_scenarios()["T1"],
                      eps_reg=unreg, runs=10, require_gate=False)

    with pytest.raises(GateRefusal):
        attacks.run_T("T1", runner, _e10_systems(), _e10_traces(), _e10_scenarios()["T1"],
                      eps_reg=_eps(), runs=10, require_gate=True)

    with pytest.raises(AttackError, match="B-53.7"):
        attacks.assert_no_verdicts({"verdict": "H4-pass"})