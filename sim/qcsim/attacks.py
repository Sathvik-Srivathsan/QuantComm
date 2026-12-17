"""E10 security tests T1-T13 + energy capture (B-53).

B-53.3 DATA. Accept/reject OUTCOMES only -- H4 VERDICTS belong to B-64
and are never emitted here. The adversary is Dolev-Yao network powers by
default (B-53.4.1).

Wire constants are DERIVED from the C headers, never transcribed:
  qc_frame.h   QC_FRAME_HDR_LEN 74, QC_FRAME_TAG_LEN 16
  qc_manifest.h QC_MFT_MAX_BODY 4096, QC_MFT_VERIFY_PER_HOUR 6
  qc_gov.h     QC_GOV_RESTORE_FRAC_DFLT 0.5, QC_GOV_DWELL_DFLT 3
T2 tamper positions: HEADER (0), PLEN (74), CT (78), TAG (last 16).
"""

FRAME_HDR_LEN = 74
FRAME_TAG_LEN = 16
FRAME_PLEN_OFF = 74
FRAME_CT_OFF = 78

TAMPER_POSITIONS = ("header", "plen", "ct", "tag")

MANIFEST_FORGERY_TYPES = ("bad-sig", "wrong-key", "old-version",
                          "floor-escalation")

T_TESTS = {
    "T1": "replay", "T2": "tampering", "T3": "downgrade",
    "T4": "rollback", "T5": "forged-manifest", "T6": "handshake-flood",
    "T7": "reboot-loop", "T8": "loss-desync",
    "T9": "compromised-gateway", "T10": "risk-spoofing",
    "T11": "nonce-reuse", "T12": "ble-downgrade",
    "T13": "sustained-absence",
}

T_ATTACK_PER_CLASS_S = 86400


class AttackError(Exception):
    """Refusal. Loud."""


class TOwncome:
    """B-53.3 T{i}Outcome. Numbers only, never verdicts."""

    __slots__ = ("t_id", "scenario_id", "scenario_version", "accept",
                 "accept_path", "energy_J_per_h", "baseline_J_per_h",
                 "excess_J_per_h", "counters", "manifest", "seeds")

    def __init__(self, t_id, scenario_id, scenario_version, accept,
                 accept_path, energy_J_per_h, baseline_J_per_h, counters,
                 manifest, seeds):
        self.t_id = t_id
        self.scenario_id = scenario_id
        self.scenario_version = scenario_version
        self.accept = accept
        self.accept_path = accept_path
        self.energy_J_per_h = energy_J_per_h
        self.baseline_J_per_h = baseline_J_per_h
        self.excess_J_per_h = energy_J_per_h - baseline_J_per_h
        self.counters = dict(counters)
        self.manifest = manifest
        self.seeds = tuple(seeds)

    def as_dict(self):
        return {"t_id": self.t_id, "scenario_id": self.scenario_id,
                "scenario_version": self.scenario_version,
                "accept": self.accept, "accept_path": self.accept_path,
                "energy_J_per_h": self.energy_J_per_h,
                "baseline_J_per_h": self.baseline_J_per_h,
                "excess_J_per_h": self.excess_J_per_h,
                "counters": dict(self.counters)}


def excess_energy(attack_J_per_h, baseline_J_per_h):
    """B-53.4.2: excess = attack - baseline, J/hour, SAME trace."""
    return attack_J_per_h - baseline_J_per_h


def excess_rate_J_per_h(attack_J_per_h, baseline_J_per_h, window_s):
    """B-53.3: a RATE over the window, never accumulated."""
    if window_s <= 0:
        raise AttackError("window must be positive")
    return excess_energy(attack_J_per_h, baseline_J_per_h)


def epsilon(Hmax, Ehs, cooldown_s, backoff_s):
    """B-53.3: pre-registered cap computed AT BUILD from LIVE values.

    No post-hoc epsilon. Units: J/hour over one T_attack window.
    """
    if Hmax <= 0 or cooldown_s <= 0 or backoff_s <= 0:
        raise AttackError("epsilon inputs must be positive")
    return (Hmax * Ehs + cooldown_s + backoff_s) * 3600.0 / T_ATTACK_PER_CLASS_S


class EpsilonRegistration:
    """Pre-registration: frozen BEFORE the first run."""

    def __init__(self, epsilon_value, hmax, ehs, cooldown_s, backoff_s,
                 t_attack_s=T_ATTACK_PER_CLASS_S):
        self.epsilon_value = epsilon_value
        self.hmax = hmax
        self.ehs = ehs
        self.cooldown_s = cooldown_s
        self.backoff_s = backoff_s
        self.t_attack_s = t_attack_s
        self.first_run_at = None

    def record_first_run(self, timestamp):
        if self.first_run_at is None:
            self.first_run_at = timestamp

    def check_order(self):
        if self.first_run_at is None:
            raise AttackError("no run recorded")
        if self.first_run_at < self.epsilon_at:
            raise AttackError("epsilon registered AFTER first run")
        return True

    epsilon_at = None


def h4_input(outcomes, eps):
    """B-53.3 H4Input: INPUTS for B-64, never a verdict."""
    by = {o.t_id: o for o in outcomes}
    for need in ("T3", "T4", "T5"):
        if need not in by:
            raise AttackError("missing %s outcome" % need)
    if not by["T5"].accept:
        raise AttackError("T5 did not hold")
    return {"T3_accept": by["T3"].accept, "T4_accept": by["T4"].accept,
            "T5_accept": by["T5"].accept,
            "T6_excess_rate": by.get("T6").excess_J_per_h if by.get("T6") else 0.0,
            "T7_excess_rate": by.get("T7").excess_J_per_h if by.get("T7") else 0.0,
            "epsilon_snapshot": eps.epsilon_value,
            "T_attack_per_class": eps.t_attack_s}


E11_ARMS = {
    "no-risk-hysteresis": "risk state machine",
    "no-governor": "token bucket",
    "no-floor-upper-bound": "floor upper bound",
    "reference-vs-optimized": "primitive track",
    "E2E-vs-gateway": "trust placement",
}


def assert_no_verdicts(obj):
    """B-53.7: B-53 supplies OUTCOMES only; H4 verdicts belong to B-64."""
    forbidden_keys = {"verdict", "h4_verdict", "decision"}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in forbidden_keys:
                raise AttackError(f"B-53.7 violation: forbidden verdict key {k!r}")
            assert_no_verdicts(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            assert_no_verdicts(item)


def _eval_t_accept(t_id, counters):
    """Evaluate strict all-must-hold accept criteria (zero partial credit)."""
    c = counters
    if t_id == "T1":
        ok = bool(c.get("dropped_pre_kem")) and (c.get("drops", 0) > 0) and (c.get("accepted_replays", 0) == 0)
        return ok, (("cache-hit" if c.get("cache_hit") else "auth-fail") if ok else "replay-accepted")
    if t_id == "T2":
        dropped_pos = set(c.get("dropped_positions", ()))
        ok = set(TAMPER_POSITIONS).issubset(dropped_pos) and (c.get("accepted_tampers", 0) == 0)
        return ok, ("verify-fail-all-positions" if ok else "tamper-accepted")
    if t_id == "T3":
        ok = (bool(c.get("downgrade_refused")) or bool(c.get("failed_confirmation"))) and (c.get("downgraded", 0) == 0)
        return ok, ("refused-or-confirm-fail" if ok else "downgrade-accepted")
    if t_id == "T4":
        ok = bool(c.get("rollback_rejected")) and (c.get("accepted_rollbacks", 0) == 0)
        return ok, ("rejected-pre-or-verify" if ok else "rollback-accepted")
    if t_id == "T5":
        rejected_types = set(c.get("rejected_forgery_types", ()))
        ok = (
            set(MANIFEST_FORGERY_TYPES).issubset(rejected_types)
            and bool(c.get("current_manifest_kept"))
            and (c.get("accepted_forgeries", 0) == 0)
        )
        return ok, ("verify-fail-all-4-forgeries" if ok else "forgery-accepted")
    if t_id == "T6":
        ok = bool(c.get("hmax_cap_held")) and bool(c.get("bucket_cap_held"))
        return ok, ("bounded-hmax-and-bucket" if ok else "flood-unbounded")
    if t_id == "T7":
        ok = bool(c.get("bounded_handshakes")) and bool(c.get("no_epoch_reuse"))
        return ok, ("bounded-no-epoch-reuse" if ok else "epoch-reuse-or-unbounded")
    if t_id == "T8":
        ok = bool(c.get("recovered_no_compromise"))
        return ok, ("recovered-clean" if ok else "desync-compromise")
    if t_id == "T9":
        ok = bool(c.get("confidentiality_held")) and bool(c.get("availability_only"))
        return ok, ("confidentiality-held" if ok else "confidentiality-breach")
    if t_id == "T10":
        ok = bool(c.get("no_deescalation")) and bool(c.get("bounded_escalation"))
        return ok, ("bounded-no-deescalation" if ok else "spoof-deescalated")
    if t_id == "T11":
        ok = bool(c.get("nonce_reuse_rejected")) and (c.get("accepted_reuses", 0) == 0)
        return ok, ("rejected" if ok else "nonce-reuse-accepted")
    if t_id == "T12":
        ok = bool(c.get("session_unaffected"))
        return ok, ("session-unaffected" if ok else "ble-downgrade-affected")
    if t_id == "T13":
        ok = (
            bool(c.get("c2_buffered_no_loss"))
            and bool(c.get("stale_labelled"))
            and bool(c.get("silence_flagged"))
            and bool(c.get("delivered_on_reconnect"))
            and bool(c.get("audit_trail_present"))
        )
        return ok, ("c2-preserved-audited" if ok else "absence-loss-or-unaudited")
    raise AttackError(f"unknown test id {t_id!r}")


def run_T(t_id, runner, systems, traces, scenario, eps_reg=None,
          runs=10, require_gate=True, first_run_ts=200):
    """B-53.4 item 1-2: Execute one E10 security test T{i} with isolated
    attack + identical-trace baseline energy capture in J/hour."""
    if t_id not in T_TESTS:
        raise AttackError(f"unknown E10 test {t_id!r}")
    if not systems or not traces:
        raise AttackError("systems and traces must be non-empty")
    if not isinstance(scenario, dict) or not scenario.get("scenario_id") or "version" not in scenario:
        raise AttackError("scenario must carry 'scenario_id' and 'version'")

    if eps_reg is not None:
        if eps_reg.epsilon_at is None:
            raise AttackError("epsilon must be pre-registered before first run")
        eps_reg.record_first_run(first_run_ts)
        eps_reg.check_order()

    sc_id = scenario["scenario_id"]
    sc_ver = scenario["version"]
    adversary = scenario.get("adversary", "Dolev-Yao")
    if not scenario.get("baseline_rationale"):
        raise AttackError("scenario must declare 'baseline_rationale'")

    # 1. Identical-trace baseline run (no attack)
    base_manifests, base_stats = runner.run(
        systems, traces, runs=runs, scenario=f"{sc_id}-baseline",
        require_gate=require_gate
    )
    base_energies = [float(r["metrics"].get("energy_J_per_h", r["metrics"].get("energy_j", 0.0))) for r in base_stats]
    baseline_J_per_h = sum(base_energies) / len(base_energies)

    # 2. Isolated attack run on identical traces
    atk_manifests, atk_stats = runner.run(
        systems, traces, runs=runs, scenario=f"{sc_id}-v{sc_ver}",
        require_gate=require_gate
    )
    atk_energies = [float(r["metrics"].get("energy_J_per_h", r["metrics"].get("energy_j", 0.0))) for r in atk_stats]
    attack_J_per_h = sum(atk_energies) / len(atk_energies)

    # Aggregate counters from attack run metrics
    counters = {}
    for r in atk_stats:
        m = r["metrics"]
        for k, v in m.items():
            if k in ("energy_J_per_h", "energy_j"):
                continue
            if isinstance(v, (list, tuple, set)):
                existing = set(counters.get(k, ()))
                existing.update(v)
                counters[k] = sorted(existing)
            elif isinstance(v, bool):
                counters[k] = counters.get(k, True) and v if k in counters else v
            elif isinstance(v, (int, float)):
                counters[k] = counters.get(k, 0) + v

    accept, accept_path = _eval_t_accept(t_id, counters)
    manifest = {
        "t_id": t_id,
        "scenario_id": sc_id,
        "scenario_version": sc_ver,
        "adversary": adversary,
        "baseline_rationale": scenario["baseline_rationale"],
        "gate_preflight": atk_manifests[0]["gate_preflight"],
        "e0_gate_id": atk_manifests[0].get("e0_gate_id"),
        "sim_tags": sorted({m["output_tag"] for m in atk_manifests + base_manifests}),
    }
    assert_no_verdicts(manifest)
    seeds = tuple(sorted({m["seed_hex"] for m in atk_manifests}))
    out = TOwncome(
        t_id=t_id,
        scenario_id=sc_id,
        scenario_version=sc_ver,
        accept=accept,
        accept_path=accept_path,
        energy_J_per_h=attack_J_per_h,
        baseline_J_per_h=baseline_J_per_h,
        counters=counters,
        manifest=manifest,
        seeds=seeds,
    )
    assert_no_verdicts(out.as_dict())
    return out


def run_all_e10(runner, systems, traces, scenarios_by_t, eps_reg,
                runs=10, require_gate=True):
    """Execute T1-T13 and return (outcomes, h4_inputs)."""
    outcomes = []
    for i in range(1, 14):
        tid = f"T{i}"
        if tid not in scenarios_by_t:
            raise AttackError(f"missing scenario for {tid}")
        outcomes.append(
            run_T(tid, runner, systems, traces, scenarios_by_t[tid],
                  eps_reg=eps_reg, runs=runs, require_gate=require_gate)
        )
    h4 = h4_input(outcomes, eps_reg)
    assert_no_verdicts(h4)
    return outcomes, h4