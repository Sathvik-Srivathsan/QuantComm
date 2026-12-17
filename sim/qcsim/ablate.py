"""E11 One-Factor Ablation Arms (B-53).

B-53.3/B-53.4: Five one-factor arms in separate randomized blocks with
separate seeds/manifests:
  - no-risk-hysteresis
  - no-governor
  - no-floor-upper-bound
  - reference-vs-optimized (all 4 primitives on both tracks, all else equal)
  - E2E-vs-gateway (S5 + S2-mid on link-loss traces)
"""

from qcsim.attacks import AttackError, E11_ARMS, assert_no_verdicts

REQUIRED_PRIMITIVES = ("KEM", "DSA", "AEAD", "HASH")


class E11Arm:
    """B-53.3 E11Arm record. Metrics: energy + violations. Never emits verdicts."""

    __slots__ = ("name", "factor_removed", "systems", "seeds",
                 "manifest", "energy_J_per_h", "floor_violations")

    def __init__(self, name, factor_removed, systems, seeds, manifest,
                 energy_J_per_h, floor_violations):
        self.name = name
        self.factor_removed = factor_removed
        self.systems = tuple(systems)
        self.seeds = tuple(seeds)
        self.manifest = dict(manifest)
        self.energy_J_per_h = energy_J_per_h
        self.floor_violations = floor_violations

    def as_dict(self):
        return {
            "name": self.name,
            "factor_removed": self.factor_removed,
            "systems": [s["system_id"] for s in self.systems],
            "seeds": list(self.seeds),
            "manifest": dict(self.manifest),
            "energy_J_per_h": self.energy_J_per_h,
            "floor_violations": self.floor_violations,
        }


def _validate_one_factor(baseline_cfg, arm_cfg, expected_factor):
    """Enforce that exactly one factor differs from baseline_cfg."""
    all_keys = set(baseline_cfg) | set(arm_cfg)
    changed = [k for k in sorted(all_keys) if baseline_cfg.get(k) != arm_cfg.get(k)]
    if len(changed) != 1:
        raise AttackError(
            f"E11 arm must vary exactly 1 factor, got {len(changed)} ({changed})"
        )
    if changed[0] != expected_factor:
        raise AttackError(
            f"E11 arm expected factor {expected_factor!r} to vary, got {changed[0]!r}"
        )


def run_E11(arm_name, runner, systems, traces, baseline_cfg, arm_cfg,
            runs=10, require_gate=True, baseline_rationale="B-53 one-factor ablation"):
    """Execute one E11 ablation arm in its own block."""
    if arm_name not in E11_ARMS:
        raise AttackError(f"unknown E11 arm {arm_name!r}")
    if not systems or not traces:
        raise AttackError("systems and traces must be non-empty")

    factor_key = E11_ARMS[arm_name]
    _validate_one_factor(baseline_cfg, arm_cfg, factor_key)

    if arm_name == "reference-vs-optimized":
        prim_set = set(arm_cfg.get("primitives", ()))
        if not set(REQUIRED_PRIMITIVES).issubset(prim_set):
            raise AttackError(
                f"reference-vs-optimized requires all 4 primitives {REQUIRED_PRIMITIVES}, got {sorted(prim_set)}"
            )

    if arm_name == "E2E-vs-gateway":
        sys_ids = {s["system_id"] for s in systems}
        if not {"S5", "S2-mid"}.issubset(sys_ids):
            raise AttackError(
                f"E2E-vs-gateway requires S5 and S2-mid, got {sorted(sys_ids)}"
            )

    run_manifests, run_stats = runner.run(
        systems, traces, runs=runs, scenario=f"E11-{arm_name}",
        require_gate=require_gate
    )
    energies = [float(r["metrics"].get("energy_J_per_h", r["metrics"].get("energy_j", 0.0))) for r in run_stats]
    violations = sum(int(r["metrics"].get("floor_violations", 0)) for r in run_stats)
    seeds = tuple(sorted({m["seed_hex"] for m in run_manifests}))
    manifest = {
        "arm": arm_name,
        "factor_removed": factor_key,
        "baseline_rationale": baseline_rationale,
        "gate_preflight": run_manifests[0]["gate_preflight"],
        "e0_gate_id": run_manifests[0].get("e0_gate_id"),
        "sim_tags": sorted({m["output_tag"] for m in run_manifests}),
    }
    arm = E11Arm(
        name=arm_name,
        factor_removed=factor_key,
        systems=systems,
        seeds=seeds,
        manifest=manifest,
        energy_J_per_h=sum(energies) / len(energies),
        floor_violations=violations,
    )
    assert_no_verdicts(arm.as_dict())
    return arm
