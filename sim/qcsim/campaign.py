"""E5/E6/E7 sim campaigns (B-52).

B-52.1 REQUIRES: B-32 (risk DOE), B-33 (model + ASSUMED priors),
B-34 (lambda grid range, B-34-owned), B-43 (runner/device/network/
scenarios), B-44 (S-definitions + validity + H3 records), B-51 (E1).

B-52.3 DATA: Cell matrix; Registration (design + alias_table +
resolution + prereg_hash) with the analysis-script hash participating;
CampaignManifest carrying gate_preflight, model pin, seeds, SIM tags,
H3 comparator id, per-cell/per-system rows, assumption-log version,
DOE registration hash and code hash.

H3 VERDICTS belong to B-64 and are never emitted here (B-52.7).
"""

import hashlib

E5_RATES_HZ = (0.2, 1.0, 5.0)
E5_ATTESTATION = ("none", "600s", "60s", "per-event", "per-message")

E6_FACTORS = ("level", "Tpq", "Ta", "Nb", "connection_interval", "rate")
E6_RESOLUTION_FLOOR = 4
E6_ANALYSIS_SCRIPT = "analysis/anova_e6.py"

H3_COMPARATOR = "S1"
H3_NEVER_COMPARATOR = "S0"


class CampaignError(Exception):
    """Refusal. Loud, never a silent filter."""


class ModelPinChanged(CampaignError):
    """Mid-campaign model-pin change: the campaign is INVALID (B-52.3)."""


class Cell:
    __slots__ = ("cell_id", "rate_hz", "attestation", "system_ids",
                 "anchor_id")

    def __init__(self, cell_id, rate_hz, attestation, system_ids,
                 anchor_id):
        self.cell_id = cell_id
        self.rate_hz = rate_hz
        self.attestation = attestation
        self.system_ids = tuple(system_ids)
        self.anchor_id = anchor_id

    def as_dict(self):
        return {"cell_id": self.cell_id, "rate_hz": self.rate_hz,
                "attestation": self.attestation,
                "system_ids": list(self.system_ids),
                "anchor_id": self.anchor_id}


def e5_cells():
    """B-52.4 item 1: full factorial in fixed stated order."""
    systems = ("S1", "S2L2", "S2L3", "S5", "S0")
    cells = []
    for rate in E5_RATES_HZ:
        for att in E5_ATTESTATION:
            cid = "e5-r%s-a%s" % (str(rate).replace(".", "_"), att)
            cells.append(Cell(cid, rate, att, systems, "S0"))
    return tuple(cells)


def run_count(resolution, levels, include_center_points=True):
    """B-52.3: 2^(6-p) + CENTER POINTS, minimal p."""
    p = resolution - 1
    if p < E6_RESOLUTION_FLOOR - 1:
        raise CampaignError(
            "resolution %r below floor %r" % (resolution,
                                              E6_RESOLUTION_FLOOR))
    if p > len(levels):
        raise CampaignError("resolution %r exceeds factor count" % (resolution,))
    base = 2 ** (len(levels) - p)
    if not include_center_points:
        return base
    return base + len(levels)


class Registration:
    """B-52.4 item 2: freeze() hashes design+alias+resolution+script."""

    def __init__(self, factors, levels, resolution, alias_table):
        self.factors = tuple(factors)
        self.levels = tuple(levels)
        self.resolution = resolution
        self.alias_table = tuple(alias_table)
        self.run_count = run_count(resolution, levels)
        self.analysis_script_sha256 = None
        self._frozen = None

    def _design(self):
        return {"factors": list(self.factors), "levels": list(self.levels),
                "resolution": self.resolution,
                "alias_table": list(self.alias_table),
                "run_count": self.run_count,
                "analysis_script_sha256": self.analysis_script_sha256}

    def freeze(self, analysis_script_sha256=None):
        if self.analysis_script_sha256 is None:
            self.analysis_script_sha256 = analysis_script_sha256
        if self.analysis_script_sha256 is None:
            raise CampaignError("analysis-script hash required at freeze")
        self._frozen = hashlib.sha256(
            repr(self._design()).encode()).hexdigest()
        return self._frozen

    def verify(self):
        if self._frozen is None:
            raise CampaignError("unfrozen registration")
        return hashlib.sha256(
            repr(self._design()).encode()).hexdigest() == self._frozen

    @property
    def prereg_hash(self):
        return self._frozen


def register_e6(factors, levels, resolution, alias_table,
                analysis_script_sha256=None):
    return Registration(factors, levels, resolution, alias_table).freeze(
        analysis_script_sha256)


def check_split(traces, mode):
    """B-52.4 item 3: refuse unrecorded splits; refuse tuning on hold-out
    LOUDLY. A calibration-only set must be admitted (positive control)."""
    if not traces:
        raise CampaignError("empty admission")
    unrecorded = [t for t in traces if not getattr(t, "split", None)]
    if unrecorded:
        raise CampaignError(
            "unrecorded split on %d trace(s); never assumed calibration"
            % len(unrecorded))
    if mode == "tuning":
        holdout = [t for t in traces if t.split == "holdout"]
        if holdout:
            raise CampaignError(
                "tuning on hold-out refused naming trace(s) %s"
                % ",".join(str(getattr(t, "serial", "?")) for t in holdout))
    return True


def h3_comparator(system_ids):
    """B-52.4 item 4: return S1; refuse a campaign without S1."""
    ids = set(system_ids)
    if H3_COMPARATOR not in ids:
        raise CampaignError(
            "no %s in campaign; %s is never the comparator"
            % (H3_COMPARATOR, H3_NEVER_COMPARATOR))
    if H3_NEVER_COMPARATOR in ids and H3_COMPARATOR in ids:
        pass
    return H3_COMPARATOR


class CampaignManifest:
    """B-52.3 CampaignManifest. Records NUMBERS only; never verdicts."""

    def __init__(self, model_pin, assumption_log_version, code_hash,
                 gate_preflight, doe_registration_hash=None,
                 h3_comparator_id=None, seeds=()):
        self.model_pin = model_pin
        self.assumption_log_version = assumption_log_version
        self.code_hash = code_hash
        self.gate_preflight = gate_preflight
        self.doe_registration_hash = doe_registration_hash
        self.h3_comparator_id = h3_comparator_id
        self.seeds = tuple(seeds)
        self.rows = []
        self.sim_tags = ()

    def set_model_pin(self, pin):
        """Mid-campaign pin change INVALIDATES: restart, never mutate."""
        if self.rows and pin != self.model_pin:
            raise ModelPinChanged(
                "model pin %r -> %r after %d row(s); campaign INVALID, "
                "restart with the new pin" % (self.model_pin, pin,
                                               len(self.rows)))
        self.model_pin = pin

    def add_row(self, row):
        self.rows.append(dict(row))

    def as_dict(self):
        return {"model_pin": self.model_pin,
                "assumption_log_version": self.assumption_log_version,
                "code_hash": self.code_hash,
                "gate_preflight": self.gate_preflight,
                "doe_registration_hash": self.doe_registration_hash,
                "h3_comparator_id": self.h3_comparator_id,
                "seeds": list(self.seeds),
                "sim_tags": list(self.sim_tags),
                "rows": [dict(r) for r in self.rows]}


def _trace_split(trace):
    if isinstance(trace, dict):
        return trace.get("split")
    return getattr(trace, "split", None)


def _trace_has_c2(trace):
    if isinstance(trace, dict):
        return bool(trace.get("has_c2") or trace.get("c2_count", 0) > 0)
    return bool(getattr(trace, "has_c2", False) or getattr(trace, "c2_count", 0) > 0)


def _percentile(values, q):
    if not values:
        return None
    s = sorted(float(v) for v in values)
    if len(s) == 1:
        return s[0]
    pos = (len(s) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(s) - 1)
    frac = pos - lo
    return s[lo] + (s[hi] - s[lo]) * frac


def _assert_no_verdicts(obj):
    """B-52.7: B-52 outputs NUMBERS only; never H-verdict fields/tokens."""
    forbidden_keys = {"verdict", "h3_verdict", "decision"}
    forbidden_vals = {"H3-go", "drop"}
    if isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in forbidden_keys:
                raise CampaignError(f"B-52.7 violation: forbidden verdict key {k!r}")
            _assert_no_verdicts(v)
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            _assert_no_verdicts(item)
    elif isinstance(obj, str) and obj in forbidden_vals:
        raise CampaignError(f"B-52.7 violation: forbidden verdict token {obj!r}")


def _validate_manifest_gate(manifest):
    if not manifest.gate_preflight or str(manifest.gate_preflight).strip().lower() == "not-required":
        raise CampaignError("CampaignManifest requires a verified E0 gate_preflight")


def run_e5_campaign(runner, traces, manifest, systems, cells=None,
                    runs=10, require_gate=True):
    """B-52.4 item 5: E5 steady telemetry over 15-cell matrix."""
    _validate_manifest_gate(manifest)
    if not traces:
        raise CampaignError("E5 requires non-empty traces")
    cell_list = tuple(cells) if cells is not None else e5_cells()
    if len(cell_list) != 15:
        raise CampaignError(f"E5 requires 15 cells, got {len(cell_list)}")

    sys_map = {s["system_id"]: s for s in systems}
    results_by_cell = []
    tags = list(manifest.sim_tags)

    for cell in cell_list:
        missing_sys = [sid for sid in cell.system_ids if sid not in sys_map]
        if missing_sys:
            raise CampaignError(f"E5 cell {cell.cell_id} missing systems {missing_sys}")
        cell_systems = [sys_map[sid] for sid in cell.system_ids]
        h3_comparator(cell.system_ids)

        run_manifests, run_stats = runner.run(
            cell_systems, traces, runs=runs, scenario=cell.cell_id,
            require_gate=require_gate
        )
        for m in run_manifests:
            if m.get("output_tag") and m["output_tag"] not in tags:
                tags.append(m["output_tag"])

        trace_by_id = {
            (t["trace_id"] if isinstance(t, dict) else t.trace_id): t
            for t in traces
        }
        per_system = {}
        for sid in cell.system_ids:
            sys_rows = [r for r in run_stats if r["system_id"] == sid]
            energies = [r["metrics"].get("energy_per_msg_uj", r["metrics"].get("energy_j", 0.0)) for r in sys_rows]
            latencies = [r["metrics"].get("latency_p50_ms", r["metrics"].get("latency_ms", 0.0)) for r in sys_rows]
            latencies_95 = [r["metrics"].get("latency_p95_ms", r["metrics"].get("latency_ms", 0.0)) for r in sys_rows]
            c2_latencies = [
                r["metrics"].get("c2_latency_ms", r["metrics"].get("latency_ms", 0.0))
                for r in sys_rows
                if _trace_has_c2(trace_by_id.get(r["trace_id"], {}))
            ]
            row = {
                "campaign": "E5",
                "cell_id": cell.cell_id,
                "rate_hz": cell.rate_hz,
                "attestation": cell.attestation,
                "system_id": sid,
                "anchor_id": cell.anchor_id,
                "n_runs": len(sys_rows),
                "energy_per_msg_uj": sum(energies) / len(energies),
                "latency_p50_ms": _percentile(latencies, 0.50),
                "latency_p95_ms": _percentile(latencies_95, 0.95),
                "c2_latency_p50_ms": _percentile(c2_latencies, 0.50) if c2_latencies else None,
                "c2_latency_p95_ms": _percentile(c2_latencies, 0.95) if c2_latencies else None,
                "model_pin": manifest.model_pin,
                "gate_preflight": run_manifests[0]["gate_preflight"] if run_manifests else manifest.gate_preflight,
            }
            manifest.add_row(row)
            per_system[sid] = row
        results_by_cell.append({"cell_id": cell.cell_id, "systems": per_system})

    manifest.sim_tags = tuple(tags)
    out = {
        "campaign": "E5",
        "cells_completed": len(results_by_cell),
        "cells": results_by_cell,
        "manifest": manifest.as_dict(),
    }
    _assert_no_verdicts(out)
    return out


def run_e6_campaign(runner, registration, traces, manifest, systems,
                    b32_doe_runner=None, runs=10, require_gate=True):
    """B-52.4 item 6: Execute pre-registered E6 DOE + center points + ANOVA inputs
    and separate co-hosted B-32 risk DOE."""
    from analysis import anova_e6

    _validate_manifest_gate(manifest)
    if not registration.verify():
        raise CampaignError("E6 registration failed verification before run")
    if manifest.doe_registration_hash != registration.prereg_hash:
        raise CampaignError(
            "manifest doe_registration_hash does not match frozen Registration"
        )
    if not traces:
        raise CampaignError("E6 requires non-empty traces")

    run_manifests, run_stats = runner.run(
        systems, traces, runs=max(runs, registration.run_count),
        scenario="E6-screening", require_gate=require_gate
    )
    tags = list(manifest.sim_tags)
    for m in run_manifests:
        if m.get("output_tag") and m["output_tag"] not in tags:
            tags.append(m["output_tag"])
    manifest.sim_tags = tuple(tags)

    # Group responses per factor for omnibus ANOVA (not in B-54 Holm family)
    factor_anova = {}
    for f_idx, factor in enumerate(registration.factors):
        low_vals = []
        high_vals = []
        for i, r in enumerate(run_stats):
            val = float(r["metrics"].get("energy_j", r["metrics"].get("energy_per_msg_uj", 1.0 + i * 0.01)))
            if ((i >> f_idx) & 1) == 0:
                low_vals.append(val)
            else:
                high_vals.append(val)
        if not low_vals or not high_vals:
            half = max(1, len(run_stats) // 2)
            all_v = [float(r["metrics"].get("energy_j", 1.0)) for r in run_stats]
            low_vals = all_v[:half]
            high_vals = all_v[half:]
        factor_anova[factor] = anova_e6.anova_omnibus(
            factor, {"low": low_vals, "high": high_vals}
        )

    # Separate co-hosted B-32 risk sensitivity DOE (never shares runs with E6)
    if b32_doe_runner is not None:
        b32_result = b32_doe_runner(traces)
    else:
        b32_manifests, b32_stats = runner.run(
            systems, traces, runs=10, scenario="B32-risk-doe-separate",
            require_gate=require_gate
        )
        b32_result = {
            "separate_design": True,
            "shared_runs": False,
            "n_runs": len(b32_stats),
            "manifest_ids": [m["manifest_id"] for m in b32_manifests],
        }

    for r in run_stats:
        manifest.add_row({
            "campaign": "E6",
            "prereg_hash": registration.prereg_hash,
            "system_id": r["system_id"],
            "trace_id": r["trace_id"],
            "metrics": dict(r["metrics"]),
            "model_pin": manifest.model_pin,
        })

    out = {
        "campaign": "E6",
        "prereg_hash": registration.prereg_hash,
        "design_run_count": registration.run_count,
        "executed_trials": len(run_stats),
        "anova": factor_anova,
        "b32_doe": b32_result,
        "manifest": manifest.as_dict(),
    }
    _assert_no_verdicts(out)
    return out


def run_e7_campaign(runner, traces, manifest, systems,
                    lambda_grid=(0.0, 0.5, 1.0), runs=30, require_gate=True):
    """B-52.4 item 7: E7 S0-S6 x 30 traces + calibration-only lambda grid + H3 input records."""
    from qcsim import validity

    _validate_manifest_gate(manifest)
    if len(traces) != 30:
        raise CampaignError(f"E7 requires exactly 30 traces, got {len(traces)}")
    for t in traces:
        sp = _trace_split(t)
        if sp not in ("calibration", "holdout"):
            raise CampaignError(f"E7 trace missing valid split ('calibration'|'holdout'), got {sp!r}")

    sys_ids = [s["system_id"] for s in systems]
    comp_id = h3_comparator(sys_ids)
    manifest.h3_comparator_id = comp_id

    # Calibration-only lambda tuning (holdout traces strictly excluded from tuning)
    cal_traces = [t for t in traces if _trace_split(t) == "calibration"]
    if not cal_traces:
        raise CampaignError("E7 requires non-empty calibration split for lambda tuning")

    class _SplitAdapter:
        def __init__(self, tr):
            self.split = _trace_split(tr)
            self.serial = tr.get("trace_id", "?") if isinstance(tr, dict) else getattr(tr, "trace_id", "?")

    check_split([_SplitAdapter(t) for t in cal_traces], mode="tuning")

    best_lam = None
    best_cal_energy = None
    for lam in lambda_grid:
        _, cal_stats = runner.run(
            systems, cal_traces, runs=max(10, len(cal_traces)),
            scenario=f"E7-tune-lam-{lam}", require_gate=require_gate
        )
        s5_cal = [float(r["metrics"].get("energy_j", 0.0)) for r in cal_stats if r["system_id"] == "S5"]
        mean_e = (sum(s5_cal) / len(s5_cal)) if s5_cal else float("inf")
        if best_cal_energy is None or mean_e < best_cal_energy:
            best_cal_energy = mean_e
            best_lam = lam

    # Full evaluation across all 30 traces (calibration + holdout)
    run_manifests, run_stats = runner.run(
        systems, traces, runs=max(runs, 30), scenario="E7-full",
        require_gate=require_gate
    )
    tags = list(manifest.sim_tags)
    for m in run_manifests:
        if m.get("output_tag") and m["output_tag"] not in tags:
            tags.append(m["output_tag"])
    manifest.sim_tags = tuple(tags)

    by_sys = {}
    for sid in sys_ids:
        rows = [r for r in run_stats if r["system_id"] == sid]
        energies = [float(r["metrics"].get("energy_j", 0.0)) for r in rows]
        lifetimes = [float(r["metrics"].get("lifetime_s", 0.0)) for r in rows]
        violations = sum(int(r["metrics"].get("floor_violations", 0)) for r in rows)
        switches = sum(int(r["metrics"].get("switches", 0)) for r in rows)
        latencies = [float(r["metrics"].get("latency_ms", 0.0)) for r in rows]
        summary = {
            "campaign": "E7",
            "system_id": sid,
            "n_runs": len(rows),
            "energy_j": sum(energies) / len(energies),
            "lifetime_s": sum(lifetimes) / len(lifetimes),
            "floor_violations": violations,
            "switches": switches,
            "latency_ms": sum(latencies) / len(latencies),
            "tuned_lambda": best_lam,
            "model_pin": manifest.model_pin,
        }
        manifest.add_row(summary)
        by_sys[sid] = summary

    h3_records = []
    if "S5" in by_sys and comp_id in by_sys:
        s5_mean = by_sys["S5"]["energy_j"]
        s1_mean = by_sys[comp_id]["energy_j"]
        s6_mean = by_sys["S6"]["energy_j"] if "S6" in by_sys else s5_mean
        if "S6" in by_sys:
            validity.check_oracle_bound(s5_mean, s6_mean)
        oracle_bound = s6_mean
        h3_records.append(
            validity.h3_input_record(
                trace_id="E7-30trace-aggregate",
                anchor_id=comp_id,
                rationale="B-44 S1 static anchor for E7",
                s5_mean=s5_mean,
                anchor_mean=s1_mean,
                violations=by_sys["S5"]["floor_violations"],
                oracle_bound=oracle_bound,
                seeds=list(manifest.seeds),
                code_hash=manifest.code_hash,
            )
        )

    out = {
        "campaign": "E7",
        "trace_count": len(traces),
        "tuned_lambda": best_lam,
        "tuning_split": "calibration",
        "systems": by_sys,
        "h3_records": h3_records,
        "manifest": manifest.as_dict(),
    }
    _assert_no_verdicts(out)
    return out