"""E6 Screening ANOVA & Holm-Bonferroni Seam (B-52.4 item 6).

Pinned seam contract (phase5-detailed.md §B-52.4 item 6):
- Omnibus F-tests per factor carry their own FWER control internally and are
  NOT part of any B-54 Holm-Bonferroni family (`in_b54_holm_family=False`).
- Post-hoc pairwise comparisons WITHIN a significant factor ARE B-54
  comparisons (`in_b54_holm_family=True`) and are corrected with
  `analysis.stats.holm_bonferroni`.
- Emits NUMBERS only; never emits H-verdicts.
"""

import math
from analysis import stats


class AnovaError(ValueError):
    """Raised on malformed ANOVA or post-hoc contrast inputs."""


def _finite_list(vals, label):
    if not vals:
        raise AnovaError(f"{label} must be non-empty")
    out = []
    for v in vals:
        if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
            raise AnovaError(f"{label} contains non-finite value {v!r}")
        out.append(float(v))
    return out


def anova_omnibus(factor_name, level_groups):
    """One-way omnibus F-test for a single E6 factor.

    Parameters
    ----------
    factor_name : str
        Name of the E6 factor.
    level_groups : dict[str, list[float]]
        Mapping from factor level label to observed numeric responses.

    Returns dict with F_stat, df_between, df_within, ss_between, ss_within,
    omnibus_fwer_self_contained=True, in_b54_holm_family=False.
    """
    if not isinstance(factor_name, str) or not factor_name.strip():
        raise AnovaError("factor_name must be a non-empty string")
    if not isinstance(level_groups, dict) or len(level_groups) < 2:
        raise AnovaError("level_groups must have at least 2 levels")

    cleaned = {lvl: _finite_list(vals, f"{factor_name}[{lvl!r}]")
               for lvl, vals in level_groups.items()}
    all_vals = [x for vals in cleaned.values() for x in vals]
    n_total = len(all_vals)
    k = len(cleaned)
    if n_total <= k:
        raise AnovaError("need total observations > number of levels for df_within > 0")

    grand_mean = sum(all_vals) / n_total
    ss_between = sum(
        len(vals) * ((sum(vals) / len(vals)) - grand_mean) ** 2
        for vals in cleaned.values()
    )
    ss_within = sum(
        sum((x - (sum(vals) / len(vals))) ** 2 for x in vals)
        for vals in cleaned.values()
    )

    df_between = k - 1
    df_within = n_total - k
    ms_between = ss_between / df_between
    ms_within = ss_within / df_within
    f_stat = (ms_between / ms_within) if ms_within > 0.0 else (
        float("inf") if ms_between > 0.0 else 0.0
    )

    return {
        "factor": factor_name,
        "levels": sorted(cleaned.keys()),
        "df_between": df_between,
        "df_within": df_within,
        "ss_between": ss_between,
        "ss_within": ss_within,
        "f_stat": f_stat,
        "omnibus_fwer_self_contained": True,
        "in_b54_holm_family": False,
    }


def posthoc_pairwise_contrasts(factor_name, level_p_values, h_claim_id):
    """Post-hoc pairwise comparisons within a significant E6 factor.

    Unlike the omnibus F-test, post-hoc pairwise contrasts enter the B-54
    Holm-Bonferroni family for `h_claim_id` (`in_b54_holm_family=True`).
    """
    if not isinstance(h_claim_id, str) or not h_claim_id.strip():
        raise AnovaError("h_claim_id must be a non-empty string")
    if not isinstance(level_p_values, dict) or not level_p_values:
        raise AnovaError("level_p_values must be a non-empty mapping")

    family = sorted(level_p_values.keys())
    adjusted = stats.holm_bonferroni(level_p_values, family)
    return {
        "factor": factor_name,
        "h_claim_id": h_claim_id,
        "family": family,
        "raw_p_values": dict(level_p_values),
        "adjusted_p_values": adjusted,
        "in_b54_holm_family": True,
    }
