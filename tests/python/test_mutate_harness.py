"""The mutation harness must be able to fail.

A checker that always exits 0 is decoration. `tools/mutate_check.py` claims
to detect guarantees with no test behind them, so it must (a) exit non-zero
when a mutation survives, and (b) exit non-zero when a listed pattern no
longer exists -- a renamed guarantee otherwise disappears from the report
while the step stays green.
"""
import os
import pathlib
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
SRC = REPO / "tools" / "mutate_check.py"


def _run_with(extra_entry):
    """Run the harness with one scratch entry prepended; always restore."""
    base = SRC.read_text(encoding="utf-8")
    try:
        SRC.write_text(base.replace("MUTATIONS = [", "MUTATIONS = [\n" +
                                    extra_entry, 1),
                       encoding="utf-8", newline="\n")
        env = dict(os.environ, QC_REPO=str(REPO), QC_MUTATE_FAST="1")
        p = subprocess.run([sys.executable, str(SRC)], capture_output=True,
                           text=True, cwd=str(REPO), env=env)
        return p.returncode, p.stdout + p.stderr
    finally:
        SRC.write_text(base, encoding="utf-8", newline="\n")


def test_harness_reports_a_surviving_mutation():
    """A mutation the suite cannot detect must exit 1 and be NAMED.

    The entry is deliberately NOT labelled `control:` -- a control surviving
    is the healthy result (exit 0), while an ordinary mutant surviving is a
    weak-test finding (exit 1). An earlier version of this test injected a
    control, so after controls were split out it was asserting the wrong
    contract.
    """
    rc, out = _run_with(
        '    ("scratch: docstring-only edit must survive",\n'
        '     "analysis/stats.py",\n'
        '     "Supplies NUMBERS",\n'
        '     "Supplies NUMBERS at all"),')
    assert rc == 1, "a survivor must exit 1, got %d\n%s" % (rc, out[-2000:])
    assert "scratch: docstring-only edit must survive" in out


def test_harness_treats_a_surviving_control_as_healthy():
    """A `control:` entry that survives is the EXPECTED result and must exit 0.

    This is the distinction that makes exit 0 reachable at all: if controls
    counted as survivors, the harness could never print a clean run, so the
    gate was inert while appearing to be enforced.
    """
    rc, out = _run_with(
        '    ("control: docstring-only edit must survive",\n'
        '     "analysis/stats.py",\n'
        '     "Supplies NUMBERS",\n'
        '     "Supplies NUMBERS at all"),')
    assert rc == 0, "a surviving control must exit 0, got %d\n%s" % (rc,
                                                                    out[-2000:])
    assert "CONTROL-OK" in out, out[-2000:]


def test_harness_reports_a_drifted_pattern():
    """A pattern that is not in the file must be reported, not ignored.

    The startup detector classifies a pattern absent from its target as a
    STALE MUTATION (exit 4) -- it cannot tell a drifted entry from one left
    applied by an interrupted run, and refuses to measure either way. That is
    the correct refusal: silently skipping would under-report, and running
    would measure a tree it cannot vouch for. The in-loop SKIPPED path (exit
    2) covers a pattern that IS present but whose patch is a no-op.
    """
    rc, out = _run_with(
        '    ("scratch: pattern that does not exist",\n'
        '     "analysis/stats.py",\n'
        '     "this literal is definitely not in stats.py",\n'
        '     "nor is this"),')
    assert rc in (2, 4), "a drifted pattern must exit 2 or 4, got %d\n%s" % (
        rc, out[-2000:])
    assert "SKIPPED" in out or "STALE" in out or "scratch" in out


def test_harness_exits_3_when_a_control_is_wrongly_caught():
    """A control edits nothing behavioural, so catching it means the harness is
    reporting a detection it cannot justify. That over-reports, which is worse
    than a survivor (which under-reports), so it gets its own exit code.

    The entry reuses a mutation the suite DOES detect, but labels it
    `control:` -- so the harness must flag it as a wrongly-caught control
    rather than counting it as a legitimate CAUGHT. Using a pattern that does
    not exist would only exercise the skip path (exit 2).
    """
    rc, out = _run_with(
        '    ("control: this control WILL be caught",\n'
        '     "analysis/vector_schema.py",\n'
        '     "\\"gate_commit\\": gate_commit,",\n'
        '     "\\"gate_commit\\": None,"),')
    assert rc == 3, "a wrongly-caught control must exit 3, got %d\n%s" % (
        rc, out[-2000:])
    assert "CONTROL-CAUGHT" in out or "CONTROLS THAT WERE WRONGLY CAUGHT" in out


def test_harness_restores_every_file_it_touches():
    """The harness patches files in place; it must leave the tree as it found
    it. A killed run once left a mutation behind, and nothing noticed."""
    before = subprocess.run(["git", "status", "--porcelain"],
                            capture_output=True, text=True,
                            cwd=str(REPO)).stdout
    env = dict(os.environ, QC_REPO=str(REPO))
    subprocess.run([sys.executable, str(SRC)], capture_output=True,
                   text=True, cwd=str(REPO), env=env)
    after = subprocess.run(["git", "status", "--porcelain"],
                           capture_output=True, text=True,
                           cwd=str(REPO)).stdout
    assert before == after, "the harness left the tree modified"
