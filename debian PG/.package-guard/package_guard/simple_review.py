"""Compact review and result reports for beginner mode."""
from __future__ import annotations


def build_simple_review_sections(plan, simulation, error: str | None = None, manager: str = "Package manager"):
    rows: list[tuple[str, str | None]] = []
    if plan is None:
        rows.extend([("REMOVAL REVIEW", "heading"), ("The request could not be reviewed.", "warning")])
        if error:
            rows.extend([("", None), ("WHY IT STOPPED", "heading"), (error, "warning")])
        return rows

    rows.append(("REQUESTED PACKAGE(S)", "heading"))
    for name in plan.requested:
        rows.append((name, "selected"))

    if plan.blocked:
        rows.extend([("", None), ("CANNOT DELETE", "warning")])
        for name in plan.blocked:
            finding = plan.findings.get(name)
            reason = finding.reason if finding else "Protected by dependency checks."
            rows.append((f"{name}: {reason}", "warning"))
    elif simulation is not None and (getattr(simulation, "ready", False) or getattr(simulation, "verified", False)):
        if getattr(simulation, "verified", False):
            rows.extend([("", None), (f"{manager} CHECK PASSED", "heading"),
                         (f"{manager} confirmed the removal transaction. No changes have been made yet.", "normal"),
                         ("Review the exact command, then confirm to apply the removal.", "normal")])
        else:
            rows.extend([("", None), ("REMOVAL PLAN READY", "heading"),
                         ("The exact command and package list are prepared.", "normal"),
                         ("DNF will verify its solver transaction after confirmation and stop if the result differs.", "normal")])
    elif error:
        rows.extend([("", None), ("REVIEW FAILED", "warning"), (error, "warning")])
    return rows


def build_result_report(requested, installed_after, error: str | None = None):
    """Report only the originally requested package names after the transaction."""
    rows: list[tuple[str, str | None]] = [("DELETION RESULT", "heading")]
    installed_after = set(installed_after) if installed_after is not None else None
    for name in sorted(set(requested)):
        if installed_after is not None and name not in installed_after:
            rows.append((f"REMOVED  ·  {name}", "candidate"))
        else:
            reason = "The package is still installed." if installed_after is not None else "The installed package database could not be checked."
            if error:
                reason += f" Reason: {error}"
            rows.append((f"NOT REMOVED  ·  {name}", "warning"))
            rows.append((reason, "normal"))
    if not requested:
        rows.append(("No requested package names were recorded.", "warning"))
    return rows
