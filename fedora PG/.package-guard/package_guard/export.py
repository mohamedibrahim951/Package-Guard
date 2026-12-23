from __future__ import annotations

from pathlib import Path

from .network import render_mermaid, render_network_text, render_png
from .core import Review

RELATION_ORDER = ("Depends", "Pre-Depends", "Recommends", "Suggests")
STATE_LABELS = {
    "selected": "BLUE - selected package",
    "group_candidate": "BLUE - shared within the selected removal group",
    "candidate": "GREEN - eligible removal candidate",
    "shared": "RED - retained because another installed package needs it",
    "protected": "RED - protected package",
    "manual": "RED - kept by the user for this review",
    "optional": "GREEN - optional removal candidate",
    "unrelated": "not part of this review",
}


def _state(review: Review, name: str) -> str:
    return review.states.get(name, "unrelated")


def render_markdown(review: Review, plan=None) -> str:
    plan = plan or review.plan
    lines = [
        "# Package Guard - Dependency Review", "",
        "**Requested packages:** " + ", ".join(f"`{p}`" for p in sorted(review.requested)), "",
        "## Color meanings", "",
        "- **Blue:** selected package or dependency shared only inside the removal group. It is treated as a removable candidate.",
        "- **Green:** dependency candidate not required by an installed package outside the removal group.",
        "- **Red:** package retained because it is protected or still required by another installed package.",
        "- Relationship types have separate colors in the PNG: Depends, Pre-Depends, Recommends, and Suggests.",
        "", "## Dependency relationships", "",
    ]
    for kind in RELATION_ORDER:
        relations = [edge for edge in review.edges if edge.kind == kind]
        lines += [f"### {kind}", ""]
        if not relations:
            lines.append("- None found in the inspected dependency scope.")
        else:
            for edge in relations:
                status = STATE_LABELS.get(_state(review, edge.target), "not classified")
                lines.append(f"- `{edge.source}` → `{edge.target}` ({status}).")
        lines.append("")

    lines += ["## Removal plan", ""]
    if plan.blocked:
        lines.append("**Blocked.** One or more selected packages are still required by installed packages outside the removal group.")
        for name in plan.blocked:
            finding = plan.findings[name]
            lines.append(f"- `{name}`: {finding.reason}")
    else:
        lines.append("The proposed packages to purge are:")
        lines.extend(f"- `{name}`" for name in plan.removable)
        if not plan.removable:
            lines.append("- None")
    kept = sorted(set(plan.findings) - set(plan.removable))
    if kept:
        lines += ["", "### Kept packages", ""]
        for name in kept:
            lines.append(f"- `{name}`: {plan.findings[name].reason}")
    lines += [
        "", "## Safety note", "",
        "Depends and Pre-Depends determine the mandatory dependency closure. Recommends and Suggests are shown separately and do not automatically enter that closure. The user may explicitly add green or blue optional candidates to the purge request.",
        "Before any real deletion, Package Guard checks the native package-manager transaction and proceeds only when its exact removal set matches the approved plan.",
    ]
    lines += ["", "## Dependency diagram", "", render_mermaid(
        review.database, review.nodes, review.graph_edges, roots=review.requested,
        plan_protected=(set(review.plan.removable) - set(plan.removable)) if plan else set(),
    )]
    return "\n".join(lines).rstrip() + "\n"


def render_text(review: Review, plan=None) -> str:
    plan = plan or review.plan
    lines = [
        "PACKAGE GUARD - DEPENDENCY REVIEW", "=" * 42,
        "Requested packages: " + ", ".join(sorted(review.requested)), "",
        "COLORS", "Blue: selected package or dependency shared inside the removal group; treated as removable.",
        "Green: exclusive removal candidate.",
        "Red: retained/protected package.",
        "", "DEPENDENCY RELATIONSHIPS", "",
    ]
    for kind in RELATION_ORDER:
        lines.append(f"{kind.upper()}")
        relations = [edge for edge in review.edges if edge.kind == kind]
        if not relations:
            lines.append("  None")
        for edge in relations:
            status = STATE_LABELS.get(_state(review, edge.target), "not classified")
            lines.append(f"  {edge.source} -> {edge.target} [{status}]")
        lines.append("")
    lines += ["PROPOSED PURGE SET", ""]
    if plan.blocked:
        lines.append("BLOCKED")
        for name in plan.blocked:
            lines.append(f"  {name}: {plan.findings[name].reason}")
    else:
        lines.extend(f"  {name}" for name in plan.removable)
        if not plan.removable:
            lines.append("  None")
    lines += ["", "KEPT PACKAGES", ""]
    kept = sorted(set(plan.findings) - set(plan.removable))
    lines.extend(f"  {name}: {plan.findings[name].reason}" for name in kept)
    if not kept:
        lines.append("  None")
    lines += [
        "", "SAFETY", "Depends and Pre-Depends form the mandatory dependency closure.",
        "Recommends and Suggests are informational and require explicit user selection.",
        "A real removal is allowed only after the native package-manager simulation exactly matches the approved set.",
        "", "COMPLETE DEPENDENCY EDGE LIST", "SOURCE\tRELATION\tTARGET",
    ]
    lines.extend(f"{e.source}\t{e.kind}\t{e.target}" for e in review.graph_edges)
    return "\n".join(lines) + "\n"


def graph_positions(review: Review) -> dict[str, tuple[float, float]]:
    roots = sorted(review.requested & review.nodes)
    others = sorted(review.nodes - set(roots))
    positions: dict[str, tuple[float, float]] = {}
    root_spacing = 280
    root_start = max(150, 160 + (len(roots) - 1) * root_spacing / 2)
    for index, name in enumerate(roots):
        positions[name] = (root_start + index * root_spacing, 205)
    columns = 4
    for index, name in enumerate(others):
        col = index % columns
        row = index // columns
        positions[name] = (150 + col * 300, 410 + row * 175)
    return positions


def render_png_report(review: Review, plan=None) -> bytes:
    """Render the GUI review: complete required tree plus direct optional links."""
    plan = plan or review.plan
    visible_kinds = set(RELATION_ORDER)
    review_edges = [edge for edge in review.graph_edges if edge.kind in visible_kinds]
    direct_nodes = set(review.requested)
    direct_nodes.update(edge.source for edge in review_edges)
    direct_nodes.update(edge.target for edge in review_edges)
    roots = sorted(set(review.requested) & direct_nodes)
    others = sorted(direct_nodes - set(roots))
    positions: dict[str, tuple[float, float]] = {}
    root_spacing = 300
    root_start = max(160, 180 + (len(roots) - 1) * root_spacing / 2)
    for index, name in enumerate(roots):
        positions[name] = (root_start + index * root_spacing, 205)
    columns = 4
    for index, name in enumerate(others):
        positions[name] = (160 + (index % columns) * 300, 420 + (index // columns) * 175)

    kept_for_review = set(review.plan.removable) - set(plan.removable)
    return render_png(
        review.database, direct_nodes, review_edges, positions,
        roots=review.requested, plan_protected=kept_for_review,
    )


def export_report(review: Review, plan, destination: Path, fmt: str) -> Path:
    fmt = fmt.lower().lstrip(".")
    destination = destination.expanduser()
    if fmt == "md":
        payload = render_markdown(review, plan).encode("utf-8")
    elif fmt == "txt":
        payload = render_text(review, plan).encode("utf-8")
    elif fmt == "png":
        payload = render_png_report(review, plan)
    else:
        raise ValueError("Supported export formats: md, txt, png.")
    if destination.suffix.lower() != f".{fmt}":
        destination = destination.with_suffix(f".{fmt}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(payload)
    return destination
