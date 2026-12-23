from __future__ import annotations

from collections import deque
from pathlib import Path
import html
import re
import hashlib

from .model import PackageDatabase, Relationship

RELATION_KINDS = ("Depends", "Pre-Depends", "Recommends", "Suggests", "Provides")
REQUIRED_KINDS = {"Depends", "Pre-Depends", "Requires"}
# High-contrast relationship colors, kept separate from package-state colors.
EDGE_HEX = {
    # High-contrast wire colors: deliberately separated from node-state colors.
    "Depends": "#35C6CE",       # SoftHub cyan
    "Pre-Depends": "#F2C94C",   # SoftHub amber
    "Requires": "#35C6CE",      # RPM required capability
    "Recommends": "#60A5FA",    # bright blue for dark backgrounds
    "Suggests": "#D7A0F7",      # soft violet
    "Provides": "#3DDC84",      # green
    "Usage": "#60A5FA",         # reserved optional graph edge
}
NODE_HEX = {
    "selected": "#60A5FA",
    "group_candidate": "#60A5FA",
    "candidate": "#3DDC84",
    "shared": "#EB5757",
    "protected": "#EB5757",
    "manual": "#EB5757",
    "optional": "#3DDC84",
    "unrelated": "#87969B",
}


def expand_network(database: PackageDatabase, roots: set[str], kinds: set[str] | None = None,
                   full: bool = True, limit: int | None = None,
                   progress=None, cancelled=None,
                   node_order: list[str] | None = None,
                   mode: str | None = None) -> tuple[set[str], list[Relationship]]:
    """Build one of two explanatory network views.

    Simple: selected package(s) and their direct outgoing dependencies only.
    Full: recursively traverse the connected component in both directions.

    The graph is informational. Removal safety always uses the complete
    installed database in analysis.py, regardless of the selected view.
    """
    if mode is None:
        mode = "full" if full else "simple"
    mode = mode.lower()
    if mode not in {"simple", "full"}:
        raise ValueError("Network mode must be 'simple' or 'full'.")
    is_full = mode == "full"
    selected_kinds = set(RELATION_KINDS if kinds is None else kinds)
    # Fedora stores the mandatory relationship as RPM Requires; expose the
    # same display category as Depends across both supported backends.
    if "Depends" in selected_kinds:
        selected_kinds.add("Requires")
    installed = database.installed_names()
    roots = set(roots) & installed
    if not roots:
        return set(), []
    if limit is not None and limit <= 0:
        limit = None

    edges = [r for r in database.relationships
             if r.kind in selected_kinds and r.source in installed and r.target in installed]
    outgoing: dict[str, list[Relationship]] = {}
    incoming: dict[str, list[Relationship]] = {}
    for edge in edges:
        outgoing.setdefault(edge.source, []).append(edge)
        incoming.setdefault(edge.target, []).append(edge)

    ordered_roots = sorted(roots)
    included = set(ordered_roots)
    if node_order is not None:
        node_order.extend(ordered_roots)

    def add_node(name: str) -> bool:
        if name not in included:
            if limit is not None and len(included) >= limit:
                return False
            included.add(name)
            if node_order is not None:
                node_order.append(name)
        return True

    direct_edges: list[Relationship] = []
    if mode == "simple":
        for root in ordered_roots:
            if cancelled is not None and cancelled():
                return set(), []
            # Required/optional relationships are oriented consumer -> dependency.
            # Provides is oriented provider -> consumer, so in Simple View only
            # incoming Provides edges identify a provider for the selected root.
            candidates = [edge for edge in outgoing.get(root, ()) if edge.kind != "Provides"]
            candidates.extend(e for e in incoming.get(root, ()) if e.kind == "Provides")
            candidates = sorted(set(candidates), key=lambda e: (e.kind, e.source, e.target))
            for edge in candidates:
                other = edge.target if edge.source == root else edge.source
                add_node(other)
                direct_edges.append(edge)
        selected_edges = list(dict.fromkeys(
            edge for edge in direct_edges if edge.source in included and edge.target in included
        ))
    else:
        queue = deque(ordered_roots)
        scanned = 0
        while queue and (limit is None or len(included) < limit):
            if cancelled is not None and cancelled():
                return set(), []
            current = queue.popleft()
            scanned += 1
            neighbors = list(outgoing.get(current, ())) + list(incoming.get(current, ()))
            neighbors.sort(key=lambda edge: (edge.kind, edge.source, edge.target))
            for edge in neighbors:
                other = edge.target if edge.source == current else edge.source
                if other in included:
                    continue
                if not add_node(other):
                    break
                queue.append(other)
            if progress is not None and (scanned % 64 == 0 or not queue):
                progress(len(included), scanned, set(included))
        selected_edges = [edge for edge in edges if edge.source in included and edge.target in included]

    selected_edges.sort(key=lambda e: (e.source, e.kind, e.target))
    selected_edges = [
        Relationship(edge.source, edge.target, "Depends") if edge.kind == "Requires" else edge
        for edge in selected_edges
    ]
    return included, selected_edges


def removal_closure(database: PackageDatabase, roots: set[str]) -> set[str]:
    """Return the transitive Depends/Pre-Depends closure of removal roots."""
    installed = database.installed_names()
    roots = roots & installed
    outgoing: dict[str, list[str]] = {}
    for rel in database.relationships:
        if rel.kind in REQUIRED_KINDS and rel.source in installed and rel.target in installed:
            outgoing.setdefault(rel.source, []).append(rel.target)
    closure = set(roots)
    queue = deque(roots)
    while queue:
        current = queue.popleft()
        for dep in outgoing.get(current, ()):
            if dep not in closure:
                closure.add(dep)
                queue.append(dep)
    return closure



def choose_initial_root(database: PackageDatabase) -> str | None:
    """Choose an unprotected installed package with a visible dependency edge.

    This makes the first application window show a useful PNN graph instead
    of opening on an isolated package with no relationships.
    """
    installed = database.installed_names()
    required_edges = [
        rel for rel in database.relationships
        if rel.kind in REQUIRED_KINDS
        and rel.source in installed and rel.target in installed
    ]
    outgoing = {rel.source for rel in required_edges}
    incoming: dict[str, set[str]] = {}
    for rel in required_edges:
        incoming.setdefault(rel.target, set()).add(rel.source)
    if not outgoing:
        outgoing = {
            rel.source for rel in database.relationships
            if rel.source in installed and rel.target in installed
        }
    candidates = sorted(outgoing)
    # Prefer a package that is not itself required by another installed
    # package, so the initial graph can show a meaningful removal preview.
    roots_without_external_users = [
        name for name in candidates if not (incoming.get(name, set()) - {name})
    ]
    if roots_without_external_users:
        candidates = roots_without_external_users
    unprotected = [name for name in candidates if not database.packages[name].protected]
    if unprotected:
        return unprotected[0]
    if candidates:
        return candidates[0]
    return min(installed) if installed else None

def classify_nodes(database: PackageDatabase, names: set[str], roots: set[str],
                    plan_protected: set[str] | None = None, *,
                    progress=None, batch_size: int = 512) -> dict[str, str]:
    """Classify review nodes using the complete installed graph in batches.

    The caller may provide ``progress(phase, processed, total)``.  The graph
    index is built from every installed relationship, not just visible nodes.
    """
    plan_protected = set(plan_protected or ())
    installed = database.installed_names()
    roots = set(roots) & installed

    outgoing: dict[str, list[str]] = {}
    incoming: dict[str, list[str]] = {}
    optional_incoming: dict[str, set[str]] = {}
    relationships = database.relationships
    total = len(relationships)
    batch_size = max(1, int(batch_size))
    for start in range(0, total, batch_size):
        batch = relationships[start:start + batch_size]
        for rel in batch:
            if rel.source not in installed or rel.target not in installed:
                continue
            if rel.kind in REQUIRED_KINDS:
                outgoing.setdefault(rel.source, []).append(rel.target)
                incoming.setdefault(rel.target, []).append(rel.source)
            elif rel.kind in {"Recommends", "Suggests"} and rel.target in names:
                optional_incoming.setdefault(rel.target, set()).add(rel.source)
        processed = min(start + len(batch), total)
        if progress is not None:
            progress("classify", processed, total)

    # Required dependency closure, derived from the complete index.
    closure = set(roots)
    queue = deque(roots)
    while queue:
        current = queue.popleft()
        for dependency in outgoing.get(current, ()):
            if dependency not in closure:
                closure.add(dependency)
                queue.append(dependency)

    # Count which selected roots transitively require each dependency. This
    # keeps selected/group candidates blue in the dependency map.
    root_ancestors: dict[str, set[str]] = {name: set() for name in closure}
    for root in roots:
        seen = {root}
        queue = deque([root])
        while queue:
            current = queue.popleft()
            root_ancestors.setdefault(current, set()).add(root)
            for dependency in outgoing.get(current, ()):
                if dependency in closure and dependency not in seen:
                    seen.add(dependency)
                    queue.append(dependency)

    states: dict[str, str] = {}
    for name in names & installed:
        pkg = database.packages[name]
        if pkg.protected:
            state = "protected"
        elif name in plan_protected:
            state = "manual"
        else:
            external = {source for source in incoming.get(name, ()) if source not in closure}
            if external:
                state = "shared"
            elif name in roots:
                state = "selected"
            elif name in closure and len(root_ancestors.get(name, ())) > 1:
                state = "group_candidate"
            elif name in closure:
                state = "candidate"
            elif name in optional_incoming:
                optional_sources = optional_incoming[name] & closure
                state = "group_candidate" if len(optional_sources) > 1 else "candidate"
            else:
                state = "unrelated"
        states[name] = state

    # A protected/retained dependency also retains its own required dependency
    # chain. Mirror the safety engine so children are never painted removable.
    retained_queue = deque(
        name for name, state in states.items()
        if state in {"protected", "shared", "manual"}
    )
    seen_retained = set(retained_queue)
    while retained_queue:
        parent = retained_queue.popleft()
        for dependency in outgoing.get(parent, ()):
            if dependency not in closure or dependency in seen_retained:
                continue
            seen_retained.add(dependency)
            if states.get(dependency) in {"candidate", "group_candidate"}:
                states[dependency] = "shared"
            retained_queue.append(dependency)

    return states


def classify_node(database: PackageDatabase, name: str, roots: set[str],
                  plan_protected: set[str] | None = None) -> str:
    """Compatibility helper for a single package-state lookup."""
    return classify_nodes(database, {name}, roots, plan_protected).get(name, "unrelated")


def whitelist_source(database: PackageDatabase, name: str) -> str:
    pkg = database.packages[name]
    sources = []
    if pkg.core:
        sources.append("Core whitelist")
    if pkg.custom_protected:
        sources.append("imported whitelist")
    if pkg.essential:
        sources.append("package-manager Essential")
    if pkg.version_conflict_protected:
        sources.append("multiple installed versions")
    return ", ".join(sources)


def _safe_id(name: str) -> str:
    # Sanitization alone can collide (for example, "foo:bar" and "foo-bar").
    # Add a short stable digest so every package remains a distinct graph node.
    readable = re.sub(r"[^A-Za-z0-9_]", "_", name)[:48]
    digest = hashlib.sha1(name.encode("utf-8")).hexdigest()[:10]
    return f"pkg_{readable}_{digest}"



def render_mermaid(database: PackageDatabase, nodes: set[str], edges: list[Relationship],
                   title: str = "Package dependency network", roots: set[str] | None = None,
                   plan_protected: set[str] | None = None) -> str:
    roots = roots or set()
    plan_protected = plan_protected or set()
    states = classify_nodes(database, nodes, roots, plan_protected)
    lines = ["# " + title, "", "```mermaid", "flowchart LR"]
    classes: dict[str, list[str]] = {}
    for name in sorted(nodes):
        node_id = _safe_id(name)
        state = states.get(name, "unrelated")
        label = html.escape(name, quote=True).replace("&quot;", "'")
        lines.append(f'    {node_id}["{label}"]')
        classes.setdefault(state, []).append(node_id)
    for state, ids in classes.items():
        lines.append(f"    class {','.join(ids)} {state}")
    lines += [
        "    classDef selected fill:#60A5FA,color:#082D4A,stroke:#B9DCFF,stroke-width:2px",
        "    classDef group_candidate fill:#60A5FA,color:#082D4A,stroke:#B9DCFF,stroke-width:2px",
        "    classDef candidate fill:#3DDC84,color:#082D20,stroke:#9AF0BC,stroke-width:1.5px",
        "    classDef shared fill:#EB5757,color:#ffffff,stroke:#FFC0C0,stroke-width:1.5px",
        "    classDef protected fill:#EB5757,color:#ffffff,stroke:#F2C94C,stroke-width:4px",
        "    classDef manual fill:#EB5757,color:#ffffff,stroke:#35C6CE,stroke-width:3px",
        "    classDef unrelated fill:#52666B,color:#ffffff,stroke:#789096,stroke-width:1px",
    ]
    for index, edge in enumerate(edges):
        lines.append(f'    {_safe_id(edge.source)} -->|{edge.kind}| {_safe_id(edge.target)}')
        color = EDGE_HEX.get(edge.kind, "#8BA0A5")
        lines.append(f"    linkStyle {index} stroke:{color},stroke-width:2px")
    lines += [
        "```", "",
        "Node fill: blue = selected or group candidate shared by selected roots; green = exclusive removal candidate; red = retained or manually protected; grey = unrelated.",
        "Gold border = protected by Core/imported whitelist, Essential status, or ambiguous multiple installed versions.",
        "Cyan border = protected manually for this review.",
        "Edge colors: cyan = Depends; amber = Pre-Depends; blue = Recommends; pink = Suggests; green = Provides.",
        "Recommends and Suggests are informational and do not make a package a required dependency.",
        "Shared nodes and cycles are preserved as graph relationships.",
    ]
    return "\n".join(lines) + "\n"


def render_network_text(database: PackageDatabase, roots: set[str], nodes: set[str],
                        edges: list[Relationship], plan_protected: set[str] | None = None) -> str:
    """Render outward and reverse branches plus a lossless node/edge ledger."""
    plan_protected = plan_protected or set()
    states = classify_nodes(database, nodes, roots, plan_protected)
    adjacency: dict[str, list[tuple[str, str, str]]] = {}
    for edge in edges:
        # The original arrow direction is package -> dependency. Also render
        # reverse dependents as a separate branch so Full View is visible in TXT.
        if edge.kind == "Provides":
            source_label, target_label = "PROVIDES TO", "PROVIDED BY"
        elif edge.kind == "Recommends":
            source_label, target_label = "RECOMMENDS", "RECOMMENDED BY"
        elif edge.kind == "Suggests":
            source_label, target_label = "SUGGESTS", "SUGGESTED BY"
        else:
            source_label, target_label = "DEPENDS ON", "USED BY"
        adjacency.setdefault(edge.source, []).append(
            (edge.target, edge.kind, source_label)
        )
        adjacency.setdefault(edge.target, []).append(
            (edge.source, edge.kind, target_label)
        )

    edge_color_names = {
        "Depends": "CYAN",
        "Pre-Depends": "AMBER",
        "Recommends": "BLUE",
        "Suggests": "PINK",
        "Provides": "GREEN",
        "Usage": "BLUE",
    }
    lines = [
        "DEPENDENCY BRANCHES", "",
        "NODE COLORS: [BLUE] selected/group candidate | [GREEN] exclusive candidate | [RED] shared/retained/manual; [GREY] unrelated",
        "NODE BORDER: [GOLD] Core/imported whitelist or Essential | [CYAN] user-protected for this review",
        "EDGE COLORS: [CYAN] Depends | [AMBER] Pre-Depends | [BLUE] Recommends | [PINK] Suggests | [GREEN] Provides",
        "Branch labels distinguish outgoing links from reverse dependents and providers.",
        "Each edge keeps its original direction in COMPLETE EDGE LIST.",
        "Repeated nodes are marked as already shown; cycles are explicitly marked.", "",
    ]
    globally_seen: set[str] = set()

    def state_suffix(name: str) -> str:
        state = states.get(name, "unrelated")
        pkg = database.packages[name]
        if pkg.protected:
            return f"[RED; GOLD BORDER; WHITELIST: {whitelist_source(database, name)}]"
        if name in plan_protected:
            return "[RED; CYAN BORDER; USER PROTECTED]"
        return f"[{state.upper()}]"

    def visit(name: str, prefix: str, ancestors: set[str], connector: str,
              relation: tuple[str, str] | None = None) -> None:
        pkg = database.packages[name]
        if relation:
            direction, kind = relation
            edge_color = edge_color_names.get(kind, "GREY")
            relation_text = f" [{direction}: {kind}; {edge_color}]"
        else:
            relation_text = ""
        lines.append(
            f"{prefix}{connector}{name}{relation_text} "
            f"[{pkg.version}, {pkg.architecture}] {state_suffix(name)}"
        )
        if name in ancestors:
            lines.append(f"{prefix}   ↳ dependency cycle")
            return
        children = sorted(
            adjacency.get(name, []),
            key=lambda item: (0 if item[2] == "DEPENDS ON" else 1, item[0], item[1]),
        )
        next_ancestors = set(ancestors) | {name}
        next_prefix = prefix + ("   " if connector == "└─ " else "│  ")
        for index, (child, kind, direction) in enumerate(children):
            branch = "└─ " if index == len(children) - 1 else "├─ "
            edge_color = edge_color_names.get(kind, "GREY")
            if child in next_ancestors:
                lines.append(
                    f"{next_prefix}{branch}{child} [{direction}: {kind}; {edge_color}] "
                    "↳ dependency cycle"
                )
            elif child in globally_seen:
                lines.append(
                    f"{next_prefix}{branch}{child} "
                    f"[{direction}: {kind}; {edge_color}; already shown] {state_suffix(child)}"
                )
            else:
                globally_seen.add(child)
                visit(child, next_prefix, next_ancestors, branch, (direction, kind))

    for root in sorted(roots & nodes):
        if root not in globally_seen:
            globally_seen.add(root)
            lines.append(f"Target: {root}")
            visit(root, "", set(), "└─ ")
            lines.append("")

    lines += ["COMPLETE NODE LIST", ""]
    for name in sorted(nodes):
        pkg = database.packages[name]
        lines.append(f"NODE\t{name}\t{pkg.version}\t{pkg.architecture}\t{state_suffix(name)}")
    lines += ["", "COMPLETE EDGE LIST", "", "SOURCE\tRELATION\tTARGET"]
    for edge in sorted(edges, key=lambda e: (e.source, e.kind, e.target)):
        edge_color = EDGE_HEX.get(edge.kind, "#8BA0A5")
        lines.append(f"{edge.source}\t{edge.kind}\t{edge.target}\t{edge_color}")
    return "\n".join(lines) + "\n"


def write_exports(database: PackageDatabase, roots: set[str], nodes: set[str],
                  edges: list[Relationship], directory: Path,
                  plan_protected: set[str] | None = None) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    md = directory / "dependency-network.md"
    txt = directory / "dependency-network.txt"
    md.write_text(render_mermaid(database, nodes, edges, roots=roots,
                                 plan_protected=plan_protected), encoding="utf-8")
    txt.write_text(render_network_text(database, roots, nodes, edges,
                                       plan_protected=plan_protected), encoding="utf-8")
    return md, txt


def render_svg(database: PackageDatabase, nodes: set[str], edges: list[Relationship],
               positions: dict[str, tuple[float, float]] | None = None,
               roots: set[str] | None = None,
               plan_protected: set[str] | None = None,
               width: int | None = None, height: int | None = None) -> str:
    """Render a PNN-style dependency diagram with colored relationship wires."""
    roots = roots or set()
    plan_protected = plan_protected or set()
    states = classify_nodes(database, nodes, roots, plan_protected)
    if not positions:
        names = sorted(nodes)
        positions = {name: (150 + (i % 5) * 230, 120 + (i // 5) * 130)
                     for i, name in enumerate(names)}
    width = width or int(max((p[0] for p in positions.values()), default=900) + 190)
    height = height or int(max((p[1] for p in positions.values()), default=650) + 105)
    width = max(600, width)
    height = max(400, height)
    marker_defs = [
        '<marker id="arrow-depends" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#35C6CE"/></marker>',
        '<marker id="arrow-predepends" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#F2C94C"/></marker>',
        '<marker id="arrow-recommends" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#60A5FA"/></marker>',
        '<marker id="arrow-suggests" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#D7A0F7"/></marker>',
        '<marker id="arrow-provides" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0,0 L0,6 L8,3 z" fill="#3DDC84"/></marker>',
    ]
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<defs>' + ''.join(marker_defs) + '</defs>',
        '<rect width="100%" height="100%" fill="#153C45"/>',
    ]
    import math
    # Wires are drawn first so nodes remain legible over intersections.
    for edge in edges:
        if edge.source not in positions or edge.target not in positions:
            continue
        x1, y1 = positions[edge.source]
        x2, y2 = positions[edge.target]
        color = EDGE_HEX.get(edge.kind, "#8BA0A5")
        angle = math.atan2(y2 - y1, x2 - x1)
        ex = x2 - 23 * math.cos(angle)
        ey = y2 - 23 * math.sin(angle)
        marker_id = "arrow-" + edge.kind.lower().replace("-", "")
        out.append(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{ex:.1f}" y2="{ey:.1f}" stroke="{color}" stroke-width="2" marker-end="url(#{marker_id})"/>')
    for name in sorted(nodes):
        if name not in positions:
            continue
        x, y = positions[name]
        state = states.get(name, "unrelated")
        fill = NODE_HEX.get(state, NODE_HEX["unrelated"])
        pkg = database.packages[name]
        border = "#F2C94C" if pkg.protected else ("#35C6CE" if name in plan_protected else "#F1F5F5")
        stroke_width = 4 if pkg.protected or name in plan_protected else (2.5 if state in {"selected", "group_candidate"} else 1.3)
        initials = name.split("-")[0][:3].upper() or name[:3].upper()
        safe_name = html.escape(name if len(name) <= 25 else name[:22] + "…")
        if pkg.protected:
            badge = "WHITELIST" if pkg.core or pkg.custom_protected else "ESSENTIAL"
        elif name in plan_protected:
            badge = "USER PROTECTED"
        else:
            badge = state.replace("_", " ").upper()
        out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="21" fill="{fill}" stroke="{border}" stroke-width="{stroke_width}"/>')
        out.append(f'<text x="{x:.1f}" y="{y+4:.1f}" text-anchor="middle" font-family="sans-serif" font-size="10" font-weight="bold" fill="#10262B">{html.escape(initials)}</text>')
        out.append(f'<text x="{x:.1f}" y="{y+34:.1f}" text-anchor="middle" font-family="sans-serif" font-size="11" font-weight="bold" fill="#F1F5F5">{safe_name}</text>')
        out.append(f'<text x="{x:.1f}" y="{y+47:.1f}" text-anchor="middle" font-family="sans-serif" font-size="9" fill="#A7BEC1">{html.escape(badge)}</text>')
    out.append("</svg>")
    return "\n".join(out)



def render_png(database: PackageDatabase, nodes: set[str], edges: list[Relationship],
               positions: dict[str, tuple[float, float]],
               roots: set[str] | None = None,
               plan_protected: set[str] | None = None,
               max_width: int = 2800, max_height: int = 1900,
               zoom: float = 1.0,
               state_overrides: dict[str, str] | None = None) -> bytes:
    """Rasterize the live graph with Pillow; SVG remains available for export.

    Bounding the preview texture prevents very large Full View graphs from
    allocating enormous raster surfaces. The exported SVG remains full-size.
    """
    from io import BytesIO
    from PIL import Image, ImageDraw, ImageFont
    import math

    roots = roots or set()
    plan_protected = plan_protected or set()
    states = classify_nodes(database, nodes, roots, plan_protected)
    if state_overrides:
        states.update({name: state for name, state in state_overrides.items() if name in nodes})
    width = max(600, int(max((point[0] for point in positions.values()), default=900) + 190))
    height = max(400, int(max((point[1] for point in positions.values()), default=650) + 105))
    scale = min(max(0.45, min(zoom, 2.0)), max_width / width, max_height / height)
    scale = max(0.12, scale)
    out_width = max(1, int(width * scale))
    out_height = max(1, int(height * scale))

    image = Image.new("RGB", (out_width, out_height), "#153C45")
    draw = ImageDraw.Draw(image)
    try:
        font_path = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
        font = ImageFont.truetype(font_path, max(8, int(11 * scale)))
        small_font = ImageFont.truetype(font_path, max(7, int(9 * scale)))
        node_font = ImageFont.truetype(font_path, max(7, int(10 * scale)))
        title_font = ImageFont.truetype(font_path, max(14, int(22 * scale)))
    except OSError:
        font = small_font = node_font = title_font = ImageFont.load_default()

    xy = {name: (int(pos[0] * scale), int(pos[1] * scale))
          for name, pos in positions.items() if name in nodes}
    radius = max(8, int(21 * scale))
    line_width = max(1, int(2 * scale))

    # Report heading and status legend are part of the exported image.
    draw.text((int(28 * scale), int(20 * scale)), "PACKAGE GUARD - DEPENDENCY REVIEW",
              fill="#F1F5F5", font=title_font)
    legend_y = int(62 * scale)
    legend_items = [("#60A5FA", "BLUE: selected / shared group candidate"),
                    ("#3DDC84", "GREEN: removal candidate"),
                    ("#EB5757", "RED: retained / protected")]
    legend_x = int(30 * scale)
    for color, label in legend_items:
        r = max(4, int(6 * scale))
        draw.ellipse((legend_x, legend_y, legend_x + 2*r, legend_y + 2*r), fill=color)
        draw.text((legend_x + 2*r + int(6*scale), legend_y - int(2*scale)),
                  label, fill="#D7E5E7", font=small_font)
        legend_x += int(300 * scale)

    # Relationship colors are independent from the package-state colors.
    relation_colors = {
        "Depends": "#35C6CE", "Pre-Depends": "#F2C94C",
        "Recommends": "#60A5FA", "Suggests": "#D7A0F7",
        "Provides": "#3DDC84",
    }
    visible_kinds = {edge.kind for edge in edges}
    relation_legend = [(relation_colors[kind], kind)
                       for kind in ("Depends", "Pre-Depends", "Recommends", "Suggests", "Provides")
                       if kind in visible_kinds]
    relation_x = int(30 * scale)
    relation_y = int(100 * scale)
    for color, label in relation_legend:
        draw.line((relation_x, relation_y, relation_x + int(24*scale), relation_y),
                  fill=color, width=max(2, int(3*scale)))
        draw.text((relation_x + int(31*scale), relation_y - int(7*scale)),
                  label, fill="#D7E5E7", font=small_font)
        relation_x += int(190 * scale)
    targets = ", ".join(sorted(roots))
    draw.text((int(30 * scale), int(135 * scale)), f"Targets: {targets}",
              fill="#A7BEC1", font=small_font)

    # Draw relationship wires before nodes so the package nodes remain clear.
    for edge in edges:
        if edge.source not in xy or edge.target not in xy:
            continue
        x1, y1 = xy[edge.source]
        x2, y2 = xy[edge.target]
        dx, dy = x2 - x1, y2 - y1
        length = math.hypot(dx, dy)
        if length < 1:
            continue
        ux, uy = dx / length, dy / length
        color = EDGE_HEX.get(edge.kind, "#8BA0A5")
        ex, ey = x2 - (radius + 2) * ux, y2 - (radius + 2) * uy
        draw.line((x1, y1, ex, ey), fill=color, width=line_width)
        arrow_len = max(5, int(8 * scale))
        arrow_w = max(3, int(4 * scale))
        bx, by = ex - arrow_len * ux, ey - arrow_len * uy
        px, py = -uy * arrow_w, ux * arrow_w
        draw.polygon([(int(ex), int(ey)), (int(bx + px), int(by + py)),
                      (int(bx - px), int(by - py))], fill=color)

    for name in sorted(nodes):
        if name not in xy:
            continue
        x, y = xy[name]
        state = states.get(name, "unrelated")
        fill = NODE_HEX.get(state, NODE_HEX["unrelated"])
        pkg = database.packages[name]
        border = "#F2C94C" if pkg.protected else (
            "#35C6CE" if name in plan_protected else "#F1F5F5")
        stroke = max(1, int((4 if pkg.protected or name in plan_protected else
                            2.5 if state in {"selected", "group_candidate"} else 1.3) * scale))
        draw.ellipse((x-radius, y-radius, x+radius, y+radius),
                     fill=fill, outline=border, width=stroke)
        initials = name.split("-")[0][:3].upper() or name[:3].upper()
        draw.text((x, y), initials, fill="#10262B", font=node_font, anchor="mm")
        label = name if len(name) <= 24 else name[:21] + "…"
        draw.text((x, y + radius + max(5, int(12*scale))), label,
                  fill="#F1F5F5", font=font, anchor="mm")
        if pkg.protected:
            badge = "WHITELIST" if pkg.core or pkg.custom_protected else "ESSENTIAL"
        elif name in plan_protected:
            badge = "USER PROTECTED"
        else:
            badge = state.replace("_", " ").upper()
        draw.text((x, y + radius + max(15, int(25*scale))), badge,
                  fill="#A7BEC1", font=small_font, anchor="mm")

    buffer = BytesIO()
    image.save(buffer, format="PNG", optimize=False, compress_level=1)
    return buffer.getvalue()
