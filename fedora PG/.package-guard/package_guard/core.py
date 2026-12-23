from __future__ import annotations

import os
from pathlib import Path
from dataclasses import dataclass

from .analysis import RemovalPlan, analyze_removal
from .detection import detect_package_manager
from .model import (
    PackageDatabase, Relationship, parse_package_names, read_names,
    resolve_installed_names,
)
from .network import classify_nodes
from .rpm_model import load_rpm_database

APP_DIR = Path(__file__).resolve().parent
CORE_WHITELIST = APP_DIR / "core-whitelist.txt"
FEDORA_CORE_WHITELIST = APP_DIR / "fedora-core-whitelist.txt"


def whitelist_path() -> Path:
    config_home = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")).expanduser()
    return config_home / "package-guard" / "whitelist.txt"


def load_database(root: str | Path = "/", whitelist: str | Path | None = None) -> PackageDatabase:
    """Load the host's complete installed package database, selecting its backend."""
    root_path = Path(root).expanduser().resolve()
    custom_path = Path(whitelist).expanduser() if whitelist else whitelist_path()
    custom_names = read_names(custom_path)
    manager = detect_package_manager(root_path)
    if manager == "apt":
        return PackageDatabase.from_root(root_path, CORE_WHITELIST, custom_names)
    if manager == "dnf":
        return load_rpm_database(root_path, FEDORA_CORE_WHITELIST, custom_names)
    raise RuntimeError(f"Unsupported package manager: {manager}")


def parse_package_input(text: str) -> set[str]:
    names, invalid = parse_package_names(text)
    if invalid:
        raise ValueError("Invalid package name(s): " + ", ".join(invalid))
    if not names:
        raise ValueError("Enter at least one package name.")
    return names


def resolve_requested(database: PackageDatabase, names: set[str]) -> set[str]:
    return resolve_installed_names(database, names)


@dataclass(slots=True)
class Review:
    database: PackageDatabase
    requested: set[str]
    plan: RemovalPlan
    nodes: set[str]
    edges: list[Relationship]
    graph_edges: list[Relationship]
    states: dict[str, str]


def build_review(database: PackageDatabase, requested: set[str],
                 plan_protected: set[str] | None = None, *,
                 progress=None, batch_size: int = 512) -> Review:
    """Build a review against every installed package in small batches.

    ``progress`` receives ``(phase, processed, total)`` and is intended for
    thread-safe UI progress reporting. The database is never narrowed to the
    packages visible in the Simple or Full dependency map.
    """
    requested = resolve_requested(database, set(requested))
    plan_protected = set(plan_protected or ())
    plan = analyze_removal(
        database, requested, plan_protected, progress=progress, batch_size=batch_size
    )
    scope = set(plan.findings)
    included_kinds = {"Depends", "Pre-Depends", "Requires", "Recommends", "Suggests"}
    hard_kinds = {"Depends", "Pre-Depends", "Requires"}

    def display_relation(rel: Relationship) -> Relationship:
        # RPM's hard dependency label is Requires. Present it as Depends in
        # the shared user interface, while the source database keeps Requires.
        return Relationship(rel.source, rel.target, "Depends" if rel.kind == "Requires" else rel.kind)

    direct_raw: list[Relationship] = []
    required_tree_raw: list[Relationship] = []
    providers: list[Relationship] = []
    relationships = database.relationships
    total = len(relationships)
    batch_size = max(1, int(batch_size))
    for start in range(0, total, batch_size):
        batch = relationships[start:start + batch_size]
        for rel in batch:
            if rel.kind in included_kinds and rel.source in requested and rel.target in database.packages:
                direct_raw.append(rel)
            if rel.kind in hard_kinds and rel.source in scope and rel.target in database.packages:
                required_tree_raw.append(rel)
            if rel.kind == "Provides" and rel.target in requested:
                providers.append(rel)
        processed = min(start + len(batch), total)
        if progress is not None:
            progress("prepare", processed, total)

    direct_display = [display_relation(rel) for rel in direct_raw]
    edges = sorted(set(direct_display),
                   key=lambda rel: (rel.source, rel.kind, rel.target))
    required_tree = [display_relation(rel) for rel in required_tree_raw]
    graph_edges = sorted(set(required_tree + direct_display + providers),
                         key=lambda rel: (rel.source, rel.kind, rel.target))
    nodes = scope | {rel.target for rel in edges} | {rel.source for rel in graph_edges} | {rel.target for rel in graph_edges}
    states = classify_nodes(
        database, nodes, requested, plan_protected,
        progress=progress, batch_size=batch_size,
    )
    return Review(database, requested, plan, nodes, edges, graph_edges, states)


def build_selected_plan(review: Review, extra_packages: set[str] | None = None,
                        keep_packages: set[str] | None = None, *,
                        progress=None, batch_size: int = 512) -> RemovalPlan:
    extra_packages = set(extra_packages or ())
    keep_packages = set(keep_packages or ())
    if extra_packages - review.database.installed_names():
        raise ValueError("Some additionally selected packages are not installed.")
    roots = set(review.requested) | extra_packages
    return analyze_removal(
        review.database, roots, keep_packages,
        progress=progress, batch_size=batch_size,
    )


def load_txt_names(path_text: str) -> tuple[Path, str]:
    path = Path(path_text).expanduser()
    if path.suffix.lower() != ".txt":
        raise ValueError("Only TXT files are accepted for package lists.")
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    return path, text
