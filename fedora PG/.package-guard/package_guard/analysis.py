from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .model import PackageDatabase


@dataclass(slots=True)
class Finding:
    name: str
    status: str
    reason: str
    retained_dependents: list[str] = field(default_factory=list)


@dataclass(slots=True)
class RemovalPlan:
    requested: list[str]
    findings: dict[str, Finding]
    blocked: list[str]

    @property
    def removable(self) -> list[str]:
        return sorted(name for name, finding in self.findings.items()
                      if finding.status in {"selected", "dependency"})

    @property
    def protected(self) -> list[str]:
        return sorted(name for name, finding in self.findings.items()
                      if finding.status in {"protected", "shared"})


def analyze_removal(database: PackageDatabase, selected: set[str],
                    plan_protected: set[str] | None = None, *,
                    progress=None, batch_size: int = 512) -> RemovalPlan:
    plan_protected = set(plan_protected or ())
    installed = database.installed_names()
    unknown = sorted(selected - installed)
    if unknown:
        raise ValueError("Not installed: " + ", ".join(unknown))
    permanently_protected = sorted(name for name in selected if database.packages[name].protected)
    if permanently_protected:
        raise ValueError("Protected packages cannot be selected: " + ", ".join(permanently_protected))
    manually_protected_roots = sorted(selected & plan_protected)
    if manually_protected_roots:
        raise ValueError("Packages protected for this review cannot also be removal targets: " + ", ".join(manually_protected_roots))

    outgoing: dict[str, set[str]] = {}
    incoming: dict[str, set[str]] = {}
    relationships = database.relationships
    total = len(relationships)
    batch_size = max(1, int(batch_size))
    for start in range(0, total, batch_size):
        batch = relationships[start:start + batch_size]
        for relation in batch:
            if relation.kind not in {"Depends", "Pre-Depends", "Requires"}:
                continue
            if relation.source in installed and relation.target in installed:
                outgoing.setdefault(relation.source, set()).add(relation.target)
                incoming.setdefault(relation.target, set()).add(relation.source)
        processed = min(start + len(batch), total)
        if progress is not None:
            progress("safety", processed, total)

    closure = set(selected)
    queue = deque(selected)
    while queue:
        current = queue.popleft()
        for dependency in outgoing.get(current, set()):
            if dependency not in closure:
                closure.add(dependency)
                queue.append(dependency)

    findings: dict[str, Finding] = {}
    blocked: set[str] = set()
    retained: set[str] = set()
    for name in closure:
        external_dependents = sorted(incoming.get(name, set()) - closure)
        if database.packages[name].protected:
            pkg = database.packages[name]
            reasons = []
            if pkg.core:
                reasons.append("Core whitelist")
            if pkg.custom_protected:
                reasons.append("imported whitelist")
            if pkg.essential:
                reasons.append("package-manager essential protection")
            if pkg.version_conflict_protected:
                reasons.append("multiple installed versions; removal identity is ambiguous")
            findings[name] = Finding(name, "protected", "Protected by " + " and ".join(reasons) + ".")
            retained.add(name)
            continue
        if name in plan_protected:
            findings[name] = Finding(name, "manual", "Protected by the user for this review. The permanent whitelist was not changed.")
            retained.add(name)
            continue
        if external_dependents:
            reason = "Kept because installed packages outside this removal group depend on it: " + ", ".join(external_dependents)
            findings[name] = Finding(name, "shared", reason, external_dependents)
            retained.add(name)
            if name in selected:
                blocked.add(name)
        elif name in selected:
            findings[name] = Finding(name, "selected", "Explicitly selected for removal.")
        else:
            findings[name] = Finding(name, "dependency", "Required only by the selected removal group.")

    # A retained package must keep its own direct and transitive dependencies.
    queue = deque(retained)
    seen = set(retained)
    while queue:
        parent = queue.popleft()
        for dependency in outgoing.get(parent, set()):
            if dependency not in closure or dependency in seen:
                continue
            seen.add(dependency)
            child = findings[dependency]
            if child.status in {"dependency", "selected"}:
                child.status = "shared"
                child.reason = f"Kept because retained package {parent} still depends on it."
                child.retained_dependents = sorted(set(child.retained_dependents) | {parent})
                retained.add(dependency)
            queue.append(dependency)

    for name in selected:
        finding = findings[name]
        if finding.status == "shared":
            blocked.add(name)

    return RemovalPlan(sorted(selected), findings, sorted(blocked))
