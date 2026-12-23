"""Package-manager transaction facade shared by the GUI and CLI."""
from __future__ import annotations

import shlex
from dataclasses import dataclass

from .apt_backend import AptSimulation, apply_purge, simulate_purge
from .dnf_backend import DnfSimulation, apply_remove, dnf_command_name, simulate_remove
from .model import PackageDatabase


@dataclass(slots=True)
class RemovalPreview:
    """A Package Guard plan preview, not yet a DNF solver verification."""
    requested: list[str]
    removed: list[str]
    output: str
    verified: bool = False
    command_specs: list[str] | None = None
    manager: str = ""
    ready: bool = True


def manager_label(manager: str) -> str:
    return "APT" if manager == "apt" else "DNF"


def format_removal_command(database: PackageDatabase, plan) -> str:
    """Return a shell-display-only command; execution always uses argv arrays."""
    if plan.blocked:
        raise RuntimeError("A blocked removal plan cannot produce an executable command.")
    if not plan.removable:
        raise RuntimeError("An empty removal plan cannot produce an executable command.")
    for key in plan.removable:
        package = database.packages.get(key)
        if package is None:
            raise RuntimeError(f"A package missing from the installed database reached the removal plan: {key}")
        if package.protected:
            raise RuntimeError(f"A protected package reached the removal plan: {key}")
    if database.manager == "apt":
        args = ["sudo", "apt-get", "purge", "--", *plan.removable]
    elif database.manager == "dnf":
        specs = []
        for key in plan.removable:
            package = database.packages.get(key)
            if package is None or package.protected:
                raise RuntimeError(f"A missing or protected package reached the DNF plan: {key}")
            specs.append(package.manager_id or key)
        args = ["sudo", dnf_command_name(), "remove", "--setopt=clean_requirements_on_remove=False", "--", *sorted(set(specs))]
    else:
        raise RuntimeError(f"Unsupported package manager: {database.manager}")
    return " ".join(shlex.quote(part) for part in args)


def preview_removal(database: PackageDatabase, plan) -> RemovalPreview | AptSimulation:
    """Create a safe preview; APT can simulate unprivileged, DNF is verified later.

    Fedora's DNF CLI requires administrator authorization even for many
    read-only transaction previews. The GUI therefore shows the exact
    Package Guard-generated command first, then obtains explicit approval and
    checks DNF's solver transaction with the supplied password before apply.
    """
    if database.manager == "apt":
        return simulate_purge(plan, unprivileged=True)
    if database.manager == "dnf":
        specs = []
        for key in plan.removable:
            package = database.packages.get(key)
            if package is None or package.protected:
                raise RuntimeError(f"A missing or protected package reached the DNF plan: {key}")
            specs.append(package.manager_id or key)
        return RemovalPreview(
            requested=list(plan.removable), removed=list(plan.removable),
            output="DNF transaction will be solver-verified after the user confirms.",
            verified=False, command_specs=sorted(set(specs)), manager="dnf",
        )
    raise RuntimeError(f"Unsupported package manager: {database.manager}")


def verify_removal(database: PackageDatabase, plan, *, password: str | None = None):
    """Run the package manager's own read-only transaction verification."""
    if database.manager == "apt":
        return simulate_purge(plan, password=password)
    if database.manager == "dnf":
        return simulate_remove(plan, database, password=password)
    raise RuntimeError(f"Unsupported package manager: {database.manager}")


def apply_removal(simulation: AptSimulation | DnfSimulation, *, password: str | None = None) -> int:
    """Apply only a backend-verified transaction."""
    if isinstance(simulation, AptSimulation):
        return apply_purge(simulation, password=password)
    if isinstance(simulation, DnfSimulation):
        return apply_remove(simulation, password=password)
    raise RuntimeError("Refusing to apply an unverified Package Guard preview.")
