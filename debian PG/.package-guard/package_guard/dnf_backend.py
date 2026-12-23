"""Fail-closed DNF transaction verification and removal backend."""
from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .analysis import RemovalPlan
from .model import PackageDatabase


@dataclass(slots=True)
class DnfSimulation:
    requested: list[str]
    removed: list[str]
    output: str
    verified: bool
    command_specs: list[str]


def dnf_command_name() -> str:
    """Return the installed DNF command name, or the standard fallback label."""
    for candidate in ("dnf5", "dnf"):
        found = shutil.which(candidate)
        if found:
            return Path(found).name
    return "dnf"


def dnf_executable() -> str:
    for candidate in ("dnf5", "dnf"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError("DNF was not found. Install Fedora's dnf5 package (or dnf compatibility command).")


def _package_keys_from_output_line(line: str, database: PackageDatabase) -> set[str]:
    """Map a DNF transaction row to exact installed RPM identities."""
    tokens = line.strip().split()
    if not tokens:
        return set()
    first = tokens[0].rstrip(":")
    known: dict[str, set[str]] = {}
    for key, pkg in database.packages.items():
        known.setdefault(key, set()).add(key)
        manager_id = pkg.manager_id or key
        known.setdefault(manager_id, set()).add(key)
        known.setdefault(key.split("@", 1)[0], set()).add(key)
    if first in known:
        return known[first]

    # DNF's standard table may print NAME and ARCH in separate columns.
    # Compare the full package name so names containing dots remain valid.
    if len(tokens) >= 2:
        name, arch = first, tokens[1]
        return {
            key for key, pkg in database.packages.items()
            if (pkg.manager_id or "").rsplit(".", 1)[0] == name
            and pkg.architecture == arch
        }
    return set()


def parse_dnf_removal_table(output: str, database: PackageDatabase) -> set[str]:
    """Parse DNF's removal sections only; unknown transaction formats fail closed."""
    removed: set[str] = set()
    in_removal_section = False
    saw_removal_heading = False
    for line in output.splitlines():
        stripped = line.strip()
        lowered = stripped.lower()
        if not stripped:
            continue
        if lowered.startswith("removing:") or lowered.startswith("removing dependent packages:") or lowered.startswith("removing unused dependencies:"):
            in_removal_section = True
            saw_removal_heading = True
            continue
        if in_removal_section and (
            lowered.startswith(("installing:", "upgrading:", "downgrading:", "reinstalling:", "transaction summary", "dependencies resolved", "problem:", "problems:"))
        ):
            in_removal_section = False
        if not in_removal_section:
            continue
        if set(stripped) <= {"=", "-", " "}:
            continue
        if lowered.startswith(("package", "name", "nothing to do", "no packages", "total download size")):
            continue
        matches = _package_keys_from_output_line(line, database)
        if matches:
            removed.update(matches)
    if not saw_removal_heading:
        raise RuntimeError(
            "DNF's output did not contain a recognizable removal section. "
            "The transaction could not be verified, so nothing was removed."
        )
    return removed


def _manager_specs(plan: RemovalPlan, database: PackageDatabase) -> list[str]:
    specs: list[str] = []
    for key in plan.removable:
        package = database.packages.get(key)
        if package is None:
            raise RuntimeError(f"Package disappeared from the RPM database: {key}")
        if package.protected:
            raise RuntimeError(f"Protected package reached the DNF transaction: {key}")
        specs.append(package.manager_id or key)
    return sorted(set(specs))


def simulate_remove(
    plan: RemovalPlan,
    database: PackageDatabase,
    timeout: int = 180,
    *,
    password: str | None = None,
    use_cached_sudo: bool = False,
) -> DnfSimulation:
    if plan.blocked:
        raise RuntimeError("Removal blocked because selected packages are required by retained packages: " + ", ".join(plan.blocked))
    if not plan.removable:
        raise RuntimeError("The removal plan is empty.")

    executable = dnf_executable()
    specs = _manager_specs(plan, database)
    command = [
        executable, "remove", "--assumeno",
        "--setopt=clean_requirements_on_remove=False", "--", *specs,
    ]
    stdin_text = None
    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if not sudo:
            raise PermissionError("sudo was not found. Install sudo to authorize DNF's transaction review.")
        if password is not None:
            if not password or "\n" in password or "\r" in password:
                raise PermissionError("A valid sudo password is required for DNF's transaction review.")
            # Force fresh authentication and feed the password only through stdin.
            command = [sudo, "-S", "-k", "-p", "", *command]
            stdin_text = password + "\n"
        elif use_cached_sudo:
            command = [sudo, "-n", *command]
        else:
            # The hidden CLI runs in a terminal and may use sudo's normal prompt.
            command.insert(0, sudo)

    result = subprocess.run(
        command, input=stdin_text, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        timeout=timeout, check=False, env={**os.environ, "LC_ALL": "C"},
    )
    # DNF may return a non-zero code when --assumeno aborts the transaction.
    # We accept it only when the complete removal table parses and matches.
    if result.returncode not in {0, 1}:
        raise RuntimeError(f"DNF simulation failed (exit {result.returncode}):\n{result.stdout}")

    try:
        removed_set = parse_dnf_removal_table(result.stdout, database)
    except RuntimeError as exc:
        output = (result.stdout or "").strip()
        lowered = output.lower()
        if any(marker in lowered for marker in (
            "sorry, try again", "a password is required", "authentication failure",
            "authentication failed", "not in the sudoers", "a terminal is required",
        )):
            raise PermissionError(
                "Could not authorize the read-only DNF review with sudo. Check your user password and sudo permissions.\n"
                + output
            ) from exc
        raise
    expected = set(plan.removable)
    if removed_set != expected:
        extra = sorted(removed_set - expected)
        missing = sorted(expected - removed_set)
        raise RuntimeError(
            "DNF's transaction differs from Package Guard's dependency plan. Nothing was changed. "
            f"Additional removals: {extra or 'none'}. Not scheduled by DNF: {missing or 'none'}.\n{result.stdout}"
        )
    return DnfSimulation(
        requested=sorted(expected), removed=sorted(removed_set),
        output=result.stdout, verified=True, command_specs=specs,
    )


def apply_remove(
    simulation: DnfSimulation,
    password: str | None = None,
    timeout: int = 3600,
    *,
    use_cached_sudo: bool = False,
) -> int:
    """Apply an already verified transaction using sudo authentication.

    The GUI supplies the password through stdin so no password is placed in
    argv, environment variables, logs, or a temporary file. The internal CLI
    may omit it and lets sudo prompt in the terminal normally.
    """
    if not simulation.verified:
        raise RuntimeError("A verified DNF simulation is required before applying a removal.")

    executable = dnf_executable()
    dnf_command = [
        executable, "remove", "-y", "--setopt=clean_requirements_on_remove=False",
        "--", *simulation.command_specs,
    ]
    command = list(dnf_command)
    stdin_text = None

    if os.geteuid() != 0:
        sudo = shutil.which("sudo")
        if not sudo:
            raise PermissionError("sudo was not found. Install sudo to authorize package removal.")
        if password is None and use_cached_sudo:
            # The GUI authenticated before showing the exact DNF transaction.
            # Refuse to prompt or fall back if that sudo timestamp has expired.
            command = [sudo, "-n", *dnf_command]
        elif password is None:
            # Interactive terminal use for the hidden CLI.
            command.insert(0, sudo)
        else:
            if not password or "\n" in password or "\r" in password:
                raise PermissionError("A valid sudo password is required.")
            # -k forces a fresh authentication; -S reads the password from
            # stdin. No pkexec/polkit agent is needed by the desktop app.
            command = [sudo, "-S", "-k", "-p", "", *dnf_command]
            stdin_text = password + "\n"

    result = subprocess.run(
        command,
        input=stdin_text,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
        env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode != 0:
        output = (result.stdout or "").strip()
        raise RuntimeError(
            f"DNF removal failed with exit code {result.returncode}."
            + (f"\n{output}" if output else "")
        )
    return result.returncode


def list_user_installed(database: PackageDatabase, timeout: int = 120) -> set[str]:
    """Return DNF's user-installed package set, matched to database identities."""
    executable = dnf_executable()
    command = [executable, "repoquery", "--installed", "--userinstalled", "--queryformat", "%{name}.%{arch}"]
    result = subprocess.run(
        command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=timeout, check=False, env={**os.environ, "LC_ALL": "C"},
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"DNF repoquery failed (exit {result.returncode}).")
    manual_specs = {line.strip() for line in result.stdout.splitlines() if line.strip()}
    selected: set[str] = set()
    for key, pkg in database.packages.items():
        if (pkg.manager_id or key) in manual_specs:
            selected.add(key)
    return selected
