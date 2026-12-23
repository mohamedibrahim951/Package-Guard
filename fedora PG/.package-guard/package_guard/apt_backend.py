from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass

from .analysis import RemovalPlan


@dataclass(slots=True)
class AptSimulation:
    requested: list[str]
    removed: list[str]
    output: str
    verified: bool


def _authorized_command(
    command: list[str],
    *,
    password: str | None = None,
    use_cached_sudo: bool = False,
) -> tuple[list[str], str | None]:
    """Wrap an APT command in sudo without putting credentials in argv/env/files."""
    if os.geteuid() == 0:
        return command, None

    sudo = shutil.which("sudo")
    if not sudo:
        raise PermissionError("sudo was not found. Install sudo to review or remove packages.")

    if password is not None:
        if not password or "\n" in password or "\r" in password:
            raise PermissionError("A valid user password is required for package removal.")
        # Force fresh authentication for this command. The password is read
        # from stdin and is never exposed in argv, environment, or a file.
        return [sudo, "-S", "-k", "-p", "", *command], password + "\n"
    if use_cached_sudo:
        return [sudo, "-n", *command], None
    # Internal CLI use: allow sudo to prompt normally in the terminal.
    return [sudo, *command], None


def _run_apt(
    command: list[str],
    *,
    timeout: int,
    password: str | None = None,
    use_cached_sudo: bool = False,
    unprivileged: bool = False,
) -> subprocess.CompletedProcess[str]:
    if unprivileged and (password is not None or use_cached_sudo):
        raise ValueError("An unprivileged APT simulation cannot request sudo authorization.")
    if unprivileged:
        # APT's -s simulation is read-only and can run as the desktop user.
        # Do not request administrator authentication until the user confirms
        # the exact transaction to be applied.
        full_command, stdin_text = command, None
    else:
        full_command, stdin_text = _authorized_command(
            command, password=password, use_cached_sudo=use_cached_sudo
        )
    try:
        result = subprocess.run(
            full_command,
            input=stdin_text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"APT command timed out after {timeout} seconds.") from exc

    if result.returncode != 0:
        output = (result.stdout or "").strip()
        lowered = output.lower()
        if any(marker in lowered for marker in (
            "sorry, try again", "a password is required", "authentication failure",
            "incorrect password", "not in the sudoers", "a terminal is required",
            "no password was provided",
        )):
            raise PermissionError(
                "Could not authorize the APT operation with sudo. Check your user password and sudo permissions."
                + (f"\n{output}" if output else "")
            )
        raise RuntimeError(
            f"APT command failed (exit {result.returncode})."
            + (f"\n{output}" if output else "")
        )
    return result


def simulate_purge(
    plan: RemovalPlan,
    timeout: int = 120,
    *,
    password: str | None = None,
    use_cached_sudo: bool = False,
    unprivileged: bool = False,
) -> AptSimulation:
    if plan.blocked:
        raise RuntimeError(
            "Removal blocked because selected packages are required by retained packages: "
            + ", ".join(plan.blocked)
        )
    if not plan.removable:
        raise RuntimeError("The removal plan is empty.")

    command = [
        "apt-get", "-s", "-o", "Debug::NoLocking=1", "purge", "--", *plan.removable
    ]
    result = _run_apt(
        command, timeout=timeout, password=password, use_cached_sudo=use_cached_sudo,
        unprivileged=unprivileged,
    )
    removed: list[str] = []
    for line in result.stdout.splitlines():
        match = re.match(r"^(?:Remv|Purg)\s+([^\s]+)", line.strip())
        if match:
            removed.append(match.group(1))
    removed_set = set(removed)
    requested_set = set(plan.removable)
    if removed_set != requested_set:
        extra = sorted(removed_set - requested_set)
        missing = sorted(requested_set - removed_set)
        raise RuntimeError(
            "APT's transaction differs from Package Guard's plan. Nothing was changed. "
            f"Additional removals: {extra or 'none'}. Not scheduled by APT: {missing or 'none'}.\n"
            f"{result.stdout}"
        )
    return AptSimulation(sorted(requested_set), sorted(removed_set), result.stdout, True)


def apply_purge(
    simulation: AptSimulation,
    timeout: int = 3600,
    *,
    password: str | None = None,
    use_cached_sudo: bool = False,
) -> int:
    if not simulation.verified:
        raise RuntimeError("A verified APT simulation is required before applying a removal.")

    command = ["apt-get", "-y", "purge", "--", *simulation.requested]
    result = _run_apt(
        command, timeout=timeout, password=password, use_cached_sudo=use_cached_sudo
    )
    return int(result.returncode)
