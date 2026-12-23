"""Read-only package-manager detection for the host or an offline root."""
from __future__ import annotations

from pathlib import Path


def _os_release_id(root: Path) -> tuple[str, set[str]]:
    path = root / "etc/os-release"
    values: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip().strip('"\'')
    like = set(values.get("ID_LIKE", "").lower().split())
    if values.get("ID"):
        like.add(values["ID"].lower())
    return values.get("ID", "").lower(), like



def _enforce_variant(manager: str, root: Path) -> str:
    """Refuse to run this project copy against another package-manager family."""
    from .variant import APP_VARIANT, SUPPORTED_MANAGER, MANAGER_LABEL

    if manager != SUPPORTED_MANAGER:
        expected = "Debian/APT" if SUPPORTED_MANAGER == "apt" else "Fedora/DNF"
        found = "APT/dpkg" if manager == "apt" else "RPM/DNF"
        raise RuntimeError(
            f"{APP_VARIANT} is the {expected} build and cannot operate on a {found} package database under {root}. "
            f"Use the matching {APP_VARIANT} folder."
        )
    return manager

def detect_package_manager(root: str | Path = "/") -> str:
    """Return ``apt`` or ``dnf`` using the actual installed package database.

    OS identifiers are used only to disambiguate when both database markers
    exist. Unsupported or ambiguous roots fail closed rather than guessing.
    """
    root_path = Path(root).resolve()
    dpkg_status = root_path / "var/lib/dpkg/status"
    rpm_markers = (
        root_path / "usr/lib/sysimage/rpm/rpmdb.sqlite",
        root_path / "var/lib/rpm/rpmdb.sqlite",
        root_path / "var/lib/rpm/Packages",
    )
    has_dpkg = dpkg_status.is_file()
    has_rpm = any(path.exists() for path in rpm_markers)
    os_id, os_like = _os_release_id(root_path)

    if has_dpkg and not has_rpm:
        return _enforce_variant("apt", root_path)
    if has_rpm and not has_dpkg:
        if os_like & {"fedora", "rhel", "centos", "rocky", "almalinux"}:
            return _enforce_variant("dnf", root_path)
        raise RuntimeError(
            f"An RPM database was found under {root_path}, but the operating system is not identified "
            "as a Fedora/DNF-compatible distribution. Other RPM systems may use a different package manager."
        )
    if has_dpkg and has_rpm:
        if os_like & {"debian", "ubuntu", "linuxmint", "pop"}:
            return _enforce_variant("apt", root_path)
        if os_like & {"fedora", "rhel", "centos", "rocky", "almalinux"}:
            return _enforce_variant("dnf", root_path)
        raise RuntimeError(
            f"Both dpkg and RPM databases exist under {root_path}; refusing to guess the active package manager."
        )
    raise RuntimeError(
        f"No supported installed package database was found under {root_path}. "
        "Package Guard supports Debian-family systems with dpkg and Fedora-family systems with RPM/DNF."
    )
