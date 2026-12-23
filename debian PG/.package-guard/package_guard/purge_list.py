"""Validation helpers for imported package removal lists."""
from __future__ import annotations

from dataclasses import dataclass

from .model import PackageDatabase, parse_package_names, resolve_installed_names


@dataclass(slots=True)
class PurgeListImport:
    accepted: set[str]
    unknown: list[str]
    whitelist_conflicts: list[str]
    protected: list[str]
    invalid: list[str]


def parse_purge_list_text(text: str, database: PackageDatabase) -> PurgeListImport:
    """Parse and validate names against the installed package database."""
    names, invalid = parse_package_names(text)
    accepted: set[str] = set()
    unknown: list[str] = []
    for name in sorted(names):
        try:
            accepted.update(resolve_installed_names(database, {name}))
        except ValueError:
            unknown.append(name)

    whitelist_conflicts = sorted(
        name for name in accepted if database.packages[name].custom_protected
    )
    protected = sorted(
        name for name in accepted
        if database.packages[name].protected and name not in whitelist_conflicts
    )
    accepted.difference_update(unknown)
    accepted.difference_update(whitelist_conflicts)
    accepted.difference_update(protected)
    return PurgeListImport(
        accepted=accepted,
        unknown=unknown,
        whitelist_conflicts=whitelist_conflicts,
        protected=protected,
        invalid=invalid,
    )
