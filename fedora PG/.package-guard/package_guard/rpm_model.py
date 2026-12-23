"""Fedora RPM database reader used by Package Guard.

The database reader is read-only.  It asks rpm for installed package metadata
and relationship tags; it never invokes DNF or changes the RPM database.
"""
from __future__ import annotations

import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable

from .model import Package, PackageDatabase, Relationship, read_names


_PACKAGE_QUERY = "[%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{SUMMARY}\\n]"
_REQUIRE_QUERY = "[%{NAME}\\t%{ARCH}\\t%{REQUIRENAME}\\n]"
_PROVIDE_QUERY = "[%{NAME}\\t%{ARCH}\\t%{PROVIDENAME}\\n]"
_RECOMMEND_QUERY = "[%{NAME}\\t%{ARCH}\\t%{RECOMMENDNAME}\\n]"
_SUGGEST_QUERY = "[%{NAME}\\t%{ARCH}\\t%{SUGGESTNAME}\\n]"


def _rpm_query(root: Path, query_format: str, timeout: int = 120) -> str:
    command = ["rpm"]
    if root != Path("/"):
        command.extend(["--root", str(root)])
    command.extend(["-qa", "--qf", query_format])
    try:
        result = subprocess.run(
            command, text=True, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, check=False, timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise RuntimeError("The RPM command is missing. Install Fedora's rpm package.") from exc
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip() or f"RPM query failed (exit {result.returncode}).")
    return result.stdout


def _rows(text: str, columns: int) -> list[tuple[str, ...]]:
    result: list[tuple[str, ...]] = []
    for line in text.splitlines():
        parts = line.split("\t")
        if len(parts) < columns:
            continue
        values = tuple(value.strip() for value in parts[:columns])
        if values[0]:
            result.append(values)
    return result


def load_rpm_database(
    root: str | Path = Path("/"),
    core_whitelist: Path | None = None,
    custom_whitelist: Iterable[str] = (),
) -> PackageDatabase:
    """Read the installed RPM database and build a conservative dependency graph."""
    root_path = Path(root).resolve()
    core = read_names(core_whitelist) if core_whitelist else set()
    custom = set(custom_whitelist)

    package_rows = _rows(_rpm_query(root_path, _PACKAGE_QUERY), 4)
    if not package_rows:
        raise RuntimeError(f"No installed RPM packages were found under {root_path}.")

    raw_pairs = [(name, arch) for name, _version, arch, _summary in package_rows]
    counts = Counter(raw_pairs)
    arches_by_name: dict[str, set[str]] = defaultdict(set)
    for name, arch in raw_pairs:
        arches_by_name[name].add(arch)

    key_by_row: dict[tuple[str, str, str], str] = {}
    original_name_by_key: dict[str, str] = {}
    package_rows_by_pair: dict[tuple[str, str], list[tuple[str, str, str, str]]] = defaultdict(list)
    for row in package_rows:
        name, version, arch, summary = row
        package_rows_by_pair[(name, arch)].append(row)

    packages: dict[str, Package] = {}
    pair_to_keys: dict[tuple[str, str], list[str]] = defaultdict(list)
    for (name, arch), rows_for_pair in package_rows_by_pair.items():
        for index, row in enumerate(sorted(rows_for_pair, key=lambda item: item[1])):
            _name, version, _arch, summary = row
            duplicate_version = len(rows_for_pair) > 1
            multiarch = len(arches_by_name[name]) > 1
            if duplicate_version:
                key = f"{name}.{arch}@{version}"
            elif multiarch:
                key = f"{name}.{arch}"
            else:
                key = name
            key_by_row[(name, arch, version)] = key
            original_name_by_key[key] = name
            pair_to_keys[(name, arch)].append(key)
            is_core = name in core
            is_custom = key in custom or name in custom or f"{name}.{arch}" in custom
            # RPM does not provide a universal Essential flag.  Core packages
            # are protected by the RPM-family built-in whitelist instead.
            packages[key] = Package(
                name=key,
                version=version or "unknown",
                architecture=arch or "unknown",
                description=summary.replace("\t", " "),
                essential=False,
                version_conflict_protected=duplicate_version,
                priority="",
                section="RPM",
                depends="",
                pre_depends="",
                recommends="",
                suggests="",
                provides="",
                installed=True,
                core=is_core,
                custom_protected=is_custom,
                manager_id=f"{name}.{arch}",
            )

    def best_keys(name: str, arch: str) -> list[str]:
        return pair_to_keys.get((name, arch), [])

    provider_rows = _rows(_rpm_query(root_path, _PROVIDE_QUERY), 3)
    providers: dict[str, set[str]] = defaultdict(set)
    provides_by_package: dict[str, set[str]] = defaultdict(set)
    for owner_name, owner_arch, capability in provider_rows:
        if not capability:
            continue
        for owner_key in best_keys(owner_name, owner_arch):
            providers[capability].add(owner_key)
            provides_by_package[owner_key].add(capability)
    # A package is also addressable by its own RPM name.
    for (name, arch), keys in pair_to_keys.items():
        for key in keys:
            providers[name].add(key)

    require_rows = _rows(_rpm_query(root_path, _REQUIRE_QUERY), 3)
    recommends_rows: list[tuple[str, ...]] = []
    suggests_rows: list[tuple[str, ...]] = []
    # These RPM tags exist on Fedora's RPM, but remain optional for older RPM builds.
    for query, destination in ((_RECOMMEND_QUERY, "recommends"), (_SUGGEST_QUERY, "suggests")):
        try:
            fetched = _rows(_rpm_query(root_path, query), 3)
        except RuntimeError:
            fetched = []
        if destination == "recommends":
            recommends_rows = fetched
        else:
            suggests_rows = fetched

    required_by_package: dict[str, set[str]] = defaultdict(set)
    recommendations_by_package: dict[str, set[str]] = defaultdict(set)
    suggestions_by_package: dict[str, set[str]] = defaultdict(set)
    relationships: list[Relationship] = []

    def add_optional_relations(rows: list[tuple[str, ...]], kind: str, raw_store: dict[str, set[str]]) -> None:
        seen: set[tuple[str, str, str]] = set()
        for owner_name, owner_arch, capability in rows:
            capability = capability.strip()
            if not capability:
                continue
            for owner_key in best_keys(owner_name, owner_arch):
                raw_store[owner_key].add(capability)
                for provider_key in sorted(providers.get(capability, set())):
                    rel = (owner_key, provider_key, kind)
                    if rel not in seen:
                        relationships.append(Relationship(*rel))
                        seen.add(rel)

    # A capability may have multiple installed providers.  RPM metadata alone
    # cannot identify which alternative satisfied the installed package.
    # Only a unique installed provider is treated as a required dependency in
    # the removal-safety graph.  Alternatives remain visible as Provides edges
    # but are never swept into the automatic removal closure.
    for owner_name, owner_arch, capability in require_rows:
        capability = capability.strip()
        if not capability:
            continue
        matching_providers = sorted(providers.get(capability, set()))
        for owner_key in best_keys(owner_name, owner_arch):
            required_by_package[owner_key].add(capability)
            if len(matching_providers) == 1:
                provider_key = matching_providers[0]
                relationships.append(Relationship(owner_key, provider_key, "Requires"))
                if original_name_by_key.get(provider_key) != capability:
                    relationships.append(Relationship(provider_key, owner_key, "Provides"))
            elif len(matching_providers) > 1:
                for provider_key in matching_providers:
                    relationships.append(Relationship(provider_key, owner_key, "Provides"))

    add_optional_relations(recommends_rows, "Recommends", recommendations_by_package)
    add_optional_relations(suggests_rows, "Suggests", suggestions_by_package)

    for key, pkg in list(packages.items()):
        packages[key] = Package(
            name=pkg.name,
            version=pkg.version,
            architecture=pkg.architecture,
            description=pkg.description,
            essential=pkg.essential,
            priority=pkg.priority,
            section=pkg.section,
            depends=", ".join(sorted(required_by_package.get(key, set()))),
            pre_depends="",
            recommends=", ".join(sorted(recommendations_by_package.get(key, set()))),
            suggests=", ".join(sorted(suggestions_by_package.get(key, set()))),
            provides=", ".join(sorted(provides_by_package.get(key, set()))),
            installed=True,
            core=pkg.core,
            custom_protected=pkg.custom_protected,
            manager_id=pkg.manager_id,
        )

    return PackageDatabase(packages, relationships, root_path, "dnf")


def parse_rpm_query_data(
    package_text: str,
    require_text: str,
    provide_text: str,
    *,
    recommend_text: str = "",
    suggest_text: str = "",
    core_whitelist: Iterable[str] = (),
    custom_whitelist: Iterable[str] = (),
) -> PackageDatabase:
    """Parse deterministic RPM query fixtures; intended for unit tests."""
    core = set(core_whitelist)
    custom = set(custom_whitelist)
    package_rows = _rows(package_text, 4)
    counts = Counter((row[0], row[2]) for row in package_rows)
    arches_by_name: dict[str, set[str]] = defaultdict(set)
    for name, _version, arch, _summary in package_rows:
        arches_by_name[name].add(arch)
    pairs: dict[tuple[str, str], list[str]] = defaultdict(list)
    packages: dict[str, Package] = {}
    original_name_by_key: dict[str, str] = {}
    for name, version, arch, summary in package_rows:
        duplicate_version = counts[(name, arch)] > 1
        multiarch = len(arches_by_name[name]) > 1
        key = f"{name}.{arch}@{version}" if duplicate_version else (f"{name}.{arch}" if multiarch else name)
        pairs[(name, arch)].append(key)
        original_name_by_key[key] = name
        packages[key] = Package(
            name=key, version=version, architecture=arch, description=summary,
            essential=False, version_conflict_protected=duplicate_version, section="RPM", core=(name in core),
            custom_protected=(name in custom or key in custom or f"{name}.{arch}" in custom),
            manager_id=f"{name}.{arch}",
        )

    providers: dict[str, set[str]] = defaultdict(set)
    provides_by: dict[str, set[str]] = defaultdict(set)
    for owner, arch, capability in _rows(provide_text, 3):
        for key in pairs.get((owner, arch), []):
            providers[capability].add(key)
            provides_by[key].add(capability)
    for (name, _arch), keys in pairs.items():
        providers[name].update(keys)

    relationships: list[Relationship] = []
    raw_map: dict[str, dict[str, set[str]]] = {
        "Requires": defaultdict(set), "Recommends": defaultdict(set), "Suggests": defaultdict(set)
    }
    for owner, arch, capability in _rows(require_text, 3):
        matching_providers = sorted(providers.get(capability, set()))
        for key in pairs.get((owner, arch), []):
            raw_map["Requires"][key].add(capability)
            if len(matching_providers) == 1:
                provider = matching_providers[0]
                relationships.append(Relationship(key, provider, "Requires"))
                if original_name_by_key.get(provider) != capability:
                    relationships.append(Relationship(provider, key, "Provides"))
            elif len(matching_providers) > 1:
                for provider in matching_providers:
                    relationships.append(Relationship(provider, key, "Provides"))

    for kind, text in (("Recommends", recommend_text), ("Suggests", suggest_text)):
        for owner, arch, capability in _rows(text, 3):
            for key in pairs.get((owner, arch), []):
                raw_map[kind][key].add(capability)
                for provider in sorted(providers.get(capability, set())):
                    relationships.append(Relationship(key, provider, kind))

    final: dict[str, Package] = {}
    for key, pkg in packages.items():
        final[key] = Package(
            name=pkg.name, version=pkg.version, architecture=pkg.architecture,
            description=pkg.description, essential=pkg.essential, version_conflict_protected=pkg.version_conflict_protected, section="RPM",
            depends=", ".join(sorted(raw_map["Requires"].get(key, set()))),
            recommends=", ".join(sorted(raw_map["Recommends"].get(key, set()))),
            suggests=", ".join(sorted(raw_map["Suggests"].get(key, set()))),
            provides=", ".join(sorted(provides_by.get(key, set()))),
            core=pkg.core, custom_protected=pkg.custom_protected, manager_id=pkg.manager_id,
        )
    return PackageDatabase(final, relationships, Path("/"), "dnf")
