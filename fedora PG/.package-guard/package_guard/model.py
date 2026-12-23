from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable
import re


@dataclass(frozen=True, slots=True)
class Package:
    name: str
    version: str = "unknown"
    architecture: str = "unknown"
    description: str = ""
    essential: bool = False
    priority: str = ""
    section: str = ""
    depends: str = ""
    pre_depends: str = ""
    recommends: str = ""
    suggests: str = ""
    provides: str = ""
    installed: bool = True
    core: bool = False
    custom_protected: bool = False
    manager_id: str = ""
    version_conflict_protected: bool = False

    @property
    def protected(self) -> bool:
        return self.essential or self.core or self.custom_protected or self.version_conflict_protected


@dataclass(frozen=True, slots=True)
class Relationship:
    source: str
    target: str
    kind: str


@dataclass(slots=True)
class PackageDatabase:
    packages: dict[str, Package]
    relationships: list[Relationship] = field(default_factory=list)
    source_root: Path = Path("/")
    manager: str = "apt"

    @classmethod
    def from_root(cls, root: Path, core_whitelist: Path | None = None,
                  custom_whitelist: Iterable[str] = ()) -> "PackageDatabase":
        root = root.resolve()
        status = root / "var/lib/dpkg/status"
        if not status.is_file():
            raise FileNotFoundError(f"No dpkg status database found at {status}")
        core = read_names(core_whitelist) if core_whitelist else set()
        custom = set(custom_whitelist)
        return cls.from_status_text(
            status.read_text(encoding="utf-8", errors="replace"),
            source_root=root, core_whitelist=core, custom_whitelist=custom,
        )

    @classmethod
    def from_status_text(cls, text: str, source_root: Path = Path("/"),
                         core_whitelist: Iterable[str] = (),
                         custom_whitelist: Iterable[str] = ()) -> "PackageDatabase":
        core = set(core_whitelist)
        custom = set(custom_whitelist)
        paragraphs = parse_control_paragraphs(text)
        packages: dict[str, Package] = {}
        for row in paragraphs:
            if row.get("Status", "").split()[-1:] != ["installed"]:
                continue
            name = row.get("Package", "").strip()
            if not name:
                continue
            packages[name] = Package(
                name=name,
                version=row.get("Version", "unknown"),
                architecture=row.get("Architecture", "unknown"),
                description=row.get("Description", "").split("\n", 1)[0],
                essential=row.get("Essential", "").lower() == "yes",
                priority=row.get("Priority", ""),
                section=row.get("Section", ""),
                depends=row.get("Depends", ""),
                pre_depends=row.get("Pre-Depends", ""),
                recommends=row.get("Recommends", ""),
                suggests=row.get("Suggests", ""),
                provides=row.get("Provides", ""),
                core=name in core or base_package_name(name) in core,
                custom_protected=name in custom or base_package_name(name) in custom,
            )

        providers: dict[str, list[str]] = {}
        for pkg in packages.values():
            for provided in split_relation_groups(pkg.provides):
                for alternative in provided:
                    virtual = relation_package_name(alternative)
                    if virtual:
                        providers.setdefault(virtual, []).append(pkg.name)

        relationships: list[Relationship] = []
        for pkg in packages.values():
            for kind, raw in (("Pre-Depends", pkg.pre_depends), ("Depends", pkg.depends),
                              ("Recommends", pkg.recommends), ("Suggests", pkg.suggests)):
                for group in split_relation_groups(raw):
                    resolved = resolve_installed_alternative(group, packages, providers)
                    if resolved:
                        relationships.append(Relationship(pkg.name, resolved, kind))
                        # Record when the installed target satisfies a virtual
                        # package name through its Provides field.
                        for expression in group:
                            virtual_name = relation_package_name(expression)
                            if virtual_name and virtual_name not in packages and resolved in providers.get(virtual_name, []):
                                relationships.append(Relationship(resolved, pkg.name, "Provides"))
                                break

        return cls(packages, relationships, source_root.resolve(), "apt")

    def installed_names(self) -> set[str]:
        return set(self.packages)

    def dependents(self, name: str, kinds: set[str] | None = None) -> list[str]:
        selected_kinds = kinds if kinds is not None else {"Depends", "Pre-Depends", "Requires"}
        return sorted({r.source for r in self.relationships
                       if r.target == name and r.kind in selected_kinds})

    def dependencies(self, name: str, kinds: set[str] | None = None) -> list[str]:
        selected_kinds = kinds if kinds is not None else {"Depends", "Pre-Depends", "Requires"}
        return sorted({r.target for r in self.relationships
                       if r.source == name and r.kind in selected_kinds})



def is_library_package(package: Package) -> bool:
    """Identify library and library-development packages for the list filter."""
    main_section = package.section.lower().split("/", 1)[0].strip()
    if main_section in {"libs", "oldlibs", "libdevel"}:
        return True
    return package.name.startswith("lib") and not package.name.startswith("libreoffice")

def parse_control_paragraphs(text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    current: dict[str, str] = {}
    last_key: str | None = None
    for line in text.splitlines() + [""]:
        if not line:
            if current:
                rows.append(current)
                current = {}
            last_key = None
            continue
        if line[:1].isspace() and last_key:
            current[last_key] += "\n" + line[1:]
            continue
        if ":" not in line:
            last_key = None
            continue
        key, value = line.split(":", 1)
        current[key] = value.lstrip()
        last_key = key
    return rows


def split_relation_groups(value: str) -> list[list[str]]:
    """Split Debian relationship syntax into comma groups and | alternatives."""
    if not value.strip():
        return []
    groups: list[str] = []
    token: list[str] = []
    depth = {"(": 0, "[": 0, "<": 0}
    matching = {")": "(", "]": "[", ">": "<"}
    for char in value:
        if char in depth:
            depth[char] += 1
        elif char in matching:
            depth[matching[char]] = max(0, depth[matching[char]] - 1)
        if char == "," and not any(depth.values()):
            groups.append("".join(token).strip())
            token.clear()
        else:
            token.append(char)
    if token:
        groups.append("".join(token).strip())

    result: list[list[str]] = []
    for group in groups:
        alternatives: list[str] = []
        part: list[str] = []
        depth = {"(": 0, "[": 0, "<": 0}
        for char in group:
            if char in depth:
                depth[char] += 1
            elif char in matching:
                depth[matching[char]] = max(0, depth[matching[char]] - 1)
            if char == "|" and not any(depth.values()):
                alternatives.append("".join(part).strip())
                part.clear()
            else:
                part.append(char)
        if part:
            alternatives.append("".join(part).strip())
        clean = [a for a in alternatives if relation_package_name(a)]
        if clean:
            result.append(clean)
    return result


def relation_package_name(expression: str) -> str:
    expression = expression.strip()
    if not expression or expression.startswith("${"):
        return ""
    token = expression.split()[0]
    token = token.split("(", 1)[0].split("[", 1)[0].split("<", 1)[0]
    if ":" in token and token.rsplit(":", 1)[1] in {"any", "native"}:
        token = token.rsplit(":", 1)[0]
    return token


def base_package_name(name: str) -> str:
    return name.split(":", 1)[0]


def resolve_installed_alternative(alternatives: list[str], packages: dict[str, Package],
                                  providers: dict[str, list[str]]) -> str | None:
    for expression in alternatives:
        name = relation_package_name(expression)
        if not name:
            continue
        if name in packages:
            return name
        matches = [p for p in packages if base_package_name(p) == name]
        if matches:
            return sorted(matches)[0]
        offered = sorted(providers.get(name, []))
        if offered:
            return offered[0]
    return None


PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:@-]*$")


def parse_package_names(text: str) -> tuple[set[str], list[str]]:
    """Parse a whitelist with one package per line or comma-separated names.

    Accepted examples:
        apt
        sudo

        sudo, apt, 7zip

    Comments beginning with # are ignored. A package token is always kept
    separate; commas and whitespace are delimiters, never part of a name.
    """
    names: set[str] = set()
    invalid: list[str] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        content = line.split("#", 1)[0].strip()
        if not content:
            continue
        for token in re.split(r"[\s,]+", content):
            token = token.strip()
            if not token:
                continue
            if PACKAGE_NAME_RE.fullmatch(token):
                names.add(token)
            else:
                invalid.append(f"line {line_no}: {token}")
    return names, invalid


def read_names(path: Path | None) -> set[str]:
    if path is None or not path.is_file():
        return set()
    names, _invalid = parse_package_names(
        path.read_text(encoding="utf-8", errors="replace")
    )
    return names


def resolve_installed_names(database: PackageDatabase, requested: set[str]) -> set[str]:
    """Resolve user-facing package names to exact installed database keys.

    RPM permits architecture-qualified package identities and install-only
    packages with multiple versions. An exact internal key is preferred;
    otherwise a package name expands to every matching installed identity.
    """
    installed = database.installed_names()
    resolved: set[str] = set()
    unknown: set[str] = set()
    for token in requested:
        if token in installed:
            resolved.add(token)
            continue
        matches = {
            key for key, package in database.packages.items()
            if database.manager == "dnf"
            and (package.manager_id or key).rsplit(".", 1)[0] == token
        }
        if matches:
            resolved.update(matches)
        else:
            unknown.add(token)
    if unknown:
        raise ValueError("Not installed: " + ", ".join(sorted(unknown)))
    return resolved
