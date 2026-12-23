# Package Guard - Debian PG

**Version:** 1.1.6  
**Build:** Debian PG  
**Supported systems:** Debian, Ubuntu, Linux Mint, Pop!_OS and compatible dpkg/APT distributions.

[Read `contribute.md` before contributing](contribute.md).  
[Read AI DOCS for internal workflow and technical instructions](.ai/AI-DOCS.md).

## What is Package Guard?

Package Guard is a package-removal safety and review tool. It reads the installed package database, analyzes package relationships across the complete system, and identifies which packages are eligible for removal and which must remain protected. It checks the package manager's proposed transaction against the reviewed plan before any real removal.

This folder is the **Debian PG** edition. It is deliberately pinned to **APT/dpkg** and refuses to operate on another package-manager database. The sibling folder contains the other distribution edition.

## Interfaces

The project offers three interfaces using the same dependency-analysis and transaction engine:

1. **CLI**: full terminal workflow.
2. **Simple Mode**: compact GTK terminal window with package input, output, Upload Purge, and Upload Whitelist. It has no dependency-map preview.
3. **GUI**: SoftHub blue-teal and RepoDesk-inspired dependency-map workspace, with Simple View and Full View, arrow relationships, state colors, right-click actions, and export.

The visual map is only a presentation choice. Both map modes use the complete installed package database for safety analysis.

## Minimum requirements

- Linux distribution in the Debian-family family listed above.
- Python 3.11 or newer.
- dpkg + apt-get.
- `sudo` for administrator authorization when not running as root.
- CLI: Python standard library.
- Simple Mode and GUI: GTK 4, PyGObject, and Cairo bindings.
- GUI PNG export: Pillow.

## Install and start

From this folder, run:

```bash
./install.sh
./run.sh
```

The installer for this folder installs only the GUI dependencies appropriate to Debian PG. It does not install or configure the sibling distribution's tools.

At startup, choose:

```text
1 - CLI
2 - Simple Mode
3 - GUI
```

Open a mode directly:

```bash
./run.sh --mode cli
./run.sh --mode simple
./run.sh --mode gui
```

To create a double-click desktop shortcut and application-menu entry:

```bash
./install-launcher.sh
```

Remove the generated shortcuts and command wrappers:

```bash
./install-launcher.sh --uninstall
```

## First input and actions

The workflow begins with:

```text
Type the packages that you want to purge
(package-name package-name package-name)
or browse a purge list (TXT file ONLY):
package
package
package
or package, package, package
```

Package names may be separated by spaces, commas, or new lines. Only package names are accepted, not shell operators or arbitrary command options. The three main actions are:

1. **Purge**: analyze the selected packages and show the removal plan.
2. **Upload Purge**: load a `.txt` list, one package per line or comma-separated.
3. **Whitelist**: protect packages from removal.

Only TXT files are accepted for package lists. Blank lines and lines beginning with `#` are ignored. Invalid names and whitelist conflicts are reported rather than passed to the package manager.

## GUI dependency views

- **Simple View** is the default. It shows the selected package(s) and direct dependency arrows. Depends and Pre-Depends are enabled by default. It does not expand the entire connected network.
- **Full View** recursively expands the connected dependency network. It can show many more nodes and arrows.
- Node state colors indicate removal eligibility, not relationship type: blue marks selected/group candidates, green marks exclusive removal candidates, red marks shared/protected/retained packages, and grey marks unrelated/manual packages. Gold borders mark core/essential/whitelisted packages; cyan borders mark a temporary Keep choice.
- Relationship arrows retain their distinct colors: Depends, Pre-Depends, Recommends, Suggests, and Provides.
- Right-click a node to copy its package name, keep/unkeep it for the current review, or inspect why it will remain or be removed.

The analysis scans the entire installed package database in background batches regardless of the selected view. A hidden reverse dependency outside the visible map can keep a package protected. Recommends and Suggests remain optional and are not silently added to the purge set.

## Export

- CLI and Simple Mode: Markdown (`.md`) and TXT (`.txt`).
- GUI: PNG (`.png`), TXT (`.txt`), SVG (`.svg`), and Markdown (`.md`) map reports.

Exports are reports only and never execute package operations.

## Removal safety

All interfaces use the same guarded sequence:

1. Read the complete installed package database.
2. Resolve the requested package identities.
3. Build the mandatory dependency plan.
4. Check reverse dependencies across the whole system, including packages outside the visible map.
5. Keep protected, shared, and manually retained packages and their required dependency chains.
6. Ask the native package manager for a read-only transaction check.
7. Require the native removal set to match the reviewed Package Guard plan exactly.
8. Ask for explicit user confirmation before real removal.
9. Reload the package database, rebuild the plan, and verify the transaction again.
10. Execute only the verified transaction, then reload the database to report the actual result.

Package Guard does not use `autoremove`, does not use `rm` to remove packages, does not execute package-manager commands with `shell=True`, and does not pass passwords in command-line arguments or environment variables. Passwords are supplied through standard input when sudo authentication is needed.

## Platform backend

This copy uses **APT/dpkg** only. The manager guard is defined in `.package-guard/package_guard/variant.py` and enforced by `detection.py`. If it detects a different package-manager database, it stops with an explanatory error.

## Project structure

```text
debian PG/
├── .ai/                         # AI DOCS and hidden CLI entry point
├── .package-guard/package_guard/ # Shared analysis, this variant's backend, CLI and GTK modes
├── run.sh                       # Three-mode launcher
├── install.sh                   # This variant's installer
├── install-debian.sh              # Platform GUI dependencies
├── install-launcher.sh          # Desktop and application-menu shortcuts
├── README.md                    # User guide
├── contribute.md                # Contribution guide
└── .gitignore                   # Cache files only
```

## Development checks

```bash
PYTHONPATH=.package-guard python3 -m py_compile .package-guard/package_guard/*.py
python3 -m unittest discover -s tests -v
```

Tests must use synthetic package databases and mocked package-manager transactions. Never execute a real removal as part of automated testing.

## Ideas and feedback

Ideas and feedback are welcomed. Please open an issue to suggest improvements, report problems, or share use cases.
