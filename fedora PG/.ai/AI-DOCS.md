# Package Guard - AI DOCS

This file is the operational and implementation reference for AI agents and maintainers. Keep AI-specific workflow notes here rather than in the user interface or ordinary help text.

## Product definition

Package Guard reads the installed package database, analyzes package relationships across the complete system, and prepares a verified package-removal plan. It has three entry modes that share the same core engine:

1. CLI: full command-line workflow.
2. Simple Mode: a small GTK terminal window that runs the same text workflow in direct-relationship mode through a PTY. It has no dependency graph preview; Upload Purge and Upload Whitelist are GUI helpers for the CLI prompts.
3. GUI: the original two-pane arrow-map workspace with Simple View and Full View. Simple shows direct dependencies; Full recursively expands the connected network. The GUI uses full-system package-state analysis in both modes.

The mode selector is provided by `./run.sh` or `.ai/package-guard`. Direct mode switches are available with `--mode cli`, `--mode simple`, and `--mode gui`. The CLI is an interface for both people and AI agents; keep that implementation detail in this document rather than the normal application interface.

## Start and choose a mode

```bash
./install.sh
./run.sh
```

Mode selector:

```text
1 - CLI
2 - Simple Mode
3 - GUI
```

For direct mode selection:

```bash
./run.sh --mode cli
./run.sh --mode simple
./run.sh --mode gui
```

The hidden command entry point may be invoked as:

```bash
.ai/package-guard --mode cli
```

CLI uses the Python standard library. Simple Mode and GUI require GTK 4 Python bindings and Cairo. GUI PNG export requires Pillow. Simple Mode launches `package_guard.cli --simple` inside a PTY; it does not own a separate analyzer.

## Initial input contract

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

Accepted package-name separators are spaces, commas, and new lines. Do not accept arbitrary options, shell operators, pipes, substitutions, redirections, or command chaining as package names.

The three primary actions are:

1. Purge.
2. Upload purge list.
3. Whitelist.

The interactive workflow also offers `0 - Exit`.

## Platform detection and backends

`core.load_database()` calls `detection.detect_package_manager()` and fails closed when no supported database or an ambiguous database is found.

- Debian/Ubuntu-family systems: dpkg status database + APT transaction backend.
- Fedora-family systems: RPM metadata + DNF transaction backend.

Do not assume that all RPM distributions use DNF. Do not infer the active package manager from a distro label alone if the installed database does not support it.

## Dependency and state rules

Relationship categories:

- Depends: mandatory.
- Pre-Depends: mandatory.
- RPM Requires: mandatory in the RPM graph; normalized to Depends in the shared display layer.
- Recommends and Suggests: optional; not automatically removed.
- Provides: provider metadata, not a reason to automatically remove a provider.

Package-state colors:

- Blue: selected package or dependency shared only within the selected removal group. It is eligible like green.
- Green: exclusive removal candidate not required by retained installed packages.
- Red: retained, protected, shared with external users, or manually kept.
- Grey: unrelated or outside the displayed review.
- Gold border: Core, Essential, or imported/user-whitelisted protection.
- Cyan border: temporary Keep for this review.

The visible GUI has exactly two map modes:

- **Simple View** is the default and shows the selected package(s) plus their direct Depends / Pre-Depends dependencies, with original directed arrows. Optional relation checkboxes remain available but are off by default.
- **Full View** recursively traverses the connected graph in both directions. The optional node cap applies only to Full View; zero means unlimited.

Both are display projections, not safety boundaries. The complete installed package database and all reverse users must be analyzed in background workers/batches. Outside users determine whether a visible dependency is blue/green or red. Never infer removability only from what appears on the map.

The GUI reuses the original two-pane Package Guard workspace: package list on the left and arrow map in the center. Do not add back the right-side Package Details panel, Full screen, Hide details, or Reset view controls. Keep Upload Purge, Upload Whitelist, Hide package list, Hide dependency tree, relation filters, Show arrows, zoom, Simple/Full selector, Export, and Delete. The `i` button explains colors. Right-click nodes for Copy package name, Keep/undo Keep for this review, or an explanation of the current state. Right-click callbacks must not perform full-system analysis synchronously; use worker-produced plans/state.

The Simple Mode window is a separate compact GTK terminal wrapper around `cli.py --simple`. It has no dependency graph. Do not confuse Simple Mode with the GUI's Simple View.

## Purge-list TXT contract

Only `.txt` files are accepted. Examples:

```text
package-a
package-b
package-c
```

or:

```text
package-a, package-b, package-c
```

Blank lines and `#` comments are ignored. Duplicate entries are collapsed. Unknown, invalid, protected, and whitelist-conflicting entries are reported and excluded.

Use `core.load_txt_names()` and `purge_list.parse_purge_list_text()`. Do not write interface-specific parsers.

## Whitelist

User whitelist:

```text
${XDG_CONFIG_HOME:-~/.config}/package-guard/whitelist.txt
```

Use `core.whitelist_path()`, `model.read_names()`, and `model.parse_package_names()`. The user whitelist is separate from the built-in platform-specific Core whitelist. Do not permit the interface to weaken built-in protection.

## Visual system

The GTK interfaces share `package_guard/styles.css`, loaded by `package_guard/theme.py`. Its visual identity follows SoftHub's dark blue-teal palette (`#0D3038` background, `#153C45` surfaces, `#28515A` borders, `#35C6CE` accent) and RepoDesk's card grouping, spacing, clear page header, and contextual help-button patterns. Both GUI and Simple Mode must load the same stylesheet. Do not add the graph, large toolbars, or preview panels to Simple Mode. Keep the PNG report colors aligned with the live GUI.

## Shared module map

| Module | Responsibility |
|---|---|
| `launcher.py` | Select mode and dispatch. |
| `theme.py` / `styles.css` | Shared SoftHub/RepoDesk-inspired GTK visual system for GUI and Simple Mode. |
| `cli.py` | Full interactive workflow and text review. |
| `simple.py` | Small GTK terminal window that runs `cli.py --simple` in a PTY and provides TXT upload buttons. |
| `gui.py` / `network_window.py` | Original two-pane arrow-map GUI with Simple/Full views, right-click node actions, safe transaction confirmation, and PNG/TXT/SVG/MD export. |
| `network.py` | Builds Simple and Full directed network projections and classifies nodes using the complete installed database. |
| `script.py` | Generates a review-first shell launcher that calls the hidden CLI `remove` command. |
| `core.py` | Package-manager detection, database loading, names, review model. |
| `analysis.py` | Authoritative mandatory closure, reverse dependencies, protected/retained findings. |
| `model.py` | Shared package records, dpkg parser, package-name validation. |
| `rpm_model.py` | Read-only RPM metadata reader and RPM dependency graph. |
| `detection.py` | Read-only APT/DNF database detection. |
| `apt_backend.py` | APT simulation, authorization, exact purge application. |
| `dnf_backend.py` | DNF solver simulation, authorization, exact removal application. |
| `transaction.py` | Backend-neutral preview/verify/apply and command labels. |
| `network.py` | Network state classification and image/text diagram rendering. |
| `purge_list.py` | TXT purge-list parser and conflict reports. |
| `export.py` | Markdown, TXT, and PNG review-report generation shared by text workflows and tests. |

## Removal transaction: mandatory sequence

1. Load the complete currently installed package database.
2. Parse requested package names and resolve them to installed package identities.
3. Build the Package Guard dependency plan.
4. Keep protected and externally required packages out of the removal set.
5. Display direct relationships and state colors. Keep Recommends/Suggests opt-in.
6. Obtain explicit user confirmation before a real deletion.
7. Reload the installed database and rebuild the approved plan.
8. Stop if the fresh plan differs from the reviewed plan.
9. Run the native package manager's solver/simulation immediately before execution.
10. Require exact equality between the native transaction's removal set and Package Guard's approved set. Stop on missing, extra, or unrecognized transaction rows.
11. Execute only that verified transaction.
12. Reload the database and verify the actual result. Report the final state of packages selected for removal.

APT's read-only `apt-get -s purge` is a simulation, not a deletion. DNF's `--assumeno` solver path is also a simulation. Neither may be reported as a successful removal.

## Authorization and command rules

- Use subprocess argument arrays. Do not use `shell=True`.
- Do not use `autoremove`.
- Do not use `rm` to remove packages.
- Do not pass passwords in argv, environment variables, files, or logs. The GUI/backend may send them through sudo stdin only.
- Avoid unbounded package-manager output parsing. If the backend cannot recognize the exact removal section, fail closed.
- Do not proceed when the native package manager proposes any removal outside the approved Package Guard plan.
- Never run real removal during automated tests.

## Exports

- CLI and Simple Mode: Markdown (`.md`) and TXT (`.txt`).
- GUI: PNG (`.png`) visual dependency-review report.

Use `export.export_report()`, `render_markdown()`, `render_text()`, and `render_png_report()`. Do not independently draw a different graph in an interface.

## Installers and launchers

- `install.sh` dispatches to the platform-specific GUI dependency installer.
- `install-debian.sh` installs GTK 4, PyGObject, Pillow, Cairo bindings, and Python on Debian-family systems.
- `install-fedora.sh` installs the corresponding Fedora packages.
- `install-launcher.sh` creates per-user launcher wrappers. The desktop entry opens GUI mode directly. CLI runs in a terminal; Simple Mode opens its compact GTK terminal window.
- `.gitignore` must ignore cache artifacts only. Never ignore the core source tree or documentation.

## Tests and validation

Run:

```bash
PYTHONPATH=.package-guard python3 -m unittest discover -s tests -v
PYTHONPATH=.package-guard python3 -m py_compile .package-guard/package_guard/*.py
```

Use synthetic dpkg/RPM databases and mocks for APT, DNF, sudo, and filesystem mutations. Never run a real package removal during tests. Keep test fixtures free of local system package inventories.


## Distribution boundary for this folder

This is **Fedora PG**, a dedicated Fedora/RPM-family build. `package_guard.variant.SUPPORTED_MANAGER` is pinned to `dnf`. Do not remove this guard or let this folder operate on the other package-manager database. Its sibling folder is a separate project copy. The shared analysis and UI code may be maintained consistently, but backend execution must remain within this folder's declared platform.
