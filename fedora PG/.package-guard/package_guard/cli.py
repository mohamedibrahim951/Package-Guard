from __future__ import annotations

import subprocess
from pathlib import Path

from .analysis import analyze_removal
from .core import (
    build_review, build_selected_plan, load_database, load_txt_names,
    parse_package_input, whitelist_path,
)
from .export import export_report
from .model import parse_package_names, read_names
from .purge_list import parse_purge_list_text
from .transaction import (
    apply_removal, format_removal_command, manager_label, preview_removal, verify_removal,
)

RELATION_ORDER = ("Depends", "Pre-Depends", "Recommends", "Suggests")


def _input(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _ask_yes_no(prompt: str, default: bool = False) -> bool:
    hint = "[Y/n]" if default else "[y/N]"
    answer = _input(f"{prompt} {hint} ").lower()
    if not answer:
        return default
    return answer in {"y", "yes"}


def _parse_tokens(text: str) -> set[str]:
    names, invalid = parse_package_names(text)
    if invalid:
        raise ValueError("Invalid package name(s): " + ", ".join(invalid))
    return names


def _show_header(simple: bool, manager: str = "APT") -> None:
    print("\nPACKAGE GUARD")
    print("=" * 44)
    print("What is Package Guard?\n")
    print(f"Package Guard analyzes the complete installed {manager} package database")
    print("and its dependencies before preparing a verified removal plan.")
    if simple:
        print("Simple Mode shows direct relationships only; system-wide safety checks still run.\n")
    else:
        print()


def _show_start_prompt() -> str:
    print("Type the packages that you want to purge")
    print("(package-name package-name package-name)")
    print("or browse a purge list (TXT file ONLY):")
    print("package")
    print("package")
    print("package")
    print("or package, package, package")
    print("Enter package names now, or leave this blank and choose Upload purge list.")
    return _input("> ")


def _stage_packages_from_prompt(database) -> set[str]:
    initial = _show_start_prompt()
    if not initial:
        return set()
    candidate = Path(initial).expanduser()
    if candidate.suffix.lower() == ".txt":
        try:
            _path, contents = load_txt_names(initial)
            result = parse_purge_list_text(contents, database)
            print(f"Loaded {len(result.accepted)} installed package(s) from {candidate}.")
            if result.whitelist_conflicts:
                print("Whitelist conflicts skipped: " + ", ".join(result.whitelist_conflicts))
            if result.protected:
                print("Protected packages skipped: " + ", ".join(result.protected))
            if result.unknown:
                print("Not installed: " + ", ".join(result.unknown))
            if result.invalid:
                print("Invalid entries: " + ", ".join(result.invalid))
            return set(result.accepted)
        except (OSError, ValueError) as exc:
            print(f"Could not load purge list: {exc}")
            return set()
    try:
        return parse_package_input(initial)
    except ValueError as exc:
        print(exc)
        return set()


def _upload_purge_list(database) -> set[str]:
    path_text = _input("TXT purge-list path: ")
    if not path_text:
        print("No file selected.")
        return set()
    _path, text = load_txt_names(path_text)
    result = parse_purge_list_text(text, database)
    if result.accepted:
        print("Accepted packages: " + " ".join(sorted(result.accepted)))
    if result.whitelist_conflicts:
        print("Skipped because they are on the whitelist: " + ", ".join(result.whitelist_conflicts))
    if result.protected:
        print("Skipped because they are protected: " + ", ".join(result.protected))
    if result.unknown:
        print("Not installed: " + ", ".join(result.unknown))
    if result.invalid:
        print("Invalid entries: " + ", ".join(result.invalid))
    if not result.accepted:
        print("The TXT file did not contain any usable installed package names.")
    return set(result.accepted)


def _manage_whitelist() -> None:
    path = whitelist_path()
    current = read_names(path)
    while True:
        print("\nWHITELIST")
        print("1 - Show whitelist")
        print("2 - Add packages")
        print("3 - Remove packages")
        print("4 - Import whitelist (TXT only)")
        print("5 - Back")
        choice = _input("> ")
        if not choice:
            break
        if choice == "1":
            print("\n".join(sorted(current)) if current else "The user whitelist is empty.")
        elif choice in {"2", "3"}:
            try:
                names = _parse_tokens(_input("Package names to protect: " if choice == "2" else "Package names to unprotect: "))
            except ValueError as exc:
                print(exc)
                continue
            if choice == "2":
                current |= names
                print(f"Added {len(names)} package(s).")
            else:
                current -= names
                print(f"Removed {len(names)} package name(s) from the user whitelist.")
        elif choice == "4":
            path_text = _input("Whitelist TXT path: ")
            if path_text:
                try:
                    _source, content = load_txt_names(path_text)
                except (OSError, ValueError) as exc:
                    print(f"Import failed: {exc}")
                    continue
                names, invalid = parse_package_names(content)
                current |= names
                print(f"Imported {len(names)} name(s).")
                if invalid:
                    print("Ignored invalid entries: " + ", ".join(invalid))
        elif choice == "5":
            break
        else:
            print("Choose 1, 2, 3, 4, or 5.")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(f"{name}\n" for name in sorted(current)), encoding="utf-8")
        print(f"Saved: {path}")


def _dependency_rows(review, simple: bool) -> tuple[set[str], set[str]]:
    print("\nDEPENDENCY REVIEW")
    print("Blue = selected/shared inside the removal group (counts as green).")
    print("Green = candidate. Red = will be kept.\n")
    all_mandatory = set(review.plan.removable) - set(review.requested)
    if simple:
        # Simple Mode shows and lets the user keep only direct mandatory
        # dependencies. The analysis engine still evaluates the full tree.
        mandatory = {
            edge.target for edge in review.edges
            if edge.kind in {"Depends", "Pre-Depends"}
            and edge.target in all_mandatory
        }
    else:
        mandatory = all_mandatory
    optional_candidates: set[str] = set()
    for kind in RELATION_ORDER:
        relations = [edge for edge in review.edges if edge.kind == kind]
        print(f"{kind.upper()}")
        if not relations:
            print("  None")
            continue
        seen = set()
        for edge in relations:
            target = edge.target
            if target in review.requested or target in seen:
                continue
            seen.add(target)
            state = review.states.get(target, "unrelated")
            status = {
                "selected": "BLUE / REMOVE",
                "group_candidate": "BLUE / REMOVE",
                "candidate": "GREEN / CANDIDATE",
                "shared": "RED / KEEP",
                "protected": "RED / KEEP",
                "manual": "RED / KEEP",
                "optional": "GREEN / CANDIDATE",
                "unrelated": "NOT CLASSIFIED",
            }.get(state, state.upper())
            why = review.plan.findings.get(target)
            suffix = f" - {why.reason}" if why and state in {"shared", "protected", "manual"} and not simple else ""
            print(f"  {edge.source} -> {target} [{status}]{suffix}")
            if state in {"candidate", "group_candidate", "optional"} and target not in mandatory:
                optional_candidates.add(target)
    direct_targets = {edge.target for edge in review.edges}
    transitive = sorted(set(review.plan.findings) - set(review.requested) - direct_targets)
    if transitive and not simple:
        print("TRANSITIVE DEPENDS / PRE-DEPENDS")
        for name in transitive:
            state = review.states.get(name, "unrelated")
            status = "BLUE / REMOVE" if state in {"group_candidate", "selected"} else (
                "GREEN / REMOVE" if name in mandatory else "RED / KEEP"
            )
            finding = review.plan.findings.get(name)
            reason = f" - {finding.reason}" if finding and status == "RED / KEEP" and not simple else ""
            print(f"  {name} [{status}]{reason}")
    return mandatory, optional_candidates


def _select_names(prompt: str, allowed: set[str]) -> set[str]:
    if not allowed:
        return set()
    while True:
        text = _input(prompt)
        if not text:
            return set()
        try:
            chosen = _parse_tokens(text)
        except ValueError as exc:
            print(exc)
            continue
        unknown = chosen - allowed
        if unknown:
            print("These names are not selectable candidates: " + ", ".join(sorted(unknown)))
            continue
        return chosen


def _export_choice(review, plan, simple: bool) -> None:
    print("\nExport report: 1 - Markdown, 2 - TXT, 3 - Skip")
    choice = _input("> ")
    fmt = {"1": "md", "2": "txt"}.get(choice)
    if not fmt:
        return
    default_path = Path.home() / f"package-guard-report.{fmt}"
    location = _input(f"Save location [{default_path}]: ") or str(default_path)
    try:
        path = export_report(review, plan, Path(location), fmt)
        print(f"Report exported: {path}")
    except (OSError, ValueError) as exc:
        print(f"Export failed: {exc}")


def _execute_purge(database, review, plan, simple: bool) -> int:
    manager = manager_label(database.manager)
    if plan.blocked:
        print("\nPURGE BLOCKED")
        for name in plan.blocked:
            print(f"  {name}: {plan.findings[name].reason}")
        return 2
    if not plan.removable:
        print("No packages are eligible for removal.")
        return 2

    print("\nPROPOSED REMOVAL SET")
    for name in plan.removable:
        print(f"  {name}")
    print(f"\nRunning a read-only {manager} transaction check. No packages will be changed.")
    try:
        preview = preview_removal(database, plan)
        if getattr(preview, "verified", False):
            verified_preview = preview
        else:
            print(f"{manager} requires authorization to solve this transaction; this step is still simulation only.")
            verified_preview = verify_removal(database, plan)
        if set(verified_preview.removed) != set(plan.removable):
            print(f"{manager}'s simulation did not match the Package Guard plan. Nothing was removed.")
            return 3
    except (OSError, RuntimeError, PermissionError, subprocess.TimeoutExpired) as exc:
        print(f"{manager} transaction check failed. Nothing was removed.\n{exc}")
        return 3

    print(f"{manager} transaction check passed. Its removal set matches exactly.")
    print("\nCommand for reference:")
    try:
        print("  " + format_removal_command(database, plan))
    except RuntimeError:
        pass
    manually_kept = {name for name, finding in plan.findings.items() if finding.status == "manual"}
    report_review = build_review(database, set(plan.requested), manually_kept)
    _export_choice(report_review, plan, simple)
    if not _ask_yes_no("Do you want to remove these packages now?", False):
        print("Cancelled. No packages were changed.")
        return 0

    print("\nRe-reading the installed package database and rebuilding the plan...")
    try:
        fresh_db = load_database()
        fresh_plan = analyze_removal(fresh_db, set(plan.requested), manually_kept)
        if fresh_plan.blocked:
            raise RuntimeError("The dependency review changed and is now blocked. Nothing was removed.")
        if set(fresh_plan.removable) != set(plan.removable):
            raise RuntimeError("The installed package graph changed after review. Nothing was removed; review the new plan.")
        verified = verify_removal(fresh_db, fresh_plan)
        if set(verified.removed) != set(fresh_plan.removable):
            raise RuntimeError(f"{manager} no longer matches the approved removal plan.")
        status = apply_removal(verified)
        if status != 0:
            raise RuntimeError(f"{manager} returned exit status {status}.")
    except (OSError, RuntimeError, PermissionError, subprocess.TimeoutExpired) as exc:
        print(f"Removal stopped. Do not assume the packages were removed.\n{exc}")
        return 4

    try:
        final_db = load_database()
    except (OSError, RuntimeError) as exc:
        print(f"Removal command completed, but final verification failed: {exc}")
        return 5
    final_requested = set(plan.requested)
    removed = [name for name in sorted(final_requested) if name not in final_db.packages]
    remaining = [name for name in sorted(final_requested) if name in final_db.packages]
    print("\nFINAL RESULT")
    for name in removed:
        print(f"  Removed: {name}")
    for name in remaining:
        print(f"  Not Removed: {name}")
    return 0 if not remaining else 6

def purge_flow(database, staged: set[str], simple: bool = False) -> int:
    if not staged:
        print("Enter at least one installed package before choosing Purge.")
        return 1
    try:
        review = build_review(database, staged)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Could not analyze the requested packages: {exc}")
        return 1
    mandatory, optional_candidates = _dependency_rows(review, simple)
    if review.plan.blocked:
        print("\nOne or more selected packages are required by other installed packages.")
        for name in review.plan.blocked:
            print(f"  {name}: {review.plan.findings[name].reason}")
        return 2

    extras = _select_names(
        "Add GREEN/BLUE Recommends or Suggests packages to the purge plan (space/comma separated, Enter to skip): ",
        optional_candidates,
    )
    keep = _select_names(
        "Keep any GREEN/BLUE Depends packages instead (space/comma separated, Enter to remove all eligible dependencies): ",
        mandatory,
    )
    try:
        plan = build_selected_plan(review, extras, keep)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Could not build the selected removal plan: {exc}")
        return 1
    return _execute_purge(database, review, plan, simple)


def run_interactive(simple: bool = False) -> int:
    try:
        database = load_database()
    except (OSError, RuntimeError) as exc:
        print(f"Package Guard could not load a supported installed package database: {exc}")
        return 1
    _show_header(simple, manager_label(database.manager))
    staged = _stage_packages_from_prompt(database)

    while True:
        print("\n1 - Purge")
        print("2 - Upload purge list")
        print("3 - Whitelist")
        print("0 - Exit")
        choice = _input("> ")
        if not choice:
            print("Leaving Package Guard.")
            return 0
        if choice == "1":
            try:
                database = load_database()
            except (OSError, RuntimeError) as exc:
                print(exc)
                continue
            if not staged:
                staged = _stage_packages_from_prompt(database)
                if not staged:
                    continue
            status = purge_flow(database, staged, simple)
            if status not in {0}:
                print(f"Review ended with status {status}.")
            staged.clear()
        elif choice == "2":
            try:
                database = load_database()
                staged = _upload_purge_list(database)
            except (OSError, ValueError, RuntimeError) as exc:
                print(f"Purge-list import failed: {exc}")
        elif choice == "3":
            _manage_whitelist()
        elif choice == "0":
            print("Leaving Package Guard.")
            return 0
        else:
            print("Choose 1, 2, 3, or 0.")


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="package-guard-cli",
        description="Review installed package dependencies before a purge.",
    )
    parser.add_argument(
        "--simple", action="store_true",
        help="Show direct relationships only; keep full-system safety analysis.",
    )
    parser.add_argument("command", nargs="?", choices=("remove",), help="Run a confirmation-gated removal review for the listed package names.")
    parser.add_argument("packages", nargs="*", help="Installed package names for the remove command.")
    args = parser.parse_args(argv)
    if args.command == "remove":
        if not args.packages:
            parser.error("remove requires at least one package name")
        try:
            database = load_database()
            staged = parse_package_input(" ".join(args.packages))
        except (OSError, RuntimeError, ValueError) as exc:
            print(f"Could not prepare the removal review: {exc}")
            return 1
        return purge_flow(database, staged, simple=args.simple)
    if args.packages:
        parser.error("package names can only be supplied with the remove command")
    return run_interactive(simple=args.simple)


if __name__ == "__main__":
    raise SystemExit(main())
