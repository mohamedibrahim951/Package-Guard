from __future__ import annotations

import argparse
import sys


def choose_mode() -> str:
    print("\nPACKAGE GUARD")
    print("What version do you want?")
    print("1 - CLI")
    print("2 - Simple Mode")
    print("3 - GUI")
    while True:
        try:
            choice = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            return "exit"
        if choice == "1":
            return "cli"
        if choice == "2":
            return "simple"
        if choice == "3":
            return "gui"
        print("Choose 1, 2, or 3.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="package-guard",
        description="Installed package dependency review and removal protection.",
    )
    parser.add_argument("--mode", choices=("cli", "simple", "gui"), help="Open one interface directly.")
    args, forwarded = parser.parse_known_args(argv)
    if forwarded and args.mode not in (None, "cli"):
        parser.error("CLI subcommands cannot be combined with Simple Mode or GUI.")

    # A generated `remove` launcher is explicitly a CLI invocation; ordinary
    # launches still present the three-mode selector.
    mode = args.mode or ("cli" if forwarded else choose_mode())
    if mode == "exit":
        return 0
    if mode == "cli":
        from .cli import main as cli_main
        return cli_main(forwarded)
    if mode in {"simple", "gui"}:
        try:
            if mode == "simple":
                from .simple import main as mode_main
            else:
                from .gui import main as mode_main
            return mode_main()
        except (ImportError, ValueError) as exc:
            label = "Simple Mode" if mode == "simple" else "GUI"
            print(f"{label} requires GTK 4 Python bindings. Run ./install.sh first.", file=sys.stderr)
            print(f"Missing module: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
