#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
APP_ID="org.remaster.packageguard"
BIN_DIR="${HOME}/.local/bin"
DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"
APP_DIR="${DATA_HOME}/applications"
DESKTOP_DIR="${XDG_DESKTOP_DIR:-}"

if [[ "${1:-}" == "--uninstall" ]]; then
    rm -f "${BIN_DIR}/package-guard" "${BIN_DIR}/package-guard-simple" "${BIN_DIR}/package-guard-gui"
    rm -f "${APP_DIR}/${APP_ID}.desktop"
    if [[ -z "$DESKTOP_DIR" ]] && command -v xdg-user-dir >/dev/null 2>&1; then
        DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"
    fi
    [[ -n "$DESKTOP_DIR" ]] || DESKTOP_DIR="${HOME}/Desktop"
    rm -f "${DESKTOP_DIR}/${APP_ID}.desktop"
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
    printf '%s\n' 'Package Guard desktop launcher removed.'
    exit 0
fi
if [[ $# -gt 0 ]]; then printf 'Usage: %s [--uninstall]\n' "$0" >&2; exit 2; fi
[[ -x "${ROOT}/run.sh" ]] || { printf '%s\n' 'Package Guard run.sh was not found.' >&2; exit 1; }
mkdir -p "$BIN_DIR" "$APP_DIR"

python3 - "$ROOT" "$BIN_DIR" "$APP_DIR" "$APP_ID" <<'PYCODE'
from pathlib import Path
import shlex, sys
root, bindir, appdir, appid = sys.argv[1:]
root_q = shlex.quote(root)
commands = {
    "package-guard": "cli",
    "package-guard-simple": "simple",
    "package-guard-gui": "gui",
}
for name, mode in commands.items():
    p = Path(bindir) / name
    p.write_text(f"#!/bin/sh\nAPP_ROOT={root_q}\nexec \"$APP_ROOT/run.sh\" --mode {mode} \"$@\"\n", encoding="utf-8")
    p.chmod(0o755)
def desktop_quote(value: str) -> str:
    value = value.replace("\\", "\\\\").replace('"', '\\"').replace("`", "\\`").replace("$", "\\$").replace("%", "%%")
    return '"' + value + '"'
exe = str(Path(bindir) / "package-guard-gui")
desktop = "\n".join([
    "[Desktop Entry]", "Version=1.0", "Type=Application", "Name=Package Guard",
    "GenericName=Package Removal Review", "Comment=Review installed package dependencies before removing packages",
    "Exec=" + desktop_quote(exe), "TryExec=" + desktop_quote(exe),
    "Icon=system-software-install", "Terminal=false", "Categories=System;PackageManager;",
    "StartupNotify=true", "StartupWMClass=org.remaster.packageguard", "",
])
p = Path(appdir) / f"{appid}.desktop"
p.write_text(desktop, encoding="utf-8")
p.chmod(0o755)
PYCODE

if [[ -z "$DESKTOP_DIR" ]] && command -v xdg-user-dir >/dev/null 2>&1; then DESKTOP_DIR="$(xdg-user-dir DESKTOP 2>/dev/null || true)"; fi
[[ -n "$DESKTOP_DIR" ]] || DESKTOP_DIR="${HOME}/Desktop"
mkdir -p "$DESKTOP_DIR"
cp -f "${APP_DIR}/${APP_ID}.desktop" "${DESKTOP_DIR}/${APP_ID}.desktop"
chmod 0755 "${DESKTOP_DIR}/${APP_ID}.desktop"
if command -v gio >/dev/null 2>&1; then
    gio set "${APP_DIR}/${APP_ID}.desktop" metadata::trusted true >/dev/null 2>&1 || true
    gio set "${DESKTOP_DIR}/${APP_ID}.desktop" metadata::trusted true >/dev/null 2>&1 || true
fi
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
printf '%s\n' 'Package Guard launchers installed.' "Applications menu: ${APP_DIR}/${APP_ID}.desktop" "Desktop shortcut: ${DESKTOP_DIR}/${APP_ID}.desktop" "CLI command: ${BIN_DIR}/package-guard" "Simple Mode: ${BIN_DIR}/package-guard-simple" "GUI command: ${BIN_DIR}/package-guard-gui"
