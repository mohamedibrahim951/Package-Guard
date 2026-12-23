#!/usr/bin/env bash
set -Eeuo pipefail

if [[ ! -r /etc/os-release ]]; then
    printf '%s\n' 'Cannot identify this Linux distribution.' >&2
    exit 1
fi
. /etc/os-release
case " ${ID:-} ${ID_LIKE:-} " in
    *" fedora "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*) ;;
    *) printf '%s\n' 'This installer is for Fedora/RHEL-compatible systems.' >&2; exit 1 ;;
esac

if [[ "$EUID" -eq 0 ]]; then
    DNF=(dnf)
else
    command -v sudo >/dev/null 2>&1 || { printf '%s\n' 'sudo is required to install GUI dependencies.' >&2; exit 1; }
    DNF=(sudo dnf)
fi

"${DNF[@]}" install -y python3 python3-gobject gtk4 python3-pillow python3-cairo
printf '\n%s\n' 'Package Guard GUI dependencies installed.' 'Run ./run.sh to choose CLI, Simple Mode, or GUI.'
