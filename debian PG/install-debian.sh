#!/usr/bin/env bash
set -Eeuo pipefail

if [[ ! -f /etc/debian_version ]]; then
    printf '%s\n' 'This installer is for Debian-family systems.' >&2
    exit 1
fi

if [[ "$EUID" -eq 0 ]]; then
    APT=(apt-get)
else
    command -v sudo >/dev/null 2>&1 || { printf '%s\n' 'sudo is required to install GUI dependencies.' >&2; exit 1; }
    APT=(sudo apt-get)
fi

"${APT[@]}" update
"${APT[@]}" install -y python3 python3-gi python3-pil gir1.2-gtk-4.0 python3-cairo
printf '\n%s\n' 'Package Guard GUI dependencies installed.' 'Run ./run.sh to choose CLI, Simple Mode, or GUI.'
