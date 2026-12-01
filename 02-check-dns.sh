#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 || $1 == --help || $1 == -h ]]; then
    printf 'Usage: %s path/to/domain.zone\n' "${0##*/}" >&2
    if [[ $# -eq 1 ]]; then exit 0; fi
    exit 2
fi

base_dir=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
exec /usr/bin/python3 -I "$base_dir/lib/dns.py" check -- "$1"
