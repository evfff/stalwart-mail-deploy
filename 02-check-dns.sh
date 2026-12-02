#!/usr/bin/env bash
set -euo pipefail

usage() {
    printf 'Использование: %s [--manual] [путь/к/домену.zone]\n' "${0##*/}"
    printf '%s\n' 'Без пути берёт домен из состояния установки. --manual печатает значения для DNS-панели, не опрашивая DNS.'
}
mode=check
if [[ ${1:-} == --manual ]]; then mode=manual; shift; fi
case ${1:-} in
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; exit 2 ;;
esac
if [[ $# -gt 1 ]]; then usage >&2; exit 2; fi
zone=${1:-}
if [[ -z $zone ]]; then
    base=/var/lib/mail-deploy
    if [[ ! -r $base/domain ]]; then
        printf '%s\n' 'Не могу прочитать установленный домен. Запусти через sudo после шага 01 или передай путь к .zone.' >&2
        exit 1
    fi
    domain=$(<"$base/domain")
    if [[ ! $domain =~ ^[a-z0-9][a-z0-9.-]*\.[a-z0-9]+$ ]]; then
        printf '%s\n' 'Некорректный домен в состоянии установки.' >&2
        exit 1
    fi
    zone="$base/$domain/$domain.zone"
fi
base_dir=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
exec /usr/bin/python3 -I "$base_dir/lib/dns.py" "$mode" -- "$zone"
