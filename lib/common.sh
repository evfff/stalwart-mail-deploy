#!/usr/bin/env bash
# shellcheck disable=SC2034
# Общие функции для шагов 01 и 03. Bash на Ubuntu 24.04.
set -Eeuo pipefail
set +x
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_API_VERSION COMPOSE_PROFILES PYTHONPATH PYTHONHOME HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
BASE=/var/lib/mail-deploy
CONF=/etc/nginx/conf.d/evfff-mail.conf
WEBROOT=/var/lib/mail-deploy-acme
HOOK=/etc/letsencrypt/renewal-hooks/deploy/50-evfff-mail
TOOLS=/usr/local/libexec/evfff-mail
MAIL_PORTS=(25 465 587 143 993 110 995 4190)
LIB=$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")
PY=/usr/bin/python3

fail() { printf 'ОШИБКА: %s\n' "$*" >&2; exit 1; }
info() { printf '%s\n' "$*" >&2; }
trap 'printf "Шаг прерван (строка %s, код %s). Исправь причину и повтори тот же шаг.\n" "$LINENO" "$?" >&2' ERR

root_lock() {
    [[ $EUID == 0 ]] || fail 'Запусти через sudo.'
    [[ ! -L $BASE ]] || fail "Неожиданная символьная ссылка: $BASE"
    install -d -m 0700 "$BASE"
    exec 9>"$BASE/lock"
    flock -n 9 || fail 'Другой шаг почтовой установки уже запущен.'
}

confirm() {
    local expected=$1 answer
    [[ -t 0 ]] || fail 'Для изменения сервера нужен интерактивный терминал.'
    read -r -p "Для продолжения введи $expected: " answer
    [[ $answer == "$expected" ]] || fail 'Отменено.'
}

# Пишет через временный файл в том же каталоге. Пути задаёт только установщик.
put() {
    local dst=$1 mode=$2 tmp
    tmp=$(mktemp "${dst}.tmp.XXXXXXXX")
    if ! tee "$tmp" >/dev/null || ! chmod "$mode" "$tmp" || ! mv -Tf -- "$tmp" "$dst"; then
        fail "Не удалось записать $dst (временный файл $tmp)."
    fi
}

init_vars() {
    H="mail.$DOMAIN"
    W="webmail.$DOMAIN"
    CERT_HOSTS=("$H" "$W" "autoconfig.$DOMAIN" "autodiscover.$DOMAIN" "mta-sts.$DOMAIN" "ua-auto-config.$DOMAIN")
    LINEAGE="/etc/letsencrypt/live/$H"
    STATE="$BASE/$DOMAIN"
    ZONE="$STATE/$DOMAIN.zone"
}

load_state() {
    DOMAIN=$(<"$BASE/domain")
    [[ $DOMAIN =~ ^[a-z0-9.-]+$ ]] || fail 'Повреждён файл состояния domain.'
    init_vars
    mapfile -t SETTINGS < "$STATE/settings"
    [[ ${#SETTINGS[@]} == 5 ]] || fail 'Повреждён файл settings.'
    PUBLIC=${SETTINGS[0]} BIND=${SETTINGS[1]} EMAIL=${SETTINGS[2]} SW_IMAGE=${SETTINGS[3]} WM_IMAGE=${SETTINGS[4]}
}

sw_compose() {
    STALWART_RECOVERY_MODE='' docker --context default compose --project-name stalwart --project-directory /opt/stalwart --env-file /opt/stalwart/.env -f /opt/stalwart/docker-compose.yml "$@"
}
wm_compose() {
    docker --context default compose --project-name webmail --project-directory /opt/webmail -f /opt/webmail/docker-compose.yml "$@"
}

check_local_docker() {
    local endpoint version
    [[ $(docker context show) == default ]] || fail 'Активный контекст Docker должен быть default (локальный).'
    endpoint=$(docker context inspect default --format '{{.Endpoints.docker.Host}}')
    [[ $endpoint == unix:///var/run/docker.sock ]] || fail "Ожидался локальный Docker unix:///var/run/docker.sock; получено $endpoint."
    version=$(docker --context default version --format '{{.Server.Version}}')
    dpkg --compare-versions "${version%%[-+]*}" ge 28.0.0 || fail 'Нужен Docker Engine 28.0+ для изоляции опубликованных loopback-портов.'
    docker --context default compose version >/dev/null || fail 'Нужен Docker Compose v2.'
}

assert_listen_ip() {
    ip -4 -o address show | awk '{split($4,x,"/"); print x[1]}' | grep -Fx -- "$BIND" >/dev/null || fail "IPv4 $BIND не назначен интерфейсу сервера. За NAT вводи отдельно локальный и публичный IP."
}

assert_ports_free() {
    local p busy
    for p in "$@"; do
        busy=$(ss -H -ltn "sport = :$p")
        [[ -z $busy ]] || fail "TCP $p занят: $busy"
    done
}

print_sw_compose() {
    local mode=$1 p
    # shellcheck disable=SC2016
    printf '%s\n' 'services:' '  stalwart:' "    image: $SW_IMAGE" '    container_name: stalwart' '    init: true' '    restart: unless-stopped' '    environment:' '      - STALWART_RECOVERY_ADMIN=${STALWART_RECOVERY_ADMIN:?required}' '      - STALWART_RECOVERY_MODE=' "      - STALWART_PUBLIC_URL=https://$H" "      - STALWART_HOSTNAME=$H" '    ports:' '      - "127.0.0.1:8080:8080"'
    if [[ $mode == public ]]; then
        for p in "${MAIL_PORTS[@]}"; do printf '      - "%s:%s:%s"\n' "$BIND" "$p" "$p"; done
    fi
    printf '%s\n' '    volumes:' '      - ./etc:/etc/stalwart' '      - ./data:/var/lib/stalwart' 'networks:' '  default:' '    driver: bridge' '    driver_opts:' '      com.docker.network.bridge.name: br-evfff-mail'
}

print_wm_compose() {
    printf '%s\n' 'services:' '  webmail:' "    image: $WM_IMAGE" '    container_name: webmail' '    restart: unless-stopped' '    ports:' '      - "127.0.0.1:3000:3000"' '    environment:' "      - JMAP_SERVER_URL=https://$H" "      - APP_NAME=$DOMAIN Mail"
}

nginx_apply() {
    local src=$1 prev="$STATE/nginx.previous"
    if [[ -f $CONF ]]; then cp -a -- "$CONF" "$prev"; else : > "$prev"; fi
    put "$CONF" 0644 < "$src"
    if ! nginx -t || ! systemctl reload nginx; then
        # Пустой include безвреден, если до установки файл отсутствовал.
        put "$CONF" 0644 < "$prev"
        if nginx -t; then systemctl reload nginx || true; fi
        fail 'nginx не принял конфиг. Предыдущий конфиг восстановлен.'
    fi
}

probe_outbound25() {
    if ! "$PY" "$LIB/probe.py" outbound "$BIND"; then
        info 'Проверь исходящий TCP/25 у хостера и egress firewall. До устранения внешняя отправка не подтверждена.'
        return 1
    fi
}
