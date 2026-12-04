#!/usr/bin/env bash
source "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/lib/common.sh"
[[ $# == 0 ]] || fail 'Использование: sudo ./03-finish.sh'
root_lock
[[ -s $BASE/domain ]] || fail 'Сначала запусти шаг 01.'
load_state
[[ -s $ZONE && -s $STATE/credentials.json ]] || fail 'Шаг 01 не закончен: нет зоны или учётных данных.'
check_local_docker
assert_listen_ip
ufw status | grep -Fx 'Status: active' >/dev/null || fail 'UFW не активен.'
iptables -C DOCKER-USER -j ufw-user-forward >/dev/null 2>&1 || fail 'Нет штатной связки DOCKER-USER → ufw-user-forward. Сначала настрой её отдельно по первичке; публикация Docker не ограничивается обычным ufw allow.'
"$PY" "$LIB/dns.py" check "$ZONE"
probe_outbound25 || fail 'Исходящий TCP/25 недоступен до обоих тестовых MX.'
if [[ ! -f $STATE/stage3 ]]; then assert_ports_free "${MAIL_PORTS[@]}"; fi
info "Сервер $(hostname): $DOMAIN. Выпуск Let's Encrypt, TLS для Stalwart, nginx HTTPS; затем публикация почтовых портов $BIND и разрешения UFW только на br-evfff-mail. Stalwart один раз пересоздастся с теми же данными, если меняются порты."
confirm "FINISH $DOMAIN"
printf '%s\n' 'started' | put "$STATE/stage3" 0600

# Проверяем наличие локального обработчика HTTP-01 для всех имён (без требования hairpin NAT).
TOKEN="evfff-mail-$(openssl rand -hex 12)"
printf '%s' "$TOKEN" | put "$WEBROOT/.well-known/acme-challenge/$TOKEN" 0644
cleanup_token() {
    local path="$WEBROOT/.well-known/acme-challenge/$TOKEN"
    if [[ $TOKEN =~ ^evfff-mail-[0-9a-f]{24}$ && $(realpath -e -- "$path" 2>/dev/null) == "$path" ]]; then
        unlink "$path" || true
    fi
}
trap cleanup_token EXIT
names=()
for host in "${CERT_HOSTS[@]}"; do
    body=$(curl -fsS --max-time 10 --resolve "$host:80:127.0.0.1" "http://$host/.well-known/acme-challenge/$TOKEN")
    [[ $body == "$TOKEN" ]] || fail "Не работает локальный ACME webroot для $host."
    names+=(-d "$host")
done
cleanup_token
trap - EXIT
certbot certonly --non-interactive --agree-tos --email "$EMAIL" --keep-until-expiring --no-directory-hooks \
    --webroot -w "$WEBROOT" --cert-name "$H" "${names[@]}"

install -d -m 0750 "$TOOLS" /etc/letsencrypt/renewal-hooks/deploy
install -m 0700 "$LIB/stalwart.py" "$TOOLS/stalwart.py"
{
    printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'umask 077'
    printf 'lineage=%q\nstate=%q\ndomain=%q\n' "$LINEAGE" "$STATE" "$DOMAIN"
    # shellcheck disable=SC2016
    printf '%s\n' '[[ ${RENEWED_LINEAGE:-} == "$lineage" ]] || exit 0'
    # shellcheck disable=SC2016
    printf '%s\n' 'if [[ -z ${1:-} ]]; then exec 9>/var/lib/mail-deploy/lock; flock -w 60 9; fi'
    printf '%s\n' 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin' 'unset DOCKER_HOST DOCKER_CONTEXT'
    # shellcheck disable=SC2016
    printf '%s\n' 'for pem in fullchain.pem privkey.pem; do' \
        '    dst=/opt/stalwart/etc/certs/$pem' \
        '    tmp=$(mktemp "${dst}.tmp.XXXXXXXX")' \
        '    install -o 2000 -g 2000 -m 0640 "$lineage/$pem" "$tmp"' \
        '    mv -Tf -- "$tmp" "$dst"' \
        'done' \
        'if [[ ${1:-} == copy-only ]]; then exit 0; fi' \
        '/usr/bin/python3 /usr/local/libexec/evfff-mail/stalwart.py reload-tls "$domain" "$state"' \
        'nginx -t' 'systemctl reload nginx'
} | put "$HOOK" 0750
RENEWED_LINEAGE="$LINEAGE" "$HOOK" copy-only
"$PY" "$LIB/stalwart.py" tls "$DOMAIN" "$STATE"

bash "$LIB/nginx.sh" https "$DOMAIN" "$WEBROOT" | put "$STATE/nginx.https" 0600
nginx_apply "$STATE/nginx.https"

https() {
    local host=$1; shift
    # Stalwart отклоняет loopback в X-Forwarded-For. Имя/SNI сохраняем,
    # но подключаемся к назначенному IPv4 хоста, без зависимости от hairpin NAT.
    # После reload nginx новый listener может появиться с небольшой задержкой.
    curl -fsS --max-time 15 --retry 5 --retry-connrefused --retry-delay 1 \
        --resolve "$host:443:$BIND" "$@"
}
https "$H" -o /dev/null "https://$H/account"
https "$W" -o /dev/null "https://$W/"
# JMAP discovery может требовать авторизации; заголовок передаём curl через stdin, не argv.
"$PY" - "$DOMAIN" "$STATE/credentials.json" <<'PY' | https "$H" -K - "https://$H/jmap/session" | "$PY" -c 'import json, sys; x=json.load(sys.stdin); assert x["apiUrl"].startswith("https://" + sys.argv[1] + "/")' "$H"
import base64, json, sys
with open(sys.argv[2]) as f:
    password = json.load(f)['postmaster_password']
value = base64.b64encode(f'postmaster@{sys.argv[1]}:{password}'.encode()).decode()
print(f'header = "Authorization: Basic {value}"')
PY
https "autoconfig.$DOMAIN" -o /dev/null "https://autoconfig.$DOMAIN/mail/config-v1.1.xml?emailaddress=postmaster%40$DOMAIN"
https "mta-sts.$DOMAIN" "https://mta-sts.$DOMAIN/.well-known/mta-sts.txt" | tr -d '\r' | awk -v mx="mx: $H" '$0=="mode: testing" { m=1 } $0==mx { x=1 } END { exit !(m&&x) }'
for origin in "https://$W" https://untrusted.invalid; do
    cors=$(https "$H" -X OPTIONS -H "Origin: $origin" -H 'Access-Control-Request-Method: POST' -D - -o /dev/null "https://$H/jmap/" | tr -d '\r' | awk 'tolower($1)=="access-control-allow-origin:" {print $2}')
    if [[ $origin == "https://$W" ]]; then
        [[ $cors == "$origin" ]] || fail 'Браузерный CORS для Bulwarkmail не проходит.'
    else
        [[ -z $cors ]] || fail 'Неверный CORS: разрешён чужой Origin.'
    fi
done

for p in "${MAIL_PORTS[@]}"; do
    ufw route allow out on br-evfff-mail proto tcp from 0.0.0.0/0 to any port "$p" comment "stalwart $p"
done
mapfile -t digests < "$STATE/images"
[[ ${#digests[@]} == 2 ]] || fail 'Повреждён файл images.'
SW_IMAGE=${digests[0]}
print_sw_compose public | put /opt/stalwart/docker-compose.yml 0600
unset STALWART_RECOVERY_ADMIN
ok=false
if sw_compose up -d --pull never; then
    for _ in {1..15}; do
        if "$PY" "$LIB/probe.py" mail "$DOMAIN" "$BIND" "$STATE/credentials.json"; then ok=true; break; fi
        sleep 2
    done
fi
if [[ $ok != true ]]; then
    info 'Откатываю публикацию почтовых портов: запуск Compose или локальный TLS/AUTH не прошёл.'
    print_sw_compose private | put /opt/stalwart/docker-compose.yml 0600
    sw_compose up -d --pull never
    fail 'Почтовые порты закрыты; DNS, сертификат, HTTPS и данные не удалены.'
fi
systemctl enable --now certbot.timer
systemctl is-active --quiet certbot.timer
printf '%s\n' 'finished' | put "$STATE/stage3" 0600
printf '\nАдминка: https://%s/account — admin@%s\nWebmail: https://%s/ — postmaster@%s\n' "$H" "$DOMAIN" "$W" "$DOMAIN"
info "Пароли сохранены в $STATE/credentials.json (root-only). Recovery: /opt/stalwart/.env. У Bulwarkmail отдельного админа нет."
if [[ -t 0 && -t 1 ]]; then
    read -r -p 'Показать пароли в этом терминале? [y/N] ' answer || answer=
    if [[ ${answer,,} == y ]]; then
        "$PY" - "$STATE/credentials.json" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    c = json.load(f)
print('Пароль админки:', c['mail_admin_password'])
print('Пароль postmaster:', c['postmaster_password'])
PY
    fi
fi
info 'Локальные HTTPS/SMTP/IMAP-проверки прошли. Проверь доступ с внешней сети, вход через браузер и реальную двустороннюю доставку; тест не отправлял писем.'
