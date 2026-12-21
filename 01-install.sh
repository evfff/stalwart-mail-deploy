#!/usr/bin/env bash
source "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/lib/common.sh"
[[ $# == 0 ]] || fail 'Использование: sudo ./01-install.sh'
# stdout зарезервирован для итоговой зоны; диагностика остаётся в stderr.
exec 3>&1 1>&2
root_lock
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || fail 'Поддерживается только Ubuntu 24.04 LTS.'
check_local_docker
if ! command -v ufw >/dev/null || ! ufw status | grep -Fx 'Status: active' >/dev/null; then
    fail 'Сначала настрой и активируй UFW отдельно, сохранив текущий доступ по SSH.'
fi
iptables -C DOCKER-USER -j ufw-user-forward >/dev/null 2>&1 || fail 'Нет штатной связки DOCKER-USER → ufw-user-forward (см. README).'

show_dns() {
    local manual="$STATE/$DOMAIN.dns-manual.txt"
    "$PY" -I "$LIB/dns.py" manual "$ZONE" | put "$manual" 0644
    info "BIND для импорта: $ZONE. Значения для ручного ввода: $manual."
    if [[ -t 3 ]]; then
        cat -- "$manual" >&3
    else
        cat -- "$ZONE" >&3
    fi
}

if [[ -f $BASE/domain ]]; then
    load_state
    [[ ! -e $STATE/stage3 ]] || fail 'Финализация уже начиналась. Продолжай шагом 03, не переустанавливай.'
    if [[ -s $ZONE ]]; then
        info "Зона уже сформирована: $ZONE"
        show_dns
        exit 0
    fi
    info "Возобновление установки $DOMAIN, IPv4 $PUBLIC (локальный $BIND)."
    confirm "INSTALL $DOMAIN"
else
    [[ -t 0 ]] || fail 'Для установки нужен интерактивный терминал.'
    read -r -p 'Почтовый домен (example.com): ' DOMAIN
    DOMAIN=${DOMAIN,,}; DOMAIN=${DOMAIN%.}
    read -r -p 'Публичный IPv4 для DNS: ' PUBLIC
    read -r -p "Локальный IPv4 для входящей почты [$PUBLIC]: " BIND; BIND=${BIND:-$PUBLIC}
    EMAIL="postmaster@$DOMAIN"
    read -r -p 'Образ Stalwart [stalwartlabs/stalwart:v1]: ' SW_IMAGE; SW_IMAGE=${SW_IMAGE:-stalwartlabs/stalwart:v1}
    read -r -p 'Образ Bulwarkmail [ghcr.io/bulwarkmail/webmail:latest]: ' WM_IMAGE; WM_IMAGE=${WM_IMAGE:-ghcr.io/bulwarkmail/webmail:latest}
    "$PY" - "$DOMAIN" "$PUBLIC" "$BIND" "$EMAIL" "$SW_IMAGE" "$WM_IMAGE" <<'PY'
import ipaddress, re, sys
_, domain, public, bind, email, sw, wm = sys.argv
label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
if len(domain) > 237 or not re.fullmatch(rf'(?:{label}\.)+{label}', domain) or domain.split('.')[-1].isdigit():
    sys.exit('Некорректный домен; IDN вводить в punycode.')
try:
    ip = ipaddress.IPv4Address(public)
    local = ipaddress.IPv4Address(bind)
    assert ip.is_global and not ip.is_multicast and not local.is_loopback and not local.is_multicast and not local.is_unspecified
except (ValueError, AssertionError):
    sys.exit('Нужен публичный IPv4 и корректный локальный IPv4.')
if not re.fullmatch(r'[A-Za-z0-9._+%-]+@[A-Za-z0-9.-]+\.[A-Za-z0-9-]+', email):
    sys.exit('Некорректный email.')
for image in (sw, wm):
    if not re.fullmatch(r'[a-z0-9][a-z0-9./_-]*(?::[A-Za-z0-9][A-Za-z0-9._-]*|@sha256:[a-f0-9]{64})', image):
        sys.exit('Образ должен быть указан с явным тегом или digest.')
PY
    init_vars
    assert_listen_ip
    for path in /opt/stalwart /opt/webmail "$CONF" "$HOOK" "$TOOLS" "$WEBROOT" "$LINEAGE" \
        /usr/share/keyrings/evfff-mail-nginx.gpg /etc/apt/sources.list.d/evfff-mail-nginx.list /etc/apt/preferences.d/evfff-mail-nginx; do
        [[ ! -e $path && ! -L $path ]] || fail "Найдено $path — существующую установку не трогаю."
    done
    [[ ! -d /etc/nginx ]] || fail 'Уже есть /etc/nginx. Скрипт рассчитан на отдельный чистый хост без nginx.'
    [[ -z $(docker ps -aq --filter 'name=^/stalwart$' --filter 'name=^/webmail$') ]] || fail 'Уже есть контейнер stalwart или webmail.'
    if ip link show dev br-evfff-mail >/dev/null 2>&1; then fail 'Уже существует интерфейс br-evfff-mail.'; fi
    assert_ports_free 80 443 8080 3000 "${MAIL_PORTS[@]}"
    info "Сервер $(hostname): $DOMAIN → $PUBLIC (привязка почтовых сокетов к $BIND)."
    info 'Будут установлены nginx.org stable, Certbot и вспомогательные пакеты; UFW добавит HTTP/S. Будут созданы два Compose-стека в /opt; почтовые порты — только на шаге 03.'
    info 'DNS, SSH, существующие правила UFW и настройки Docker не меняются. UFW должен быть заранее активен с разрешённым SSH.'
    confirm "INSTALL $DOMAIN"
    install -d -m 0700 "$STATE"
    printf '%s\n' "$PUBLIC" "$BIND" "$EMAIL" "$SW_IMAGE" "$WM_IMAGE" | put "$STATE/settings" 0600
    printf '%s\n' "$DOMAIN" | put "$BASE/domain" 0600
fi
assert_listen_ip

export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
apt-get update
apt-get install -y --no-install-recommends ca-certificates curl gnupg certbot python3-dnspython
# Снимок текущих записей для оператора. Проверку публикации делает шаг 02.
"$PY" - "$DOMAIN" "$PUBLIC" >&2 <<'PY'
import sys
import dns.exception
import dns.resolver
import dns.reversename
_, domain, public = sys.argv
resolver = dns.resolver.Resolver()
resolver.lifetime = 3
checks = [(domain, kind) for kind in ('NS', 'MX', 'TXT')]
checks += [(f'{host}.{domain}', kind) for host in ('mail', 'webmail') for kind in ('A', 'AAAA')]
checks.append((dns.reversename.from_address(public), 'PTR'))
print('Текущий DNS по системному резолверу (ничего не меняем):')
for owner, kind in checks:
    try:
        answers = resolver.resolve(owner, kind, search=False)
        values = [rr.to_text() for rr in answers]
        if kind == 'TXT':
            values = [rr.to_text() for rr in answers if b''.join(rr.strings).lower().startswith(b'v=spf1')]
        print(f'  {owner} {kind}: {", ".join(values) or "нет"}')
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        print(f'  {owner} {kind}: нет')
    except dns.exception.DNSException:
        print(f'  {owner} {kind}: запрос не прошёл; проверь DNS вручную')
PY
key=$(mktemp "$STATE/nginx-key.XXXXXXXX")
curl --fail --silent --show-error --connect-timeout 10 --max-time 60 https://nginx.org/keys/nginx_signing.key -o "$key"
# Не доверять произвольным ключам из скачанного bundle.
GPGHOME=$(mktemp -d "$STATE/gpg.XXXXXXXX")
fingerprints=(
    8540A6F18833A80E9C1653A42FD21310B49F6B46
    9E9BE90EACBCDE69FE9B204CBCDCD8A38D88A2B3
)
gpg --homedir "$GPGHOME" --batch --import "$key" >/dev/null 2>&1
for fingerprint in "${fingerprints[@]}"; do
    gpg --homedir "$GPGHOME" --batch --list-keys "$fingerprint" >/dev/null 2>&1 || fail "Ключ nginx.org $fingerprint не найден. Сверь ротацию с nginx.org."
done
gpg --homedir "$GPGHOME" --batch --export "${fingerprints[@]}" | put /usr/share/keyrings/evfff-mail-nginx.gpg 0644
printf '%s\n' 'deb [signed-by=/usr/share/keyrings/evfff-mail-nginx.gpg] https://nginx.org/packages/ubuntu noble nginx' | put /etc/apt/sources.list.d/evfff-mail-nginx.list 0644
printf '%s\n' 'Package: nginx' 'Pin: origin nginx.org' 'Pin-Priority: 900' | put /etc/apt/preferences.d/evfff-mail-nginx 0644
apt-get update
apt-get install -y --no-install-recommends nginx
systemctl enable --now nginx
install -d -m 0755 "$WEBROOT" "$WEBROOT/.well-known" "$WEBROOT/.well-known/acme-challenge"
bash "$LIB/nginx.sh" http "$DOMAIN" "$WEBROOT" | put "$STATE/nginx.http" 0600
nginx_apply "$STATE/nginx.http"
for p in 80 443; do ufw allow "$p/tcp" comment 'mail nginx'; done
probe_outbound25 || true

install -d -m 0755 /opt/stalwart /opt/webmail
install -d -m 0750 -o 2000 -g 2000 /opt/stalwart/etc /opt/stalwart/data /opt/stalwart/etc/certs
if [[ ! -s /opt/stalwart/.env ]]; then
    "$PY" -c 'import secrets
while True:
    password = secrets.token_urlsafe(32)
    if password[0].isalnum():
        break
print("STALWART_RECOVERY_ADMIN=admin:" + password)' | put /opt/stalwart/.env 0600
fi
unset STALWART_RECOVERY_ADMIN
# Закрепляем реально скачанные образы, чтобы повторный запуск не обновил стек незаметно.
if [[ ! -s $STATE/images ]]; then
    digests=()
    for image in "$SW_IMAGE" "$WM_IMAGE"; do
        docker pull "$image" >&2
        digest=$(docker image inspect "$image" --format '{{index .RepoDigests 0}}')
        [[ $digest =~ ^[a-z0-9][a-z0-9./_-]*@sha256:[a-f0-9]{64}$ ]] || fail "У $image не получен digest."
        digests+=("$digest")
    done
    printf '%s\n' "${digests[@]}" | put "$STATE/images" 0600
fi
mapfile -t digests < "$STATE/images"
[[ ${#digests[@]} == 2 ]] || fail 'Повреждён файл images.'
SW_IMAGE=${digests[0]} WM_IMAGE=${digests[1]}
print_sw_compose private | put /opt/stalwart/docker-compose.yml 0600
print_wm_compose | put /opt/webmail/docker-compose.yml 0600
"$PY" "$LIB/stalwart.py" init "$DOMAIN" "$STATE"
wm_compose up -d --pull never
for i in {1..30}; do
    if curl -fsS --max-time 3 -o /dev/null http://127.0.0.1:3000/; then break; fi
    [[ $i != 30 ]] || fail 'Bulwarkmail не отвечает на 127.0.0.1:3000.'
    sleep 2
done
"$PY" "$LIB/dns.py" export "$DOMAIN" "$PUBLIC" "$STATE/stalwart.zone" > "$STATE/export.pending"
[[ -s $STATE/export.pending ]] || fail 'Stalwart не вернул полноценный файл зоны.'
put "$ZONE" 0644 < "$STATE/export.pending"
info "Это добавление к зоне, не замена зоны целиком. Для миграции согласуй переключение MX: SMTP будет открыт только на шаге 03."
show_dns
