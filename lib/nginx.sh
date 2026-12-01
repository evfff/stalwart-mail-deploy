#!/usr/bin/env bash
# Генератор nginx-конфига. Аргументы уже проверены шагом 01.
set -euo pipefail
mode=$1 domain=$2 webroot=$3
h=mail.$domain w=webmail.$domain lineage=/etc/letsencrypt/live/mail.$domain
# shellcheck disable=SC2016
case $mode in
    http) fallback='return 503;' ;;
    https) fallback='return 301 https://$host$request_uri;' ;;
    *) exit 2 ;;
esac
cat <<EOF
server {
    listen 80;
    server_name $h $w autoconfig.$domain autodiscover.$domain mta-sts.$domain ua-auto-config.$domain;
    location ^~ /.well-known/acme-challenge/ { root $webroot; try_files \$uri =404; }
    location / { $fallback }
}
EOF
[[ $mode == https ]] || exit 0
cat <<EOF
map \$http_upgrade \$evfff_mail_upgrade {
    default upgrade;
    '' close;
}
map \$http_origin \$evfff_mail_cors {
    default '';
    "https://$w" \$http_origin;
}
server {
    listen 443 ssl;
    http2 on;
    server_name $h autoconfig.$domain autodiscover.$domain ua-auto-config.$domain;
    ssl_certificate $lineage/fullchain.pem;
    ssl_certificate_key $lineage/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 50m;
    location / {
        proxy_hide_header Access-Control-Allow-Origin;
        proxy_hide_header Access-Control-Allow-Headers;
        proxy_hide_header Access-Control-Allow-Methods;
        proxy_hide_header Access-Control-Allow-Credentials;
        proxy_hide_header Access-Control-Expose-Headers;
        proxy_hide_header Access-Control-Max-Age;
        add_header Access-Control-Allow-Origin \$evfff_mail_cors always;
        add_header Access-Control-Allow-Headers "Authorization, Content-Type, Accept, X-Requested-With" always;
        add_header Access-Control-Allow-Methods "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS" always;
        add_header Access-Control-Allow-Credentials "true" always;
        add_header Access-Control-Expose-Headers "Location, Content-Disposition" always;
        add_header Access-Control-Max-Age 3600 always;
        add_header Vary Origin always;
        if (\$request_method = OPTIONS) { return 204; }
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$evfff_mail_upgrade;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }
}
server {
    listen 443 ssl;
    http2 on;
    server_name mta-sts.$domain;
    ssl_certificate $lineage/fullchain.pem;
    ssl_certificate_key $lineage/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    location = /.well-known/mta-sts.txt {
        default_type text/plain;
        return 200 "version: STSv1\\nmode: testing\\nmx: $h\\nmax_age: 86400\\n";
    }
    location / { return 404; }
}
server {
    listen 443 ssl;
    http2 on;
    server_name $w;
    ssl_certificate $lineage/fullchain.pem;
    ssl_certificate_key $lineage/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 50m;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$remote_addr;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$evfff_mail_upgrade;
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }
}
EOF
