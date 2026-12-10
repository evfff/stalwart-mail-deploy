#!/usr/bin/env python3
"""Build and verify the IPv4-only Stalwart mail-zone fragment (not a full zone)."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import re
import sys

# The CLI file is named dns.py too; do not let it shadow the dependency.
if sys.path and Path(sys.path[0] or ".").resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)

try:
    import dns.exception
    import dns.flags
    import dns.message
    import dns.name
    import dns.query
    import dns.rdata
    import dns.rcode
    import dns.rdatatype
    import dns.reversename
    import dns.zone
except ModuleNotFoundError:
    sys.exit("Требуется Debian/Ubuntu пакет python3-dnspython (используй системный python3).")

PUBLIC = ("1.1.1.1", "8.8.8.8")
TIMEOUT = 2.0
TTL = 3600
ALIASES = ("autoconfig", "autodiscover", "mta-sts", "ua-auto-config")
PORTS = {
    "_caldavs._tcp": 443, "_carddavs._tcp": 443, "_imaps._tcp": 993,
    "_jmap._tcp": 443, "_pop3s._tcp": 995, "_submissions._tcp": 465,
}
DKIM = re.compile(r"[a-z0-9_-]+\._domainkey\Z", re.I)
SPF = re.compile(rb"^v=spf1(?:[ \t]|$)", re.I)
MAILBOX = re.compile(r"mailto:[^\s@,;]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z0-9-]+\Z", re.I)


def origin_for(text):
    # IDN input is normalized before it appears in record names or comments.
    origin = dns.name.from_text(text).canonicalize()
    if len(origin.labels) < 3 or any(
        not re.fullmatch(rb"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        for label in origin.labels[:-1]
    ):
        raise ValueError("DOMAIN: ожидается полное доменное имя")
    return origin


def unwrap_stalwart(text, origin):
    """Accept extracted dnsZoneFile, JSON string or a full x:Domain/get response."""
    if not text.lstrip().startswith(("{", '"')):
        return text
    value = json.loads(text)
    if isinstance(value, str):
        return value
    if not isinstance(value, dict):
        raise ValueError("ожидался JSON x:Domain/get или строка dnsZoneFile")
    items = []
    responses = value.get("methodResponses")
    if not isinstance(responses, list):
        raise ValueError("ожидался JSON x:Domain/get с methodResponses")
    for entry in responses:
        if isinstance(entry, list) and len(entry) == 3 and entry[0] == "x:Domain/get":
            batch = entry[1].get("list") if isinstance(entry[1], dict) else None
            if isinstance(batch, list):
                items.extend(batch)
    for item in items:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            continue
        if item["name"].lower().rstrip(".") == origin.to_text(omit_final_dot=True):
            if isinstance(item.get("dnsZoneFile"), str) and item["dnsZoneFile"].strip():
                return item["dnsZoneFile"]
            break
    raise ValueError(f"x:Domain/get: отсутствует dnsZoneFile для {origin}")


def parse_zone(text, origin=None):
    # Stalwart omits TTL. For check, require an explicit $ORIGIN in the file.
    return dns.zone.from_text(f"$TTL {TTL}\n" + text, origin=origin, relativize=False,
                              check_origin=False, allow_directives=("$ORIGIN", "$TTL"))


def records(zone):
    return {(owner.relativize(zone.origin).to_text().lower(), dns.rdatatype.to_text(ds.rdtype)):
            set(ds) for owner, ds in zone.iterate_rdatasets()}


def make(kind, text):
    return dns.rdata.from_text("IN", kind, text)


def txt_value(rr):
    # Split wire fragments of ONE record, not separate RRs.
    return b"".join(rr.strings)


def txt_render(value):
    def quote(chunk):
        return '"' + ''.join(chr(b) if 32 <= b <= 126 and b not in (34, 92)
                             else f"\\{b:03d}" for b in chunk) + '"'
    chunks = [quote(value[i:i + 255]) for i in range(0, len(value), 255)] or ['""']
    if len(chunks) == 1:
        return chunks[0]
    return "(\n    " + "\n    ".join(chunks) + "\n)"


def text_record(value):
    return make("TXT", txt_render(value.encode("ascii")))


def tags(rr, owner):
    out = {}
    for part in txt_value(rr).decode("ascii").split(";"):
        if not part.strip():
            continue
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if not sep or not re.fullmatch(r"[a-z][a-z0-9_]*", key) or key in out:
            raise ValueError(f"{owner}: некорректный/повторяющийся TXT-тег")
        out[key] = value.strip()
    return out


def key_bytes(text):
    data = re.sub(r"[ \t]", "", text)
    return base64.b64decode(data + "=" * (-len(data) % 4), validate=True)


def der_part(data, tag):
    if len(data) < 2 or data[0] != tag:
        raise ValueError("неожиданный DER-тег")
    length, start = data[1], 2
    if length & 128:
        n = length & 127
        if not 1 <= n <= 4 or len(data) < 2 + n or not data[2]:
            raise ValueError("некорректная длина DER")
        start += n
        length = int.from_bytes(data[2:start], "big")
        if length < 128:
            raise ValueError("неканоническая длина DER")
    end = start + length
    if end > len(data):
        raise ValueError("усечённый DER")
    return data[start:end], data[end:]


def rsa_public_key(data):
    # Stalwart emits DER SubjectPublicKeyInfo. Also accept DER RSAPublicKey.
    body, rest = der_part(data, 0x30)
    if rest:
        raise ValueError("лишние данные после RSA DER")
    if body.startswith(b"\x30"):
        algorithm, rest = der_part(body, 0x30)
        rsa_oid = bytes.fromhex("06092a864886f70d010101")
        bits, padding = der_part(rest, 0x03)
        if algorithm not in (rsa_oid, rsa_oid + b"\x05\x00") or padding or not bits.startswith(b"\x00"):
            raise ValueError("не RSA SubjectPublicKeyInfo")
        body, rest = der_part(bits[1:], 0x30)
        if rest:
            raise ValueError("лишние данные после RSA DER")
    modulus, rest = der_part(body, 0x02)
    exponent, rest = der_part(rest, 0x02)
    if rest or not modulus or not exponent or (modulus[0] | exponent[0]) & 128:
        raise ValueError("некорректный RSA modulus/exponent")
    n = int.from_bytes(modulus, "big")
    e = int.from_bytes(exponent, "big")
    if not 1024 <= n.bit_length() <= 8192 or not n & 1 or not 3 <= e < n or not e & 1:
        raise ValueError("некорректный размер/значение RSA modulus/exponent")


def validate_dkim(rr, owner):
    data = tags(rr, owner)
    algorithm = data.get("k", "rsa").lower()
    if data.get("v") != "DKIM1" or not data.get("p") or algorithm not in {"rsa", "ed25519"}:
        raise ValueError(f"{owner}: ожидается активный RSA/Ed25519 DKIM TXT")
    try:
        key = key_bytes(data["p"])
        if algorithm == "rsa":
            rsa_public_key(key)
        elif len(key) != 32 or not any(key):
            raise ValueError("для Ed25519 требуется непустой 32-байтный публичный ключ")
    except ValueError as exc:
        raise ValueError(f"{owner}: некорректный {algorithm} DKIM: {exc}") from exc
    return algorithm


def validate_generated(raw):
    def single(owner):
        values = raw.get((owner, "TXT"), set())
        if len(values) != 1:
            raise ValueError(f"{owner}: требуется ровно одна TXT-запись из Stalwart")
        return next(iter(values))

    keys = set()
    for owner, kind in raw:
        if kind == "TXT" and DKIM.fullmatch(owner):
            keys.add(validate_dkim(single(owner), owner))
    if keys != {"ed25519", "rsa"}:
        raise ValueError("нужны оба настоящих DKIM из Stalwart: RSA и Ed25519")
    data = tags(single("_mta-sts"), "_mta-sts")
    sts_id = data.get("id", "")
    if data.get("v") != "STSv1" or not re.fullmatch(r"[a-zA-Z0-9]{1,32}", sts_id) \
            or sts_id.lower() in {"placeholder", "replace", "changeme", "todo", "example"}:
        raise ValueError("_mta-sts: нужен действительный STSv1 id из Stalwart")
    data = tags(single("_smtp._tls"), "_smtp._tls")
    reports = [uri.strip() for uri in data.get("rua", "").split(",")]
    if data.get("v") != "TLSRPTv1" or not all(
        MAILBOX.fullmatch(uri) or re.fullmatch(r"https://(?:[a-z0-9-]+\.)+[a-z0-9-]+(?::\d+)?(?:/[^\s,;]*)?", uri, re.I)
        for uri in reports
    ):
        raise ValueError("_smtp._tls: нужен TLSRPTv1 с действительным rua")
    data = tags(single("_ua-auto-config"), "_ua-auto-config")
    if data.get("v") != "UAAC1" or data.get("a") != "sha256" or not data.get("d"):
        raise ValueError("_ua-auto-config: нужны v=UAAC1, a=sha256 и d из Stalwart")
    try:
        digest = key_bytes(data["d"])
        if len(digest) != 32 or not any(digest):
            raise ValueError("требуется непустой 32-байтный SHA-256")
    except ValueError as exc:
        raise ValueError(f"_ua-auto-config: некорректный d: {exc}") from exc


def prepare(origin, ip, raw):
    domain = origin.to_text(omit_final_dot=True)
    mail = f"mail.{origin}"
    validate_generated(raw)
    out = {}

    def ensure(owner, kind, expected, required=False):
        key = owner, kind
        if (required or key in raw) and raw.get(key) != {expected}:
            raise ValueError(f"{owner} {kind}: ожидается {expected.to_text()}")
        out[key] = {expected}

    for owner in ("mail", "webmail"):
        if (owner, "CNAME") in raw:
            raise ValueError(f"{owner}: требуется прямой A RR, а не CNAME")
        ensure(owner, "A", make("A", str(ip)))
    for owner in ALIASES:
        if (owner, "A") in raw:
            ensure(owner, "A", make("A", str(ip)))
        else:
            ensure(owner, "CNAME", make("CNAME", mail))
    ensure("@", "MX", make("MX", f"10 {mail}"))
    for owner, port in PORTS.items():
        # Keep configured priority and weight, but require the runbook target and service port.
        rrset = raw.get((owner, "SRV"), set())
        if len(rrset) != 1 or any(rr.port != port or rr.target.to_text().lower() != mail for rr in rrset):
            raise ValueError(f"{owner} SRV: ожидается одна запись с портом {port} и целью {mail}")
        out[(owner, "SRV")] = rrset
    for (owner, kind), values in raw.items():
        if kind == "SRV" and (owner, kind) not in out:
            if not re.fullmatch(r"_[a-z0-9-]+\._(?:tcp|udp)", owner) or any(
                not rr.port or rr.target.to_text().lower() != mail for rr in values
            ):
                raise ValueError(f"{owner} SRV: неподдерживаемая запись вне почтовой схемы")
            out[(owner, kind)] = values
        if kind == "TXT" and (DKIM.fullmatch(owner) or owner in ("_mta-sts", "_smtp._tls", "_ua-auto-config")):
            out[(owner, kind)] = values
    for owner, mechanism in (("@", "mx"), ("mail", "a")):
        current = [txt_value(rr).lower().split() for rr in raw.get((owner, "TXT"), ())
                   if SPF.match(txt_value(rr))]
        if len(current) > 1 or any(len(fields) != 3 or fields[1] not in (mechanism.encode(), b"+" + mechanism.encode())
                                   or fields[2] not in (b"-all", b"~all", b"?all") for fields in current):
            raise ValueError(f"{owner}: нестандартный/дублированный SPF — согласуй общий SPF вручную")
        out[(owner, "TXT")] = {text_record(f"v=spf1 {mechanism} -all")}
    dmarc = raw.get(("_dmarc", "TXT"), set())
    if len(dmarc) > 1:
        raise ValueError("_dmarc: больше одной TXT-записи")
    data = tags(next(iter(dmarc)), "_dmarc") if dmarc else {"v": "DMARC1"}
    if data.get("v") != "DMARC1":
        raise ValueError("_dmarc: ожидается v=DMARC1")
    data["p"] = "quarantine"
    data.setdefault("rua", f"mailto:postmaster@{domain}")
    data.pop("v")
    out[("_dmarc", "TXT")] = {text_record("; ".join(["v=DMARC1", f"p={data.pop('p')}"] +
                                                         [f"{k}={v}" for k, v in data.items()]))}
    return out


def export_zone(domain, ipv4, text):
    origin = origin_for(domain)
    ip = ipaddress.IPv4Address(ipv4)
    raw = records(parse_zone(unwrap_stalwart(text, origin), origin))
    generated = prepare(origin, ip, raw)
    lines = [f"; Domain: {origin.to_text(omit_final_dot=True)}",
             "; Почтовые записи для добавления к существующей зоне; DNS only.",
             "; Удали старые MX и AAAA почтовых имён. SPF не дублируй.",
             "; Если есть другие отправители, согласуй общий SPF до публикации.",
             f"; PTR у хостера: {ip} -> mail.{origin}", "",
             f"$ORIGIN {origin}", f"$TTL {TTL}"]
    for kind in ("A", "CNAME", "MX", "SRV", "TXT"):
        lines.extend(("", f"; {kind} Record"))
        for (owner, rtype), values in sorted(generated.items()):
            if rtype != kind:
                continue
            for rr in sorted(values, key=lambda x: x.to_text()):
                value = txt_render(txt_value(rr)) if kind == "TXT" else rr.to_text()
                lines.append(f"{owner}  {TTL}  IN  {kind}  {value}")
    return "\n".join(lines) + "\n"


class QueryError(Exception):
    pass


def wire_query(server, name, kind, *, recursive):
    query = dns.message.make_query(name, kind, use_edns=0, payload=1232)
    if not recursive:
        query.flags &= ~dns.flags.RD
    # udp_with_fallback handles TC truncation, but NOT lost UDP packets.
    # Retry only transport failures; an actual DNS answer is never hidden.
    failures = []
    response = None
    for attempt in range(2):
        timeout = TIMEOUT * (attempt + 1)
        try:
            response, _ = dns.query.udp_with_fallback(query, server, timeout=timeout)
            break
        except (OSError, dns.exception.DNSException) as exc:
            failures.append(f"UDP: {type(exc).__name__}")
        try:
            response = dns.query.tcp(query, server, timeout=timeout * 2)
            break
        except (OSError, dns.exception.DNSException) as exc:
            failures.append(f"TCP: {type(exc).__name__}")
    if response is None:
        raise QueryError(f"{server} {name} {kind}: нет ответа после UDP/TCP и повторов ({'; '.join(failures)})")
    code = response.rcode()
    if code not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        raise QueryError(f"{server} {name} {kind}: {dns.rcode.to_text(code)}")
    return response


def answer(response, name, kind, *, aliases=False):
    rdtype = dns.rdatatype.from_text(kind)
    names = {name}
    if aliases:
        # Include only RRs on the CNAME chain, never unrelated answer names.
        while True:
            targets = {rr.target for ds in response.answer
                       if ds.name in names and ds.rdtype == dns.rdatatype.CNAME for rr in ds}
            if targets <= names:
                break
            names.update(targets)
    return {rr for ds in response.answer if ds.name in names and ds.rdtype == rdtype for rr in ds}


def ns_targets(section, name):
    return {rr.target for ds in section if ds.name == name and ds.rdtype == dns.rdatatype.NS for rr in ds}


def lookup_any_public(name, kind):
    failures = []
    for server in PUBLIC:
        try:
            return wire_query(server, name, kind, recursive=True)
        except QueryError as exc:
            failures.append(str(exc))
    raise QueryError("; ".join(failures))


def addresses_for(host):
    errors = []
    for kind in ("A", "AAAA"):
        try:
            response = lookup_any_public(host, kind)
        except QueryError as exc:
            errors.append(str(exc))
            continue
        addresses = sorted(rr.address for rr in answer(response, host, kind, aliases=True))
        if addresses:
            return addresses
    raise QueryError(f"{host}: не найдены адреса NS" + (": " + "; ".join(errors) if errors else ""))


def delegated_nameservers(origin):
    # Find the nearest actual enclosing zone, not merely the textual parent.
    parent = origin.parent()
    while not answer(lookup_any_public(parent, "SOA"), parent, "SOA"):
        if parent == dns.name.root:
            raise QueryError(f"{origin}: не нашлась родительская DNS-зона")
        parent = parent.parent()
    parent_ns = ns_targets(lookup_any_public(parent, "NS").answer, parent)
    if not parent_ns:
        raise QueryError(f"{parent}: нет NS родительской зоны")
    failures = []
    for host in sorted(parent_ns):
        try:
            addresses = addresses_for(host)
        except QueryError as exc:
            failures.append(str(exc))
            continue
        for address in addresses:
            try:
                # RD clear: obtain the child NS delegation (referral) from the parent.
                response = wire_query(address, origin, "NS", recursive=False)
            except QueryError as exc:
                failures.append(str(exc))
                continue
            referral = ns_targets(response.authority, origin)
            if referral and not (response.flags & dns.flags.AA):
                return referral
            if response.flags & dns.flags.AA:
                # Some servers serve BOTH parent and child and answer the child's apex
                # instead of returning a referral. Don't mistake the apex for a referral.
                soa = {ds.name for ds in response.authority if ds.rdtype == dns.rdatatype.SOA}
                if parent in soa:
                    raise QueryError(f"{origin}: {host} подтверждает отсутствие делегирования в {parent}")
            failures.append(f"{host} ({address}): нет referral из {parent}")
    raise QueryError(f"{origin}: не удалось проверить делегирование: {'; '.join(failures)}")


def comparable(rrset, kind, owner):
    if kind != "TXT":
        return set(rrset)
    joined = [txt_value(rr) for rr in rrset]
    if owner in ("@", "mail"):
        # Site verification TXT values are not mail records; extra SPF values are.
        joined = [value for value in joined if SPF.match(value)]
    # A duplicate semantic value with a different split is still a separate TXT RR.
    return sorted(joined)


def compare_at(server, recursive, origin, expected, delegation, ip):
    def get(name, kind):
        response = wire_query(server, name, kind, recursive=recursive)
        if not recursive and not (response.flags & dns.flags.AA):
            raise QueryError(f"{name} {kind}: ответ без AA (не авторитативный)")
        return response

    errors = []
    rrset = ns_targets(get(origin, "NS").answer, origin)
    if rrset != delegation:
        errors.append(f"NS {origin}: опубликованный набор отличается от родительского делегирования; "
                      f"ответ: {', '.join(str(rr) for rr in sorted(rrset)) or 'пусто'}")
    checks = dict(expected)
    for owner in ("mail", "webmail", *ALIASES):
        checks[owner, "AAAA"] = set()
    # This deployment deliberately does not manage DNSSEC/DANE. Stale SMTP
    # TLSA can still break delivery even when the MX and its IPv4 match.
    checks["_25._tcp.mail", "TLSA"] = set()
    for (owner, kind), values in sorted(checks.items()):
        name = dns.name.from_text(owner, origin)
        response = get(name, kind)
        actual = answer(response, name, kind, aliases=kind == "AAAA")
        if comparable(actual, kind, owner) != comparable(values, kind, owner):
            if kind == "TXT" and DKIM.fullmatch(owner):
                errors.append(f"{name} TXT: DKIM не совпадает; замени значение целиком из --manual (одна строка, одна TXT).")
            else:
                published = [rr.to_text() for rr in sorted(actual, key=lambda rr: rr.to_text())]
                hint = ""
                if kind == "CNAME" and len(values) == 1:
                    target = next(iter(values)).target.to_text(omit_final_dot=True)
                    hint = f"; в поле Value укажи {target} целиком"
                errors.append(f"{name} {kind}: не совпадает с .zone; ответ: {' | '.join(published) or 'пусто'}{hint}")
        if kind == "AAAA" and response.rcode() == dns.rcode.NXDOMAIN:
            errors.append(f"{name} AAAA: NXDOMAIN (ожидался существующий хост без IPv6)")
    if recursive:
        for owner in ALIASES:
            if (owner, "CNAME") not in expected:
                continue
            name = dns.name.from_text(owner, origin)
            if answer(get(name, "A"), name, "A", aliases=True) != {make("A", str(ip))}:
                errors.append(f"{name} A: CNAME не резолвится в {ip}")
    return errors


def report_at(label, server, recursive, origin, expected, delegation, ip):
    try:
        return label, compare_at(server, recursive, origin, expected, delegation, ip)
    except QueryError as exc:
        return label, [str(exc)]


def report_ns(host, origin, expected, delegation, ip):
    try:
        addresses = addresses_for(host)
    except QueryError as exc:
        return f"NS {host}", [str(exc)]
    failures = []
    for address in addresses:
        label = f"NS {host} ({address})"
        try:
            # Fall back to another IP on transport/authority failure only. A valid
            # authoritative response with stale records must not be hidden.
            return label, compare_at(address, False, origin, expected, delegation, ip)
        except QueryError as exc:
            failures.append(str(exc))
    return f"NS {host}", failures


def ptr_issues(ip, origin):
    reverse = dns.reversename.from_address(str(ip))
    mail = dns.name.from_text("mail", origin)
    issues = []
    for server in PUBLIC:
        try:
            response = wire_query(server, reverse, "PTR", recursive=True)
            actual = answer(response, reverse, "PTR", aliases=True)
            if {rr.target for rr in actual} != {mail}:
                targets = ", ".join(str(rr.target) for rr in actual) or "пусто"
                issues.append(f"{server} PTR {ip}: ожидается {mail}, ответ: {targets}")
        except QueryError as exc:
            issues.append(f"PTR: {exc}")
    return issues


def load_expected(text):
    zone = parse_zone(text)
    origin = origin_for(zone.origin.to_text())
    expected = records(zone)
    mail_a = expected.get(("mail", "A"), set())
    if len(mail_a) != 1:
        raise ValueError(".zone: требуется один прямой IPv4 A для mail")
    ip = ipaddress.IPv4Address(next(iter(mail_a)).address)
    normalized = prepare(origin, ip, expected)
    for owner, kind in set(expected) | set(normalized):
        if comparable(expected.get((owner, kind), set()), kind, owner) != comparable(
            normalized.get((owner, kind), set()), kind, owner
        ):
            raise ValueError(f".zone: {owner} {kind} отличается от ожидаемого почтового набора; пересобери export")
    return origin, ip, expected


def manual_zone(text):
    origin, ip, expected = load_expected(text)
    domain = origin.to_text(omit_final_dot=True)
    lines = [f"DNS для {domain} — ручной ввод в панели",
             "Каждый блок — отдельная запись. Это не файл для импорта.",
             "CNAME: полное имя без финальной точки; не сокращать до mail.",
             "TXT: копируй только строку «Значение», без кавычек и скобок.",
             "RSA и Ed25519 — два разных имени. Длинный RSA вставляй одной строкой.",
             "Не добавляй AAAA к почтовым именам. В Cloudflare — DNS only."]
    for (owner, kind), values in sorted(expected.items(), key=lambda entry: (entry[0][1], entry[0][0])):
        for rr in sorted(values, key=lambda x: x.to_text()):
            lines.extend(("", f"Тип: {kind}", f"Имя: {owner}", f"TTL: {TTL}"))
            if kind == "TXT":
                value = txt_value(rr).decode("ascii")
                if any(ord(ch) < 32 or ord(ch) > 126 for ch in value):
                    raise ValueError(f"{owner} TXT: управляющие символы не подходят для ручного ввода")
            elif kind in ("MX", "SRV"):
                lines.append(f"Приоритет: {rr.preference if kind == 'MX' else rr.priority}")
                if kind == "SRV":
                    lines.extend((f"Вес: {rr.weight}", f"Порт: {rr.port}"))
                value = rr.exchange if kind == "MX" else rr.target
                value = value.to_text(omit_final_dot=True)
            elif kind == "CNAME":
                value = rr.target.to_text(omit_final_dot=True)
            else:
                value = rr.to_text()
            lines.append(f"Значение: {value}")
    lines.extend(("", f"Отдельно в панели хостера: PTR {ip} → mail.{domain}"))
    return "\n".join(lines) + "\n"


def check_zone(text, strict_ptr=False):
    origin, ip, expected = load_expected(text)
    delegation = delegated_nameservers(origin)
    print(f"Делегирование {origin}: {', '.join(str(host) for host in sorted(delegation))}")
    ok = True
    with ThreadPoolExecutor(max_workers=12) as pool:
        auth = [pool.submit(report_ns, host, origin, expected, delegation, ip) for host in sorted(delegation)]
        public = [pool.submit(report_at, f"Public {server}", server, True, origin, expected, delegation, ip)
                  for server in PUBLIC]
        ptr = pool.submit(ptr_issues, ip, origin)
        for result in auth + public:
            label, errors = result.result()
            if errors:
                ok = False
                for message in errors:
                    print(f"ERROR [{label}] {message}", file=sys.stderr)
            else:
                print(f"OK [{label}]")
        issues = ptr.result()
        if not issues:
            print(f"OK PTR {ip} -> mail.{origin}")
        for message in issues:
            print(f"{'ERROR' if strict_ptr else 'WARN'} {message}", file=sys.stderr)
        if issues and strict_ptr:
            ok = False
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    export = commands.add_parser("export", help="normalize dnsZoneFile and print a BIND zone fragment")
    export.add_argument("domain", metavar="DOMAIN")
    export.add_argument("ipv4", metavar="IPV4")
    export.add_argument("raw_file", type=Path, metavar="RAW_FILE")
    check = commands.add_parser("check", help="read-only check against delegation and two public resolvers")
    check.add_argument("zone_file", type=Path, metavar="DOMAIN.zone")
    check.add_argument("--strict-ptr", action="store_true", help="treat missing/wrong PTR as an error")
    manual = commands.add_parser("manual", help="print copy/paste values for a DNS web panel; offline")
    manual.add_argument("zone_file", type=Path, metavar="DOMAIN.zone")
    args = parser.parse_args()
    try:
        if args.command == "export":
            sys.stdout.write(export_zone(args.domain, args.ipv4, args.raw_file.read_text(encoding="utf-8-sig")))
            return 0
        text = args.zone_file.read_text(encoding="utf-8-sig")
        if args.command == "manual":
            sys.stdout.write(manual_zone(text))
            return 0
        return check_zone(text, args.strict_ptr)
    except (ValueError, OSError, dns.exception.DNSException, QueryError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
