import base64
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import dns.flags
import dns.message
import dns.rrset

spec = importlib.util.spec_from_file_location('mail_dns', Path(__file__).parents[1] / 'lib' / 'dns.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)

DOMAIN = 'example.test'
IP = '192.0.2.10'


def base64_text(data):
    return base64.b64encode(data).decode('ascii')


def der(tag, body):
    length = len(body)
    if length < 128:
        size = bytes([length])
    else:
        size = length.to_bytes((length.bit_length() + 7) // 8, 'big')
        size = bytes([128 + len(size)]) + size
    return bytes([tag]) + size + body


# Synthetic DER-shaped fixture only, not a deployed or usable private key.
RSA = base64_text(der(0x30, der(0x02, b'\x00\xa1' + b'\x23' * 254 + b'\x35') + der(0x02, b'\x01\x00\x01')))
ED = base64_text(bytes(range(32)))
UA = base64_text(bytes(reversed(range(32))))


def raw_dns():
    return '\n'.join([
        f'v1-rsa-20000101._domainkey.{DOMAIN}. IN TXT (',
        f'   "v=DKIM1; k=rsa; h=sha256; p={RSA[:200]}"',
        f'   "{RSA[200:]}"',
        ')',
        f'v1-ed25519-20000101._domainkey.{DOMAIN}. IN TXT "v=DKIM1; k=ed25519; p={ED}"',
        f'{DOMAIN}. IN MX 10 mail.{DOMAIN}.',
        f'{DOMAIN}. IN TXT "v=spf1 mx ~all"',
        f'_dmarc.{DOMAIN}. IN TXT "v=DMARC1; p=reject; rua=mailto:postmaster@{DOMAIN}"',
        f'_mta-sts.{DOMAIN}. IN TXT "v=STSv1; id=19283"',
        f'_smtp._tls.{DOMAIN}. IN TXT "v=TLSRPTv1; rua=mailto:postmaster@{DOMAIN}"',
        f'_ua-auto-config.{DOMAIN}. IN TXT "v=UAAC1; a=sha256; d={UA}"',
        f'_25._tcp.mail.{DOMAIN}. IN TLSA 3 1 1 {"12" * 32}',
        *[f'{owner}.{DOMAIN}. IN SRV 0 1 {port} mail.{DOMAIN}.' for owner, port in helper.PORTS.items()],
    ]) + '\n'


class ExportTests(unittest.TestCase):
    def test_normalizes_full_stalwart_response(self):
        text = json.dumps({'methodResponses': [['x:Domain/get', {'list': [
            {'name': 'other.test', 'dnsZoneFile': ''}, {'name': DOMAIN, 'dnsZoneFile': raw_dns()},
        ]}, 'a']]})
        output = helper.export_zone(DOMAIN.upper(), IP, text)
        rrsets = helper.records(helper.parse_zone(output))
        self.assertIn(f'$ORIGIN {DOMAIN}.', output)
        self.assertNotIn(' TLSA ', output)
        self.assertIn('p=quarantine', output)
        self.assertIn('v=spf1 mx -all', output)
        self.assertEqual(rrsets['mail', 'A'], {helper.make('A', IP)})
        self.assertEqual(rrsets['webmail', 'A'], {helper.make('A', IP)})
        for owner in helper.ALIASES:
            self.assertEqual(rrsets[owner, 'CNAME'], {helper.make('CNAME', f'mail.{DOMAIN}.')})
        record, = rrsets['v1-rsa-20000101._domainkey', 'TXT']
        self.assertGreater(len(record.strings), 1)
        self.assertTrue(all(len(p) <= 255 for p in record.strings))
        self.assertEqual(helper.txt_value(record).decode(), f'v=DKIM1; k=rsa; h=sha256; p={RSA}')

    def test_manual_keeps_cname_absolute_and_each_dkim_on_its_own_line(self):
        output = helper.manual_zone(helper.export_zone(DOMAIN, IP, raw_dns()))
        for owner in helper.ALIASES:
            self.assertIn(f'Тип: CNAME\nИмя: {owner}\nTTL: 3600\nЗначение: mail.{DOMAIN}\n', output)
        self.assertIn(f'Имя: v1-rsa-20000101._domainkey\nTTL: 3600\nЗначение: v=DKIM1; k=rsa; h=sha256; p={RSA}\n', output)
        self.assertIn(f'Имя: v1-ed25519-20000101._domainkey\nTTL: 3600\nЗначение: v=DKIM1; k=ed25519; p={ED}\n', output)
        self.assertIn(f'Приоритет: 0\nВес: 1\nПорт: 993\nЗначение: mail.{DOMAIN}\n', output)
        self.assertIn(f'PTR {IP} → mail.{DOMAIN}', output)

    def test_rejects_unready_or_conflicting_records(self):
        for old, bad, error in (
            (ED, 'placeholder', 'Ed25519|ed25519'),
            (RSA[:200], 'AAAA', 'RSA|rsa'),
            (UA, 'AAAA', '_ua-auto-config'),
            ('id=19283', 'id=PLACEHOLDER', '_mta-sts'),
            ('TLSRPTv1', 'bad', '_smtp._tls'),
            ('993', '143', '_imaps'),
            ('mx ~all', 'include:_spf.example.test mx -all', 'SPF'),
            ('10 mail.', '20 backup.', 'MX'),
        ):
            with self.subTest(old=old):
                raw = raw_dns()
                if old == '993':
                    raw = raw.replace('0 1 993 ', '0 1 143 ')
                else:
                    raw = raw.replace(old, bad, 1)
                with self.assertRaisesRegex(ValueError, error):
                    helper.export_zone(DOMAIN, IP, raw)

    def test_keeps_existing_alias_a_and_refuses_cname_conflict(self):
        bind = raw_dns() + f'autoconfig.{DOMAIN}. IN A {IP}\n'
        records = helper.records(helper.parse_zone(helper.export_zone(DOMAIN, IP, bind)))
        self.assertIn(('autoconfig', 'A'), records)
        self.assertNotIn(('autoconfig', 'CNAME'), records)
        with self.assertRaisesRegex(ValueError, 'autodiscover CNAME'):
            helper.export_zone(DOMAIN, IP, bind + f'autodiscover.{DOMAIN}. IN CNAME old.{DOMAIN}.\n')


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.text = helper.export_zone(DOMAIN, IP, raw_dns())
        zone = helper.parse_zone(self.text)
        self.origin = zone.origin
        self.expected = helper.records(zone)
        self.ns = {dns.name.from_text('ns1.example.test.')}

    def response(self, name, kind, rrset, *, section='answer', aa=True):
        response = dns.message.make_response(dns.message.make_query(name, kind))
        if aa:
            response.flags |= dns.flags.AA
        if rrset:
            getattr(response, section).append(dns.rrset.from_rdata(name, 3600, *rrset))
        return response

    def simulate(self, changed=None):
        changed = changed or {}
        def query(server, name, kind, *, recursive):
            owner = name.relativize(self.origin).to_text()
            if kind == 'NS':
                values = {helper.make('NS', str(host)) for host in self.ns}
            else:
                values = self.expected.get((owner, kind), set())
            if recursive and owner in helper.ALIASES and kind == 'A':
                values = {helper.make('A', IP)}
            if (owner, kind) in changed:
                values = changed[owner, kind]
            return self.response(name, kind, values, aa=not recursive)
        return query

    def test_txt_fragments_ignore_boundaries_but_not_literal_quotes(self):
        owner = 'v1-rsa-20000101._domainkey'
        record, = self.expected[owner, 'TXT']
        data = helper.txt_value(record).decode()
        other_split = helper.make('TXT', f'"{data[:200]}" "{data[200:]}"')
        broken = helper.make('TXT', f'"\\034{data[:200]}" "{data[200:]}\\034"')
        for rr, ok in ((other_split, True), (broken, False)):
            with self.subTest(ok=ok), patch.object(helper, 'wire_query', self.simulate({(owner, 'TXT'): {rr}})):
                errors = helper.compare_at('192.0.2.1', False, self.origin, self.expected, self.ns, IP)
                self.assertEqual(not errors, ok)

    def test_stale_aaaa_mx_tlsa_and_duplicate_spf(self):
        changes = {
            ('mail', 'AAAA'): {helper.make('AAAA', '2001:db8::1')},
            ('_25._tcp.mail', 'TLSA'): {helper.make('TLSA', f'3 1 1 {"12" * 32}')},
            ('@', 'MX'): self.expected['@', 'MX'] | {helper.make('MX', '30 old.example.test.')},
            ('@', 'TXT'): self.expected['@', 'TXT'] | {helper.text_record('v=spf1 ~all')},
        }
        with patch.object(helper, 'wire_query', self.simulate(changes)):
            errors = helper.compare_at('192.0.2.1', True, self.origin, self.expected, self.ns, IP)
        self.assertEqual(len(errors), 4)

    def test_ptr_warning_status_can_be_strict(self):
        with patch.object(helper, 'delegated_nameservers', return_value=self.ns), \
             patch.object(helper, 'addresses_for', return_value=['192.0.2.1']), \
             patch.object(helper, 'wire_query', self.simulate()), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(helper.check_zone(self.text), 0)
            self.assertEqual(helper.check_zone(self.text, strict_ptr=True), 1)
        self.assertIn('WARN', err.getvalue())
        self.assertIn('ERROR', err.getvalue())

    def test_parent_referral(self):
        parent = self.origin.parent()
        def query(server, name, kind, *, recursive):
            if kind == 'SOA':
                value = helper.make('SOA', 'ns.parent.test. admin.parent.test. 1 1 1 1 1')
                return self.response(name, kind, {value})
            if recursive:
                self.assertEqual(name, parent)
                return self.response(name, kind, {helper.make('NS', 'ns.parent.test.')})
            self.assertEqual(name, self.origin)
            return self.response(name, kind, {helper.make('NS', str(next(iter(self.ns))))},
                                 section='authority', aa=False)
        with patch.object(helper, 'wire_query', query), patch.object(helper, 'addresses_for', return_value=['192.0.2.2']):
            self.assertEqual(helper.delegated_nameservers(self.origin), self.ns)


if __name__ == '__main__':
    unittest.main()
