import unittest
from unittest.mock import patch
import dns.exception
import dns.message
import dns.rcode
from test_dns import helper


class TransportTests(unittest.TestCase):
    def response(self, code=dns.rcode.NOERROR):
        r = dns.message.make_response(dns.message.make_query('example.test', 'A'))
        r.set_rcode(code)
        return r

    def test_udp_timeout_uses_tcp(self):
        r = self.response()
        with patch.object(helper.dns.query, 'udp_with_fallback', side_effect=dns.exception.Timeout), patch.object(helper.dns.query, 'tcp', return_value=r) as tcp:
            self.assertIs(helper.wire_query('192.0.2.1', 'example.test', 'A', recursive=False), r)
            self.assertFalse(tcp.call_args.args[0].flags & helper.dns.flags.RD)

    def test_retries_both_transports_with_longer_deadline(self):
        r = self.response()
        with patch.object(helper.dns.query, 'udp_with_fallback', side_effect=[dns.exception.Timeout(), (r, False)]) as udp, patch.object(helper.dns.query, 'tcp', side_effect=OSError):
            self.assertIs(helper.wire_query('192.0.2.1', 'example.test', 'A', recursive=True), r)
            self.assertGreater(udp.call_args_list[1].kwargs['timeout'], udp.call_args_list[0].kwargs['timeout'])

    def test_total_failure_is_bounded_and_fails_closed(self):
        with patch.object(helper.dns.query, 'udp_with_fallback', side_effect=dns.exception.Timeout) as udp, patch.object(helper.dns.query, 'tcp', side_effect=OSError) as tcp:
            with self.assertRaises(helper.QueryError):
                helper.wire_query('192.0.2.1', 'example.test', 'TXT', recursive=True)
            self.assertEqual(udp.call_count, 2)
            self.assertEqual(tcp.call_count, 2)

    def test_real_servfail_is_not_retried_or_masked(self):
        with patch.object(helper.dns.query, 'udp_with_fallback', return_value=(self.response(dns.rcode.SERVFAIL), False)) as udp, patch.object(helper.dns.query, 'tcp') as tcp:
            with self.assertRaisesRegex(helper.QueryError, 'SERVFAIL'):
                helper.wire_query('192.0.2.1', 'example.test', 'A', recursive=True)
            self.assertEqual(udp.call_count, 1)
            tcp.assert_not_called()
