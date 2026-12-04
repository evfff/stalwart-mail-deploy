"""Regression checks for the live-tested finalizer HTTPS helper."""
from pathlib import Path
import subprocess
import unittest

SCRIPT = Path(__file__).parents[1] / '03-finish.sh'


class FinishTests(unittest.TestCase):
    def test_https_uses_bind_address_and_retries_reload_race(self):
        text = SCRIPT.read_text()
        helper = text[text.index('https() {'):text.index('\nhttps "$H"')]
        code = 'curl() { printf "%s\\n" "$@"; }; BIND=192.0.2.10\n' + helper + '\nhttps mail.example.test -o /dev/null https://mail.example.test/account\n'
        args = subprocess.check_output(['bash', '-c', code], text=True).splitlines()
        self.assertIn('mail.example.test:443:192.0.2.10', args)
        self.assertIn('--retry-connrefused', args)
        self.assertNotIn('mail.example.test:443:127.0.0.1', args)

    def test_jmap_reads_session_not_redirect_body(self):
        text = SCRIPT.read_text()
        self.assertIn('| https "$H" -K - "https://$H/jmap/session"', text)
        self.assertNotIn('| https "$H" -K - "https://$H/.well-known/jmap"', text)
