"""Offline management tests: all Stalwart and Docker calls are mocked."""

import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch


spec = importlib.util.spec_from_file_location(
    'mail_deploy_stalwart', Path(__file__).resolve().parents[1] / 'lib' / 'stalwart.py')
sw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sw)


class StalwartTests(unittest.TestCase):
    def test_bootstrap_resumes_pending_without_second_bootstrap(self):
        with tempfile.TemporaryDirectory() as path:
            state = Path(path)
            sw.atomic_write(state / '.stalwart-bootstrap-pending', 'example.org\n')
            api = Mock()
            api.get.side_effect = [[], [{'id': 'd0', 'name': 'example.org'}],
                                   [{'defaultDomainId': 'd0', 'defaultHostname': 'mail.example.org'}]]
            with patch.object(sw, 'compose_up') as up:
                self.assertEqual(sw.initialize_registry(api, 'example.org', state), 'd0')
            up.assert_called_once_with(recreate=True)
            api.update.assert_not_called()
            self.assertFalse((state / '.stalwart-bootstrap-pending').exists())

    def test_bootstrap_records_checkpoint_before_set(self):
        with tempfile.TemporaryDirectory() as path:
            state = Path(path)
            api = Mock()
            api.get.return_value = [{'defaultHostname': 'mail.example.org'}]

            def interrupt(*_):
                self.assertEqual(sw.private_read(state / '.stalwart-bootstrap-pending'), 'example.org\n')
                raise sw.TransportError('interrupted')

            api.update.side_effect = interrupt
            with patch.object(sw, 'compose_up') as up, self.assertRaises(sw.TransportError):
                sw.initialize_registry(api, 'example.org', state)
            up.assert_called_once_with(recreate=False)
            api.update.assert_called_once_with('Bootstrap', 'singleton', {
                'defaultDomain': 'example.org', 'requestTlsCertificate': False})

    def test_credentials_private_and_stable(self):
        with tempfile.TemporaryDirectory() as path:
            state = Path(path)
            first = sw.credentials(state)
            self.assertEqual(first, sw.credentials(state))
            self.assertNotEqual(first['mail_admin_password'], first['postmaster_password'])
            self.assertTrue(first['mail_admin_password'][0].isalnum())
            self.assertTrue(first['postmaster_password'][0].isalnum())
            self.assertEqual(stat.S_IMODE((state / 'credentials.json').stat().st_mode), 0o600)

    def test_account_rerun_updates_alias_without_resetting_credentials(self):
        with tempfile.TemporaryDirectory() as path:
            state = Path(path)
            passwords = sw.credentials(state)
            sw.atomic_write(state / '.stalwart-admin-password', 'admin-id\n')
            sw.atomic_write(state / '.stalwart-postmaster-password', 'post-id\n')
            api = Mock()
            api.get.return_value = [
                {'id': 'admin-id', '@type': 'User', 'name': 'admin', 'domainId': 'd0',
                 'roles': {'@type': 'Admin'}},
                {'id': 'post-id', '@type': 'User', 'name': 'postmaster', 'domainId': 'd0',
                 'aliases': {'0': {'name': 'other', 'domainId': 'd0'},
                             '1': {'name': 'abuse', 'domainId': 'd0', 'enable': False}}},
            ]
            sw.configure_accounts(api, 'd0', state, passwords)
            api.update.assert_called_once_with('Account', 'post-id', {'aliases/1/enable': True})
            api.create.assert_not_called()

    def test_tls_reuses_registered_certificate(self):
        api = Mock()
        api.get.side_effect = [
            [{'id': 'd0', 'name': 'example.org'}],
            [{'defaultDomainId': 'd0', 'defaultHostname': 'mail.example.org'}],
            [{'defaultCertificateId': 'c0'}],
            [{'id': 'c0', **sw.CERTIFICATE}],
        ]
        sw.tls(api, 'example.org')
        api.update.assert_not_called()
        api.create.assert_not_called()
        api.action.assert_called_once_with('ReloadTlsCertificates')

    def test_renewal_invokes_only_reload(self):
        with patch.object(sw, 'recovery_password'), patch.object(sw, 'Jmap') as factory:
            self.assertEqual(sw.main(['reload-tls', 'example.org', '/unused']), 0)
        self.assertEqual(factory.return_value.method_calls, [unittest.mock.call.action('ReloadTlsCertificates')])

    def test_namespace_transport_keeps_recovery_and_body_off_command_line(self):
        secret = 'synthetic_recovery_password'
        password = 'synthetic_mailbox_password'
        response = {'methodResponses': [['x:Account/set', {'updated': {'a0': None}}, 'call']]}
        with patch.object(sw.shutil, 'which', return_value='/usr/bin/nsenter'), \
                patch.object(sw, 'inspect_container', return_value=b'1234'), \
                patch.object(sw.subprocess, 'run') as run:
            run.return_value = Mock(returncode=0, stdout=json.dumps(response).encode())
            api = sw.Jmap(secret)
            api.update('Account', 'a0', {'credentials/0/secret': password})
        command = run.call_args.args[0]
        payload = run.call_args.kwargs['input']
        self.assertNotIn(api.auth, command)
        self.assertNotIn(password, ' '.join(command))
        self.assertEqual(payload.splitlines()[0], api.auth.encode())
        self.assertIn(password.encode(), payload)

    def test_error_ignores_secret_detail(self):
        raw = json.dumps({'methodResponses': [['x:Account/set', {'notUpdated': {
            '1': {'description': 'sensitive server details'}}}, 'call']]})
        with self.assertRaises(sw.DeployError) as err:
            sw.one_response(raw, 'x:Account/set', {'update': {'1': {}}})
        self.assertNotIn('sensitive', str(err.exception))
        self.assertIn('notUpdated', str(err.exception))

    def test_raw_zone_is_not_reformatted(self):
        api = Mock()
        api.get.return_value = [{'dnsZoneFile': '_mta-sts  _ua-auto-config  k=rsa  k=ed25519\r\n'}]
        self.assertEqual(sw.fetch_zone(api, 'd0'), api.get.return_value[0]['dnsZoneFile'])
        api.get.return_value[0]['dnsZoneFile'] = '_mta-sts k=rsa'
        self.assertIsNone(sw.fetch_zone(api, 'd0'))


if __name__ == '__main__':
    unittest.main()
