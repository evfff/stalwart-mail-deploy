"""Network-free checks for the post-install TLS probes."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("mail_probe", Path(__file__).parents[1] / "lib" / "probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ProbeTests(unittest.TestCase):
    def test_submission_uses_local_address_and_public_tls_identity(self):
        with patch.object(probe.smtplib.SMTP, "connect", return_value=(220, b"test")):
            ctx = Mock()
            s = probe.Submission("mail.example.invalid", "192.0.2.3", 465, context=ctx)
        with patch.object(probe.socket, "create_connection") as connect:
            s._get_socket("mail.example.invalid", 465, 7)
        connect.assert_called_once_with(("192.0.2.3", 465), 7)
        ctx.wrap_socket.assert_called_once_with(connect.return_value, server_hostname="mail.example.invalid")

    def test_imap_uses_local_address_and_closes_failed_tls_socket(self):
        ctx = Mock()
        ctx.wrap_socket.side_effect = probe.ssl.SSLError("test")
        with patch.object(probe.socket, "create_connection") as connect:
            with self.assertRaises(probe.ssl.SSLError):
                probe.IMAPS("mail.example.invalid", "192.0.2.3", ctx)
        connect.assert_called_once_with(("192.0.2.3", 993), 12)
        ctx.wrap_socket.assert_called_once_with(connect.return_value, server_hostname="mail.example.invalid")
        connect.return_value.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
