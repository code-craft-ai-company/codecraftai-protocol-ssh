import os
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ccai.errors.exceptions import NotSupportedError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshauth import SshAuthAgent, SshAuthError
from ccai.protocols.ssh.sshclient import SshClient
from ccai.protocols.ssh.sshkeys import SshEd25519Key, SshRSAKey
from ccai.protocols.ssh.sshpacket import SshPacket

SESSION_ID = b"S" * 32


class TestPublicKeyAuth(unittest.TestCase):
    """
        MYT-061: the RFC 4252 section 7 'publickey' request built by :class:`SshAuthAgent`.
    """

    def setUp(self):
        self.mock_transport = MagicMock()
        self.mock_transport.active = True
        self.mock_transport.session_id = SESSION_ID
        self.auth = SshAuthAgent(self.mock_transport)
        self.auth.timeout = 5
        # The service request would otherwise wait for SERVICE_ACCEPT.
        self.auth.service_accepted.set()

        self.requests = []
        # The server's answers to successive authentication requests: True accepts, False refuses.
        self.answers = []
        self.mock_transport.send_packet.side_effect = self._answer_request
        return

    def _answer_request(self, pkt: SshPacket):
        self.requests.append(pkt)

        accepted = self.answers.pop(0)
        if accepted is True:
            answer = SshPacket(payload=bytes([sshconstants.SSH_MSG_USERAUTH_SUCCESS]))
        else:
            answer = SshPacket(payload=bytes([sshconstants.SSH_MSG_USERAUTH_FAILURE]))
            answer.add_name_list(["publickey", "password"])
            answer.add_boolean(False)
        self.auth.dispatch_message(answer)
        return

    def _check_request(self, request: SshPacket, key, expected_algorithm: str):
        """
            Parses a sent publickey request and verifies its signature the way a server does.
        """
        self.assertEqual(request.message_id, sshconstants.SSH_MSG_USERAUTH_REQUEST)

        fields = SshPacket(payload=bytes(request.payload))
        self.assertEqual(fields.get_string(), b"user")
        self.assertEqual(fields.get_string(), b"ssh-connection")
        self.assertEqual(fields.get_string(), b"publickey")
        self.assertTrue(fields.get_boolean())
        algorithm = fields.get_string().decode()
        self.assertEqual(algorithm, expected_algorithm)
        key_blob = fields.get_string()
        self.assertEqual(key_blob, bytes(key.as_bytes()))
        signed_length = fields._position
        signature_blob = SshPacket(payload=fields.get_string())
        self.assertEqual(len(fields.remaining), 0)

        self.assertEqual(signature_blob.get_string().decode(), expected_algorithm)
        signature = signature_blob.get_string()

        # string session identifier, byte SSH_MSG_USERAUTH_REQUEST, then the request up to the signature
        signed_data = SshPacket()
        signed_data.add_string(SESSION_ID)
        signed_data.add_byte(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        signed_data.add_bytes(bytes(request.payload[:signed_length]))

        self.assertTrue(key.verify(bytes(signed_data.payload), signature, algorithm=expected_algorithm))
        return

    def test_ed25519_request_carries_a_valid_signature(self):
        key = SshEd25519Key()
        self.answers = [True]

        self.auth.authenticate_publickey("user", key)

        self.assertTrue(self.auth.authenticated)
        self.assertEqual(len(self.requests), 1)
        self._check_request(self.requests[0], key, "ssh-ed25519")
        return

    def test_rsa_key_signs_with_sha2_first(self):
        key = SshRSAKey()
        self.answers = [True]

        self.auth.authenticate_publickey("user", key)

        self.assertEqual(len(self.requests), 1)
        self._check_request(self.requests[0], key, "rsa-sha2-256")
        return

    def test_rsa_key_never_signs_with_sha1_by_default(self):
        # MYT-221 / D38: the SHA-1 "ssh-rsa" signature is not offered unless the caller opts in.
        key = SshRSAKey()
        self.answers = [False]

        with self.assertRaises(SshAuthError):
            self.auth.authenticate_publickey("user", key)

        self.assertEqual(len(self.requests), 1)
        self._check_request(self.requests[0], key, "rsa-sha2-256")
        return

    def test_rsa_key_falls_back_to_the_sha1_signature_after_the_legacy_opt_in(self):
        # MYT-221 / D38: allow_legacy_algorithms=True restores the fallback for servers that predate RFC 8332.
        key = SshRSAKey()
        self.auth.allow_legacy_algorithms = True
        self.answers = [False, True]

        self.auth.authenticate_publickey("user", key)

        self.assertTrue(self.auth.authenticated)
        self.assertEqual(len(self.requests), 2)
        self._check_request(self.requests[0], key, "rsa-sha2-256")
        self._check_request(self.requests[1], key, "ssh-rsa")
        return

    def test_disabled_signature_algorithm_is_not_tried(self):
        key = SshRSAKey()
        self.auth.allow_legacy_algorithms = True
        self.auth.disabled_pubkey_algorithms = ("ssh-rsa",)
        self.answers = [False]

        with self.assertRaises(SshAuthError):
            self.auth.authenticate_publickey("user", key)

        self.assertEqual(len(self.requests), 1)
        return

    def test_refused_key_raises_with_the_allowed_methods(self):
        key = SshEd25519Key()
        self.answers = [False]

        with self.assertRaisesRegex(SshAuthError, "password"):
            self.auth.authenticate_publickey("user", key)

        self.assertFalse(self.auth.authenticated)
        return

    def test_publickey_needs_a_session_identifier(self):
        self.mock_transport.session_id = None

        with self.assertRaises(SshAuthError):
            self.auth.authenticate_publickey("user", SshEd25519Key())

        self.assertEqual(len(self.requests), 0)
        return

    def test_waiting_for_an_answer_stops_when_the_transport_closes(self):
        # A server that drops the connection instead of answering must not cost the whole timeout.
        self.auth.timeout = 30
        self.mock_transport.send_packet.side_effect = None
        self.mock_transport.active = False

        start = time.monotonic()
        with self.assertRaises(ConnectionError):
            self.auth.authenticate_password("user", "password")
        elapsed = time.monotonic() - start

        self.assertLess(elapsed, 5)
        return


class TestClientAuthSelection(unittest.TestCase):
    """
        MYT-061: which authentication methods :meth:`SshClient.connect` tries, and in what order.
    """

    def setUp(self):
        self.client = SshClient()

        patchers = [
            patch('ccai.protocols.ssh.sshclient.socket.create_connection'),
            patch('ccai.protocols.ssh.sshclient.SshTransport'),
            patch('ccai.protocols.ssh.sshclient.SshConnection'),
            patch('ccai.protocols.ssh.sshclient.SshAuthAgent'),
        ]
        mocks = []
        for patcher in patchers:
            mocks.append(patcher.start())
            self.addCleanup(patcher.stop)
        self.mock_create_connection, mock_transport_class, _, mock_auth_class = mocks

        self.mock_transport = MagicMock()
        self.mock_transport.kex_error = None
        self.mock_transport.active = True
        self.mock_transport.kex_complete.wait.return_value = True
        mock_transport_class.return_value = self.mock_transport

        self.mock_auth = MagicMock()
        mock_auth_class.return_value = self.mock_auth
        return

    def test_private_key_is_tried_before_the_password(self):
        key = SshEd25519Key()

        self.client.connect('hostname', username='user', password='password', pkey=key, look_for_keys=False)

        self.mock_auth.authenticate_publickey.assert_called_once_with('user', key)
        self.mock_auth.authenticate_password.assert_not_called()
        self.assertIsNotNone(self.client.connection)
        return

    def test_password_is_tried_when_the_key_is_refused(self):
        key = SshEd25519Key()
        self.mock_auth.authenticate_publickey.side_effect = SshAuthError("refused")

        self.client.connect('hostname', username='user', password='password', pkey=key, look_for_keys=False)

        self.mock_auth.authenticate_publickey.assert_called_once_with('user', key)
        self.mock_auth.authenticate_password.assert_called_once_with('user', 'password')
        return

    def test_key_filename_is_loaded_and_used(self):
        private_key = ed25519.Ed25519PrivateKey.generate()
        key_text = private_key.private_bytes(encoding=serialization.Encoding.PEM,
                                             format=serialization.PrivateFormat.OpenSSH,
                                             encryption_algorithm=serialization.NoEncryption())
        expected_blob = bytes(SshEd25519Key(key=private_key).as_bytes())

        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = os.path.join(temp_dir, "id_ed25519")
            with open(key_path, "wb") as key_file:
                key_file.write(key_text)

            # The account password is given too: it must not be forced on a key that is not encrypted.
            self.client.connect('hostname', username='user', password='password', key_filename=key_path,
                                look_for_keys=False)

        self.mock_auth.authenticate_publickey.assert_called_once()
        used_user, used_key = self.mock_auth.authenticate_publickey.call_args[0]
        self.assertEqual(used_user, 'user')
        self.assertIsInstance(used_key, SshEd25519Key)
        self.assertEqual(bytes(used_key.as_bytes()), expected_blob)
        self.mock_auth.authenticate_password.assert_not_called()
        return

    def test_missing_key_file_is_reported_as_it_is(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = os.path.join(temp_dir, "does-not-exist")
            with self.assertRaises(FileNotFoundError):
                self.client.connect('hostname', username='user', key_filename=key_path, look_for_keys=False)

        self.mock_transport.close.assert_called()
        return

    def test_failure_of_every_method_lists_the_attempts(self):
        key = SshEd25519Key()
        self.mock_auth.authenticate_publickey.side_effect = SshAuthError("key refused")
        self.mock_auth.authenticate_password.side_effect = SshAuthError("password refused")

        with self.assertRaises(SshAuthError) as raised:
            self.client.connect('hostname', username='user', password='password', pkey=key, look_for_keys=False)

        message = str(raised.exception)
        self.assertIn("key refused", message)
        self.assertIn("password refused", message)
        self.assertIn("ssh-agent", message)
        self.mock_transport.close.assert_called()
        self.assertIsNone(self.client.connection)
        return

    def test_none_method_is_used_when_nothing_was_supplied(self):
        self.client.connect('hostname', username='user', look_for_keys=False, allow_agent=False)

        self.mock_auth.authenticate_none.assert_called_once_with('user')
        self.mock_auth.authenticate_publickey.assert_not_called()
        self.mock_auth.authenticate_password.assert_not_called()
        return

    def test_auth_timeout_is_given_to_the_auth_agent(self):
        self.client.connect('hostname', username='user', password='password', auth_timeout=7, look_for_keys=False)

        self.assertEqual(self.mock_auth.timeout, 7)
        return

    def test_gss_authentication_is_refused_instead_of_ignored(self):
        with self.assertRaises(NotSupportedError):
            self.client.connect('hostname', username='user', password='password', gss_auth=True)
        return

    def test_connection_layer_is_told_when_the_transport_closes(self):
        # MYT-571
        self.client.connect('hostname', username='user', password='password', look_for_keys=False)

        self.mock_transport.register_close_handler.assert_called_once_with(
            self.client.connection.handle_transport_closed)
        return

    def test_connect_timeout_is_not_left_on_the_socket(self):
        self.client.connect('hostname', username='user', password='password', timeout=3, look_for_keys=False)

        # 'timeout' bounds the TCP connect only; the reader thread must be able to wait for an idle server.
        self.mock_create_connection.assert_called_once_with(('hostname', 22), timeout=3)
        self.mock_create_connection.return_value.settimeout.assert_called_once_with(None)
        return


if __name__ == '__main__':
    unittest.main()
