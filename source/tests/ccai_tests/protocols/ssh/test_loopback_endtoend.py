"""
    End-to-end tests of the SSH client against an independent SSH implementation: an in-process ``paramiko``
    server bound to the loopback address ``127.0.0.1`` on an ephemeral port.  Nothing outside this process is
    contacted.  The tests are skipped when ``paramiko`` is not installed (it is not a dependency of this
    package; it arrives with ``codecraftai-interop``).
"""
import io
import socket
import threading
import time
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ccai.errors.exceptions import ProtocolError

from ccai.protocols.ssh.sshauth import SshAuthError
from ccai.protocols.ssh.sshclient import AutoAddPolicy, RejectPolicy, SshClient
from ccai.protocols.ssh.sshhelpers import ssh_execute_command
from ccai.protocols.ssh.sshhostkeys import SshHostKeyError
from ccai.protocols.ssh.sshkeys import SshEd25519Key, SshRSAKey

try:
    import paramiko
    HAVE_PARAMIKO = True
except ImportError:
    paramiko = None
    HAVE_PARAMIKO = False

USERNAME = "user"
PASSWORD = "secret"

if HAVE_PARAMIKO:

    class LoopbackServerInterface(paramiko.ServerInterface):
        """
            Accepts one password and one public key, and answers 'exec' requests itself (no process is run).
        """

        def __init__(self, authorized_key_blob: bytes):
            self.authorized_key_blob = authorized_key_blob
            # The 'exec' requests accepted but not yet answered, keyed by channel id; see start_exec_answers().
            self.pending_exec_requests = {}
            self.pending_lock = threading.Lock()
            return

        def get_allowed_auths(self, username):
            return "password,publickey"

        def check_auth_password(self, username, password):
            if username == USERNAME and password == PASSWORD:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            if username == USERNAME and key.asbytes() == self.authorized_key_blob:
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        def check_channel_request(self, kind, chanid):
            if kind == "session":
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_exec_request(self, channel, command):
            # The answer is not started here: paramiko sends SSH_MSG_CHANNEL_SUCCESS only after this method
            # returns, and a worker started now could send the output and SSH_MSG_CHANNEL_CLOSE ahead of it.
            # RFC 4254 section 5.3 allows nothing on a channel after its CLOSE, so the client rightly reports the
            # request as unanswered.  LoopbackServerTransport starts the worker once the reply is on the wire,
            # the order a real server such as OpenSSH's sshd keeps.
            with self.pending_lock:
                self.pending_exec_requests.setdefault(channel.get_id(), []).append((channel, command))
            return True

        def start_exec_answers(self, channel):
            """
                Starts the answers to the 'exec' requests accepted on ``channel``.  Called by
                LoopbackServerTransport after paramiko has sent the reply to the request.
            """
            with self.pending_lock:
                accepted = self.pending_exec_requests.pop(channel.get_id(), [])

            for accepted_channel, command in accepted:
                worker = threading.Thread(target=self._answer_exec, args=(accepted_channel, command), daemon=True)
                worker.start()
            return

        def _answer_exec(self, channel, command):
            try:
                if command == b"status-first":
                    # The exit status overtakes the output, as it can with a real server (MYT-153).
                    channel.send_exit_status(0)
                    time.sleep(0.3)
                    channel.sendall(b"x" * 100000)
                else:
                    channel.sendall(b"ran: " + command + b"\n")
                    channel.sendall_stderr(b"warning\n")
                    channel.send_exit_status(3)
            finally:
                channel.close()
            return

    def _handle_channel_request_then_answer(channel, message):
        """
            paramiko's SSH_MSG_CHANNEL_REQUEST handler, followed by the start of any 'exec' answer.  paramiko
            writes the SSH_MSG_CHANNEL_SUCCESS / FAILURE to the socket before its handler returns, so the answer
            cannot overtake the reply.
        """
        paramiko.Channel._handle_request(channel, message)
        channel.get_transport().server_object.start_exec_answers(channel)
        return

    class LoopbackServerTransport(paramiko.Transport):
        """
            A paramiko server transport that answers 'exec' requests only after replying to them.
        """

        _channel_handler_table = dict(paramiko.Transport._channel_handler_table)
        _channel_handler_table[paramiko.common.MSG_CHANNEL_REQUEST] = _handle_channel_request_then_answer


class LoopbackSshServer:
    """
        A paramiko SSH server on 127.0.0.1.  Each accepted connection gets its own server transport.
    """

    def __init__(self, host_key, authorized_key_blob: bytes, disabled_algorithms=None):
        self.host_key = host_key
        self.authorized_key_blob = authorized_key_blob
        # paramiko's 'disabled_algorithms' for the server side, to play a server with a restricted offer.
        self.disabled_algorithms = disabled_algorithms
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(5)
        self.port = self.listener.getsockname()[1]
        self.transports = []
        self.running = True
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()
        return

    def _accept_loop(self):
        while self.running:
            try:
                connection, _ = self.listener.accept()
            except OSError:
                # The listener was closed by close().
                break

            transport = LoopbackServerTransport(connection, disabled_algorithms=self.disabled_algorithms)
            transport.add_server_key(self.host_key)
            self.transports.append(transport)
            try:
                transport.start_server(server=LoopbackServerInterface(self.authorized_key_blob))
            except Exception:
                # A client that is expected to fail the handshake (for example one that rejects the host
                # key) ends the negotiation; the test asserts on the client side.
                pass
        return

    def close(self):
        self.running = False
        self.listener.close()
        for transport in self.transports:
            transport.close()
        self.thread.join(timeout=5)
        return


@unittest.skipUnless(HAVE_PARAMIKO, "paramiko is needed for the loopback SSH server")
class LoopbackEndToEndTestCase(unittest.TestCase):

    SERVER_KEY_TYPE = "ssh-ed25519"
    # A callable returning paramiko's server side 'disabled_algorithms', or None for paramiko's full offer.
    SERVER_DISABLED_ALGORITHMS = None

    @classmethod
    def setUpClass(cls):
        cls.client_key = SshEd25519Key()

        if cls.SERVER_KEY_TYPE == "ssh-ed25519":
            private_key = ed25519.Ed25519PrivateKey.generate()
            key_text = private_key.private_bytes(encoding=serialization.Encoding.PEM,
                                                 format=serialization.PrivateFormat.OpenSSH,
                                                 encryption_algorithm=serialization.NoEncryption())
            host_key = paramiko.Ed25519Key.from_private_key(io.StringIO(key_text.decode("ascii")))
        else:
            host_key = paramiko.RSAKey.generate(2048)

        cls.host_key_blob = host_key.asbytes()
        disabled_algorithms = None
        if cls.SERVER_DISABLED_ALGORITHMS is not None:
            disabled_algorithms = cls.SERVER_DISABLED_ALGORITHMS()
        cls.server = LoopbackSshServer(host_key, bytes(cls.client_key.as_bytes()),
                                       disabled_algorithms=disabled_algorithms)
        return

    @classmethod
    def tearDownClass(cls):
        cls.server.close()
        return

    def setUp(self):
        self.client = SshClient()
        self.addCleanup(self.client.close)
        return

    def connect(self, **kwargs):
        options = {
            "port": self.server.port,
            "username": USERNAME,
            "look_for_keys": False,
            "allow_agent": False,
            "timeout": 10,
            "auth_timeout": 20,
        }
        options.update(kwargs)
        self.client.connect("127.0.0.1", **options)
        return


class TestLoopbackWithEd25519HostKey(LoopbackEndToEndTestCase):
    """
        MYT-059, MYT-061, MYT-064, MYT-065, MYT-153, MYT-219, MYT-221 against a second implementation.
    """

    def test_password_login_and_command(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.connect(password=PASSWORD)

        transport = self.client.get_transport()
        self.assertEqual(transport.host_key_algorithm, "ssh-ed25519")
        self.assertNotEqual(transport.kex_algorithm, "diffie-hellman-group14-sha1")
        self.assertNotEqual(transport.mac_out_algorithm, "hmac-sha1")

        status, stdout, stderr = ssh_execute_command(self.client, "hello", inactivity_timeout=10,
                                                     inactivity_interval=0.05)

        self.assertEqual(status, 3)
        self.assertEqual(stdout, "ran: hello\n")
        self.assertEqual(stderr, "warning\n")
        return

    def test_public_key_login(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.connect(pkey=self.client_key)

        status, stdout, _ = ssh_execute_command(self.client, "hello", inactivity_timeout=10,
                                                inactivity_interval=0.05)

        self.assertEqual(status, 3)
        self.assertEqual(stdout, "ran: hello\n")
        return

    def test_unauthorized_key_and_wrong_password_fail_with_the_attempts(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())

        with self.assertRaises(SshAuthError) as raised:
            self.connect(pkey=SshEd25519Key(), password="wrong")

        message = str(raised.exception)
        self.assertIn("publickey", message)
        self.assertIn("password", message)
        return

    def test_output_after_the_exit_status_is_complete(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.connect(password=PASSWORD)

        status, stdout, _ = ssh_execute_command(self.client, "status-first", inactivity_timeout=10,
                                                inactivity_interval=0.05)

        self.assertEqual(status, 0)
        self.assertEqual(len(stdout), 100000)
        return

    def test_unknown_host_key_is_rejected(self):
        self.client.set_missing_host_key_policy(RejectPolicy())

        start = time.monotonic()
        with self.assertRaises(SshHostKeyError):
            self.connect(password=PASSWORD)
        elapsed = time.monotonic() - start

        self.assertLess(elapsed, 10, "the rejection should be reported at once, not after a timeout")
        return

    def test_known_host_key_is_accepted_under_reject_policy(self):
        self.client.set_missing_host_key_policy(RejectPolicy())
        self.client.add_host_key("[127.0.0.1]:{}".format(self.server.port), self.host_key_blob)

        self.connect(password=PASSWORD)

        self.assertTrue(self.client.get_transport().is_active())
        return

    def test_changed_host_key_is_rejected_even_when_auto_adding(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        other_blob = bytes(SshEd25519Key().as_bytes())
        self.client.add_host_key("[127.0.0.1]:{}".format(self.server.port), other_blob)

        with self.assertRaisesRegex(SshHostKeyError, "DIFFERENT"):
            self.connect(password=PASSWORD)
        return

    def test_close_ends_the_reader_thread(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.connect(password=PASSWORD)
        transport = self.client.get_transport()
        self.assertTrue(transport.is_alive())

        self.client.close()

        self.assertFalse(transport.is_alive())
        self.assertFalse(transport.is_active())
        return

    def test_sha1_algorithms_can_be_disabled(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        disabled = {
            "kex": ["diffie-hellman-group14-sha1"],
            "keys": ["ssh-rsa"],
            "macs": ["hmac-sha1"],
        }

        self.connect(password=PASSWORD, disabled_algorithms=disabled)

        self.assertTrue(self.client.get_transport().is_active())
        return


class TestLoopbackWithRsaHostKey(LoopbackEndToEndTestCase):
    """
        An RSA host key must be verified with an RFC 8332 SHA-2 signature, not with SHA-1 "ssh-rsa".
    """

    SERVER_KEY_TYPE = "ssh-rsa"

    def test_rsa_host_key_is_verified_with_a_sha2_signature(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.connect(password=PASSWORD)

        transport = self.client.get_transport()
        self.assertIn(transport.host_key_algorithm, ("rsa-sha2-512", "rsa-sha2-256"))
        self.assertIsInstance(transport.host_key, SshRSAKey)

        status, stdout, _ = ssh_execute_command(self.client, "hello", inactivity_timeout=10,
                                                inactivity_interval=0.05)
        self.assertEqual(status, 3)
        self.assertEqual(stdout, "ran: hello\n")
        return


def legacy_sha1_only_server_algorithms() -> dict:
    """
        paramiko's server side 'disabled_algorithms' that leave only the legacy SHA-1 suite: the
        diffie-hellman-group14-sha1 exchange, the "ssh-rsa" host key signature and hmac-sha1.
    """
    keep = {"kex": "diffie-hellman-group14-sha1", "keys": "ssh-rsa", "macs": "hmac-sha1"}
    preferred = {
        "kex": paramiko.Transport._preferred_kex,
        "keys": paramiko.Transport._preferred_keys,
        "macs": paramiko.Transport._preferred_macs,
    }
    disabled = {}
    for category, kept in keep.items():
        disabled[category] = [name for name in preferred[category] if name != kept]
    return disabled


class TestLoopbackWithLegacySha1OnlyServer(LoopbackEndToEndTestCase):
    """
        MYT-221 / D38: the SHA-1 based algorithms are not offered by default; an old server that supports nothing
        else is reached only after the explicit allow_legacy_algorithms=True opt-in.
    """

    SERVER_KEY_TYPE = "ssh-rsa"
    SERVER_DISABLED_ALGORITHMS = staticmethod(legacy_sha1_only_server_algorithms)

    def test_sha1_only_server_is_refused_by_default(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())

        start = time.monotonic()
        with self.assertRaises(ProtocolError) as raised:
            self.connect(password=PASSWORD)
        elapsed = time.monotonic() - start

        message = str(raised.exception)
        self.assertIn("diffie-hellman-group14-sha1", message)
        self.assertIn("allow_legacy_algorithms=True", message)
        self.assertLess(elapsed, 10, "the refusal should be reported at once, not after a timeout")
        return

    def test_sha1_only_server_is_reached_after_the_legacy_opt_in(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.connect(password=PASSWORD, allow_legacy_algorithms=True)

        transport = self.client.get_transport()
        self.assertEqual(transport.kex_algorithm, "diffie-hellman-group14-sha1")
        self.assertEqual(transport.host_key_algorithm, "ssh-rsa")
        self.assertEqual(transport.mac_out_algorithm, "hmac-sha1")
        self.assertEqual(transport.mac_in_algorithm, "hmac-sha1")

        status, stdout, _ = ssh_execute_command(self.client, "hello", inactivity_timeout=10,
                                                inactivity_interval=0.05)
        self.assertEqual(status, 3)
        self.assertEqual(stdout, "ran: hello\n")
        return


if __name__ == '__main__':
    unittest.main()
