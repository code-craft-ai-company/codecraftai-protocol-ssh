"""
    W12 S1/S2 unit tests: ECDSA keys and public key blobs in sshkeys, server host key loading, the authorized_keys
    helper, the server configuration and aspects, and the default-deny handler.  S2: the session request parsers,
    the port forward bind policy, the connect failure reasons, signal name mapping and terminal modes applied to a
    real pseudo-terminal.  S3: the SFTP configuration, ATTRS encoding and decoding, path decoding, the errno to
    status mapping and the long name format.
"""

import base64
import errno
import os
import signal
import socket
import shutil
import struct
import tempfile
import types
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ccai.errors.exceptions import SemanticError
from ccai.protocols.ssh.sshkeys import (
    SshECDSAKey,
    SshEd25519Key,
    SshRSAKey,
    load_server_host_key,
    load_server_host_key_file,
    public_key_from_blob,
)
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server import (
    SshAuthorizedKeys,
    SshAuthResult,
    SshServerAspects,
    SshServerConfig,
    SshServerHandler,
    PTY_SUPPORTED,
    SshExitSignal,
    SshPtyRequest,
    default_port_forward_bind_address,
    secrets_equal,
)
from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.server.sshauthorizedkeys import match_address_patterns
from ccai.protocols.ssh.server.sshprocesshandler import apply_terminal_modes, ssh_signal_name, ssh_signal_number
from ccai.protocols.ssh.server.sshserverforwarding import connect_failure_reason
from ccai.protocols.ssh.server.sshsftphandler import SshSftpAttributes, format_longname, sftp_status_from_os_error
from ccai.protocols.ssh.server.sshsftpserver import (
    DEFAULT_SFTP_LIMITS,
    SftpBadMessage,
    decode_attributes,
    decode_path,
    encode_attributes,
    encode_path,
)
from ccai.protocols.ssh.server.sshserversession import (
    parse_break_request,
    parse_env_request,
    parse_pty_request,
    parse_signal_request,
    parse_terminal_modes,
    parse_window_change,
)

from ccai_tests.protocols.ssh.server.serverfixture import cached_key


def _line(key, options: str = "", comment: str = "c") -> str:
    blob = base64.b64encode(bytes(key.as_bytes())).decode("ascii")
    prefix = options + " " if options else ""
    rtnval = "{}{} {} {}".format(prefix, key.get_name(), blob, comment)
    return rtnval


class TestEcdsaKeys(unittest.TestCase):

    def test_sign_and_verify_on_each_curve(self):
        for key_type in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
            with self.subTest(key_type=key_type):
                key = SshECDSAKey(key_type=key_type)
                self.assertEqual(key.get_name(), key_type)
                signature = key.sign(b"data")
                self.assertTrue(key.verify(b"data", signature))
                self.assertFalse(key.verify(b"other", signature))
                public = public_key_from_blob(key.as_bytes())
                self.assertIsInstance(public, SshECDSAKey)
                self.assertTrue(public.verify(b"data", signature))
                self.assertEqual(bytes(public.as_bytes()), bytes(key.as_bytes()))
        return

    def test_signature_blob_is_two_mpints(self):
        key = SshECDSAKey(key_type="ecdsa-sha2-nistp256")
        blob = SshPacket(payload=key.sign(b"data"))
        self.assertGreater(blob.get_mpint(), 0)
        self.assertGreater(blob.get_mpint(), 0)
        self.assertEqual(len(blob.remaining), 0)
        return

    def test_malformed_signatures_do_not_verify(self):
        key = SshECDSAKey(key_type="ecdsa-sha2-nistp384")
        good = key.sign(b"data")
        zero = SshPacket()
        zero.add_mpint(0)
        zero.add_mpint(5)
        for signature in (b"", b"\x00\x00\x00\x01", good + b"x", good[:-1], bytes(zero.payload)):
            with self.subTest(signature=signature[:12]):
                self.assertFalse(key.verify(b"data", signature))
        return

    def test_unknown_key_type_is_refused(self):
        with self.assertRaises(Exception):
            SshECDSAKey(key_type="ecdsa-sha2-nistp192")
        return

    def test_key_type_follows_the_curve_of_a_given_key(self):
        key = SshECDSAKey(ec.generate_private_key(ec.SECP521R1()))
        self.assertEqual(key.get_name(), "ecdsa-sha2-nistp521")
        return


class TestPublicKeyFromBlob(unittest.TestCase):

    def test_each_supported_type(self):
        for label in ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"):
            with self.subTest(label=label):
                key = cached_key(label)
                self.assertEqual(public_key_from_blob(key.as_bytes()).get_name(), key.get_name())
        return

    def test_malformed_blobs_are_refused(self):
        ed = bytes(cached_key("ssh-ed25519").as_bytes())
        ecdsa = bytes(cached_key("ecdsa-sha2-nistp256").as_bytes())
        wrong_curve = SshPacket()
        wrong_curve.add_string("ecdsa-sha2-nistp256")
        wrong_curve.add_string("nistp384")
        wrong_curve.add_string(b"\x04" + b"\x01" * 64)
        off_curve = SshPacket()
        off_curve.add_string("ecdsa-sha2-nistp256")
        off_curve.add_string("nistp256")
        off_curve.add_string(b"\x04" + b"\x01" * 64)
        dss = SshPacket()
        dss.add_string("ssh-dss")
        dss.add_mpint(5)
        huge_length = struct.pack(">I", 0xFFFFFFF0) + b"ssh-ed25519"
        for blob in (b"", ed[:-1], ed + b"\x00", ecdsa[:-3], bytes(wrong_curve.payload), bytes(off_curve.payload),
                     bytes(dss.payload), huge_length):
            with self.subTest(blob=blob[:20]):
                with self.assertRaises(ValueError):
                    public_key_from_blob(blob)
        return

    def test_weak_rsa_keys_are_refused(self):
        def rsa_blob(e, n):
            pkt = SshPacket()
            pkt.add_string("ssh-rsa")
            pkt.add_mpint(e)
            pkt.add_mpint(n)
            return bytes(pkt.payload)

        weak = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_numbers()
        public_key_from_blob(rsa_blob(weak.e, weak.n))
        with self.assertRaises(ValueError):
            public_key_from_blob(rsa_blob(1, weak.n))
        with self.assertRaises(ValueError):
            public_key_from_blob(rsa_blob(65537, weak.n >> 200))
        return


class TestLoadServerHostKey(unittest.TestCase):

    def setUp(self):
        self.directory = tempfile.mkdtemp(prefix="ccai-s1-keys-")
        self.addCleanup(shutil.rmtree, self.directory, True)
        return

    def test_each_type_from_openssh_and_pem(self):
        keys = {
            "ed25519": cached_key("ssh-ed25519").private_key,
            "rsa": cached_key("ssh-rsa").private_key,
            "ecdsa": cached_key("ecdsa-sha2-nistp384").private_key,
        }
        for name, private_key in keys.items():
            for label, private_format in (("openssh", serialization.PrivateFormat.OpenSSH),
                                          ("pkcs8", serialization.PrivateFormat.PKCS8)):
                with self.subTest(key=name, format=label):
                    data = private_key.private_bytes(serialization.Encoding.PEM, private_format,
                                                     serialization.NoEncryption())
                    path = os.path.join(self.directory, "{}_{}".format(name, label))
                    with open(path, "wb") as key_file:
                        key_file.write(data)
                    loaded = load_server_host_key_file(path)
                    self.assertEqual(bytes(loaded.as_bytes()),
                                     bytes(load_server_host_key(data).as_bytes()))
                    self.assertTrue(loaded.verify(b"x", loaded.sign(b"x")))
        return

    def test_encrypted_key_needs_its_password(self):
        data = cached_key("ssh-ed25519").private_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
            serialization.BestAvailableEncryption(b"pass-phrase"))
        self.assertEqual(load_server_host_key(data, password=b"pass-phrase").get_name(), "ssh-ed25519")
        with self.assertRaises(Exception):
            load_server_host_key(data)
        return

    def test_unsupported_key_is_refused(self):
        from cryptography.hazmat.primitives.asymmetric import dsa
        data = dsa.generate_private_key(1024).private_bytes(serialization.Encoding.PEM,
                                                            serialization.PrivateFormat.PKCS8,
                                                            serialization.NoEncryption())
        with self.assertRaises(Exception):
            load_server_host_key(data)
        return


class TestAuthorizedKeys(unittest.TestCase):

    def test_plain_lines_and_comments(self):
        keys = SshAuthorizedKeys()
        ed = cached_key("ssh-ed25519/user")
        ecdsa = cached_key("ecdsa-sha2-nistp256/user")
        keys.add_text("# comment\n\n{}\n  {}  \n".format(_line(ed), _line(ecdsa)))
        self.assertEqual(len(keys), 2)
        self.assertEqual(keys.refused, [])
        self.assertEqual(keys.check(ed, "127.0.0.1"), SshAuthResult.SUCCESS)
        self.assertEqual(keys.check(ecdsa), SshAuthResult.SUCCESS)
        self.assertEqual(keys.check(cached_key("ssh-ed25519/stranger")), SshAuthResult.DENIED)
        return

    def test_unknown_options_refuse_the_key(self):
        key = cached_key("ssh-ed25519/user")
        for options in ('command="/bin/true"', 'environment="A=B"', "permitopen=\"h:1\"", "cert-authority",
                        "principals=\"x\"", "no-touch-required", "tunnel=\"1\"", "frobnicate"):
            with self.subTest(options=options):
                keys = SshAuthorizedKeys()
                with self.assertLogs("ccai.protocols.ssh.server", level="WARNING"):
                    self.assertIsNone(keys.add_line(_line(key, options)))
                self.assertEqual(len(keys), 0)
                self.assertEqual(len(keys.refused), 1)
                self.assertEqual(keys.check(key), SshAuthResult.DENIED)
        return

    def test_understood_options(self):
        key = cached_key("ssh-ed25519/user")
        keys = SshAuthorizedKeys()
        entry = keys.add_line(_line(key, 'restrict,no-pty,from="10.0.0.0/8,127.0.0.1",expiry-time="29991231"'))
        self.assertIsNotNone(entry)
        self.assertEqual(entry.restrictions, frozenset(["restrict", "no-pty"]))
        connection = types.SimpleNamespace(pending_restrictions=frozenset())
        self.assertEqual(keys.check(key, "127.0.0.1", connection=connection), SshAuthResult.SUCCESS)
        self.assertEqual(connection.pending_restrictions, frozenset(["restrict", "no-pty"]))
        self.assertEqual(keys.check(key, "10.2.3.4", connection=connection), SshAuthResult.SUCCESS)
        self.assertEqual(keys.check(key, "192.168.1.1", connection=connection), SshAuthResult.DENIED)
        self.assertEqual(keys.check(key, None, connection=connection), SshAuthResult.DENIED)
        return

    def test_restricted_line_without_connection_is_refused(self):
        # D2 (user, W12 S2): restrictions that cannot be enforced refuse the key instead of being dropped.
        key = cached_key("ssh-ed25519/user")
        plain = cached_key("ecdsa-sha2-nistp256/user")
        keys = SshAuthorizedKeys()
        keys.add_text("{}\n{}\n".format(_line(key, "no-port-forwarding"), _line(plain)))
        with self.assertLogs("ccai.protocols.ssh.server", level="WARNING") as captured:
            self.assertEqual(keys.check(key, "127.0.0.1"), SshAuthResult.DENIED)
        self.assertIn("refused", "\n".join(captured.output))
        self.assertEqual(keys.check(plain, "127.0.0.1"), SshAuthResult.SUCCESS)
        return

    def test_expired_key(self):
        key = cached_key("ssh-ed25519/user")
        keys = SshAuthorizedKeys()
        entry = keys.add_line(_line(key, 'expiry-time="20000101Z"'))
        self.assertEqual(keys.check(key), SshAuthResult.DENIED)
        self.assertFalse(entry.permits(None, now=946684800 + 1))
        self.assertTrue(entry.permits(None, now=946684800 - 86400))
        return

    def test_malformed_lines_are_refused(self):
        key = cached_key("ssh-ed25519/user")
        rsa_key = cached_key("ssh-rsa/user")
        blob = base64.b64encode(bytes(key.as_bytes())).decode("ascii")
        lines = [
            "@cert-authority {}".format(_line(key)),
            "ssh-dss AAAAB3NzaC1kc3M= x",
            "sk-ssh-ed25519@openssh.com AAAA x",
            "ssh-ed25519 not*base64",
            "ssh-ed25519",
            "ssh-rsa {} type-mismatch".format(blob),
            'from="127.0.0.1 {}'.format(_line(key)),
            "from=127.0.0.1 {}".format(_line(key)),
            'expiry-time="tomorrow" {}'.format(_line(key)),
            "ssh-ed25519 {}".format(base64.b64encode(bytes(rsa_key.as_bytes())).decode("ascii")),
        ]
        keys = SshAuthorizedKeys()
        with self.assertLogs("ccai.protocols.ssh.server", level="WARNING"):
            for line in lines:
                keys.add_line(line)
        self.assertEqual(len(keys), 0)
        self.assertEqual(len(keys.refused), len(lines))
        return

    def test_load_file(self):
        directory = tempfile.mkdtemp(prefix="ccai-s1-ak-")
        self.addCleanup(shutil.rmtree, directory, True)
        path = os.path.join(directory, "authorized_keys")
        key = cached_key("ecdsa-sha2-nistp521/user")
        with open(path, "w", encoding="ascii") as keys_file:
            keys_file.write(_line(key) + "\n" + "bogus line\n")
        keys = SshAuthorizedKeys()
        with self.assertLogs("ccai.protocols.ssh.server", level="WARNING"):
            keys.load(path)
        self.assertEqual(len(keys), 1)
        self.assertEqual(keys.refused[0][0], path + ":2")
        return

    def test_address_patterns(self):
        cases = [
            ("127.0.0.1", ["127.0.0.1"], True),
            ("127.0.0.1", ["127.0.0.*"], True),
            ("127.0.0.12", ["127.0.0.?"], False),
            ("10.1.2.3", ["10.0.0.0/8"], True),
            ("10.1.2.3", ["!10.1.2.3", "10.0.0.0/8"], False),
            ("10.1.2.4", ["!10.1.2.3", "10.0.0.0/8"], True),
            ("::1", ["::1"], True),
            ("192.168.0.1", ["10.0.0.0/8"], False),
            ("192.168.0.1", ["*"], True),
            ("192.168.0.1", ["10.0.0.0/33"], False),
        ]
        for address, patterns, expected in cases:
            with self.subTest(address=address, patterns=patterns):
                self.assertEqual(match_address_patterns(address, patterns), expected)
        return

    def test_repr_has_no_key_material(self):
        key = cached_key("ssh-ed25519/user")
        entry = SshAuthorizedKeys().add_line(_line(key))
        self.assertNotIn(base64.b64encode(bytes(key.as_bytes())).decode("ascii")[:20], repr(entry))
        return


class TestServerConfig(unittest.TestCase):

    def test_defaults(self):
        config = SshServerConfig()
        self.assertEqual((config.max_connections, config.max_channels_per_connection, config.max_packet_size,
                          config.window_size, config.max_auth_attempts, config.allow_legacy_algorithms),
                         (10, 10, 32768, 2 * 1024 * 1024, 6, False))
        aspects = SshServerAspects()
        self.assertEqual((aspects.auth_timeout, aspects.send_timeout, aspects.shutdown_timeout), (120.0, 300.0, 10.0))
        self.assertEqual((config.max_environment_variables, config.max_remote_forwards), (128, 10))
        self.assertEqual((aspects.connect_timeout, aspects.channel_open_timeout), (10.0, 30.0))
        return

    def test_invalid_values(self):
        for options in ({"max_connections": 0}, {"max_connections": "3"}, {"max_packet_size": 100},
                        {"window_size": 1000}, {"max_auth_attempts": 0}, {"allow_legacy_algorithms": "yes"},
                        {"disabled_algorithms": {"compression": ["zlib"]}}, {"max_channels_per_connection": True}):
            with self.subTest(options=options):
                with self.assertRaises(SemanticError):
                    SshServerConfig(**options)
        for options in ({"max_environment_variables": -1}, {"max_remote_forwards": 10001},
                        {"max_remote_forwards": "2"}):
            with self.subTest(options=options):
                with self.assertRaises(SemanticError):
                    SshServerConfig(**options)
        for options in ({"auth_timeout": 0}, {"send_timeout": -1}, {"shutdown_timeout": "x"},
                        {"connect_timeout": 0}, {"channel_open_timeout": -5}):
            with self.subTest(options=options):
                with self.assertRaises(SemanticError):
                    SshServerAspects(**options)
        return

    def test_frozen(self):
        config = SshServerConfig()
        with self.assertRaises(Exception):
            config.max_connections = 99
        aspects = SshServerAspects()
        with self.assertRaises(Exception):
            aspects.auth_timeout = 1
        return


class TestDefaultHandler(unittest.TestCase):

    def test_everything_is_denied(self):
        handler = SshServerHandler()
        key = cached_key("ssh-ed25519/user")
        self.assertIsNone(handler.get_banner())
        self.assertEqual(list(handler.get_allowed_auths("root")), [])
        self.assertEqual(handler.check_auth_publickey("root", key), SshAuthResult.DENIED)
        self.assertEqual(handler.check_auth_password("root", "pw"), SshAuthResult.DENIED)
        self.assertEqual(handler.check_auth_password_change("root", "a", "b"), SshAuthResult.DENIED)
        self.assertEqual(handler.check_auth_keyboard_interactive("root", ["x"]), SshAuthResult.DENIED)
        self.assertNotEqual(handler.start_auth_keyboard_interactive("root", ""), SshAuthResult.SUCCESS)
        self.assertFalse(handler.check_channel_open("session", None))
        self.assertFalse(handler.check_channel_exec_request(None, b"ls"))
        with self.assertRaises(NotImplementedError):
            handler.run_exec_request(None, b"ls")
        pty = SshPtyRequest("xterm", 80, 24, 0, 0, {})
        self.assertFalse(handler.check_channel_shell_request(None))
        self.assertFalse(handler.check_channel_pty_request(None, pty))
        self.assertFalse(handler.check_channel_window_change_request(None, 80, 24, 0, 0))
        self.assertFalse(handler.check_channel_env_request(None, "LANG", "C"))
        self.assertFalse(handler.check_channel_signal_request(None, "TERM"))
        self.assertFalse(handler.check_channel_break_request(None, 100))
        self.assertFalse(handler.check_channel_direct_tcpip_request(None, ("127.0.0.1", 22), ("127.0.0.1", 1)))
        self.assertFalse(handler.check_port_forward_request("127.0.0.1", 0))
        with self.assertRaises(NotImplementedError):
            handler.run_shell_request(None)
        self.assertEqual(handler.get_port_forward_bind_address("localhost"), "127.0.0.1")
        self.assertIsNone(handler.get_port_forward_bind_address("192.0.2.1"))
        return

    def test_secrets_equal(self):
        self.assertTrue(secrets_equal("abc", "abc"))
        self.assertTrue(secrets_equal(b"abc", "abc"))
        self.assertFalse(secrets_equal("abc", "abd"))
        self.assertFalse(secrets_equal("abc", "abcd"))
        self.assertFalse(secrets_equal("abc", None))
        self.assertFalse(secrets_equal(None, None))
        self.assertTrue(secrets_equal("päss", "päss"))
        return

    def test_host_key_reprs_have_no_private_material(self):
        for key in (SshEd25519Key(), SshRSAKey(), SshECDSAKey()):
            with self.subTest(key=key.get_name()):
                self.assertNotIn("PRIVATE", repr(key))
        return


def _packet(*values) -> SshPacket:
    """
        A request body to parse: ints are uint32, str and bytes are SSH strings.
    """
    pkt = SshPacket()
    for value in values:
        if isinstance(value, int):
            pkt.add_uint32(value)
        else:
            pkt.add_string(value)
    rtnval = SshPacket(payload=bytes(pkt.payload))
    return rtnval


def _modes(*pairs, end: bool = True) -> bytes:
    rtnval = b"".join(bytes([opcode]) + struct.pack(">I", value) for opcode, value in pairs)
    if end:
        rtnval += b"\x00"
    return rtnval


class TestSessionParsers(unittest.TestCase):

    def test_terminal_modes(self):
        self.assertEqual(parse_terminal_modes(b""), {})
        self.assertEqual(parse_terminal_modes(_modes((53, 1), (1, 3))), {53: 1, 1: 3})
        # TTY_OP_END is optional; an opcode of 160 or more ends the parsing.
        self.assertEqual(parse_terminal_modes(_modes((53, 0), end=False)), {53: 0})
        self.assertEqual(parse_terminal_modes(_modes((53, 0), end=False) + b"\xa0\x01"), {53: 0})
        self.assertEqual(parse_terminal_modes(_modes((53, 0)) + b"garbage"), {53: 0})
        self.assertIsNone(parse_terminal_modes(b"\x35\x00\x00"))
        self.assertIsNone(parse_terminal_modes(_modes((53, 0), end=False) * 1000))
        return

    def test_pty_request(self):
        pty = parse_pty_request(_packet("xterm", 80, 24, 640, 480, _modes((53, 0))))
        self.assertEqual(pty, SshPtyRequest("xterm", 80, 24, 640, 480, {53: 0}))
        self.assertEqual(parse_pty_request(_packet("", 0, 0, 0, 0, b"")).term, "")
        for values in (("xterm", 0x10000, 24, 0, 0, b""), ("xterm", 80, 24, 0, 0xFFFFFFFF, b""),
                       ("x" * 257, 80, 24, 0, 0, b""), ("a b", 80, 24, 0, 0, b""), (b"\xff", 80, 24, 0, 0, b""),
                       ("xterm", 80, 24, 0, 0, b"\x35")):
            with self.subTest(values=values[:2]):
                self.assertIsNone(parse_pty_request(_packet(*values)))
        with self.assertRaises(Exception):
            parse_pty_request(_packet("xterm", 80, 24, 0, 0, b"", 1))
        with self.assertRaises(Exception):
            parse_pty_request(_packet("xterm", 80, 24))
        return

    def test_window_change(self):
        self.assertEqual(parse_window_change(_packet(1, 2, 3, 4)), (1, 2, 3, 4))
        self.assertIsNone(parse_window_change(_packet(0x10000, 2, 3, 4)))
        with self.assertRaises(Exception):
            parse_window_change(_packet(1, 2, 3, 4, 5))
        with self.assertRaises(Exception):
            parse_window_change(_packet(1, 2, 3))
        return

    def test_env_request(self):
        self.assertEqual(parse_env_request(_packet("LC_ALL", "C.UTF-8")), ("LC_ALL", "C.UTF-8"))
        self.assertEqual(parse_env_request(_packet("_x1", "")), ("_x1", ""))
        for name, value in (("1X", "v"), ("A=B", "v"), ("", "v"), ("N" * 257, "v"), ("OK", "a\x00b"),
                            ("OK", "v" * (32 * 1024 + 1)), ("OK", b"\xc3")):
            with self.subTest(name=name[:10]):
                self.assertIsNone(parse_env_request(_packet(name, value)))
        with self.assertRaises(Exception):
            parse_env_request(_packet("A", "b", "c"))
        return

    def test_signal_request(self):
        for name in ("TERM", "KILL", "USR2", "INFO@example.org", "WINCH@openssh.com"):
            self.assertEqual(parse_signal_request(_packet(name)), name)
        for name in ("SIGTERM", "term", "", "WINCH", "x" * 65, "a@", "@b", "a b@c"):
            with self.subTest(name=name[:10]):
                self.assertIsNone(parse_signal_request(_packet(name)))
        with self.assertRaises(Exception):
            parse_signal_request(_packet("TERM", 1))
        return

    def test_break_request(self):
        self.assertEqual(parse_break_request(_packet(0)), 0)
        self.assertEqual(parse_break_request(_packet(500)), 500)
        self.assertEqual(parse_break_request(_packet(0xFFFFFFFF)), 3000)
        with self.assertRaises(Exception):
            parse_break_request(_packet(1, 2))
        return

    def test_exit_signal_defaults(self):
        self.assertEqual(SshExitSignal("TERM"), SshExitSignal("TERM", False, "", ""))
        return


class TestForwardingHelpers(unittest.TestCase):

    def test_default_bind_policy(self):
        for address in ("", "0.0.0.0", "::", "*", "localhost", "LOCALHOST", "127.0.0.1"):
            with self.subTest(address=address):
                self.assertEqual(default_port_forward_bind_address(address), "127.0.0.1")
        self.assertEqual(default_port_forward_bind_address("127.0.0.2"), "127.0.0.2")
        self.assertEqual(default_port_forward_bind_address("::1"), "::1")
        for address in ("192.0.2.1", "10.0.0.1", "2001:db8::1", "example.com", "localhost.example.com"):
            with self.subTest(address=address):
                self.assertIsNone(default_port_forward_bind_address(address))
        return

    def test_connect_failure_reasons(self):
        self.assertEqual(connect_failure_reason(socket.timeout())[0], sshconstants.SSH_OPEN_CONNECT_FAILED)
        self.assertEqual(connect_failure_reason(socket.gaierror(-2, "x"))[0], sshconstants.SSH_OPEN_CONNECT_FAILED)
        refused = connect_failure_reason(ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"))
        self.assertEqual(refused, (sshconstants.SSH_OPEN_CONNECT_FAILED, "Connection refused"))
        self.assertEqual(connect_failure_reason(OSError(errno.EMFILE, "Too many open files"))[0],
                         sshconstants.SSH_OPEN_RESOURCE_SHORTAGE)
        self.assertEqual(connect_failure_reason(ValueError("odd"))[0], sshconstants.SSH_OPEN_CONNECT_FAILED)
        return


class TestProcessHandlerHelpers(unittest.TestCase):

    def test_signal_names(self):
        self.assertEqual(ssh_signal_number("TERM"), int(signal.SIGTERM))
        self.assertIsNone(ssh_signal_number("SIGTERM"))
        self.assertIsNone(ssh_signal_number("WINCH@openssh.com"))
        self.assertEqual(ssh_signal_name(int(signal.SIGTERM)), "TERM")
        if hasattr(signal, "SIGWINCH"):
            self.assertEqual(ssh_signal_name(int(signal.SIGWINCH)), "SIG@openssh.com")
        return

    @unittest.skipIf(not PTY_SUPPORTED, "Pseudo-terminals are POSIX only.")
    def test_terminal_modes_on_a_pty(self):
        import pty
        import termios
        master, slave = pty.openpty()
        try:
            apply_terminal_modes(slave, {sshconstants.ECHO: 0, sshconstants.ICANON: 1, sshconstants.VINTR: 2,
                                         sshconstants.VQUIT: 255, 200: 1, sshconstants.TTY_OP_ISPEED: 9600})
            attributes = termios.tcgetattr(slave)
            self.assertEqual(attributes[3] & termios.ECHO, 0)
            self.assertNotEqual(attributes[3] & termios.ICANON, 0)
            vintr = attributes[6][termios.VINTR]
            self.assertEqual(vintr if isinstance(vintr, int) else vintr[0], 2)
            apply_terminal_modes(slave, {sshconstants.ECHO: 1})
            self.assertNotEqual(termios.tcgetattr(slave)[3] & termios.ECHO, 0)
        finally:
            os.close(master)
            os.close(slave)
        return



class TestSftpUnits(unittest.TestCase):

    def test_sftp_config(self):
        config = SshServerConfig()
        self.assertEqual(config.sftp_limits, DEFAULT_SFTP_LIMITS)
        self.assertEqual((config.sftp_max_handles, config.sftp_max_packet_length, config.sftp_max_read_length),
                         (64, 256 * 1024, 255 * 1024))
        config = SshServerConfig(sftp_max_handles=3, sftp_max_packet_length=100000, sftp_max_read_length=50000)
        self.assertEqual((config.sftp_limits.max_handles, config.sftp_limits.max_packet_length,
                          config.sftp_limits.max_read_length), (3, 100000, 50000))
        self.assertIn("sftp_max_handles=3", repr(config))
        for options in ({"sftp_max_handles": 0}, {"sftp_max_handles": "4"}, {"sftp_max_handles": 100001},
                        {"sftp_max_packet_length": 33999}, {"sftp_max_packet_length": 16 * 1024 * 1024 + 1},
                        {"sftp_max_read_length": 1023}, {"sftp_max_read_length": 256 * 1024},
                        {"sftp_max_packet_length": 40000, "sftp_max_read_length": 39500}):
            with self.subTest(options=options):
                with self.assertRaises(SemanticError):
                    SshServerConfig(**options)
        return

    def test_attributes_round_trip(self):
        full = SshSftpAttributes(size=1 << 40, uid=1000, gid=100, permissions=0o100644, atime=1, mtime=2,
                                 extended=[(b"name@example.com", b"value")])
        for attributes in (SshSftpAttributes(), full, SshSftpAttributes(size=0), SshSftpAttributes(permissions=0)):
            with self.subTest(attributes=attributes):
                self.assertEqual(decode_attributes(SshPacket(payload=encode_attributes(attributes))), attributes)
        self.assertEqual(encode_attributes(None), b"\x00\x00\x00\x00")
        # uid without gid, atime without mtime: neither pair is sent.
        self.assertEqual(encode_attributes(SshSftpAttributes(uid=1, atime=1)), b"\x00\x00\x00\x00")
        # Undefined flag bits carry no data and are ignored.
        self.assertEqual(decode_attributes(SshPacket(payload=struct.pack(">I", 0x00FF0000))), SshSftpAttributes())
        return

    def test_malformed_attributes(self):
        for payload in (b"", b"\x00\x00", struct.pack(">I", 1) + b"\x00" * 7, struct.pack(">I", 4) + b"\x00\x00",
                        struct.pack(">II", 0x80000000, 0xFFFFFFFF),
                        struct.pack(">II", 0x80000000, 2) + struct.pack(">I", 0) * 3,
                        struct.pack(">III", 0x80000000, 1, 100)):
            with self.subTest(payload=payload):
                with self.assertRaises(SftpBadMessage):
                    decode_attributes(SshPacket(payload=payload))
        return

    def test_attributes_from_stat(self):
        result = os.stat_result((0o100600, 1, 2, 1, 1000, 100, 42, 5.9, 6.9, 7.0))
        self.assertEqual(SshSftpAttributes.from_stat(result),
                         SshSftpAttributes(size=42, uid=1000, gid=100, permissions=0o100600, atime=5, mtime=6))
        return

    def test_paths(self):
        self.assertEqual(decode_path("caf\u00e9".encode("utf-8")), "caf\u00e9")
        self.assertEqual(encode_path(decode_path(b"raw-\xff")), b"raw-\xff")
        with self.assertRaises(SftpBadMessage):
            decode_path(b"a\x00b")
        return

    def test_status_from_os_error(self):
        cases = ((errno.ENOENT, sshconstants.SSH_FX_NO_SUCH_FILE), (errno.ENOTDIR, sshconstants.SSH_FX_NO_SUCH_FILE),
                 (errno.ELOOP, sshconstants.SSH_FX_NO_SUCH_FILE), (errno.EBADF, sshconstants.SSH_FX_NO_SUCH_FILE),
                 (errno.EACCES, sshconstants.SSH_FX_PERMISSION_DENIED),
                 (errno.EPERM, sshconstants.SSH_FX_PERMISSION_DENIED),
                 (errno.ENAMETOOLONG, sshconstants.SSH_FX_BAD_MESSAGE), (errno.EINVAL, sshconstants.SSH_FX_BAD_MESSAGE),
                 (errno.ENOSYS, sshconstants.SSH_FX_OP_UNSUPPORTED), (errno.EEXIST, sshconstants.SSH_FX_FAILURE),
                 (errno.ENOSPC, sshconstants.SSH_FX_FAILURE))
        for number, code in cases:
            with self.subTest(errno=errno.errorcode[number]):
                status = sftp_status_from_os_error(OSError(number, os.strerror(number), "/secret/name"))
                self.assertEqual(status, (code, os.strerror(number)))
                self.assertNotIn("secret", status[1])
        self.assertEqual(sftp_status_from_os_error(OSError("no errno"))[0], sshconstants.SSH_FX_FAILURE)
        return

    def test_format_longname(self):
        now = 1_800_000_000
        recent = SshSftpAttributes(size=1234, uid=1000, gid=100, permissions=0o100644, mtime=now - 3600)
        line = format_longname("file.txt", recent, links=2, owner="alice", group="staff", now=now)
        fields = line.split()
        self.assertEqual(fields[:5], ["-rw-r--r--", "2", "alice", "staff", "1234"])
        self.assertRegex(line, r" \d\d:\d\d file\.txt$")
        old = SshSftpAttributes(size=0, uid=7, gid=8, permissions=0o040755, mtime=now - 400 * 86400)
        line = format_longname("dir", old, now=now)
        self.assertTrue(line.startswith("drwxr-xr-x   1 7        8 "), line)
        self.assertRegex(line, r"  20\d\d dir$")
        special = SshSftpAttributes(permissions=0o120777 | 0o4000, mtime=now)
        self.assertTrue(format_longname("l", special, now=now).startswith("lrwsrwxrwx"))
        self.assertTrue(format_longname("n", SshSftpAttributes(), now=now).startswith("?---------"))
        return


if __name__ == "__main__":
    unittest.main()
