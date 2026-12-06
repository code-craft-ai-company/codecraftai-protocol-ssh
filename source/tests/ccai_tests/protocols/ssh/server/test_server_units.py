"""
    W12 S1 unit tests: ECDSA keys and public key blobs in sshkeys, server host key loading, the authorized_keys
    helper, the server configuration and aspects, and the default-deny handler.
"""

import base64
import os
import shutil
import struct
import tempfile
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
    secrets_equal,
)
from ccai.protocols.ssh.server.sshauthorizedkeys import match_address_patterns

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
        self.assertEqual(keys.check(key, "127.0.0.1"), SshAuthResult.SUCCESS)
        self.assertEqual(keys.check(key, "10.2.3.4"), SshAuthResult.SUCCESS)
        self.assertEqual(keys.check(key, "192.168.1.1"), SshAuthResult.DENIED)
        self.assertEqual(keys.check(key, None), SshAuthResult.DENIED)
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
        return

    def test_invalid_values(self):
        for options in ({"max_connections": 0}, {"max_connections": "3"}, {"max_packet_size": 100},
                        {"window_size": 1000}, {"max_auth_attempts": 0}, {"allow_legacy_algorithms": "yes"},
                        {"disabled_algorithms": {"compression": ["zlib"]}}, {"max_channels_per_connection": True}):
            with self.subTest(options=options):
                with self.assertRaises(SemanticError):
                    SshServerConfig(**options)
        for options in ({"auth_timeout": 0}, {"send_timeout": -1}, {"shutdown_timeout": "x"}):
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


if __name__ == "__main__":
    unittest.main()
