import io
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from ccai.protocols.ssh.sshkeys import (
    SshECDSAKey,
    SshEd25519Key,
    SshRSAKey,
    load_private_key,
    load_private_key_file
)

try:
    import bcrypt  # noqa: F401  (cryptography needs it to read or write encrypted OpenSSH keys)
    HAVE_BCRYPT = True
except ImportError:
    HAVE_BCRYPT = False


def openssh_text(private_key, passphrase: bytes = None) -> bytes:
    """
        Serializes a private key in the OpenSSH format, which is what ssh-keygen writes by default.
    """
    encryption = serialization.NoEncryption()
    if passphrase is not None:
        encryption = serialization.BestAvailableEncryption(passphrase)
    text = private_key.private_bytes(encoding=serialization.Encoding.PEM,
                                     format=serialization.PrivateFormat.OpenSSH,
                                     encryption_algorithm=encryption)
    return text


def pem_text(private_key, passphrase: bytes = None) -> bytes:
    encryption = serialization.NoEncryption()
    if passphrase is not None:
        encryption = serialization.BestAvailableEncryption(passphrase)
    text = private_key.private_bytes(encoding=serialization.Encoding.PEM,
                                     format=serialization.PrivateFormat.PKCS8,
                                     encryption_algorithm=encryption)
    return text


class TestPrivateKeyFormats(unittest.TestCase):
    """
        MYT-384: private keys in the OpenSSH format, next to the PEM formats that were already read.
    """

    @classmethod
    def setUpClass(cls):
        cls.ed25519_private = ed25519.Ed25519PrivateKey.generate()
        cls.rsa_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return

    def test_openssh_format_ed25519_key_is_loaded(self):
        text = openssh_text(self.ed25519_private)
        self.assertIn(b"BEGIN OPENSSH PRIVATE KEY", text)

        key = SshEd25519Key.from_private_key(text)

        self.assertEqual(bytes(key.as_bytes()), bytes(SshEd25519Key(key=self.ed25519_private).as_bytes()))
        signature = key.sign(b"data")
        self.assertTrue(key.verify(b"data", signature))
        return

    def test_openssh_format_rsa_key_is_loaded(self):
        text = openssh_text(self.rsa_private)

        key = SshRSAKey.from_private_key(text)

        self.assertEqual(bytes(key.as_bytes()), bytes(SshRSAKey(key=self.rsa_private).as_bytes()))
        return

    def test_openssh_format_is_loaded_from_str_and_file_objects(self):
        # SshBase hands the raw key text of a credential over as a StringIO.
        text = openssh_text(self.ed25519_private).decode("ascii")

        from_str = SshEd25519Key.from_private_key(text)
        from_buffer = SshEd25519Key.from_private_key(io.StringIO(text))

        self.assertEqual(bytes(from_str.as_bytes()), bytes(from_buffer.as_bytes()))
        return

    def test_pem_format_keys_are_still_loaded(self):
        ed_key = SshEd25519Key.from_private_key(pem_text(self.ed25519_private))
        rsa_key = SshRSAKey.from_private_key(pem_text(self.rsa_private))
        encrypted_rsa_key = SshRSAKey.from_private_key(pem_text(self.rsa_private, b"secret"), password="secret")

        self.assertEqual(ed_key.get_name(), "ssh-ed25519")
        self.assertEqual(rsa_key.get_name(), "ssh-rsa")
        self.assertEqual(bytes(encrypted_rsa_key.as_bytes()), bytes(rsa_key.as_bytes()))
        return

    def test_key_class_refuses_a_key_of_the_other_type(self):
        with self.assertRaises(ValueError):
            SshRSAKey.from_private_key(openssh_text(self.ed25519_private))
        with self.assertRaises(ValueError):
            SshEd25519Key.from_private_key(openssh_text(self.rsa_private))
        return

    def test_load_private_key_picks_the_key_class(self):
        ed_key = load_private_key(openssh_text(self.ed25519_private))
        rsa_key = load_private_key(pem_text(self.rsa_private))

        self.assertIsInstance(ed_key, SshEd25519Key)
        self.assertIsInstance(rsa_key, SshRSAKey)
        return

    def test_load_private_key_refuses_an_unsupported_key_type(self):
        # W12 P1 (D60): ECDSA keys on the NIST curves load now (test_load_private_key_reads_ecdsa_keys); a DSA key
        # and an ECDSA key on another curve are still refused.
        dsa_private = dsa.generate_private_key(key_size=2048)
        with self.assertRaisesRegex(ValueError, "Unsupported private key type"):
            load_private_key(pem_text(dsa_private))

        secp256k1_private = ec.generate_private_key(ec.SECP256K1())
        with self.assertRaisesRegex(ValueError, "Unsupported ECDSA curve"):
            load_private_key(pem_text(secp256k1_private))
        return

    def test_load_private_key_reads_ecdsa_keys(self):
        for curve_class, key_type in ((ec.SECP256R1, "ecdsa-sha2-nistp256"), (ec.SECP384R1, "ecdsa-sha2-nistp384"),
                                      (ec.SECP521R1, "ecdsa-sha2-nistp521")):
            private = ec.generate_private_key(curve_class())
            for text in (pem_text(private), openssh_text(private)):
                key = load_private_key(text)
                self.assertIsInstance(key, SshECDSAKey)
                self.assertEqual(key.get_name(), key_type)
                signature = key.sign(b"data")
                self.assertTrue(key.verify(b"data", signature))
        return

    def test_key_file_in_openssh_format_is_loaded(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            key_path = os.path.join(temp_dir, "id_ed25519")
            with open(key_path, "wb") as key_file:
                key_file.write(openssh_text(self.ed25519_private))

            from_class = SshEd25519Key.from_private_key_file(key_path)
            from_loader = load_private_key_file(key_path)

        self.assertEqual(bytes(from_class.as_bytes()), bytes(from_loader.as_bytes()))
        return

    @unittest.skipUnless(HAVE_BCRYPT, "encrypted OpenSSH keys need the 'bcrypt' package")
    def test_encrypted_openssh_key_needs_its_passphrase(self):
        text = openssh_text(self.ed25519_private, b"secret")

        key = SshEd25519Key.from_private_key(text, password="secret")
        self.assertEqual(bytes(key.as_bytes()), bytes(SshEd25519Key(key=self.ed25519_private).as_bytes()))

        # The loader asks for a missing passphrase with a TypeError; SshClient relies on that to retry.
        with self.assertRaises(TypeError):
            SshEd25519Key.from_private_key(text)
        return

    def test_unencrypted_key_with_an_empty_passphrase_is_loaded(self):
        key = SshEd25519Key.from_private_key(openssh_text(self.ed25519_private), password="")
        self.assertEqual(key.get_name(), "ssh-ed25519")
        return


class TestRsaSignatureAlgorithms(unittest.TestCase):
    """
        MYT-061 / MYT-221: an RSA key signs with SHA-1 ("ssh-rsa") or SHA-2 (RFC 8332) depending on the
        negotiated signature algorithm.
    """

    @classmethod
    def setUpClass(cls):
        cls.key = SshRSAKey()
        return

    def test_default_signature_is_still_ssh_rsa(self):
        # test_transport.py::test_kex_exchange_logic verifies a SHA-1 signature without naming an algorithm.
        signature = self.key.sign(b"data")
        self.assertTrue(self.key.verify(b"data", signature))
        self.assertTrue(self.key.verify(b"data", signature, algorithm="ssh-rsa"))
        return

    def test_sha2_signatures_verify_only_with_their_own_algorithm(self):
        for algorithm in ("rsa-sha2-256", "rsa-sha2-512"):
            signature = self.key.sign(b"data", algorithm=algorithm)
            self.assertTrue(self.key.verify(b"data", signature, algorithm=algorithm))
            self.assertFalse(self.key.verify(b"data", signature, algorithm="ssh-rsa"))
            self.assertFalse(self.key.verify(b"other", signature, algorithm=algorithm))
        return

    def test_unknown_algorithm_is_refused(self):
        with self.assertRaises(ValueError):
            self.key.sign(b"data", algorithm="ssh-dss")
        with self.assertRaises(ValueError):
            SshEd25519Key().sign(b"data", algorithm="rsa-sha2-256")
        return


if __name__ == '__main__':
    unittest.main()
