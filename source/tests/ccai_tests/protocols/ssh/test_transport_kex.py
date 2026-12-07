import hashlib
import os
import socket
import threading
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ed25519, padding, rsa, x25519
from cryptography.hazmat.backends import default_backend

from ccai.errors.exceptions import ProtocolError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshkeys import SshEd25519Key, SshRSAKey
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshtransport import (
    SshTransport,
    PREFERRED_MAC_ALGORITHMS,
    REKEY_BYTES,
    REKEY_PACKETS
)

SHA1_KEX = "diffie-hellman-group14-sha1"


class FakeKexServer:
    """
        Plays the server side of a key exchange for the transport's handler methods: builds the server's
        SSH_MSG_KEXINIT and the reply to the client's first key exchange message, computed independently of
        the transport with the ``cryptography`` primitives.
    """

    def __init__(self, kex=("curve25519-sha256",), host_key_algorithms=("ssh-ed25519",), ciphers=("aes256-ctr",),
                 macs=("hmac-sha2-256",)):
        self.kex = list(kex)
        self.host_key_algorithms = list(host_key_algorithms)
        self.ciphers = list(ciphers)
        self.macs = list(macs)
        self.ed25519_key = ed25519.Ed25519PrivateKey.generate()
        self._rsa_key = None
        self.kexinit_bytes = None
        return

    @property
    def rsa_key(self):
        # Generated on first use: most tests only need the Ed25519 key.
        if self._rsa_key is None:
            self._rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return self._rsa_key

    def kexinit(self) -> SshPacket:
        """
            Builds the server's SSH_MSG_KEXINIT shaped as it arrives off the wire (message number first).
        """
        pkt = SshPacket(sshconstants.SSH_MSG_KEXINIT)
        pkt.add_bytes(os.urandom(16))
        pkt.add_name_list(self.kex)
        pkt.add_name_list(self.host_key_algorithms)
        pkt.add_name_list(self.ciphers)
        pkt.add_name_list(self.ciphers)
        pkt.add_name_list(self.macs)
        pkt.add_name_list(self.macs)
        pkt.add_name_list(["none"])
        pkt.add_name_list(["none"])
        pkt.add_name_list([""])
        pkt.add_name_list([""])
        pkt.add_boolean(False)
        pkt.add_uint32(0)
        self.kexinit_bytes = pkt.to_bytes()
        return SshPacket(payload=self.kexinit_bytes)

    def host_key_blob(self, signature_algorithm: str) -> bytes:
        blob = SshPacket()
        if signature_algorithm == "ssh-ed25519":
            public_bytes = self.ed25519_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
            blob.add_string("ssh-ed25519")
            blob.add_string(public_bytes)
        else:
            numbers = self.rsa_key.public_key().public_numbers()
            blob.add_string("ssh-rsa")
            blob.add_mpint(numbers.e)
            blob.add_mpint(numbers.n)
        return bytes(blob.payload)

    def signature_blob(self, signature_algorithm: str, exchange_hash: bytes) -> bytes:
        if signature_algorithm == "ssh-ed25519":
            signature = self.ed25519_key.sign(exchange_hash)
        elif signature_algorithm == "rsa-sha2-256":
            signature = self.rsa_key.sign(exchange_hash, padding.PKCS1v15(), hashes.SHA256())
        elif signature_algorithm == "rsa-sha2-512":
            signature = self.rsa_key.sign(exchange_hash, padding.PKCS1v15(), hashes.SHA512())
        else:
            signature = self.rsa_key.sign(exchange_hash, padding.PKCS1v15(), hashes.SHA1())

        blob = SshPacket()
        blob.add_string(signature_algorithm)
        blob.add_string(signature)
        return bytes(blob.payload)

    def ecdh_reply(self, transport: SshTransport, client_public: bytes, signature_algorithm: str = "ssh-ed25519"):
        """
            Builds SSH_MSG_KEX_ECDH_REPLY for curve25519-sha256 (RFC 8731).

            :returns: A tuple of the reply packet (wire shaped), the shared secret K and the exchange hash H.
        """
        server_private = x25519.X25519PrivateKey.generate()
        server_public = server_private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
        shared = server_private.exchange(x25519.X25519PublicKey.from_public_bytes(client_public))
        shared_k = int.from_bytes(shared, byteorder='big')

        key_blob = self.host_key_blob(signature_algorithm)

        h_pkt = SshPacket()
        h_pkt.add_string(transport.local_version)
        h_pkt.add_string(transport.remote_version)
        h_pkt.add_string(transport.client_kex_init_payload)
        h_pkt.add_string(self.kexinit_bytes)
        h_pkt.add_string(key_blob)
        h_pkt.add_string(client_public)
        h_pkt.add_string(server_public)
        h_pkt.add_mpint(shared_k)
        exchange_hash = hashlib.sha256(bytes(h_pkt.payload)).digest()

        reply = SshPacket(sshconstants.SSH_MSG_KEX_ECDH_REPLY)
        reply.add_string(key_blob)
        reply.add_string(server_public)
        reply.add_string(self.signature_blob(signature_algorithm, exchange_hash))
        return SshPacket(payload=reply.to_bytes()), shared_k, exchange_hash

    def dh_reply(self, transport: SshTransport, client_e: int, signature_algorithm: str = "rsa-sha2-256",
                 hash_name: str = "sha256", signed_as: str = None):
        """
            Builds SSH_MSG_KEXDH_REPLY for a diffie-hellman-group14 exchange.

            :param signed_as: The algorithm the signature is actually made and labelled with, when the test
                              wants it to differ from the negotiated ``signature_algorithm``.

            :returns: A tuple of the reply packet (wire shaped), the shared secret K and the exchange hash H.
        """
        parameter_numbers = transport.dh_parameters.parameter_numbers()
        server_private = transport.dh_parameters.generate_private_key()
        server_f = server_private.public_key().public_numbers().y
        client_public = dh.DHPublicNumbers(client_e, parameter_numbers).public_key(default_backend())
        shared = server_private.exchange(client_public)
        shared_k = int.from_bytes(shared, byteorder='big')

        key_blob = self.host_key_blob(signature_algorithm)

        h_pkt = SshPacket()
        h_pkt.add_string(transport.local_version)
        h_pkt.add_string(transport.remote_version)
        h_pkt.add_string(transport.client_kex_init_payload)
        h_pkt.add_string(self.kexinit_bytes)
        h_pkt.add_string(key_blob)
        h_pkt.add_mpint(client_e)
        h_pkt.add_mpint(server_f)
        h_pkt.add_mpint(shared_k)
        exchange_hash = hashlib.new(hash_name, bytes(h_pkt.payload)).digest()

        if signed_as is None:
            signed_as = signature_algorithm

        reply = SshPacket(sshconstants.SSH_MSG_KEXDH_REPLY)
        reply.add_string(key_blob)
        reply.add_mpint(server_f)
        reply.add_string(self.signature_blob(signed_as, exchange_hash))
        return SshPacket(payload=reply.to_bytes()), shared_k, exchange_hash


class TransportKexTestCase(unittest.TestCase):
    """
        Drives the key exchange handlers of a transport step by step, as test_transport.py does, with every
        message the transport writes recorded before it is encrypted.
    """

    def setUp(self):
        self.mock_sock = MagicMock(spec=socket.socket)
        self.transport = SshTransport(self.mock_sock)
        self.transport.remote_version = "SSH-2.0-Srv"
        self.transport.hostname = "srv"
        # Host-key trust is delegated to the client; accept the key for these tests.
        self.transport.host_key_verifier = lambda hostname, key_type, blob: True

        self.sent = []
        original_write = self.transport._write_payload_locked

        def recording_write(payload):
            self.sent.append(bytes(payload))
            original_write(payload)
            return

        self.transport._write_payload_locked = recording_write
        return

    def sent_ids(self) -> list:
        ids = [payload[0] for payload in self.sent]
        return ids

    def last_sent_of_type(self, message_id: int) -> SshPacket:
        matches = [payload for payload in self.sent if payload[0] == message_id]
        self.assertGreater(len(matches), 0, "no message {} was sent".format(message_id))
        pkt = SshPacket(payload=matches[-1])
        pkt.get_byte()
        return pkt

    def offered_lists(self) -> list:
        kexinit = self.last_sent_of_type(sshconstants.SSH_MSG_KEXINIT)
        kexinit.get_bytes(16)
        lists = [kexinit.get_name_list() for _ in range(10)]
        return lists

    def run_ecdh_exchange(self, server: FakeKexServer):
        """
            Plays a complete curve25519-sha256 exchange: server KEXINIT, reply and NEWKEYS.

            :returns: A tuple of the shared secret K and the exchange hash H the server computed.
        """
        self.transport._process_packet(server.kexinit())
        client_public = self.last_sent_of_type(sshconstants.SSH_MSG_KEX_ECDH_INIT).get_string()
        reply, shared_k, exchange_hash = server.ecdh_reply(self.transport, client_public)
        self.transport._process_packet(reply)
        self.transport._process_packet(SshPacket(payload=bytes([sshconstants.SSH_MSG_NEWKEYS])))
        return shared_k, exchange_hash


class TestKexNegotiation(TransportKexTestCase):

    def test_kexinit_offers_only_the_sha2_algorithms_by_default(self):
        # MYT-065 / MYT-221 / D38: the SHA-1 based algorithms are not in the default offer.
        self.transport.send_kex_init()

        lists = self.offered_lists()
        kex, host_keys, ciphers, macs = lists[0], lists[1], lists[2], lists[4]

        self.assertEqual(kex[0], "curve25519-sha256")
        self.assertIn("diffie-hellman-group14-sha256", kex)
        self.assertNotIn(SHA1_KEX, kex)

        self.assertEqual(host_keys[0], "ssh-ed25519")
        self.assertIn("rsa-sha2-512", host_keys)
        self.assertIn("rsa-sha2-256", host_keys)
        self.assertNotIn("ssh-rsa", host_keys)

        self.assertIn("aes128-ctr", ciphers)
        self.assertIn("aes256-ctr", ciphers)

        self.assertEqual(macs, ["hmac-sha2-256", "hmac-sha2-512"])
        self.assertEqual(lists[5], macs)
        return

    def test_legacy_opt_in_offers_the_sha1_algorithms_last(self):
        # MYT-221 / D38: allow_legacy_algorithms=True adds them after every SHA-2 algorithm.
        self.transport.set_allow_legacy_algorithms(True)
        self.transport.send_kex_init()

        lists = self.offered_lists()
        kex, host_keys, macs = lists[0], lists[1], lists[4]

        self.assertEqual(kex[0], "curve25519-sha256")
        self.assertEqual(kex[-1], SHA1_KEX)
        self.assertEqual(host_keys[0], "ssh-ed25519")
        self.assertEqual(host_keys[-1], "ssh-rsa")
        self.assertEqual(macs, ["hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"])
        return

    def test_sha2_server_is_not_downgraded_after_the_legacy_opt_in(self):
        # MYT-221 / D38: the opt-in only matters for a server that supports nothing better.
        self.transport.set_allow_legacy_algorithms(True)
        server = FakeKexServer(kex=[SHA1_KEX, "diffie-hellman-group14-sha256"],
                               host_key_algorithms=["ssh-rsa", "rsa-sha2-256"], ciphers=["aes128-ctr"],
                               macs=["hmac-sha1", "hmac-sha2-256"])
        self.transport.send_kex_init()

        self.transport._process_packet(server.kexinit())

        self.assertEqual(self.transport.kex_algorithm, "diffie-hellman-group14-sha256")
        self.assertEqual(self.transport.host_key_algorithm, "rsa-sha2-256")
        self.assertEqual(self.transport.mac_out_algorithm, "hmac-sha2-256")
        return

    def test_sha1_only_server_is_refused_by_default_with_the_opt_in_named(self):
        # MYT-221 / D38
        server = FakeKexServer(kex=[SHA1_KEX], host_key_algorithms=["ssh-rsa"], ciphers=["aes128-ctr"],
                               macs=["hmac-sha1"])
        self.transport.send_kex_init()

        with self.assertRaises(ProtocolError) as raised:
            self.transport._process_packet(server.kexinit())

        message = str(raised.exception)
        self.assertIn(SHA1_KEX, message)
        self.assertIn("allow_legacy_algorithms=True", message)
        self.assertNotIn(sshconstants.SSH_MSG_KEXDH_INIT, self.sent_ids())
        return

    def test_group14_sha1_exchange_after_the_legacy_opt_in(self):
        # MYT-221 / D38: the opted-in SHA-1 suite hashes, signs and authenticates with SHA-1.
        self.transport.set_allow_legacy_algorithms(True)
        server = FakeKexServer(kex=[SHA1_KEX], host_key_algorithms=["ssh-rsa"], ciphers=["aes128-ctr"],
                               macs=["hmac-sha1"])
        self.transport.send_kex_init()

        self.transport._process_packet(server.kexinit())
        client_e = self.last_sent_of_type(sshconstants.SSH_MSG_KEXDH_INIT).get_mpint()
        reply, shared_k, exchange_hash = server.dh_reply(self.transport, client_e, "ssh-rsa", "sha1")
        self.transport._process_packet(reply)

        self.assertEqual(self.transport.kex_algorithm, SHA1_KEX)
        self.assertEqual(self.transport.host_key_algorithm, "ssh-rsa")
        self.assertEqual(self.transport.shared_secret_K, shared_k)
        self.assertEqual(self.transport.exchange_hash_H, exchange_hash)
        self.assertEqual(self.transport.mac_len_out, 20)
        return

    def test_kexinit_is_sent_once_per_exchange(self):
        # MYT-573: the connecting thread and the reader thread may both ask for it.
        self.transport.send_kex_init()
        first_payload = self.transport.client_kex_init_payload
        self.transport.send_kex_init()

        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT])
        self.assertEqual(self.transport.client_kex_init_payload, first_payload)
        return

    def test_curve25519_ed25519_exchange_with_sha2_keys(self):
        # MYT-065 / MYT-221: what a stock OpenSSH server negotiates.
        server = FakeKexServer(kex=["curve25519-sha256", "curve25519-sha256@libssh.org"],
                               host_key_algorithms=["ssh-ed25519"], ciphers=["aes256-ctr"],
                               macs=["hmac-sha2-256"])
        self.transport.send_kex_init()

        shared_k, exchange_hash = self.run_ecdh_exchange(server)

        self.assertEqual(self.transport.kex_algorithm, "curve25519-sha256")
        self.assertEqual(self.transport.host_key_algorithm, "ssh-ed25519")
        self.assertEqual(self.transport.shared_secret_K, shared_k)
        self.assertEqual(self.transport.exchange_hash_H, exchange_hash)
        self.assertEqual(self.transport.session_id, exchange_hash)
        self.assertIsInstance(self.transport.host_key, SshEd25519Key)

        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT, sshconstants.SSH_MSG_KEX_ECDH_INIT,
                                           sshconstants.SSH_MSG_NEWKEYS])

        self.assertEqual(self.transport.cipher_out_algorithm, "aes256-ctr")
        self.assertEqual(self.transport.cipher_in_algorithm, "aes256-ctr")
        self.assertIsNotNone(self.transport.encryptor)
        self.assertIsNotNone(self.transport.decryptor)
        self.assertEqual(self.transport.mac_len_out, 32)
        self.assertEqual(self.transport.mac_len_in, 32)
        self.assertTrue(self.transport.kex_complete.is_set())
        self.assertFalse(self.transport._kex_in_progress)

        # The keys are derived with the hash of the key exchange method (RFC 4253 section 7.2).
        k_pkt = SshPacket()
        k_pkt.add_mpint(shared_k)
        expected_key = hashlib.sha256(bytes(k_pkt.payload) + exchange_hash + b'C' + exchange_hash).digest()
        self.assertEqual(self.transport._compute_key(b'C', 32), expected_key)
        return

    def test_group14_sha256_exchange_with_an_rsa_sha2_signature(self):
        # MYT-221: RFC 8268 key exchange and RFC 8332 host key signature.
        server = FakeKexServer(kex=["diffie-hellman-group14-sha256"], host_key_algorithms=["rsa-sha2-256"],
                               ciphers=["aes128-ctr"], macs=["hmac-sha2-512"])
        self.transport.send_kex_init()

        self.transport._process_packet(server.kexinit())
        client_e = self.last_sent_of_type(sshconstants.SSH_MSG_KEXDH_INIT).get_mpint()
        reply, shared_k, exchange_hash = server.dh_reply(self.transport, client_e, "rsa-sha2-256", "sha256")
        self.transport._process_packet(reply)

        self.assertEqual(self.transport.kex_algorithm, "diffie-hellman-group14-sha256")
        self.assertEqual(self.transport.host_key_algorithm, "rsa-sha2-256")
        self.assertEqual(self.transport.shared_secret_K, shared_k)
        self.assertEqual(self.transport.exchange_hash_H, exchange_hash)
        self.assertIsInstance(self.transport.host_key, SshRSAKey)
        self.assertEqual(self.transport.mac_len_out, 64)
        self.assertEqual(self.sent_ids()[-1], sshconstants.SSH_MSG_NEWKEYS)
        return

    def test_signature_made_with_another_algorithm_than_negotiated_is_rejected(self):
        # A server that negotiated rsa-sha2-256 must not get away with a SHA-1 "ssh-rsa" signature.
        server = FakeKexServer(kex=["diffie-hellman-group14-sha256"], host_key_algorithms=["rsa-sha2-256"],
                               ciphers=["aes128-ctr"], macs=["hmac-sha2-256"])
        self.transport.send_kex_init()

        self.transport._process_packet(server.kexinit())
        client_e = self.last_sent_of_type(sshconstants.SSH_MSG_KEXDH_INIT).get_mpint()
        reply, _, _ = server.dh_reply(self.transport, client_e, "rsa-sha2-256", "sha256", signed_as="ssh-rsa")

        with self.assertRaisesRegex(Exception, "Signature algorithm mismatch"):
            self.transport._process_packet(reply)

        self.assertIsNone(self.transport.encryptor)
        return

    def test_no_common_algorithm_names_both_offers(self):
        # MYT-065: the reason must be readable, not a timeout.
        server = FakeKexServer(kex=["diffie-hellman-group1-sha1"])
        self.transport.send_kex_init()

        with self.assertRaises(ProtocolError) as raised:
            self.transport._process_packet(server.kexinit())

        message = str(raised.exception)
        self.assertIn("key exchange", message)
        self.assertIn("diffie-hellman-group1-sha1", message)
        self.assertIn("curve25519-sha256", message)
        return

    def test_disabled_algorithms_are_not_offered(self):
        # MYT-221: disabled_algorithms still applies on top of the legacy opt-in.
        self.transport.set_allow_legacy_algorithms(True)
        self.transport.set_disabled_algorithms({"kex": [SHA1_KEX], "keys": ["ssh-rsa"], "macs": ["hmac-sha1"]})
        self.transport.send_kex_init()

        lists = self.offered_lists()
        self.assertNotIn(SHA1_KEX, lists[0])
        self.assertNotIn("ssh-rsa", lists[1])
        self.assertNotIn("hmac-sha1", lists[4])
        self.assertNotIn("hmac-sha1", lists[5])

        sha1_only_server = FakeKexServer(kex=[SHA1_KEX], host_key_algorithms=["ssh-rsa"], ciphers=["aes128-ctr"],
                                         macs=["hmac-sha1"])
        with self.assertRaises(ProtocolError):
            self.transport._process_packet(sha1_only_server.kexinit())
        return

    def test_disabling_a_whole_category_is_refused(self):
        with self.assertRaises(SemanticError):
            self.transport.set_disabled_algorithms({"macs": list(PREFERRED_MAC_ALGORITHMS)})
        return

    def test_disabling_every_sha2_algorithm_of_a_category_is_refused_without_the_opt_in(self):
        # MYT-221 / D38: the legacy algorithms are not offered by default, so they cannot be what is left.
        sha2_macs = ["hmac-sha2-256", "hmac-sha2-512"]
        with self.assertRaises(SemanticError):
            self.transport.set_disabled_algorithms({"macs": sha2_macs})

        self.transport.set_allow_legacy_algorithms(True)
        self.transport.set_disabled_algorithms({"macs": sha2_macs})
        self.transport.send_kex_init()
        self.assertEqual(self.offered_lists()[4], ["hmac-sha1"])

        # Withdrawing the opt-in would leave nothing to offer.
        with self.assertRaises(SemanticError):
            self.transport.set_allow_legacy_algorithms(False)
        return

    def test_known_host_key_type_is_asked_for_first(self):
        # MYT-219: a host that is recorded with its RSA key must be asked for that key.  W12 P1 (D60): the ECDSA
        # host key algorithms are offered to every host, after the other key types.
        self.transport.preferred_host_key_types = ["ssh-rsa"]
        self.transport.send_kex_init()

        host_keys = self.offered_lists()[1]
        self.assertEqual(host_keys, ["rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519", "ecdsa-sha2-nistp256",
                                     "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"])
        return

    def test_known_host_key_type_is_asked_for_first_with_the_legacy_opt_in(self):
        # MYT-219 / MYT-221: the SHA-1 signature stays behind the SHA-2 ones of the same key type.
        self.transport.set_allow_legacy_algorithms(True)
        self.transport.preferred_host_key_types = ["ssh-rsa"]
        self.transport.send_kex_init()

        host_keys = self.offered_lists()[1]
        self.assertEqual(host_keys, ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256",
                                     "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"])
        return

    def test_newkeys_before_the_exchange_is_a_protocol_error(self):
        with self.assertRaises(ProtocolError):
            self.transport._process_packet(SshPacket(payload=bytes([sshconstants.SSH_MSG_NEWKEYS])))
        self.assertIsNone(self.transport.decryptor)
        return

    def test_key_exchange_reply_without_an_exchange_is_a_protocol_error(self):
        with self.assertRaises(ProtocolError):
            self.transport._process_packet(SshPacket(payload=bytes([sshconstants.SSH_MSG_KEXDH_REPLY])))
        return


class TestRekey(TransportKexTestCase):
    """
        MYT-573: key re-exchange (RFC 4253 section 9) after a first exchange has completed.
    """

    def setUp(self):
        super().setUp()
        self.server = FakeKexServer()
        self.transport.active = True
        self.transport.send_kex_init()
        self.first_k, self.first_h = self.run_ecdh_exchange(self.server)
        self.first_client_kexinit = self.transport.client_kex_init_payload
        del self.sent[:]
        return

    def channel_data_packet(self) -> SshPacket:
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_DATA)
        pkt.add_uint32(7)
        pkt.add_string(b"data")
        return pkt

    def test_peer_initiated_rekey_is_answered_with_our_own_kexinit(self):
        second_k, second_h = self.run_ecdh_exchange(self.server)

        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT, sshconstants.SSH_MSG_KEX_ECDH_INIT,
                                           sshconstants.SSH_MSG_NEWKEYS])
        # The new exchange hash covers the new pair of KEXINIT payloads.
        self.assertNotEqual(self.transport.client_kex_init_payload, self.first_client_kexinit)
        self.assertEqual(self.transport.shared_secret_K, second_k)
        self.assertEqual(self.transport.exchange_hash_H, second_h)
        # The session identifier is the exchange hash of the FIRST exchange for the life of the connection.
        self.assertEqual(self.transport.session_id, self.first_h)
        self.assertFalse(self.transport._kex_in_progress)
        return

    def test_other_messages_wait_until_the_exchange_has_finished(self):
        self.transport.send_kex_init()

        sender = threading.Thread(target=self.transport.send_packet, args=(self.channel_data_packet(),),
                                  daemon=True)
        sender.start()
        sender.join(timeout=0.5)

        self.assertTrue(sender.is_alive(), "a non key exchange message must wait for the key exchange")
        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT])

        self.run_ecdh_exchange(self.server)
        sender.join(timeout=5)

        self.assertFalse(sender.is_alive())
        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT, sshconstants.SSH_MSG_KEX_ECDH_INIT,
                                           sshconstants.SSH_MSG_NEWKEYS, sshconstants.SSH_MSG_CHANNEL_DATA])
        return

    def test_waiting_sender_fails_when_the_transport_closes(self):
        self.transport.send_kex_init()

        errors = []

        def send():
            try:
                self.transport.send_packet(self.channel_data_packet())
            except ConnectionError as send_err:
                errors.append(send_err)
            return

        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        sender.join(timeout=0.3)
        self.assertTrue(sender.is_alive())

        self.transport.close()
        sender.join(timeout=5)

        self.assertFalse(sender.is_alive())
        self.assertEqual(len(errors), 1)
        return

    def test_messages_from_the_reader_thread_are_held_back_and_sent_after_newkeys(self):
        # The reader thread finishes the exchange, so it can never wait for it.
        self.transport.send_kex_init()

        reply = SshPacket(sshconstants.SSH_MSG_REQUEST_FAILURE)
        target = 'ccai.protocols.ssh.sshtransport.threading.current_thread'
        with patch(target, return_value=self.transport):
            self.transport.send_packet(reply)

        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT])

        self.run_ecdh_exchange(self.server)

        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_KEXINIT, sshconstants.SSH_MSG_KEX_ECDH_INIT,
                                           sshconstants.SSH_MSG_NEWKEYS, sshconstants.SSH_MSG_REQUEST_FAILURE])
        return

    def test_client_starts_a_rekey_after_the_data_limit(self):
        self.assertFalse(self.transport._rekey_needed())

        self.transport._bytes_out_since_kex = REKEY_BYTES
        self.transport.send_packet(self.channel_data_packet())

        self.assertEqual(self.sent_ids(), [sshconstants.SSH_MSG_CHANNEL_DATA, sshconstants.SSH_MSG_KEXINIT])
        self.assertTrue(self.transport._kex_in_progress)

        # The counters start again with the new keys.
        self.run_ecdh_exchange(self.server)
        self.assertFalse(self.transport._rekey_needed())
        return

    def test_rekey_is_needed_after_the_packet_limit(self):
        self.transport._packets_in_since_kex = REKEY_PACKETS
        self.assertTrue(self.transport._rekey_needed())
        return


if __name__ == '__main__':
    unittest.main()
