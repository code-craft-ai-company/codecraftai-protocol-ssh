"""
    W12 S1 matrix (d): the client changes S1 made in the shared transport and keys, against the P0 OpenSSH sshd
    fixture: strict key exchange, the added key exchange methods, ECDSA host keys of a known host and login with an
    ECDSA key object.
"""

import unittest

from ccai.protocols.ssh.sshclient import RejectPolicy
from ccai.protocols.ssh.sshkeys import SshECDSAKey

from ccai.protocols.ssh.sshpacket import SshPacket

from ccai_tests.protocols.ssh.opensshfixture import OpenSshTestCase
from ccai_tests.protocols.ssh.server.serverfixture import (
    LEGACY_KEX_ALGORITHM,
    SERVER_KEX_ALGORITHMS,
    RawSocketPeer,
)


def _other_kex(kex: str) -> list:
    rtnval = [name for name in SERVER_KEX_ALGORITHMS + (LEGACY_KEX_ALGORITHM,) if name != kex]
    return rtnval


def sshd_kex_offer(port: int) -> list:
    """
        :returns: The kex_algorithms of the server's SSH_MSG_KEXINIT, read from a raw connection.
    """
    peer = RawSocketPeer(port)
    try:
        peer.read_line()
        peer.send(b"SSH-2.0-ccai_probe\r\n")
        kexinit = SshPacket(payload=peer.read_packet_cleartext())
        kexinit._position = 17
        rtnval = kexinit.get_name_list()
    finally:
        peer.close()
    return rtnval


class TestClientAgainstSshd(OpenSshTestCase):

    def test_strict_kex_is_negotiated(self):
        client = self.connect()
        self.assertTrue(client.get_transport().strict_kex)
        self.assertEqual(self.execute(client, "echo strict"), (0, "strict\n", ""))
        return

    def test_each_kex_method_sshd_offers(self):
        # Distributions differ: Ubuntu's OpenSSH 10.2 offers no finite field DH group by default.  The DH groups
        # are covered against our own server and OpenSSH's client (test_server_openssh, test_openssh_algorithms).
        offered = sshd_kex_offer(self.server.port)
        methods = [kex for kex in SERVER_KEX_ALGORITHMS if kex in offered]
        self.assertGreaterEqual(len(methods), 4)
        for kex in methods:
            with self.subTest(kex=kex):
                client = self.connect(disabled_algorithms={"kex": _other_kex(kex)})
                self.assertEqual(client.get_transport().kex_algorithm, kex)
                self.assertEqual(self.execute(client, "echo {}".format(kex)), (0, kex + "\n", ""))
                client.close()
        return

    def test_rekey_with_strict_kex(self):
        client = self.connect()
        transport = client.get_transport()
        before = transport.hmac_in_key
        transport.send_kex_init()
        self.assertEqual(self.execute(client, "echo after"), (0, "after\n", ""))
        self.assertNotEqual(transport.hmac_in_key, before)
        return

    def test_ecdsa_key_object_login(self):
        key = SshECDSAKey.from_private_key_file(self.server.client_key_path("ecdsa"))
        client = self.connect(key_label=None, pkey=key)
        self.assertEqual(self.execute(client, "echo ecdsa-user"), (0, "ecdsa-user\n", ""))
        return


class TestClientAgainstSshdEcdsaHostKey(OpenSshTestCase):
    SERVER_OPTIONS = {"host_key_algorithms": ["ecdsa"]}

    def test_known_ecdsa_host_key_with_reject_policy(self):
        client = self.new_client(RejectPolicy())
        client.add_host_key(self.server.known_hosts_name, self.server.host_key_blob("ecdsa"))
        self.connect(client)
        self.assertEqual(client.get_transport().host_key_algorithm, "ecdsa-sha2-nistp256")
        return


if __name__ == "__main__":
    unittest.main()
