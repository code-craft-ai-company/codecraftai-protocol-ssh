"""
    W12 P1c (D66): our client against OpenSSH's sshd configured for one algorithm at a time (see
    ``opensshfixture.py``, :meth:`OpenSshServer.reconfigure`).

    - every key exchange method our client offers by default x every host key algorithm, with sshd offering only
      that pair (``KexAlgorithms`` / ``HostKeyAlgorithms``), so the client's own default offer has to find it;
    - every cipher x MAC our transport implements, the same way (``Ciphers`` / ``MACs``), hmac-sha1 after the
      legacy opt-in;
    - a key re-exchange started by our client while data is in flight;
    - an sshd that offers only the legacy SHA-1 suite (diffie-hellman-group14-sha1, "ssh-rsa" host key
      signatures, hmac-sha1): refused by default, reached with ``allow_legacy_algorithms=True``, and refused again
      when the client disables the SHA-1 algorithms;
    - the "none" method's list of methods and sshd's banner, as our client sees them.

    These are the checks the loopback tests against an in-process third-party server used to make, now against an
    independent implementation that is not in this process.
"""

import time
import unittest

from ccai.errors.exceptions import ProtocolError

from ccai.protocols.ssh.sshauth import SshAuthError
from ccai.protocols.ssh.sshclient import RejectPolicy
from ccai.protocols.ssh.sshtransport import DEFAULT_ALGORITHM_CATEGORIES, LEGACY_ALGORITHMS

from ccai_tests.protocols.ssh.opensshfixture import HOST_KEY_ALGORITHMS, OpenSshTestCase, OpenSshUnavailable

# Our client's host key algorithms and the label of the sshd host key that serves each.
HOST_KEY_ALGORITHM_LABELS = {}
for _label, _algorithms in HOST_KEY_ALGORITHMS.items():
    for _algorithm in _algorithms:
        HOST_KEY_ALGORITHM_LABELS[_algorithm] = _label

# The legacy suite of an old server.
LEGACY_KEX = LEGACY_ALGORITHMS["kex"][0]
LEGACY_HOST_KEY_ALGORITHM = LEGACY_ALGORITHMS["keys"][0]
LEGACY_MAC = LEGACY_ALGORITHMS["macs"][0]

# The data a re-keying test moves while the new keys are negotiated.
REKEY_TRANSFER_SIZE = 4 * 1024 * 1024


class AlgorithmTestCase(OpenSshTestCase):
    """
        Restarts the class's sshd for each combination; every client is closed before the next restart, so no
        sshd session process outlives its listener.
    """

    TEST_TIMEOUT = 600.0

    def connect_known(self, label: str, **kwargs):
        """
            Connects with RejectPolicy and only the host key of ``label`` known, so the negotiated host key is
            verified against sshd's real key.
        """
        client = self.new_client(RejectPolicy())
        client.add_host_key(self.server.known_hosts_name, self.server.host_key_blob(label))
        self.connect(client, **kwargs)
        return client

    def reconfigure_or_skip(self, **settings):
        try:
            self.server.reconfigure(**settings)
        except OpenSshUnavailable as unavailable:
            self.skipTest("This sshd refuses the configuration {}: {}".format(settings, unavailable))
        return

    def restore_defaults(self):
        self.server.reconfigure(kex_algorithms=None, host_key_algorithm_names=None, ciphers=None, macs=None)
        return


class TestEveryKexWithEveryHostKey(AlgorithmTestCase):

    SERVER_OPTIONS = {"extra_host_keys": ["ecdsa384", "ecdsa521"]}

    def test_every_default_kex_with_every_host_key_algorithm(self):
        self.addCleanup(self.restore_defaults)
        sshd_kex = set(self.server.offered_algorithms("kex"))
        sshd_host_key_algorithms = set(self.server.offered_algorithms("HostKeyAlgorithms"))
        if len(sshd_kex) == 0 or len(sshd_host_key_algorithms) == 0:
            self.skipTest("The 'ssh' next to sshd could not list its algorithms ('ssh -Q').")

        kex_methods = [name for name in DEFAULT_ALGORITHM_CATEGORIES["kex"] if name in sshd_kex]
        host_key_algorithms = [name for name in DEFAULT_ALGORITHM_CATEGORIES["keys"]
                               if name in sshd_host_key_algorithms]
        # Every method of our default offer is one OpenSSH implements.
        self.assertEqual(kex_methods, list(DEFAULT_ALGORITHM_CATEGORIES["kex"]))
        self.assertEqual(host_key_algorithms, list(DEFAULT_ALGORITHM_CATEGORIES["keys"]))

        combinations = 0
        for host_key_algorithm in host_key_algorithms:
            label = HOST_KEY_ALGORITHM_LABELS[host_key_algorithm]
            for kex in kex_methods:
                with self.subTest(kex=kex, host_key_algorithm=host_key_algorithm):
                    self.server.reconfigure(kex_algorithms=[kex], host_key_algorithm_names=[host_key_algorithm])
                    client = self.connect_known(label)
                    try:
                        transport = client.get_transport()
                        self.assertEqual(transport.kex_algorithm, kex)
                        self.assertEqual(transport.host_key_algorithm, host_key_algorithm)
                        self.assertTrue(transport.strict_kex)
                        self.assertEqual(self.execute(client, "echo {}".format(kex)), (0, kex + "\n", ""))
                    finally:
                        client.close()
                    combinations += 1
        self.assertEqual(combinations, len(kex_methods) * len(host_key_algorithms))
        return


class TestEveryCipherAndMac(AlgorithmTestCase):

    def test_every_cipher_with_every_default_mac(self):
        self.addCleanup(self.restore_defaults)
        for cipher in DEFAULT_ALGORITHM_CATEGORIES["ciphers"]:
            for mac in DEFAULT_ALGORITHM_CATEGORIES["macs"]:
                with self.subTest(cipher=cipher, mac=mac):
                    self.server.reconfigure(ciphers=[cipher], macs=[mac])
                    client = self.connect()
                    try:
                        transport = client.get_transport()
                        self.assertEqual((transport.cipher_out_algorithm, transport.cipher_in_algorithm),
                                         (cipher, cipher))
                        self.assertEqual((transport.mac_out_algorithm, transport.mac_in_algorithm), (mac, mac))
                        status, stdout, _ = self.execute(client, "head -c 300000 /dev/zero | wc -c")
                        self.assertEqual((status, stdout.strip()), (0, "300000"))
                    finally:
                        client.close()
        return

    def test_hmac_sha1_needs_the_legacy_opt_in(self):
        self.addCleanup(self.restore_defaults)
        self.server.reconfigure(macs=[LEGACY_MAC])

        with self.assertRaises(ProtocolError) as raised:
            self.connect()
        self.assertIn(LEGACY_MAC, str(raised.exception))

        client = self.connect(allow_legacy_algorithms=True)
        transport = client.get_transport()
        self.assertEqual((transport.mac_out_algorithm, transport.mac_in_algorithm), (LEGACY_MAC, LEGACY_MAC))
        self.assertEqual(self.execute(client, "echo sha1-mac"), (0, "sha1-mac\n", ""))
        return


class TestRekeyStartedByOurClient(AlgorithmTestCase):

    def test_rekey_while_output_is_in_flight(self):
        client = self.connect()
        transport = client.get_transport()
        keys_before = (transport.hmac_in_key, transport.hmac_out_key)
        channel = client.get_transport().open_session(timeout=20)
        channel.exec_command("head -c {} /dev/zero".format(REKEY_TRANSFER_SIZE))
        received = len(channel.recv(65536, timeout=20))
        # Our KEXINIT goes out while sshd is still sending; the output must arrive complete and in order.
        transport.send_kex_init()
        received += len(self.read_channel(channel, timeout=60))
        self.wait_for_exit(channel)
        self.assertEqual((channel.recv_exit_status(), received), (0, REKEY_TRANSFER_SIZE))
        self.assertNotEqual((transport.hmac_in_key, transport.hmac_out_key), keys_before)
        self.assertEqual(self.execute(client, "echo after-rekey"), (0, "after-rekey\n", ""))
        return

    def test_rekey_while_input_is_in_flight(self):
        client = self.connect()
        transport = client.get_transport()
        keys_before = transport.hmac_out_key
        channel = transport.open_session(timeout=20)
        channel.exec_command("wc -c")
        payload = b"\x5a" * (REKEY_TRANSFER_SIZE // 2)
        channel.sendall(payload[:65536])
        transport.send_kex_init()
        channel.sendall(payload[65536:])
        channel.shutdown_write()
        self.assertEqual(self.read_channel(channel, timeout=60).strip(), str(len(payload)).encode("ascii"))
        self.wait_for_exit(channel)
        self.assertEqual(channel.recv_exit_status(), 0)
        self.assertNotEqual(transport.hmac_out_key, keys_before)
        return


class TestLegacySha1OnlySshd(AlgorithmTestCase):
    """
        An old server: sshd offers only diffie-hellman-group14-sha1, "ssh-rsa" (SHA-1) host key signatures and
        hmac-sha1 (MYT-221 / D38).
    """

    SERVER_OPTIONS = {"kex_algorithms": [LEGACY_KEX], "host_key_algorithm_names": [LEGACY_HOST_KEY_ALGORITHM],
                      "macs": [LEGACY_MAC]}

    @classmethod
    def setUpClass(cls):
        try:
            super().setUpClass()
        except unittest.SkipTest as skipped:
            raise unittest.SkipTest("{} (this OpenSSH may no longer implement the SHA-1 suite)".format(skipped))
        return

    def test_refused_by_default_at_once(self):
        start = time.monotonic()
        with self.assertRaises(ProtocolError) as raised:
            self.connect()
        elapsed = time.monotonic() - start

        message = str(raised.exception)
        self.assertIn(LEGACY_KEX, message)
        self.assertIn("allow_legacy_algorithms=True", message)
        self.assertLess(elapsed, 15, "the refusal should come at once, not after a timeout")
        return

    def test_reached_after_the_legacy_opt_in(self):
        client = self.connect_known("rsa", allow_legacy_algorithms=True)

        transport = client.get_transport()
        self.assertEqual(transport.kex_algorithm, LEGACY_KEX)
        self.assertEqual(transport.host_key_algorithm, LEGACY_HOST_KEY_ALGORITHM)
        self.assertEqual((transport.mac_out_algorithm, transport.mac_in_algorithm), (LEGACY_MAC, LEGACY_MAC))
        self.assertEqual(self.execute(client, "echo legacy"), (0, "legacy\n", ""))
        return

    def test_disabled_sha1_algorithms_win_over_the_opt_in(self):
        for category, name in (("kex", LEGACY_KEX), ("keys", LEGACY_HOST_KEY_ALGORITHM), ("macs", LEGACY_MAC)):
            with self.subTest(category=category):
                with self.assertRaises(ProtocolError) as raised:
                    self.connect(allow_legacy_algorithms=True, disabled_algorithms={category: [name]})
                self.assertIn(name, str(raised.exception))
        return


class TestSha1DisabledAgainstAModernSshd(AlgorithmTestCase):

    def test_sha1_algorithms_can_be_disabled(self):
        disabled = {"kex": [LEGACY_KEX], "keys": [LEGACY_HOST_KEY_ALGORITHM], "macs": [LEGACY_MAC]}
        client = self.connect(allow_legacy_algorithms=True, disabled_algorithms=disabled)

        transport = client.get_transport()
        self.assertNotEqual(transport.kex_algorithm, LEGACY_KEX)
        self.assertNotEqual(transport.host_key_algorithm, LEGACY_HOST_KEY_ALGORITHM)
        self.assertNotEqual(transport.mac_out_algorithm, LEGACY_MAC)
        self.assertEqual(self.execute(client, "echo modern"), (0, "modern\n", ""))
        return

    def test_default_negotiation_never_picks_sha1(self):
        client = self.connect()

        transport = client.get_transport()
        self.assertNotIn(transport.kex_algorithm, LEGACY_ALGORITHMS["kex"])
        self.assertNotIn(transport.host_key_algorithm, LEGACY_ALGORITHMS["keys"])
        self.assertNotIn(transport.mac_out_algorithm, LEGACY_ALGORITHMS["macs"])
        return


SSHD_BANNER = "P1c sshd banner: authorized use only.\n"


class TestNoneMethodAndBanner(AlgorithmTestCase):

    SERVER_OPTIONS = {"banner": SSHD_BANNER}

    def test_none_lists_the_methods_and_the_banner_arrives(self):
        client = self.new_client()
        with self.assertRaises(SshAuthError) as raised:
            self.connect(client, key_label=None)

        # The fixture's sshd allows public keys only (AuthenticationMethods publickey).
        self.assertEqual(raised.exception.allowed_types, ["publickey"])
        self.assertIn("none: Authentication failed. Allowed: ['publickey']", str(raised.exception))
        self.assertEqual(client.get_transport().get_banner(), SSHD_BANNER)
        return

    def test_banner_on_a_successful_login(self):
        client = self.connect()
        self.assertEqual(client.get_transport().get_banner(), SSHD_BANNER)
        self.assertEqual(self.execute(client, "echo after-banner"), (0, "after-banner\n", ""))
        return


class TestNoBanner(AlgorithmTestCase):

    def test_get_banner_is_none_without_a_banner(self):
        client = self.connect()
        self.assertIsNone(client.get_transport().get_banner())
        return


if __name__ == "__main__":
    unittest.main()
