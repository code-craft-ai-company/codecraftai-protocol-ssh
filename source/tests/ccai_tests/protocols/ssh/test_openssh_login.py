"""
    W12 P0: login against a real OpenSSH server (see ``opensshfixture.py``): the client key types, each host key
    type under the Reject, Known and Changed host key policies, the high-level SshAgent, and ssh-agent
    authentication.

    Each test is written against the current client.  A test of something the client lacks is an expected failure
    whose docstring names the P1 item that closes it (w12-paramiko-plan.md).

    Password and keyboard-interactive authentication are not tested here: an unprivileged sshd cannot check
    passwords (that needs PAM or the shadow file, so root; decision D58).  They stay on the paramiko loopback tests
    in ``test_loopback_endtoend.py`` until P4 replaces those with an in-test server stub.
"""
import os
import time
import unittest

from unittest import mock

from ccai.protocols.ssh.sshauth import SshAuthError
from ccai.protocols.ssh.sshclient import AutoAddPolicy, RejectPolicy
from ccai.protocols.ssh.sshhostkeys import SshHostKeyError
from ccai.protocols.ssh.sshkeys import SshEd25519Key, SshRSAKey, load_private_key_file

from ccai_tests.protocols.ssh.opensshfixture import OpenSshTestCase, OpenSshUnavailable, SshAgentProcess


class TestOpenSshClientKeys(OpenSshTestCase):
    """
        Public key login with each client key type.  sshd accepts only SHA-2 RSA signatures here (its
        PubkeyAcceptedAlgorithms leaves out "ssh-rsa"), so an RSA login proves an RFC 8332 signature.
    """

    def assert_logged_in(self, client):
        status, stdout, stderr = self.execute(client, "echo logged-in")
        self.assertEqual((status, stdout, stderr), (0, "logged-in\n", ""))
        return

    def test_ed25519_client_key_login(self):
        client = self.connect(key_label="ed25519")
        self.assert_logged_in(client)
        self.assertIn("Accepted publickey for {}".format(self.server.username), self.server.read_log())
        return

    def test_ed25519_key_object_login(self):
        key = load_private_key_file(self.server.client_key_path("ed25519"))
        self.assertIsInstance(key, SshEd25519Key)

        client = self.connect(key_label=None, pkey=key)
        self.assert_logged_in(client)
        return

    def test_rsa_client_key_login_signs_with_sha2(self):
        key = load_private_key_file(self.server.client_key_path("rsa"))
        self.assertIsInstance(key, SshRSAKey)

        client = self.connect(key_label="rsa")
        self.assert_logged_in(client)
        return

    @unittest.expectedFailure
    def test_ecdsa_client_key_login(self):
        """
            P1 ecdsa: the client cannot load or sign with an ECDSA (nistp256) key.
        """
        client = self.connect(key_label="ecdsa")
        self.assert_logged_in(client)
        return

    def test_unauthorized_key_is_refused(self):
        start = time.monotonic()
        with self.assertRaises(SshAuthError) as raised:
            self.connect(key_label=None, pkey=SshEd25519Key())
        elapsed = time.monotonic() - start

        self.assertIn("publickey", str(raised.exception))
        self.assertLess(elapsed, 15, "the refusal should come at once, not after a timeout")
        return

    def test_close_ends_the_reader_thread(self):
        client = self.connect()
        transport = client.get_transport()
        self.assertTrue(transport.is_alive())

        client.close()

        self.assertTrue(transport.stop_event.is_set())
        transport.join(10)
        self.assertFalse(transport.is_alive())
        self.assertFalse(transport.is_active())
        return


class HostKeyPolicyTests:
    """
        The host key policies against one host key type.  The server offers only that type
        (sshd 'HostKeyAlgorithms').  Mixed into a test class that sets HOST_KEY_LABEL and EXPECTED_ALGORITHMS.
    """

    HOST_KEY_LABEL = None
    EXPECTED_ALGORITHMS = ()

    def test_host_key_type_is_negotiated(self):
        client = self.connect()

        transport = client.get_transport()
        self.assertIn(transport.host_key_algorithm, self.EXPECTED_ALGORITHMS)
        self.assertEqual(bytes(transport.host_key.as_bytes()), self.server.host_key_blob(self.HOST_KEY_LABEL))
        return

    def test_reject_policy_refuses_an_unknown_host_key(self):
        client = self.new_client(RejectPolicy())

        start = time.monotonic()
        with self.assertRaises(SshHostKeyError) as raised:
            self.connect(client)
        elapsed = time.monotonic() - start

        self.assertIn("not known", str(raised.exception))
        self.assertLess(elapsed, 15, "the rejection should come at once, not after a timeout")
        return

    def test_reject_policy_accepts_a_known_host_key(self):
        client = self.new_client(RejectPolicy())
        client.add_host_key(self.server.known_hosts_name, self.server.host_key_blob(self.HOST_KEY_LABEL))

        self.connect(client)

        status, stdout, _ = self.execute(client, "echo known")
        self.assertEqual((status, stdout), (0, "known\n"))
        return

    def test_known_hosts_file_entry_is_accepted(self):
        client = self.new_client(RejectPolicy())
        client.load_host_keys(self.server.write_known_hosts([self.HOST_KEY_LABEL]))

        self.connect(client)

        self.assertTrue(client.get_transport().is_active())
        return

    def test_changed_host_key_is_refused_even_when_auto_adding(self):
        client = self.new_client(AutoAddPolicy())
        # A key of the same type that is not the server's: one of the generated client keys.
        client.add_host_key(self.server.known_hosts_name, self.server.client_public_blob(self.HOST_KEY_LABEL))

        with self.assertRaisesRegex(SshHostKeyError, "DIFFERENT"):
            self.connect(client)
        return


class TestOpenSshEd25519HostKey(HostKeyPolicyTests, OpenSshTestCase):
    SERVER_OPTIONS = {"host_key_algorithms": ["ed25519"]}
    HOST_KEY_LABEL = "ed25519"
    EXPECTED_ALGORITHMS = ("ssh-ed25519",)


class TestOpenSshRsaHostKey(HostKeyPolicyTests, OpenSshTestCase):
    SERVER_OPTIONS = {"host_key_algorithms": ["rsa"]}
    HOST_KEY_LABEL = "rsa"
    EXPECTED_ALGORITHMS = ("rsa-sha2-512", "rsa-sha2-256")


class TestOpenSshEcdsaHostKey(HostKeyPolicyTests, OpenSshTestCase):
    """
        P1 ecdsa: the client offers no ecdsa-sha2-* host key algorithm, so a server whose only host key is ECDSA
        cannot be reached at all.  Every policy test fails at algorithm negotiation instead of at the host key
        check it is about.
    """
    SERVER_OPTIONS = {"host_key_algorithms": ["ecdsa"]}
    HOST_KEY_LABEL = "ecdsa"
    EXPECTED_ALGORITHMS = ("ecdsa-sha2-nistp256",)

    @unittest.expectedFailure
    def test_host_key_type_is_negotiated(self):
        """
            P1 ecdsa: no common host key algorithm.
        """
        HostKeyPolicyTests.test_host_key_type_is_negotiated(self)
        return

    @unittest.expectedFailure
    def test_reject_policy_refuses_an_unknown_host_key(self):
        """
            P1 ecdsa: the connection fails at negotiation, not with SshHostKeyError.
        """
        HostKeyPolicyTests.test_reject_policy_refuses_an_unknown_host_key(self)
        return

    @unittest.expectedFailure
    def test_reject_policy_accepts_a_known_host_key(self):
        """
            P1 ecdsa: a known ECDSA host key still cannot be negotiated.
        """
        HostKeyPolicyTests.test_reject_policy_accepts_a_known_host_key(self)
        return

    @unittest.expectedFailure
    def test_known_hosts_file_entry_is_accepted(self):
        """
            P1 ecdsa: a known_hosts ECDSA entry still cannot be negotiated.
        """
        HostKeyPolicyTests.test_known_hosts_file_entry_is_accepted(self)
        return

    @unittest.expectedFailure
    def test_changed_host_key_is_refused_even_when_auto_adding(self):
        """
            P1 ecdsa: the connection fails at negotiation, not with the DIFFERENT host key error.
        """
        HostKeyPolicyTests.test_changed_host_key_is_refused_even_when_auto_adding(self)
        return


class TestOpenSshAgentApi(OpenSshTestCase):
    """
        The high-level :class:`SshAgent` against OpenSSH, verifying the host key against a known_hosts file.
    """

    def test_agent_runs_a_command_with_a_key_file(self):
        agent = self.new_agent()

        status, stdout, stderr = agent.run_cmd("echo from-agent")

        self.assertEqual((status, stdout, stderr), (0, "from-agent\n", ""))
        return

    def test_agent_refuses_an_unknown_host_key(self):
        empty_known_hosts = self.server.path("empty_known_hosts")
        with open(empty_known_hosts, "w", encoding="ascii"):
            pass
        agent = self.new_agent(known_hosts_path=empty_known_hosts)

        with self.assertRaises(SshHostKeyError):
            agent.run_cmd("echo should-not-run")
        return


class TestOpenSshAgentAuthentication(OpenSshTestCase):
    """
        Authentication through a private ssh-agent ('ssh-agent -D -a <short socket>') that holds the Ed25519 client
        key.  The agent is killed at the end of each test.
    """

    def start_agent(self):
        agent_process = SshAgentProcess(self.server.sshd_path, self.server.client_key_path("ed25519"))
        self.track(agent_process.stop)
        try:
            agent_process.start()
        except OpenSshUnavailable as unavailable:
            self.skipTest(str(unavailable))

        patcher = mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": agent_process.socket_path})
        patcher.start()
        self.track(patcher.stop)
        return agent_process

    def test_private_agent_holds_the_key(self):
        agent_process = self.start_agent()
        self.assertTrue(os.path.exists(agent_process.socket_path))
        self.assertLessEqual(len(agent_process.socket_path), 100, "AF_UNIX socket paths are limited (104 on macOS)")
        return

    @unittest.expectedFailure
    def test_client_authenticates_through_ssh_agent(self):
        """
            P1 agent-auth: SshClient.connect(allow_agent=True) does not use SSH_AUTH_SOCK.
        """
        self.start_agent()

        client = self.connect(key_label=None, allow_agent=True)

        status, stdout, _ = self.execute(client, "echo via-agent")
        self.assertEqual((status, stdout), (0, "via-agent\n"))
        return

    @unittest.expectedFailure
    def test_ssh_agent_api_with_an_allow_agent_credential(self):
        """
            P1 agent-auth: an SshCredential with allow_agent=True (as the sysman credentials use) cannot log in.
        """
        self.start_agent()
        agent = self.new_agent(credential=self.new_credential(key_label=None, allow_agent=True))
        # new_agent() pointed $HOME elsewhere; SSH_AUTH_SOCK is still the private agent's.

        status, stdout, _ = agent.run_cmd("echo via-agent")
        self.assertEqual((status, stdout), (0, "via-agent\n"))
        return


if __name__ == '__main__':
    unittest.main()
