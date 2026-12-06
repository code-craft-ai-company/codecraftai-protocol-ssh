"""
    W12 S1 matrix (b): the OpenSSH ``ssh`` client against our SshServer.  Every key exchange method and host key
    algorithm both sides support, publickey logins with each user key type, exec (status, stdout, stderr, stdin,
    large output, re-keying), keepalives, and password and keyboard-interactive logins through SSH_ASKPASS.

    ``ssh`` runs as a bounded subprocess with an empty config file, generated keys and a known_hosts file in a
    private temporary directory; it never reads ~/.ssh.
"""

import os
import unittest

from ccai_tests.protocols.ssh.opensshfixture import find_openssh_tool, run_tool
from ccai_tests.protocols.ssh.server.serverfixture import (
    HOST_KEY_ALGORITHMS,
    HOST_KEY_LABELS,
    KBD_ANSWERS,
    NEW_PASSWORD,
    PASSWORD,
    SERVER_KEX_ALGORITHMS,
    USERNAME,
    OpenSshClientRunner,
    SshServerTestCase,
    cached_key,
    find_ssh,
    pattern_bytes,
    ssh_query,
)

SSH_PATH = find_ssh()
SSH_KEYGEN_PATH = find_openssh_tool("ssh-keygen", None)

SKIP_REASON = None
if os.name == "nt":
    SKIP_REASON = "The OpenSSH client tests use POSIX process groups and an SSH_ASKPASS shell script."
elif SSH_PATH is None:
    SKIP_REASON = "The OpenSSH 'ssh' client is not installed."
elif SSH_KEYGEN_PATH is None:
    SKIP_REASON = "OpenSSH 'ssh-keygen' is not installed."


@unittest.skipIf(SKIP_REASON is not None, SKIP_REASON or "")
class OpenSshClientTestCase(SshServerTestCase):

    TEST_TIMEOUT = 180.0

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ssh_kex = set(ssh_query(SSH_PATH, "kex"))
        cls.ssh_host_key_algorithms = set(ssh_query(SSH_PATH, "HostKeyAlgorithms"))
        return

    def setUp(self):
        super().setUp()
        self.workdir = self.private_dir()
        self.runner = OpenSshClientRunner(SSH_PATH, self.workdir)
        self.user_key = self.generate_user_key("ed25519")
        return

    def generate_user_key(self, key_type: str, bits: str = None) -> str:
        """
            Generates a user key with ssh-keygen and authorizes its public key.

            :returns: The private key path.
        """
        path = os.path.join(self.workdir, "id_{}{}_{}".format(key_type, bits or "", len(os.listdir(self.workdir))))
        arguments = [SSH_KEYGEN_PATH, "-q", "-t", key_type, "-N", "", "-C", "s1-test", "-f", path]
        if bits is not None:
            arguments.extend(["-b", bits])
        run_tool(arguments, timeout=60)
        self.settings.authorized_keys.load(path + ".pub")
        return path

    def run_ssh(self, server, command: str, **kwargs):
        self.runner.write_known_hosts(server)
        kwargs.setdefault("identity", self.user_key)
        rtnval = self.runner.run(server, command, **kwargs)
        return rtnval

    def assert_ran(self, completed, status: int, stdout: bytes, stderr: bytes = b""):
        details = "ssh status {} stderr {!r}".format(completed.returncode, completed.stderr[-600:])
        self.assertEqual(completed.returncode, status, details)
        self.assertEqual(completed.stdout, stdout, details)
        if stderr is not None:
            self.assertEqual(completed.stderr, stderr, details)
        return


class TestOpenSshKexMatrix(OpenSshClientTestCase):

    def _check_matrix(self, host_key_label: str):
        server = self.start_server(host_keys=[cached_key(host_key_label)])
        algorithms = [name for name in HOST_KEY_ALGORITHMS[host_key_label] if name in self.ssh_host_key_algorithms]
        kex_methods = [name for name in SERVER_KEX_ALGORITHMS if name in self.ssh_kex]
        self.assertTrue(len(algorithms) > 0 and len(kex_methods) > 0)
        for host_key_algorithm in algorithms:
            for kex in kex_methods:
                with self.subTest(kex=kex, host_key_algorithm=host_key_algorithm):
                    completed = self.run_ssh(server, "echo {}".format(kex), options=[
                        "-o", "KexAlgorithms={}".format(kex), "-o", "HostKeyAlgorithms={}".format(host_key_algorithm)])
                    self.assert_ran(completed, 0, kex.encode("ascii") + b"\n")
        return

    def test_ed25519_host_key(self):
        self._check_matrix("ssh-ed25519")
        return

    def test_ecdsa_nistp256_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp256")
        return

    def test_ecdsa_nistp384_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp384")
        return

    def test_ecdsa_nistp521_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp521")
        return

    def test_rsa_host_key(self):
        self._check_matrix("ssh-rsa")
        return

    def test_default_negotiation_with_every_host_key(self):
        server = self.start_server(host_keys=[cached_key(label) for label in HOST_KEY_LABELS])
        completed = self.run_ssh(server, "echo default")
        self.assert_ran(completed, 0, b"default\n")
        connection_count = len(self.settings.calls_named("exec"))
        self.assertEqual(connection_count, 1)
        return

    def test_ciphers_and_macs(self):
        server = self.start_server()
        for cipher in ("aes128-ctr", "aes192-ctr", "aes256-ctr"):
            for mac in ("hmac-sha2-256", "hmac-sha2-512"):
                with self.subTest(cipher=cipher, mac=mac):
                    completed = self.run_ssh(server, "echo ok", options=["-o", "Ciphers={}".format(cipher),
                                                                         "-o", "MACs={}".format(mac)])
                    self.assert_ran(completed, 0, b"ok\n")
        return

    def test_unknown_host_key_is_refused_by_the_client(self):
        server = self.start_server()
        self.runner.write_known_hosts(server)
        with open(self.runner.known_hosts_path, "w", encoding="ascii"):
            pass
        completed = self.runner.run(server, "echo no", identity=self.user_key)
        self.assertEqual(completed.returncode, 255)
        self.assertEqual(completed.stdout, b"")
        return


class TestOpenSshAuthentication(OpenSshClientTestCase):

    def test_publickey_with_each_user_key_type(self):
        server = self.start_server()
        for key_type, bits in (("ed25519", None), ("ecdsa", "256"), ("ecdsa", "384"), ("ecdsa", "521"),
                               ("rsa", "3072")):
            with self.subTest(key_type=key_type, bits=bits):
                identity = self.generate_user_key(key_type, bits)
                completed = self.run_ssh(server, "whoami", identity=identity)
                self.assert_ran(completed, 0, USERNAME.encode("ascii") + b"\n")
        return

    def test_publickey_failure(self):
        server = self.start_server()
        stranger = os.path.join(self.workdir, "id_stranger")
        run_tool([SSH_KEYGEN_PATH, "-q", "-t", "ed25519", "-N", "", "-f", stranger], timeout=60)
        completed = self.run_ssh(server, "whoami", identity=stranger)
        self.assertEqual(completed.returncode, 255)
        self.assertIn(b"Permission denied", completed.stderr)
        return

    def test_password_through_askpass(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"password": PASSWORD})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=password",
                                          "-o", "NumberOfPasswordPrompts=1"])
        self.assert_ran(completed, 0, USERNAME.encode("ascii") + b"\n", stderr=None)
        return

    def test_wrong_password_through_askpass(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"password": "wrong-" + PASSWORD})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=password",
                                          "-o", "NumberOfPasswordPrompts=2"])
        self.assertEqual(completed.returncode, 255)
        self.assertIn(b"Permission denied", completed.stderr)
        return

    def test_password_change_through_askpass(self):
        self.settings.password_change = True
        server = self.start_server()
        # OpenSSH asks for the password, then after SSH_MSG_USERAUTH_PASSWD_CHANGEREQ for the old one again
        # and the new one twice.
        askpass = self.runner.write_askpass({"old password": PASSWORD, "new password": NEW_PASSWORD,
                                             "password": PASSWORD})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=password",
                                          "-o", "NumberOfPasswordPrompts=1"])
        self.assert_ran(completed, 0, USERNAME.encode("ascii") + b"\n", stderr=None)
        self.assertEqual(len(self.settings.calls_named("password-change")), 1)
        return

    def test_keyboard_interactive_through_askpass(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"Password": KBD_ANSWERS[0], "Verification code": KBD_ANSWERS[1]})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=keyboard-interactive",
                                          "-o", "KbdInteractiveAuthentication=yes"])
        self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
        self.assertEqual(completed.stdout, USERNAME.encode("ascii") + b"\n")
        return

    def test_keyboard_interactive_failure(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"Password": "nope", "Verification code": "0"})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=keyboard-interactive",
                                          "-o", "NumberOfPasswordPrompts=1"])
        self.assertEqual(completed.returncode, 255)
        self.assertEqual(completed.stdout, b"")
        return

    def test_banner_is_shown(self):
        self.settings.banner = "S1 test banner\r\n"
        server = self.start_server()
        completed = self.run_ssh(server, "exit 0", log_level="INFO")
        self.assertEqual(completed.returncode, 0)
        self.assertIn(b"S1 test banner", completed.stderr)
        return


class TestOpenSshExec(OpenSshClientTestCase):

    def test_exit_statuses_and_streams(self):
        server = self.start_server()
        self.assert_ran(self.run_ssh(server, "exit 42"), 42, b"")
        self.assert_ran(self.run_ssh(server, "stderr to-stderr"), 1, b"", b"to-stderr\n")
        self.assert_ran(self.run_ssh(server, "echo hello"), 0, b"hello\n")
        return

    def test_handler_failure_is_status_255_from_the_server(self):
        server = self.start_server()
        completed = self.run_ssh(server, "fail")
        self.assertEqual(completed.returncode, 255)
        return

    def test_large_output(self):
        server = self.start_server()
        size = 8 * 1024 * 1024
        completed = self.run_ssh(server, "big {}".format(size))
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, pattern_bytes(size))
        return

    def test_stdin(self):
        server = self.start_server()
        data = pattern_bytes(3 * 1024 * 1024, seed=3)
        completed = self.run_ssh(server, "cat", input_data=data)
        self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
        self.assertEqual(completed.stdout, data)
        return

    def test_rekeying_initiated_by_openssh(self):
        server = self.start_server()
        size = 2 * 1024 * 1024
        completed = self.run_ssh(server, "big {}".format(size), options=["-o", "RekeyLimit=64K"])
        self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
        self.assertEqual(completed.stdout, pattern_bytes(size))
        return

    def test_rekeying_with_upload(self):
        server = self.start_server()
        data = pattern_bytes(1024 * 1024, seed=5)
        completed = self.run_ssh(server, "count-stdin", input_data=data, options=["-o", "RekeyLimit=32K"])
        self.assert_ran(completed, 0, "{}\n".format(len(data)).encode("ascii"))
        return

    def test_keepalive_is_answered(self):
        server = self.start_server()
        completed = self.run_ssh(server, "sleep 3", options=["-o", "ServerAliveInterval=1",
                                                            "-o", "ServerAliveCountMax=1"])
        self.assert_ran(completed, 0, b"")
        return

    def test_refused_command(self):
        server = self.start_server()
        completed = self.run_ssh(server, "forbidden")
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, b"")
        return

    def test_pty_request_is_refused(self):
        server = self.start_server()
        # S1 serves exec only.  OpenSSH treats a refused PTY as fatal when one is forced with -tt.
        completed = self.run_ssh(server, "echo nopty", options=["-tt"], log_level="INFO")
        self.assertIn(b"PTY allocation request failed", completed.stderr)
        self.assertEqual(completed.returncode, 255)
        return


if __name__ == "__main__":
    unittest.main()
