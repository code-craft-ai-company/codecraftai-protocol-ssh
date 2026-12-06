"""
    W12 S1 matrix (c): paramiko's client against our SshServer.  Key exchange with every host key type, the three
    authentication methods, exec, EXT_INFO (server-sig-algs) and re-keying.
"""

import unittest

from ccai_tests.protocols.ssh.server.serverfixture import (
    BANNER,
    HOST_KEY_ALGORITHMS,
    HOST_KEY_LABELS,
    KBD_ANSWERS,
    LOOPBACK,
    PASSWORD,
    SERVER_KEX_ALGORITHMS,
    USERNAME,
    SshServerTestCase,
    cached_key,
    pattern_bytes,
)

try:
    import paramiko
except ImportError:
    paramiko = None


@unittest.skipIf(paramiko is None, "paramiko is not installed.")
class ParamikoTestCase(SshServerTestCase):

    TEST_TIMEOUT = 120.0

    def new_paramiko_client(self, server, host_key_label=None):
        """
            A paramiko SSHClient that knows the server's host keys (RejectPolicy); closed at the end of the test.
        """
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        host_keys = client.get_host_keys()
        name = "[{}]:{}".format(LOOPBACK, server.port)
        for key in server.host_keys:
            if host_key_label is None or key.get_name() == host_key_label:
                host_keys.add(name, key.get_name(), paramiko.PKey.from_type_string(key.get_name(), key.as_bytes()))
        self.track(client.close)
        return client

    def connect_paramiko(self, server, client=None, **kwargs):
        if client is None:
            client = self.new_paramiko_client(server)
        options = {"port": server.port, "username": USERNAME, "look_for_keys": False, "allow_agent": False,
                   "timeout": 10, "banner_timeout": 10, "auth_timeout": 20}
        options.update(kwargs)
        client.connect(LOOPBACK, **options)
        return client

    def paramiko_exec(self, client, command: str, stdin_data: bytes = None):
        stdin, stdout, stderr = client.exec_command(command, timeout=30)
        if stdin_data is not None:
            stdin.write(stdin_data)
        stdin.channel.shutdown_write()
        out = stdout.read()
        err = stderr.read()
        status = stdout.channel.recv_exit_status()
        rtnval = (status, out, err)
        return rtnval

    @staticmethod
    def paramiko_user_key(label: str):
        """
            Our cached private key as a paramiko key (through the PEM/OpenSSH private key encoding).
        """
        import io
        from cryptography.hazmat.primitives import serialization
        key = cached_key(label)
        pem = key.private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                            serialization.NoEncryption()).decode("ascii")
        kinds = {"ssh-ed25519": paramiko.Ed25519Key, "ssh-rsa": paramiko.RSAKey}
        key_class = kinds.get(key.get_name(), paramiko.ECDSAKey)
        rtnval = key_class.from_private_key(io.StringIO(pem))
        return rtnval


class TestParamikoKex(ParamikoTestCase):

    def test_every_kex_with_every_host_key(self):
        server = self.start_server(host_keys=[cached_key(label) for label in HOST_KEY_LABELS])
        paramiko_kex = list(paramiko.Transport._preferred_kex)
        combinations = 0
        for label in HOST_KEY_LABELS:
            for host_key_algorithm in HOST_KEY_ALGORITHMS[label]:
                other_keys = [name for name in paramiko.Transport._preferred_keys if name != host_key_algorithm]
                for kex in SERVER_KEX_ALGORITHMS:
                    if kex not in paramiko_kex:
                        continue
                    with self.subTest(kex=kex, host_key_algorithm=host_key_algorithm):
                        client = self.new_paramiko_client(server, host_key_label=label)
                        self.connect_paramiko(server, client, password=PASSWORD, disabled_algorithms={
                            "kex": [name for name in paramiko_kex if name != kex], "keys": other_keys})
                        transport = client.get_transport()
                        self.assertEqual(transport.host_key_type, host_key_algorithm)
                        self.assertEqual(transport.remote_cipher is not None, True)
                        self.assertEqual(self.paramiko_exec(client, "echo {}".format(kex)),
                                         (0, kex.encode("ascii") + b"\n", b""))
                        client.close()
                        combinations += 1
        # paramiko 4 has every method of the server's offer but curve25519-sha256 (it has the @libssh.org name).
        self.assertGreaterEqual(combinations, 6 * 6)
        return

    def test_ext_info_server_sig_algs(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        extensions = client.get_transport().server_extensions
        self.assertIn("server-sig-algs", extensions)
        algorithms = extensions["server-sig-algs"].decode("ascii").split(",") \
            if isinstance(extensions["server-sig-algs"], bytes) else extensions["server-sig-algs"].split(",")
        self.assertIn("rsa-sha2-512", algorithms)
        self.assertNotIn("ssh-rsa", algorithms)
        return

    def test_rekey_started_by_paramiko(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        transport = client.get_transport()
        transport.renegotiate_keys()
        self.assertEqual(self.paramiko_exec(client, "echo after"), (0, b"after\n", b""))
        return

    def test_rekey_started_by_the_server(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        server.connections[0].rekey()
        size = 2 * 1024 * 1024
        status, out, err = self.paramiko_exec(client, "big {}".format(size))
        self.assertEqual((status, out), (0, pattern_bytes(size)))
        return


class TestParamikoAuthentication(ParamikoTestCase):

    def test_publickey_with_each_user_key_type(self):
        server = self.start_server()
        for label in ("ssh-ed25519/user", "ecdsa-sha2-nistp256/user", "ecdsa-sha2-nistp384/user", "ssh-rsa/user"):
            with self.subTest(user_key=label):
                self.settings.authorize(cached_key(label))
                client = self.connect_paramiko(server, pkey=self.paramiko_user_key(label))
                self.assertEqual(self.paramiko_exec(client, "whoami"), (0, USERNAME.encode("ascii") + b"\n", b""))
                client.close()
        return

    def test_publickey_failure(self):
        server = self.start_server()
        with self.assertRaises(paramiko.AuthenticationException):
            self.connect_paramiko(server, pkey=self.paramiko_user_key("ssh-ed25519/stranger"))
        return

    def test_password(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        self.assertEqual(self.paramiko_exec(client, "whoami"), (0, USERNAME.encode("ascii") + b"\n", b""))
        with self.assertRaises(paramiko.AuthenticationException):
            self.connect_paramiko(server, password="wrong-" + PASSWORD)
        return

    def test_keyboard_interactive(self):
        server = self.start_server()
        transport = paramiko.Transport((LOOPBACK, server.port))
        self.track(transport.close)
        transport.connect()
        prompts_seen = []

        def handler(title, instructions, prompts):
            prompts_seen.append(list(prompts))
            return list(KBD_ANSWERS)

        self.assertEqual(transport.auth_interactive(USERNAME, handler), [])
        self.assertTrue(transport.is_authenticated())
        self.assertEqual(prompts_seen, [[("Password: ", False), ("Verification code: ", True)]])
        return

    def test_keyboard_interactive_failure(self):
        server = self.start_server()
        transport = paramiko.Transport((LOOPBACK, server.port))
        self.track(transport.close)
        transport.connect()
        with self.assertRaises(paramiko.AuthenticationException):
            transport.auth_interactive(USERNAME, lambda title, instructions, prompts: ["x"] * len(prompts))
        return

    def test_none_lists_the_methods_and_banner(self):
        self.settings.banner = BANNER
        server = self.start_server()
        transport = paramiko.Transport((LOOPBACK, server.port))
        self.track(transport.close)
        transport.connect()
        with self.assertRaises(paramiko.BadAuthenticationType) as raised:
            transport.auth_none(USERNAME)
        self.assertEqual(raised.exception.allowed_types, ["publickey", "password", "keyboard-interactive"])
        self.assertEqual(transport.get_banner().decode("utf-8") if isinstance(transport.get_banner(), bytes)
                         else transport.get_banner(), BANNER)
        return


class TestParamikoExec(ParamikoTestCase):

    def test_exec_statuses_streams_and_stdin(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        self.assertEqual(self.paramiko_exec(client, "exit 9")[0], 9)
        self.assertEqual(self.paramiko_exec(client, "stderr e"), (1, b"", b"e\n"))
        data = pattern_bytes(2 * 1024 * 1024, seed=9)
        self.assertEqual(self.paramiko_exec(client, "cat", stdin_data=data), (0, data, b""))
        return

    def test_large_output(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        size = 6 * 1024 * 1024
        status, out, err = self.paramiko_exec(client, "big {}".format(size))
        self.assertEqual((status, len(out)), (0, size))
        self.assertEqual(out, pattern_bytes(size))
        return

    def test_other_channel_types_are_refused(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        with self.assertRaises(paramiko.ChannelException) as raised:
            client.get_transport().open_channel("direct-tcpip", ("127.0.0.1", 22), ("127.0.0.1", 5555), timeout=10)
        self.assertEqual(raised.exception.code, paramiko.common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
        return

    def test_keepalive(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        transport = client.get_transport()
        self.assertIsNone(transport.global_request("keepalive@openssh.com", wait=True))
        self.assertEqual(self.paramiko_exec(client, "echo alive"), (0, b"alive\n", b""))
        return


if __name__ == "__main__":
    unittest.main()
