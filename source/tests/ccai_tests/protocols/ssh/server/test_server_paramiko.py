"""
    W12 S1/S2 matrix (c): paramiko's client against our SshServer.  Key exchange with every host key type, the three
    authentication methods, exec, EXT_INFO (server-sig-algs) and re-keying.  S2: invoke_shell, get_pty and
    resize_pty (with the Python handler and with the process handler), environment variables, direct-tcpip
    channels (and a jump through one), and request_port_forward / accept / cancel_port_forward.
"""

import socket
import time
import unittest

from ccai.protocols.ssh.server import PTY_SUPPORTED

from ccai_tests.protocols.ssh.opensshfixture import LoopbackEchoServer, wait_until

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
    free_port,
    pattern_bytes,
    port_is_closed,
    recv_exactly,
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


def paramiko_read_until(channel, marker: bytes, timeout: float = 20) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    channel.settimeout(1.0)
    while marker not in data:
        if time.monotonic() > deadline:
            raise TimeoutError("{!r} not seen; got {!r}".format(marker, bytes(data[-400:])))
        try:
            chunk = channel.recv(65536)
        except socket.timeout:
            continue
        if len(chunk) == 0:
            raise EOFError("ended before {!r}; got {!r}".format(marker, bytes(data[-400:])))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


def paramiko_recv_exactly(channel, length: int, timeout: float = 30) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    channel.settimeout(1.0)
    while len(data) < length:
        if time.monotonic() > deadline:
            raise TimeoutError("{} of {} bytes".format(len(data), length))
        try:
            chunk = channel.recv(min(65536, length - len(data)))
        except socket.timeout:
            continue
        if len(chunk) == 0:
            raise EOFError("{} of {} bytes".format(len(data), length))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


class TestParamikoInteractive(ParamikoTestCase):

    def test_invoke_shell_and_resize_pty(self):
        self.settings.allow_pty = True
        self.settings.allow_shell = True
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        channel = client.invoke_shell(term="vt220", width=100, height=40)
        paramiko_read_until(channel, b"$ ")
        channel.send(b"size\r")
        paramiko_read_until(channel, b"100 40 0 0")
        channel.resize_pty(width=70, height=20, width_pixels=560, height_pixels=320)
        channel.send(b"size\r")
        paramiko_read_until(channel, b"70 20 560 320")
        channel.send(b"exit 6\r")
        self.assertEqual(channel.recv_exit_status(), 6)
        self.assertEqual(self.settings.calls_named("pty")[0].term, "vt220")
        return

    def test_pty_refused_by_default(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        channel = client.get_transport().open_session(timeout=10)
        with self.assertRaises(paramiko.SSHException):
            channel.get_pty()
        return

    def test_environment_variables(self):
        self.settings.allow_env = ("CCAI_ONE",)
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        stdin, stdout, _ = client.exec_command("env CCAI_ONE", environment={"CCAI_ONE": "one", "CCAI_TWO": "two"},
                                               timeout=20)
        self.assertEqual(stdout.read(), b"one\n")
        self.assertEqual(sorted(self.settings.calls_named("env")), ["CCAI_ONE", "CCAI_TWO"])
        return

    @unittest.skipIf(not PTY_SUPPORTED, "The process handler serves PTYs on POSIX only.")
    def test_get_pty_and_exec_with_the_process_handler(self):
        server = self.start_process_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        channel = client.get_transport().open_session(timeout=10)
        channel.get_pty(term="xterm", width=90, height=30)
        channel.exec_command("stty size; [ -t 0 ] && echo tty; echo $TERM")
        output = paramiko_read_until(channel, b"xterm\r\n")
        self.assertIn(b"30 90\r\ntty\r\n", output)
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    @unittest.skipIf(not PTY_SUPPORTED, "The process handler serves PTYs and shells on POSIX only.")
    def test_invoke_shell_and_resize_with_the_process_handler(self):
        server = self.start_process_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        channel = client.invoke_shell(term="xterm", width=120, height=50)
        channel.send(b"stty size; echo MARK$((6*7))\n")
        self.assertIn(b"50 120", paramiko_read_until(channel, b"MARK42"))
        channel.resize_pty(width=80, height=25)
        channel.send(b"stty size; echo MARK$((6*8))\n")
        self.assertIn(b"25 80", paramiko_read_until(channel, b"MARK48"))
        channel.send(b"exit 2\n")
        self.assertEqual(channel.recv_exit_status(), 2)
        return


class TestParamikoForwarding(ParamikoTestCase):

    def setUp(self):
        super().setUp()
        self.echo = LoopbackEchoServer()
        self.track(self.echo.close)
        return

    def test_direct_tcpip_channel(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        channel = client.get_transport().open_channel("direct-tcpip", (LOOPBACK, self.echo.port),
                                                      (LOOPBACK, 5555), timeout=10)
        payload = pattern_bytes(1024 * 1024, seed=2)
        channel.sendall(payload)
        self.assertEqual(paramiko_recv_exactly(channel, len(payload)), payload)
        channel.close()
        return

    def test_direct_tcpip_refusals(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port), (LOOPBACK, 1)]
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        transport = client.get_transport()
        with self.assertRaises(paramiko.ChannelException) as raised:
            transport.open_channel("direct-tcpip", (LOOPBACK, free_port()), (LOOPBACK, 5555), timeout=10)
        self.assertEqual(raised.exception.code, paramiko.common.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED)
        with self.assertRaises(paramiko.ChannelException) as raised:
            transport.open_channel("direct-tcpip", (LOOPBACK, 1), (LOOPBACK, 5555), timeout=10)
        self.assertEqual(raised.exception.code, paramiko.common.OPEN_FAILED_CONNECT_FAILED)
        return

    def test_jump_through_a_direct_tcpip_channel(self):
        target = self.start_server()
        self.settings.allow_direct = [(LOOPBACK, target.port)]
        jump = self.start_server()
        jump_client = self.connect_paramiko(jump, password=PASSWORD)
        channel = jump_client.get_transport().open_channel("direct-tcpip", (LOOPBACK, target.port),
                                                           (LOOPBACK, 0), timeout=10)
        target_client = self.connect_paramiko(target, client=self.new_paramiko_client(target), sock=channel,
                                              password=PASSWORD)
        self.assertEqual(self.paramiko_exec(target_client, "echo through-the-jump"),
                         (0, b"through-the-jump\n", b""))
        target_client.close()
        return

    def test_request_port_forward_accept_and_cancel(self):
        self.settings.allow_forward = True
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        transport = client.get_transport()
        port = transport.request_port_forward(LOOPBACK, 0)
        self.assertGreater(port, 0)
        with socket.create_connection((LOOPBACK, port), timeout=10) as incoming:
            channel = transport.accept(10)
            self.assertIsNotNone(channel)
            incoming.sendall(b"from the server side")
            self.assertEqual(paramiko_recv_exactly(channel, 20), b"from the server side")
            channel.sendall(b"from the client side")
            self.assertEqual(recv_exactly(incoming, 20), b"from the client side")
            channel.close()
        transport.cancel_port_forward(LOOPBACK, port)
        self.assertTrue(wait_until(lambda: port_is_closed(port), 10))
        self.assertTrue(wait_until(lambda: server.connections[0].port_forwards() == [], 10))
        return

    def test_request_port_forward_refused(self):
        server = self.start_server()
        client = self.connect_paramiko(server, password=PASSWORD)
        with self.assertRaises(paramiko.SSHException):
            client.get_transport().request_port_forward(LOOPBACK, 0)
        return


if __name__ == "__main__":
    unittest.main()
