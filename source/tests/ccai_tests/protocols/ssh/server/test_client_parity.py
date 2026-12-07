"""
    W12 P1 matrix (a): the client's paramiko parity features against our SshServer, in process.

    - stdin: exec_command()'s paramiko-shaped stdin / stderr files (also beyond the channel window) and
      SshAgent.run_cmd(stdin=), with its refusals.
    - exec_command(environment=) sends "env" requests (D61).
    - PTY and shell the paramiko way: Transport.open_session(), get_pty(), invoke_shell(), sendall(), resize_pty(),
      settimeout() and the channel's file-like reads.
    - Transport.set_keepalive().
    - Remote port forwarding: Transport.request_port_forward(), accept() and cancel_port_forward().
    - Jump hosts: a direct-tcpip channel as the transport of a second connection (SshClient and SshAgent with
      SshJumpParams), every hop's host key verified by the same policy; an explicit ProxyCommand (a Python relay
      on 127.0.0.1, so it runs on POSIX and Windows alike).
    - ssh-agent authentication with a real 'ssh-agent' holding Ed25519, ECDSA and RSA keys (opt-in only; skipped
      where ssh-agent / ssh-add are missing, and on Windows, whose agent is a named pipe the fixture cannot start).
    - ECDSA user keys and ECDSA host keys under RejectPolicy.
"""

import os
import shlex
import socket
import subprocess
import sys
import threading
import time
import unittest

from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from ccai.credentials.sshcredential import SshCredential
from ccai.errors.exceptions import SemanticError
from ccai.protocols.ssh.sshauth import SshAuthError
from ccai.protocols.ssh.sshclient import RejectPolicy, SshClient
from ccai.protocols.ssh.sshconst import SshJumpParams
from ccai.protocols.ssh.sshhostkeys import SshHostKeyError, format_known_hosts_name
from ccai.protocols.ssh.sshkeys import load_private_key_file
from ccai.protocols.ssh.sshproxy import SshProxyCommand

from ccai_tests.protocols.ssh.opensshfixture import OpenSshUnavailable, SshAgentProcess, wait_until
from ccai_tests.protocols.ssh.server.serverfixture import (
    LOOPBACK,
    PASSWORD,
    RELAY_SCRIPT,
    USERNAME,
    SshServerTestCase,
    _b64,
    cached_key,
    pattern_bytes,
)


def read_until(channel, marker: bytes, timeout: float = 20) -> bytes:
    """
        Reads a channel (with paramiko's settimeout() semantics) until ``marker`` was seen.
    """
    data = bytearray()
    channel.settimeout(0.5)
    deadline = time.monotonic() + timeout
    while marker not in data:
        if time.monotonic() > deadline:
            raise TimeoutError("{!r} not seen; read {!r}".format(marker, bytes(data[-200:])))
        try:
            chunk = channel.recv(4096)
        except socket.timeout:
            continue
        if len(chunk) == 0:
            raise EOFError("The channel ended before {!r}; read {!r}".format(marker, bytes(data[-200:])))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


class ParityTestCase(SshServerTestCase):

    def write_known_hosts(self, *servers) -> str:
        path = os.path.join(self.private_dir(), "known_hosts")
        with open(path, "w", encoding="ascii") as known_hosts_file:
            for server in servers:
                name = format_known_hosts_name(LOOPBACK, server.port)
                for key in server.host_keys:
                    known_hosts_file.write("{} {} {}\n".format(name, key.get_name(), _b64(key.as_bytes())))
        return path

    def password_credential(self) -> SshCredential:
        rtnval = SshCredential(identifier="p1-test", categories=["ssh"], username=USERNAME, password=PASSWORD)
        return rtnval

    def relay_command(self, port: int) -> list:
        script = os.path.join(self.private_dir(), "relay.py")
        with open(script, "w", encoding="ascii") as script_file:
            script_file.write(RELAY_SCRIPT)
        rtnval = [sys.executable, "-B", script, LOOPBACK, str(port)]
        return rtnval


class TestStdin(ParityTestCase):

    def test_exec_command_returns_stdin_stdout_stderr_files(self):
        client = self.connect_client(self.start_server())

        stdin, stdout, stderr = client.exec_command("cat", timeout=20)
        stdin.write("written to stdin\n")
        stdin.writelines([b"second ", "line\n"])
        stdin.flush()
        stdin.close()

        self.assertEqual(stdout.read(), b"written to stdin\nsecond line\n")
        self.assertEqual(stderr.read(), b"")
        self.assertEqual(stdout.recv_exit_status(), 0)
        self.assertIs(stdin.channel, stdout)
        self.assertNotIn("written", repr(stdin))
        return

    def test_stdin_beyond_the_channel_window(self):
        client = self.connect_client(self.start_server())
        data = pattern_bytes(5 * 1024 * 1024 + 17)

        stdin, stdout, _ = client.exec_command("count-stdin", timeout=60)
        stdin.write(data)
        stdin.channel.shutdown_write()

        self.assertEqual(stdout.read(), "{}\n".format(len(data)).encode("ascii"))
        return

    def test_stdout_lines_and_stderr_file(self):
        client = self.connect_client(self.start_server())

        _, stdout, stderr = client.exec_command("stderr oops", timeout=20)

        self.assertEqual(stderr.readlines(), ["oops\n"])
        self.assertEqual(stdout.readlines(), [])
        self.assertEqual(stdout.recv_exit_status(), 1)
        return

    def test_agent_run_cmd_with_stdin(self):
        server = self.start_server()
        agent = self.new_agent(server)

        status, stdout, _ = agent.run_cmd("cat", stdin="secret\n")

        self.assertEqual((status, stdout), (0, "secret\n"))
        return

    def test_agent_run_cmd_refuses_unusable_stdin(self):
        server = self.start_server()
        agent = self.new_agent(server)

        with self.assertRaises(SemanticError):
            agent.run_cmd("cat", stdin=b"bytes are not accepted")
        with self.assertRaises(SemanticError) as raised:
            agent.run_cmd("cat", stdin="secret\n", pty_params={"term": "vt100"})
        self.assertNotIn("secret", str(raised.exception))
        self.assertEqual(self.settings.calls_named("exec"), [], "nothing should have run")
        return


class TestEnvironment(ParityTestCase):

    def test_exec_command_sends_environment_requests(self):
        self.settings.allow_env = ("CCAI_P1",)
        client = self.connect_client(self.start_server())

        _, stdout, _ = client.exec_command("env CCAI_P1", environment={"CCAI_P1": "from-client"}, timeout=20)

        self.assertEqual(stdout.read(), b"from-client\n")
        self.assertEqual(self.settings.calls_named("env"), ["CCAI_P1"])
        return

    def test_a_refused_variable_does_not_stop_the_command(self):
        # sshd silently ignores variables it does not accept; the client does not fail the command either.
        client = self.connect_client(self.start_server())

        _, stdout, _ = client.exec_command("echo ran", environment={"NOT_ALLOWED": "x"}, timeout=20)

        self.assertEqual(stdout.read(), b"ran\n")
        self.assertEqual(self.settings.calls_named("env"), ["NOT_ALLOWED"])
        return


class TestPtyAndShell(ParityTestCase):

    def setUp(self):
        super().setUp()
        self.settings.allow_pty = True
        self.settings.allow_shell = True
        return

    def test_transport_style_shell_channel(self):
        client = self.connect_client(self.start_server())
        channel = client.get_transport().open_session(timeout=20)
        self.track(channel.close)

        channel.get_pty(term="xterm", width=100, height=30)
        channel.invoke_shell()
        read_until(channel, b"$ ")
        channel.sendall("size\n")
        self.assertIn(b"100 30 0 0", read_until(channel, b"100 30"))

        channel.resize_pty(width=120, height=40, width_pixels=960, height_pixels=640)
        self.assertTrue(wait_until(lambda: len(self.settings.calls_named("window-change")) == 1, 10))
        channel.sendall(b"size\n")
        self.assertIn(b"120 40 960 640", read_until(channel, b"120 40"))

        channel.sendall("exit 4\n")
        self.assertEqual(channel.recv_exit_status(), 4)
        pty = self.settings.calls_named("pty")[0]
        self.assertEqual((pty.term, pty.width, pty.height), ("xterm", 100, 30))
        return

    def test_client_invoke_shell_and_file_reads(self):
        client = self.connect_client(self.start_server())

        channel = client.invoke_shell(width=90, height=20)
        self.track(channel.close)
        read_until(channel, b"$ ")
        channel.sendall("echo first\necho second\nexit 0\n")
        channel.settimeout(20)

        lines = []
        while True:
            line = channel.readline()
            if line == "":
                break
            lines.append(line)
        self.assertIn("first\n", "".join(lines).replace("$ ", ""))
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    def test_settimeout_raises_socket_timeout(self):
        client = self.connect_client(self.start_server())
        channel = client.get_transport().open_session(timeout=20)
        self.track(channel.close)
        channel.exec_command("sleep 30")

        channel.settimeout(0.2)
        self.assertEqual(channel.gettimeout(), 0.2)
        start = time.monotonic()
        with self.assertRaises(socket.timeout):
            channel.recv(10)
        self.assertLess(time.monotonic() - start, 10)
        # An explicit timeout keeps the old semantics: b"" when nothing arrived.
        self.assertEqual(channel.recv(10, timeout=0.1), b"")
        return

    def test_get_pty_refused_by_the_server(self):
        self.settings.allow_pty = False
        client = self.connect_client(self.start_server())
        channel = client.get_transport().open_session(timeout=20)
        self.track(channel.close)

        with self.assertRaises(Exception) as raised:
            channel.get_pty()
        self.assertNotIsInstance(raised.exception, (SemanticError, AssertionError))
        return


class TestClientKeepalive(ParityTestCase):

    def test_set_keepalive_sends_while_idle(self):
        server = self.start_server()
        client = self.connect_client(server)
        transport = client.get_transport()

        transport.set_keepalive(0.2)
        sent_before = transport.seqno_out
        time.sleep(1.2)

        self.assertGreaterEqual(transport.seqno_out - sent_before, 3, "no keepalive was sent while idle")
        self.assertTrue(any(thread.name.startswith("ccai-ssh-keepalive-") for thread in threading.enumerate()))
        transport.set_keepalive(0)
        time.sleep(0.3)
        stopped_at = transport.seqno_out
        time.sleep(0.6)
        self.assertEqual(transport.seqno_out, stopped_at, "keepalives continued after set_keepalive(0)")
        status, stdout, _ = self.execute(client, "echo alive")
        self.assertEqual((status, stdout), (0, "alive\n"))
        return

    def test_set_keepalive_validates_the_interval(self):
        client = self.connect_client(self.start_server())
        transport = client.get_transport()
        for interval in (-1, 0.001, "5", True):
            with self.subTest(interval=interval):
                with self.assertRaises(SemanticError):
                    transport.set_keepalive(interval)
        return


class TestRemoteForwarding(ParityTestCase):

    def setUp(self):
        super().setUp()
        self.settings.allow_forward = True
        return

    def test_request_accept_and_cancel(self):
        server = self.start_server()
        client = self.connect_client(server)
        transport = client.get_transport()

        port = transport.request_port_forward(LOOPBACK, 0)
        self.assertTrue(1 <= port <= 65535)

        with socket.create_connection((LOOPBACK, port), timeout=10) as outside:
            channel = transport.accept(10)
            self.assertIsNotNone(channel)
            self.track(channel.close)
            outside.sendall(b"ping")
            self.assertEqual(read_until(channel, b"ping"), b"ping")
            channel.sendall(b"pong")
            outside.settimeout(10)
            self.assertEqual(outside.recv(4), b"pong")
            channel.close()

        transport.cancel_port_forward(LOOPBACK, port)
        self.assertTrue(wait_until(lambda: server.connections[0].port_forwards() == [], 10))
        return

    def test_forwarded_channels_go_to_the_handler(self):
        server = self.start_server()
        client = self.connect_client(server)
        received = []

        def handler(channel, origin, server_address):
            received.append((channel, origin, server_address))
            return

        port = client.get_transport().request_port_forward(LOOPBACK, 0, handler=handler)
        with socket.create_connection((LOOPBACK, port), timeout=10):
            self.assertTrue(wait_until(lambda: len(received) == 1, 10))
        channel, origin, server_address = received[0]
        self.track(channel.close)
        self.assertEqual(origin[0], LOOPBACK)
        self.assertEqual(server_address[1], port)
        self.assertIsNone(client.get_transport().accept(0.1), "a handled channel is not queued for accept()")
        return

    def test_a_refused_forward_raises(self):
        self.settings.allow_forward = False
        client = self.connect_client(self.start_server())

        with self.assertRaises(ConnectionError):
            client.get_transport().request_port_forward(LOOPBACK, 0)
        self.assertTrue(client.get_transport().is_active())
        return


class TestJumpHosts(ParityTestCase):

    def setUp(self):
        super().setUp()
        self.settings.allow_direct = "any"
        return

    def start_target(self):
        rtnval = self.start_server(host_keys=[cached_key("ecdsa-sha2-nistp256")])
        return rtnval

    def test_client_over_a_direct_tcpip_channel(self):
        jump_server = self.start_server()
        target = self.start_target()
        jump_client = self.connect_client(jump_server)

        channel = jump_client.get_transport().open_channel("direct-tcpip", (LOOPBACK, target.port), (LOOPBACK, 0),
                                                           timeout=20)
        target_client = self.connect_client(target, sock=channel)

        status, stdout, _ = self.execute(target_client, "echo through-the-jump")
        self.assertEqual((status, stdout), (0, "through-the-jump\n"))
        self.assertEqual(target_client.get_transport().getpeername()[1], target.port)
        target_client.close()
        self.assertTrue(jump_client.get_transport().is_active(), "closing the target closes only the channel")
        return

    def test_the_target_host_key_is_verified_over_the_channel(self):
        jump_server = self.start_server()
        target = self.start_target()
        jump_client = self.connect_client(jump_server)
        channel = jump_client.get_transport().open_channel("direct-tcpip", (LOOPBACK, target.port), (LOOPBACK, 0),
                                                           timeout=20)
        target_client = SshClient()
        target_client.set_missing_host_key_policy(RejectPolicy())
        self.track(target_client.close)

        with self.assertRaises(SshHostKeyError):
            self.connect_client(target, client=target_client, sock=channel)
        return

    def test_agent_with_a_jump_host(self):
        jump_server = self.start_server()
        target = self.start_target()
        known_hosts = self.write_known_hosts(jump_server, target)
        jump = SshJumpParams(host=LOOPBACK, credential=self.password_credential(), port=jump_server.port)
        agent = self.new_agent(target, jump=jump, known_hosts_path=known_hosts)

        status, stdout, _ = agent.run_cmd("echo through-the-jump")

        self.assertEqual((status, stdout), (0, "through-the-jump\n"))
        destinations = [destination for destination, _ in self.settings.calls_named("direct-tcpip")]
        self.assertIn((LOOPBACK, target.port), [tuple(destination) for destination in destinations])
        return

    def test_every_hop_host_key_is_verified(self):
        jump_server = self.start_server()
        target = self.start_target()
        jump = SshJumpParams(host=LOOPBACK, credential=self.password_credential(), port=jump_server.port)

        with self.subTest(hop="jump host unknown"):
            agent = self.new_agent(target, jump=jump, known_hosts_path=self.write_known_hosts(target))
            with self.assertRaises(SshHostKeyError):
                agent.run_cmd("echo should-not-run")
            self.assertEqual(self.settings.calls_named("direct-tcpip"), [])

        with self.subTest(hop="target unknown"):
            agent = self.new_agent(target, jump=jump, known_hosts_path=self.write_known_hosts(jump_server))
            with self.assertRaises(SshHostKeyError):
                agent.run_cmd("echo should-not-run")
        self.assertEqual(self.settings.calls_named("exec"), [])
        self.assertTrue(wait_until(lambda: len(jump_server.connections) == 0, 10), "the jump connection leaked")
        return


class TestProxyCommand(ParityTestCase):

    def test_client_over_a_proxy_command(self):
        server = self.start_server()
        proxy = SshProxyCommand(self.relay_command(server.port), peer_name=(LOOPBACK, server.port))
        self.track(proxy.close)

        client = self.connect_client(server, sock=proxy)

        status, stdout, _ = self.execute(client, "echo through-the-proxy")
        self.assertEqual((status, stdout), (0, "through-the-proxy\n"))
        client.close()
        self.assertTrue(wait_until(lambda: proxy.process.poll() is not None, 10), "the command outlived the client")
        return

    def test_the_host_key_is_verified_through_the_proxy(self):
        server = self.start_server()
        proxy = SshProxyCommand(self.relay_command(server.port))
        self.track(proxy.close)
        client = SshClient()
        client.set_missing_host_key_policy(RejectPolicy())
        self.track(client.close)

        with self.assertRaises(SshHostKeyError):
            self.connect_client(server, client=client, sock=proxy)
        return

    def test_agent_with_a_proxy_command_line(self):
        server = self.start_server()
        arguments = self.relay_command(server.port)
        if os.name == "nt":
            command_line = subprocess.list2cmdline(arguments)
        else:
            command_line = " ".join(shlex.quote(argument) for argument in arguments)
        agent = self.new_agent(server, jump=command_line)

        status, stdout, _ = agent.run_cmd("echo through-the-proxy")

        self.assertEqual((status, stdout), (0, "through-the-proxy\n"))
        return

    def test_a_command_that_exits_ends_the_connection_attempt(self):
        server = self.start_server()
        proxy = SshProxyCommand([sys.executable, "-B", "-c", "pass"])
        self.track(proxy.close)
        client = self.new_client(server)

        with self.assertRaises(Exception) as raised:
            self.connect_client(server, client=client, sock=proxy, timeout=10)
        self.assertNotIsInstance(raised.exception, (SemanticError, AssertionError))
        return


@unittest.skipIf(os.name == "nt", "The fixture's ssh-agent listens on an AF_UNIX socket; Windows OpenSSH uses a "
                                  "named pipe (W12 P1 known gap: the Windows agent pipe is untested).")
class TestSshAgentAuthentication(ParityTestCase):

    def write_key(self, private_key) -> str:
        path = os.path.join(self.private_dir(), "id_key")
        data = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                         serialization.NoEncryption())
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as key_file:
            key_file.write(data)
        return path

    def start_agent(self, private_key):
        key_path = self.write_key(private_key)
        self.settings.authorize(load_private_key_file(key_path))
        agent_process = SshAgentProcess(None, key_path)
        self.track(agent_process.stop)
        try:
            agent_process.start()
        except OpenSshUnavailable as unavailable:
            self.skipTest(str(unavailable))
        patcher = mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": agent_process.socket_path})
        patcher.start()
        self.track(patcher.stop)
        return agent_process

    def connect_with_agent(self, server, **kwargs):
        client = self.new_client(server)
        options = {"port": server.port, "username": USERNAME, "look_for_keys": False, "timeout": 10,
                   "auth_timeout": 20, "channel_timeout": 20}
        options.update(kwargs)
        client.connect(LOOPBACK, **options)
        return client

    def test_agent_keys_of_every_type(self):
        keys = (("ssh-ed25519", ed25519.Ed25519PrivateKey.generate()),
                ("ecdsa-sha2-nistp256", ec.generate_private_key(ec.SECP256R1())),
                ("ecdsa-sha2-nistp384", ec.generate_private_key(ec.SECP384R1())),
                ("rsa-sha2-512", rsa.generate_private_key(public_exponent=65537, key_size=2048)))
        for label, private_key in keys:
            with self.subTest(key=label):
                self.close_tracked()
                server = self.start_server()
                self.start_agent(private_key)
                client = self.connect_with_agent(server, allow_agent=True)
                status, stdout, _ = self.execute(client, "echo via-agent")
                # The server refuses SHA-1 "ssh-rsa" signatures by default, so the RSA login also shows that the
                # agent was asked for an rsa-sha2-* signature (SSH_AGENT_RSA_SHA2_* flags).
                self.assertEqual((status, stdout), (0, "via-agent\n"))
        return

    def test_the_agent_is_not_used_unless_enabled(self):
        server = self.start_server()
        self.start_agent(ed25519.Ed25519PrivateKey.generate())

        with self.assertRaises(SshAuthError):
            self.connect_with_agent(server)
        return

    def test_an_unreachable_agent_falls_through_to_other_methods(self):
        server = self.start_server()
        missing = os.path.join(self.private_dir(), "no-agent.sock")
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": missing}):
            client = self.connect_with_agent(server, allow_agent=True, password=PASSWORD)
        status, stdout, _ = self.execute(client, "echo by-password")
        self.assertEqual((status, stdout), (0, "by-password\n"))
        return

    def test_an_unreachable_agent_alone_is_an_auth_error_without_secrets(self):
        server = self.start_server()
        missing = os.path.join(self.private_dir(), "no-agent.sock")
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": missing}):
            with self.assertRaises(SshAuthError) as raised:
                self.connect_with_agent(server, allow_agent=True)
        self.assertIn("agent", str(raised.exception))
        return

    def test_agent_api_with_an_allow_agent_credential(self):
        server = self.start_server()
        self.start_agent(ed25519.Ed25519PrivateKey.generate())
        credential = SshCredential(identifier="p1-agent", categories=["ssh"], username=USERNAME, allow_agent=True)
        agent = self.new_agent(server, credential=credential)

        status, stdout, _ = agent.run_cmd("echo via-agent")

        self.assertEqual((status, stdout), (0, "via-agent\n"))
        return


class TestEcdsa(ParityTestCase):

    def test_ecdsa_user_keys(self):
        for curve in ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"):
            with self.subTest(curve=curve):
                key = cached_key(curve + "/user")
                self.settings.authorize(key)
                client = self.connect_client(self.start_server(), pkey=key)
                status, stdout, _ = self.execute(client, "whoami")
                self.assertEqual((status, stdout), (0, USERNAME + "\n"))
        return

    def test_an_unknown_ecdsa_host_key_is_refused_by_reject_policy(self):
        server = self.start_server(host_keys=[cached_key("ecdsa-sha2-nistp384")])
        client = SshClient()
        client.set_missing_host_key_policy(RejectPolicy())
        self.track(client.close)

        with self.assertRaises(SshHostKeyError):
            self.connect_client(server, client=client)
        return


if __name__ == '__main__':
    unittest.main()
