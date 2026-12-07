"""
    W12 P1c (D65/D66): two gaps of the client closed.

    - ``SshProxyCommand.settimeout`` now bounds ``recv`` as a socket timeout does (socket.timeout), on every OS: the
      command's output is read by a named reader thread into a bounded buffer.
    - The Windows ssh-agent named pipe (``\\\\.\\pipe\\openssh-ssh-agent``): the pipe code path is exercised on every
      OS against a real ssh-agent, through a socket pair standing in for the pipe file (including writes the pipe
      takes only in part); on Windows it is also tested against the agent service when it runs.
"""

import os
import socket
import subprocess
import sys
import threading
import time
import unittest

from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from ccai.errors.exceptions import SemanticError

from ccai.protocols.ssh.sshagentclient import WINDOWS_AGENT_PIPE, SshAgentClient, is_windows_pipe_path
from ccai.protocols.ssh.sshkeys import load_private_key_file
from ccai.protocols.ssh.sshproxy import SshProxyCommand

from ccai_tests.protocols.ssh.opensshfixture import (
    OpenSshUnavailable,
    SshAgentProcess,
    find_openssh_tool,
    make_private_dir,
    wait_until,
)
from ccai_tests.protocols.ssh.server.serverfixture import LOOPBACK, USERNAME, RELAY_SCRIPT, SshServerTestCase

READER_THREAD_NAME = "ccai-ssh-proxy-reader"

# A command that writes one line, then waits for its input to end without writing anything else.
QUIET_COMMAND = "import sys; sys.stdout.buffer.write(b'hello\\n'); sys.stdout.flush(); sys.stdin.buffer.read()"


def reader_threads() -> list:
    rtnval = [thread for thread in threading.enumerate() if thread.name == READER_THREAD_NAME and thread.is_alive()]
    return rtnval


class TestProxyCommandTimeout(SshServerTestCase):

    def new_proxy(self, code: str) -> SshProxyCommand:
        proxy = SshProxyCommand([sys.executable, "-B", "-c", code])
        self.track(proxy.close)
        return proxy

    def recv_line(self, proxy, timeout: float = 10) -> bytes:
        data = bytearray()
        deadline = time.monotonic() + timeout
        while not data.endswith(b"\n") and time.monotonic() < deadline:
            proxy.settimeout(max(0.1, deadline - time.monotonic()))
            data.extend(proxy.recv(64))
        rtnval = bytes(data)
        return rtnval

    def test_recv_times_out_like_a_socket(self):
        proxy = self.new_proxy(QUIET_COMMAND)
        self.assertEqual(self.recv_line(proxy), b"hello\n")

        proxy.settimeout(0.3)
        started = time.monotonic()
        with self.assertRaises(socket.timeout):
            proxy.recv(64)
        elapsed = time.monotonic() - started

        self.assertGreaterEqual(elapsed, 0.25)
        self.assertLess(elapsed, 5)
        # A timeout loses nothing and leaves the proxy usable.
        proxy.sendall(b"ignored")
        self.assertIsNone(proxy.process.poll())
        return

    def test_timeout_zero_is_a_poll(self):
        proxy = self.new_proxy(QUIET_COMMAND)
        self.recv_line(proxy)
        proxy.settimeout(0)
        with self.assertRaises(socket.timeout):
            proxy.recv(64)
        return

    def test_data_split_over_small_reads_and_the_end(self):
        proxy = self.new_proxy("import sys; sys.stdout.buffer.write(b'0123456789'); sys.stdout.flush()")
        proxy.settimeout(10)
        data = bytearray()
        while True:
            chunk = proxy.recv(3)
            self.assertLessEqual(len(chunk), 3)
            if len(chunk) == 0:
                break
            data.extend(chunk)
        self.assertEqual(bytes(data), b"0123456789")
        # After the end, recv keeps returning b"" at once.
        self.assertEqual(proxy.recv(3), b"")
        return

    def test_close_wakes_a_waiting_recv_and_ends_the_reader(self):
        proxy = self.new_proxy(QUIET_COMMAND)
        self.recv_line(proxy)
        proxy.settimeout(None)
        result = []

        def waiting_recv():
            result.append(proxy.recv(64))
            return

        waiter = threading.Thread(target=waiting_recv, name="ccai-test-proxy-waiter", daemon=True)
        waiter.start()
        time.sleep(0.2)
        self.assertTrue(waiter.is_alive())

        proxy.close()

        waiter.join(10)
        self.assertEqual(result, [b""])
        self.assertTrue(wait_until(lambda: len(reader_threads()) == 0, 10))
        self.assertIsNotNone(proxy.process.poll())
        return

    def test_invalid_timeouts_are_semantic_errors(self):
        proxy = self.new_proxy(QUIET_COMMAND)
        for value in (-1, "1", True):
            with self.subTest(value=value):
                with self.assertRaises(SemanticError):
                    proxy.settimeout(value)
        return

    def test_ssh_connection_through_a_timed_proxy(self):
        server = self.start_server()
        script = os.path.join(self.private_dir(), "relay.py")
        with open(script, "w", encoding="ascii") as script_file:
            script_file.write(RELAY_SCRIPT)
        proxy = SshProxyCommand([sys.executable, "-B", script, LOOPBACK, str(server.port)],
                                peer_name=(LOOPBACK, server.port))
        self.track(proxy.close)

        client = self.connect_client(server, sock=proxy)

        self.assertEqual(self.execute(client, "echo through-the-proxy"), (0, "through-the-proxy\n", ""))
        client.close()
        self.assertTrue(wait_until(lambda: len(reader_threads()) == 0, 10))
        return


class SocketPipe:
    """
        Stands in for the agent's named pipe file: a raw binary file over one end of a socket pair whose other end
        is relayed to a real ssh-agent.  ``max_write`` makes each write take at most that many bytes, as a raw
        write may.
    """

    def __init__(self, sock: socket.socket, max_write: int = None):
        self.sock = sock
        self.max_write = max_write
        self.writes = []
        return

    def write(self, data) -> int:
        data = bytes(data)
        if self.max_write is not None:
            data = data[:self.max_write]
        self.sock.sendall(data)
        self.writes.append(len(data))
        return len(data)

    def read(self, size: int) -> bytes:
        rtnval = self.sock.recv(size)
        return rtnval

    def flush(self):
        return

    def close(self):
        self.sock.close()
        return


def relay(left: socket.socket, right: socket.socket):
    """
        Copies bytes from ``left`` to ``right`` until ``left`` ends.
    """
    try:
        while True:
            data = left.recv(65536)
            if not data:
                break
            right.sendall(data)
    except OSError:
        # One side was closed at the end of the test.
        pass
    finally:
        try:
            right.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    return


@unittest.skipIf(not hasattr(socket, "AF_UNIX"), "The stand-in needs ssh-agent on an AF_UNIX socket.")
class TestAgentPipeCodePath(SshServerTestCase):
    """
        SshAgentClient's pipe path (``_open_pipe``, the write loop, reads) against a real ssh-agent.
    """

    def setUp(self):
        super().setUp()
        workdir = self.private_dir()
        self.key_path = os.path.join(workdir, "id_agent")
        private_key = ed25519.Ed25519PrivateKey.generate()
        data = private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                         serialization.NoEncryption())
        with open(os.open(self.key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as key_file:
            key_file.write(data)
        self.key = load_private_key_file(self.key_path)
        self.agent_process = SshAgentProcess(None, self.key_path)
        self.track(self.agent_process.stop)
        try:
            self.agent_process.start()
        except OpenSshUnavailable as unavailable:
            self.skipTest(str(unavailable))
        return

    def pipe_to_agent(self, max_write: int = None) -> SocketPipe:
        agent_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        agent_sock.settimeout(20)
        agent_sock.connect(self.agent_process.socket_path)
        ours, theirs = socket.socketpair()
        ours.settimeout(20)
        for sock in (agent_sock, ours, theirs):
            self.track(sock.close)
        for name, (left, right) in (("to-agent", (theirs, agent_sock)), ("from-agent", (agent_sock, theirs))):
            thread = threading.Thread(target=relay, args=(left, right), name="ccai-test-agent-relay-" + name,
                                      daemon=True)
            thread.start()
            self.track(lambda thread=thread: thread.join(5))
        # Closing these ends the relays (registered after the joins, so they run first).
        self.track(lambda: agent_sock.shutdown(socket.SHUT_RDWR))
        self.track(lambda: theirs.shutdown(socket.SHUT_RDWR))
        rtnval = SocketPipe(ours, max_write)
        return rtnval

    def test_keys_and_signatures_through_the_pipe_path(self):
        pipe = self.pipe_to_agent()
        with mock.patch.object(SshAgentClient, "_open_pipe", return_value=pipe) as opened:
            agent = SshAgentClient(WINDOWS_AGENT_PIPE, timeout=20)
            self.track(agent.close)
            agent.connect()
            keys = agent.get_keys()

        opened.assert_called_once_with(WINDOWS_AGENT_PIPE)
        self.assertEqual([bytes(key.as_bytes()) for key in keys], [bytes(self.key.as_bytes())])
        signature = keys[0].sign(b"data to sign")
        self.assertTrue(self.key.verify(b"data to sign", signature))
        agent.close()
        return

    def test_writes_the_pipe_takes_in_part_are_completed(self):
        pipe = self.pipe_to_agent(max_write=3)
        with mock.patch.object(SshAgentClient, "_open_pipe", return_value=pipe):
            agent = SshAgentClient("//./pipe/openssh-ssh-agent", timeout=20)
            self.track(agent.close)
            agent.connect()
            keys = agent.get_keys()
            signature = keys[0].sign(b"x" * 1000)

        self.assertTrue(self.key.verify(b"x" * 1000, signature))
        self.assertGreater(len(pipe.writes), 10)
        self.assertEqual(max(pipe.writes), 3)
        return

    def test_login_with_the_agent_on_the_pipe_path(self):
        self.settings.authorize(self.key)
        server = self.start_server()
        pipe = self.pipe_to_agent()
        with mock.patch.object(SshAgentClient, "_open_pipe", return_value=pipe), \
                mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": WINDOWS_AGENT_PIPE}):
            client = self.connect_client(server, pkey=None, allow_agent=True)

        self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
        self.assertEqual(self.settings.calls_named("publickey")[-1], "ssh-ed25519")
        return

    def test_pipe_paths_are_recognised(self):
        self.assertTrue(is_windows_pipe_path(WINDOWS_AGENT_PIPE))
        self.assertTrue(is_windows_pipe_path("//./pipe/openssh-ssh-agent"))
        self.assertFalse(is_windows_pipe_path("/tmp/agent.sock"))
        return


@unittest.skipUnless(os.name == "nt", "The Windows OpenSSH agent service listens on a named pipe on Windows only.")
class TestWindowsAgentService(SshServerTestCase):
    """
        The real ``\\\\.\\pipe\\openssh-ssh-agent`` of the Windows "ssh-agent" service, when it runs.  A generated
        key is added for 60 seconds (``ssh-add -t 60``) and removed again.
    """

    def setUp(self):
        super().setUp()
        if not os.path.exists(WINDOWS_AGENT_PIPE):
            self.skipTest("The Windows OpenSSH agent service is not running (no {}).".format(WINDOWS_AGENT_PIPE))
        self.ssh_add = find_openssh_tool("ssh-add", None)
        if self.ssh_add is None:
            self.skipTest("ssh-add is not installed.")
        workdir = make_private_dir("ccai-agent-")
        self.track(lambda: __import__("shutil").rmtree(workdir, ignore_errors=True))
        self.key_path = os.path.join(workdir, "id_agent")
        private_key = ed25519.Ed25519PrivateKey.generate()
        with open(self.key_path, "wb") as key_file:
            key_file.write(private_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                                     serialization.NoEncryption()))
        self.key = load_private_key_file(self.key_path)
        env = dict(os.environ)
        env.pop("SSH_AUTH_SOCK", None)
        added = subprocess.run([self.ssh_add, "-t", "60", self.key_path], stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=30, check=False)
        if added.returncode != 0:
            self.skipTest("ssh-add could not add a key to the agent service: {!r}".format(added.stderr[-300:]))
        self.track(lambda: subprocess.run([self.ssh_add, "-d", self.key_path], stdin=subprocess.DEVNULL,
                                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=30,
                                          check=False))
        return

    def test_keys_signatures_and_login(self):
        agent = SshAgentClient(WINDOWS_AGENT_PIPE, timeout=20)
        self.track(agent.close)
        agent.connect()
        blobs = [bytes(key.as_bytes()) for key in agent.get_keys()]
        self.assertIn(bytes(self.key.as_bytes()), blobs)
        ours = [key for key in agent.get_keys() if bytes(key.as_bytes()) == bytes(self.key.as_bytes())][0]
        self.assertTrue(self.key.verify(b"pipe", ours.sign(b"pipe")))
        agent.close()

        self.settings.authorize(self.key)
        server = self.start_server()
        with mock.patch.dict(os.environ, {"SSH_AUTH_SOCK": WINDOWS_AGENT_PIPE}):
            client = self.connect_client(server, pkey=None, allow_agent=True)
        self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
        return


if __name__ == "__main__":
    unittest.main()
