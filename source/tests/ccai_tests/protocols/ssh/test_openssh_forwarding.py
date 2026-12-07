"""
    W12 P0: port forwarding and jump hosts against a real OpenSSH server (see ``opensshfixture.py``): direct-tcpip
    channels and local forwarding to a loopback echo service the test starts, remote forwarding, and a jump through
    a direct-tcpip channel of the sshd to the same sshd.  Every listener is on 127.0.0.1.

    Each test is written against the current client.  A test of something the client lacks is an expected failure
    whose docstring names the P1 item that closes it (w12-paramiko-plan.md).
"""
import socket
import sys
import threading
import unittest

from ccai.protocols.ssh.sshclient import RejectPolicy
from ccai.protocols.ssh.sshconst import SshJumpParams
from ccai.protocols.ssh.sshhostkeys import SshHostKeyError
from ccai.protocols.ssh.sshproxy import SshProxyCommand

from ccai_tests.protocols.ssh.opensshfixture import LOOPBACK_ADDRESS, LoopbackEchoServer, OpenSshTestCase
from ccai_tests.protocols.ssh.server.serverfixture import RELAY_SCRIPT


def recv_exactly(sock: socket.socket, length: int) -> bytes:
    """
        Reads exactly ``length`` bytes from a socket (whose timeout bounds each read).
    """
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(min(65536, length - len(data)))
        if len(chunk) == 0:
            raise EOFError("The connection ended after {} of {} bytes.".format(len(data), length))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


def channel_recv_exactly(channel, length: int, timeout: float = 20) -> bytes:
    """
        Reads exactly ``length`` bytes from an SSH channel.
    """
    data = bytearray()
    while len(data) < length:
        chunk = channel.recv(min(65536, length - len(data)), timeout=timeout)
        if len(chunk) == 0:
            raise EOFError("The channel gave {} of {} bytes, then ended or timed out.".format(len(data), length))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


class TestOpenSshForwarding(OpenSshTestCase):

    def setUp(self):
        super().setUp()
        self.echo = LoopbackEchoServer()
        self.track(self.echo.close)
        self.client = self.connect()
        return

    def open_direct_tcpip(self, port: int):
        channel = self.client.connection.open_channel("direct-tcpip", (LOOPBACK_ADDRESS, port),
                                                      (LOOPBACK_ADDRESS, 0), timeout=20)
        self.track(channel.close)
        return channel

    def test_direct_tcpip_channel_to_an_echo_service(self):
        channel = self.open_direct_tcpip(self.echo.port)
        payload = bytes(range(256)) * 1024

        channel.send(payload)

        self.assertEqual(channel_recv_exactly(channel, len(payload)), payload)
        return

    def test_direct_tcpip_to_a_closed_port_is_refused(self):
        closed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        closed.bind((LOOPBACK_ADDRESS, 0))
        port = closed.getsockname()[1]
        closed.close()

        with self.assertRaises(ConnectionError):
            self.open_direct_tcpip(port)
        return

    def test_local_port_forwarding_through_the_agent_tunnel(self):
        agent = self.new_agent()
        tunnel = agent.open_tunnel(local_port=0, remote_host=LOOPBACK_ADDRESS, remote_port=self.echo.port)
        self.track(tunnel.shutdown)
        self.assertTrue(tunnel.is_active)

        results = {}

        def exchange(index: int):
            payload = (str(index) * 100).encode("ascii") * 2000
            with socket.create_connection((LOOPBACK_ADDRESS, tunnel.local_port), timeout=20) as forwarded:
                forwarded.sendall(payload)
                results[index] = recv_exactly(forwarded, len(payload)) == payload
            return

        workers = [threading.Thread(target=exchange, args=(index,), name="forward-{}".format(index))
                   for index in range(3)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)

        self.assertEqual(results, {0: True, 1: True, 2: True})
        return

    def test_remote_port_forwarding(self):
        """
            W12 P1: remote forwarding.  The client sends a "tcpip-forward" global request (paramiko's
            Transport.request_port_forward) and accepts the server's "forwarded-tcpip" channels (Transport.accept).
        """
        transport = self.client.get_transport()
        remote_port = transport.request_port_forward(LOOPBACK_ADDRESS, 0)

        with socket.create_connection((LOOPBACK_ADDRESS, remote_port), timeout=20) as incoming:
            channel = transport.accept(20)
            self.track(channel.close)
            incoming.sendall(b"from the server side")
            self.assertEqual(channel_recv_exactly(channel, 20), b"from the server side")
        return


class TestOpenSshJumpHost(OpenSshTestCase):
    """
        A jump through the sshd to the same sshd: a direct-tcpip channel to the server's own port carries a second
        SSH connection.
    """

    def setUp(self):
        super().setUp()
        self.jump_client = self.connect()
        return

    def open_jump_channel(self):
        channel = self.jump_client.connection.open_channel("direct-tcpip", (LOOPBACK_ADDRESS, self.server.port),
                                                           (LOOPBACK_ADDRESS, 0), timeout=20)
        self.track(channel.close)
        return channel

    def test_direct_tcpip_channel_reaches_the_ssh_service(self):
        channel = self.open_jump_channel()

        banner = channel.recv(256, timeout=20)

        self.assertTrue(banner.startswith(b"SSH-2.0-OpenSSH"), banner)
        return

    def test_ssh_connection_through_a_direct_tcpip_channel(self):
        """
            W12 P1 jump: SshClient.connect(sock=<direct-tcpip channel>) runs the second connection over the channel;
            the server's host key is verified as for a direct connection.
        """
        channel = self.open_jump_channel()
        target_client = self.new_client()

        self.connect(target_client, sock=channel)

        status, stdout, _ = self.execute(target_client, "echo through-the-jump")
        self.assertEqual((status, stdout), (0, "through-the-jump\n"))
        return

    def test_agent_with_a_jump_host(self):
        """
            W12 P1 jump: SshAgent connects through an SshJumpParams jump host (both host keys verified against the
            known_hosts file).
        """
        jump = SshJumpParams(host=LOOPBACK_ADDRESS, credential=self.new_credential(), port=self.server.port)
        agent = self.new_agent(jump=jump)

        status, stdout, _ = agent.run_cmd("echo through-the-jump")
        self.assertEqual((status, stdout), (0, "through-the-jump\n"))
        return


class TestOpenSshProxyCommand(OpenSshTestCase):
    """
        W12 P1 jump: an explicit ProxyCommand (a Python relay to the sshd on 127.0.0.1) carries the connection; the
        sshd's host key is verified as for a direct connection.
    """

    def new_proxy(self) -> SshProxyCommand:
        script = self.server.path("relay.py")
        with open(script, "w", encoding="ascii") as script_file:
            script_file.write(RELAY_SCRIPT)
        proxy = SshProxyCommand([sys.executable, "-B", script, LOOPBACK_ADDRESS, str(self.server.port)],
                                peer_name=(LOOPBACK_ADDRESS, self.server.port))
        self.track(proxy.close)
        return proxy

    def test_ssh_connection_through_a_proxy_command(self):
        proxy = self.new_proxy()
        client = self.new_client()

        self.connect(client, sock=proxy)

        status, stdout, _ = self.execute(client, "echo through-the-proxy")
        self.assertEqual((status, stdout), (0, "through-the-proxy\n"))
        return

    def test_an_unknown_host_key_is_refused_through_the_proxy(self):
        proxy = self.new_proxy()
        client = self.new_client(policy=RejectPolicy())

        with self.assertRaises(SshHostKeyError):
            self.connect(client, sock=proxy)
        return


if __name__ == '__main__':
    unittest.main()
