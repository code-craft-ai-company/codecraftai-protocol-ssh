"""
    W12 S2 matrix (a): port forwarding against our SshServer.

    - "direct-tcpip" (local forwards and jumps) with our client: its connection layer's open_channel and the
      SshAgent tunnel API, flow control beyond both windows, half-close, refused and failed destinations.
    - "tcpip-forward" / "cancel-tcpip-forward" (remote forwards) with a protocol level peer (our client's
      Transport.request_port_forward(), added in W12 P1, is tested in test_client_parity.py): allocated ports, the
      "forwarded-tcpip" channels the server opens, the loopback bind policy, cancel, and every listener closed when
      the forward is cancelled or the connection ends.

    Every listener is on 127.0.0.1.
"""

import socket
import threading
import time
import unittest

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server import SshServerConfig

from ccai_tests.protocols.ssh.opensshfixture import LoopbackEchoServer, wait_until
from ccai_tests.protocols.ssh.server.serverfixture import (
    LOOPBACK,
    SshServerTestCase,
    fields,
    free_port,
    pattern_bytes,
    port_is_closed,
    recv_exactly,
)


def channel_recv_exactly(channel, length: int, timeout: float = 30) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("{} of {} bytes in {} seconds".format(len(data), length, timeout))
        chunk = channel.recv(min(65536, length - len(data)), timeout=min(remaining, 1.0))
        if len(chunk) == 0 and (channel.closed is True or channel.eof_received is True):
            raise EOFError("The channel ended after {} of {} bytes.".format(len(data), length))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


class ForwardingTestCase(SshServerTestCase):

    TEST_TIMEOUT = 90.0

    def setUp(self):
        super().setUp()
        self.echo = LoopbackEchoServer()
        self.track(self.echo.close)
        return


class TestDirectTcpipOwnClient(ForwardingTestCase):

    def open_direct(self, client, port: int, host: str = LOOPBACK):
        channel = client.connection.open_channel("direct-tcpip", (host, port), (LOOPBACK, 40000), timeout=20)
        self.track(channel.close)
        return channel

    def test_direct_tcpip_round_trip_beyond_both_windows(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        client = self.connect_client(server)
        channel = self.open_direct(client, self.echo.port)
        payload = pattern_bytes(5 * 1024 * 1024, seed=11)
        received = {}

        def reader():
            received["data"] = channel_recv_exactly(channel, len(payload), timeout=60)
            return

        reader_thread = threading.Thread(target=reader, name="s2-direct-reader")
        reader_thread.start()
        channel.send(payload)
        reader_thread.join(70)
        self.assertEqual(received.get("data"), payload)
        self.assertEqual(self.settings.calls_named("direct-tcpip"), [((LOOPBACK, self.echo.port),
                                                                     (LOOPBACK, 40000))])
        return

    def test_half_close_reaches_the_destination(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        client = self.connect_client(server)
        channel = self.open_direct(client, self.echo.port)
        channel.send(b"last words")
        channel.shutdown_write()
        # The echo service sees EOF, closes after echoing, and the server half-closes and closes the channel.
        self.assertEqual(channel_recv_exactly(channel, 10), b"last words")
        self.assertTrue(wait_until(lambda: channel.closed or channel.eof_received, 10))
        self.assertEqual(channel.recv(10, timeout=2), b"")
        return

    def test_unapproved_destination_is_refused(self):
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertRaises(ConnectionError) as raised:
            self.open_direct(client, self.echo.port)
        self.assertIn("SSH_OPEN_ADMINISTRATIVELY_PROHIBITED", str(raised.exception))
        return

    def test_connect_failure_is_reported(self):
        closed_port = free_port()
        self.settings.allow_direct = "any"
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertRaises(ConnectionError) as raised:
            self.open_direct(client, closed_port)
        self.assertIn("SSH_OPEN_CONNECT_FAILED", str(raised.exception))
        with self.assertRaises(ConnectionError) as raised:
            self.open_direct(client, 80, host="no-such-host.invalid")
        self.assertIn("SSH_OPEN_CONNECT_FAILED", str(raised.exception))
        # The connection goes on.
        self.assertEqual(self.execute(client, "echo still-here")[1], "still-here\n")
        return

    def test_jump_channel_reaches_an_ssh_server(self):
        # A jump host (ssh -J) is a direct-tcpip channel to the next server's SSH port; the full jump with our
        # client is the P0 gap test_ssh_connection_through_a_direct_tcpip_channel (P1), so the banner is checked.
        target = self.start_server()
        self.settings.allow_direct = [(LOOPBACK, target.port)]
        server = self.start_server()
        client = self.connect_client(server)
        channel = self.open_direct(client, target.port)
        self.assertTrue(channel.recv(256, timeout=20).startswith(b"SSH-2.0-"))
        return

    def test_local_forward_through_the_agent_tunnel(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        self.settings.allowed_auths = ["password"]
        server = self.start_server()
        agent = self.new_agent(server)
        tunnel = agent.open_tunnel(local_port=0, remote_host=LOOPBACK, remote_port=self.echo.port)
        self.track(tunnel.shutdown)
        results = {}

        def exchange(index: int):
            payload = (str(index) * 100).encode("ascii") * 3000
            with socket.create_connection((LOOPBACK, tunnel.local_port), timeout=30) as forwarded:
                forwarded.sendall(payload)
                results[index] = recv_exactly(forwarded, len(payload)) == payload
            return

        workers = [threading.Thread(target=exchange, args=(index,), name="s2-tunnel-{}".format(index))
                   for index in range(4)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(60)
        self.assertEqual(results, {0: True, 1: True, 2: True, 3: True})
        return

    def test_closing_the_connection_ends_every_relay(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        client = self.connect_client(server)
        channels = [self.open_direct(client, self.echo.port) for _ in range(3)]
        for channel in channels:
            channel.send(b"ping")
            self.assertEqual(channel_recv_exactly(channel, 4), b"ping")
        connection = server.connections[0]
        self.assertGreaterEqual(len(connection.threads()), 1 + 2 * 3)
        client.close()
        self.assertTrue(wait_until(lambda: len(connection.threads()) == 0, 10), connection.threads())
        return


class RemoteForwardPeer:
    """
        The client side of remote forwarding at the protocol level, on an authenticated RawPeer: requests forwards
        and answers the server's "forwarded-tcpip" channel opens.
    """

    def __init__(self, peer):
        self.peer = peer
        return

    def request(self, address: str, port: int):
        """
            :returns: ``(succeeded, allocated port or None)``.
        """
        reply = self.peer.global_request("tcpip-forward", fields(address, port))
        succeeded = reply.payload[0] == sshconstants.SSH_MSG_REQUEST_SUCCESS
        allocated = None
        if succeeded and len(reply.remaining) >= 4:
            allocated = reply.get_uint32()
        rtnval = (succeeded, allocated)
        return rtnval

    def cancel(self, address: str, port: int) -> bool:
        reply = self.peer.global_request("cancel-tcpip-forward", fields(address, port))
        rtnval = reply.payload[0] == sshconstants.SSH_MSG_REQUEST_SUCCESS
        return rtnval

    def next_open(self, timeout: float = 10) -> dict:
        """
            :returns: The fields of the next SSH_MSG_CHANNEL_OPEN from the server.
        """
        message = self.peer.next_message(timeout=timeout, skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,))
        assert message.payload[0] == sshconstants.SSH_MSG_CHANNEL_OPEN, message.payload[0]
        rtnval = {"kind": message.get_string().decode("ascii"), "sender": message.get_uint32(),
                  "window": message.get_uint32(), "max_packet": message.get_uint32(),
                  "address": message.get_string().decode("utf-8"), "port": message.get_uint32(),
                  "originator": message.get_string().decode("utf-8"), "originator_port": message.get_uint32()}
        return rtnval

    def confirm(self, server_channel: int, our_channel: int = 7, window: int = 1 << 20, max_packet: int = 32768):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        for value in (server_channel, our_channel, window, max_packet):
            pkt.add_uint32(value)
        self.peer.transport.send_packet(pkt)
        return

    def refuse(self, server_channel: int):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        pkt.add_uint32(server_channel)
        pkt.add_uint32(sshconstants.SSH_OPEN_CONNECT_FAILED)
        pkt.add_string("refused by the test")
        pkt.add_string("")
        self.peer.transport.send_packet(pkt)
        return

    def read_data(self, length: int, timeout: float = 10) -> bytes:
        """
            :returns: ``length`` bytes of SSH_MSG_CHANNEL_DATA from the server (any channel).
        """
        data = bytearray()
        while len(data) < length:
            message = self.peer.next_message(timeout=timeout, skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,))
            if message.payload[0] == sshconstants.SSH_MSG_CHANNEL_DATA:
                message.get_uint32()
                data.extend(message.get_string())
            else:
                raise AssertionError("expected channel data, got message {}".format(message.payload[0]))
        rtnval = bytes(data)
        return rtnval

    def next_message_id(self, timeout: float = 10) -> int:
        message = self.peer.next_message(timeout=timeout, skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,))
        return message.payload[0]


class TestRemoteForwardProtocol(ForwardingTestCase):

    def forward_peer(self, server) -> RemoteForwardPeer:
        rtnval = RemoteForwardPeer(self.authenticated_peer(server))
        return rtnval

    def test_allocated_port_and_forwarded_channel(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        succeeded, port = forwarder.request("localhost", 0)
        self.assertTrue(succeeded)
        self.assertGreater(port, 0)
        self.assertEqual(server.connections[0].port_forwards(), [(LOOPBACK, port)])

        incoming = socket.create_connection((LOOPBACK, port), timeout=10)
        self.track(incoming.close)
        opened = forwarder.next_open()
        # The address is reported as the client asked for it, with the allocated port (as sshd does).
        self.assertEqual((opened["kind"], opened["address"], opened["port"]), ("forwarded-tcpip", "localhost", port))
        self.assertEqual((opened["originator"], opened["originator_port"]), incoming.getsockname())
        forwarder.confirm(opened["sender"])

        incoming.sendall(b"to the client")
        self.assertEqual(forwarder.read_data(13), b"to the client")
        forwarder.peer.send_channel_data(opened["sender"], b"to the connection")
        self.assertEqual(recv_exactly(incoming, 17), b"to the connection")
        incoming.close()
        self.assertEqual(forwarder.next_message_id(), sshconstants.SSH_MSG_CHANNEL_EOF)
        return

    def test_explicit_port_and_cancel_closes_the_listener(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        port = free_port()
        self.assertEqual(forwarder.request(LOOPBACK, port), (True, None))
        self.assertFalse(port_is_closed(port))
        forwarder.next_open()
        self.assertTrue(forwarder.cancel(LOOPBACK, port))
        self.assertTrue(port_is_closed(port))
        self.assertEqual(server.connections[0].port_forwards(), [])
        self.assertFalse(forwarder.cancel(LOOPBACK, port))
        return

    def test_connection_end_closes_every_listener(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        ports = [forwarder.request("127.0.0.1", 0)[1] for _ in range(3)]
        connection = server.connections[0]
        self.assertEqual(sorted(port for _, port in connection.port_forwards()), sorted(ports))
        forwarder.peer.close()
        self.assertTrue(wait_until(lambda: len(connection.threads()) == 0, 10), connection.threads())
        for port in ports:
            self.assertTrue(port_is_closed(port), port)
        return

    def test_server_close_closes_every_listener(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        _, port = forwarder.request("", 0)
        self.assertEqual(server.close(), [])
        self.assertTrue(port_is_closed(port))
        return

    def test_refused_forwarded_channel_drops_the_connection(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        _, port = forwarder.request(LOOPBACK, 0)
        incoming = socket.create_connection((LOOPBACK, port), timeout=10)
        self.track(incoming.close)
        forwarder.refuse(forwarder.next_open()["sender"])
        self.assertEqual(incoming.recv(10), b"")
        self.assertEqual(server.connections[0].port_forwards(), [(LOOPBACK, port)])
        return

    def test_unanswered_forwarded_channel_times_out(self):
        from ccai.protocols.ssh.server import SshServerAspects
        self.settings.allow_forward = True
        server = self.start_server(aspects=SshServerAspects(channel_open_timeout=1))
        forwarder = self.forward_peer(server)
        _, port = forwarder.request(LOOPBACK, 0)
        incoming = socket.create_connection((LOOPBACK, port), timeout=10)
        self.track(incoming.close)
        opened = forwarder.next_open()
        self.assertEqual(incoming.recv(10), b"")
        # A late confirmation is answered with a close, and the connection goes on.
        forwarder.confirm(opened["sender"])
        self.assertEqual(forwarder.next_message_id(), sshconstants.SSH_MSG_CHANNEL_CLOSE)
        self.assertTrue(forwarder.peer.transport.is_active())
        return

    def test_default_bind_policy_is_loopback_only(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        for address in ("", "0.0.0.0", "*", "localhost", "127.0.0.1"):
            with self.subTest(address=address):
                succeeded, port = forwarder.request(address, 0)
                self.assertTrue(succeeded)
                self.assertIn((LOOPBACK, port), server.connections[0].port_forwards())
        for address in ("192.0.2.10", "10.0.0.1", "example.com", "::"):
            with self.subTest(address=address):
                self.assertEqual(forwarder.request(address if address != "::" else "2001:db8::1", 0), (False, None))
        return

    def test_handler_may_allow_another_address_explicitly(self):
        self.settings.allow_forward = True
        self.settings.forward_bind_policy = lambda address: LOOPBACK if address == "gateway.example" else None
        server = self.start_server()
        forwarder = self.forward_peer(server)
        succeeded, port = forwarder.request("gateway.example", 0)
        self.assertTrue(succeeded)
        self.assertEqual(server.connections[0].port_forwards(), [(LOOPBACK, port)])
        self.assertTrue(forwarder.cancel("gateway.example", port))
        return

    def test_forward_limit(self):
        self.settings.allow_forward = True
        server = self.start_server(config=SshServerConfig(max_remote_forwards=2))
        forwarder = self.forward_peer(server)
        self.assertTrue(forwarder.request(LOOPBACK, 0)[0])
        self.assertTrue(forwarder.request(LOOPBACK, 0)[0])
        self.assertEqual(forwarder.request(LOOPBACK, 0), (False, None))
        return

    def test_port_already_in_use_is_refused(self):
        self.settings.allow_forward = True
        server = self.start_server()
        forwarder = self.forward_peer(server)
        busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.track(busy.close)
        busy.bind((LOOPBACK, 0))
        busy.listen(1)
        self.assertEqual(forwarder.request(LOOPBACK, busy.getsockname()[1]), (False, None))
        return

    def test_refused_by_default(self):
        server = self.start_server()
        forwarder = self.forward_peer(server)
        self.assertEqual(forwarder.request(LOOPBACK, 0), (False, None))
        self.assertEqual(self.settings.calls_named("tcpip-forward"), [(LOOPBACK, 0)])
        return


if __name__ == "__main__":
    unittest.main()
