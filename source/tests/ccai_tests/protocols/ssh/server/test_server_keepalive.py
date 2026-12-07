"""
    W12 P1: the server's keepalives.

    - TCP keepalive (sshd's TCPKeepAlive): ``SshServerConfig(tcp_keepalive=True)`` is the default and sets SO_KEEPALIVE
      on every accepted connection; ``False`` opts out.
    - The client-alive probe (sshd's ClientAliveInterval / ClientAliveCountMax), off by default: after
      ``client_alive_interval`` quiet seconds the server sends a keepalive@openssh.com request that asks for a reply,
      and it disconnects once ``client_alive_count_max`` probes in a row went unanswered.  Tested with our client
      (which answers), with a raw peer that answers by hand, and with a half-open peer that never answers.
    - The settings are validated, and the prober is a named thread of the connection that ends with it.
"""

import socket
import time
import unittest

from ccai.errors.exceptions import SemanticError
from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server import SshServerAspects, SshServerConfig
from ccai.protocols.ssh.server.sshserverconnection import DISCONNECT_CLIENT_NOT_RESPONDING

from ccai_tests.protocols.ssh.opensshfixture import wait_until
from ccai_tests.protocols.ssh.server.serverfixture import SshServerTestCase

KEEPALIVE = "keepalive@openssh.com"


def probe_aspects(interval: float, count_max: int) -> SshServerAspects:
    rtnval = SshServerAspects(client_alive_interval=interval, client_alive_count_max=count_max, shutdown_timeout=5)
    return rtnval


def is_keepalive_probe(packet: SshPacket) -> bool:
    """
        :returns: True for SSH_MSG_GLOBAL_REQUEST "keepalive@openssh.com" with want_reply set (the packet is read
                  from its start).
    """
    rtnval = False
    if packet.payload[0] == sshconstants.SSH_MSG_GLOBAL_REQUEST:
        packet._position = 1
        name = packet.get_string().decode("ascii")
        want_reply = packet.get_boolean()
        rtnval = name == KEEPALIVE and want_reply is True
    return rtnval


class TestKeepaliveSettings(unittest.TestCase):

    def test_tcp_keepalive_is_on_by_default(self):
        config = SshServerConfig()
        self.assertIs(config.tcp_keepalive, True)
        self.assertIn("tcp_keepalive=True", repr(config))
        self.assertIs(SshServerConfig(tcp_keepalive=False).tcp_keepalive, False)
        return

    def test_tcp_keepalive_must_be_a_bool(self):
        for value in ("yes", 1, None):
            with self.subTest(value=value):
                with self.assertRaises(SemanticError):
                    SshServerConfig(tcp_keepalive=value)
        return

    def test_client_alive_probe_is_off_by_default(self):
        aspects = SshServerAspects()
        self.assertIsNone(aspects.client_alive_interval)
        self.assertEqual(aspects.client_alive_count_max, 3)
        return

    def test_client_alive_settings_are_validated(self):
        for options in ({"client_alive_interval": 0}, {"client_alive_interval": -1},
                        {"client_alive_interval": True}, {"client_alive_interval": "5"},
                        {"client_alive_count_max": 0}, {"client_alive_count_max": 1.5},
                        {"client_alive_count_max": False}, {"client_alive_count_max": 1001}):
            with self.subTest(options=options):
                with self.assertRaises(SemanticError):
                    SshServerAspects(**options)
        return


class TestTcpKeepalive(SshServerTestCase):

    def server_socket_keepalive(self, server) -> int:
        self.assertTrue(wait_until(lambda: len(server.connections) == 1, 10))
        rtnval = server.connections[0].sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
        return rtnval

    def test_accepted_connections_have_so_keepalive(self):
        server = self.start_server()
        self.connect_client(server)
        self.assertNotEqual(self.server_socket_keepalive(server), 0)
        return

    def test_tcp_keepalive_can_be_turned_off(self):
        server = self.start_server(config=SshServerConfig(tcp_keepalive=False))
        self.connect_client(server)
        self.assertEqual(self.server_socket_keepalive(server), 0)
        return


class TestClientAliveProbe(SshServerTestCase):

    def test_no_probe_is_sent_by_default(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)

        time.sleep(1.0)

        received = []
        while not peer.received.empty():
            received.append(peer.received.get_nowait())
        self.assertFalse(any(is_keepalive_probe(packet) for packet in received))
        self.assertTrue(peer.transport.is_active())
        return

    def test_our_client_answers_and_stays_connected(self):
        server = self.start_server(aspects=probe_aspects(0.2, 2))
        client = self.connect_client(server)
        transport = client.get_transport()
        received_before = transport.seqno_in

        # Idle for well over interval * (count_max + 1): the connection survives only because the client answers.
        time.sleep(1.5)

        self.assertTrue(transport.is_active())
        self.assertGreaterEqual(transport.seqno_in - received_before, 3, "the server sent no probes while idle")
        status, stdout, _ = self.execute(client, "echo still-here")
        self.assertEqual((status, stdout), (0, "still-here\n"))
        self.assertEqual(len(server.connections), 1)
        return

    def test_a_client_that_answers_by_hand_stays_connected(self):
        server = self.start_server(aspects=probe_aspects(0.2, 1))
        peer = self.authenticated_peer(server)

        probes = 0
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            try:
                packet = peer.next_message(timeout=max(0.01, deadline - time.monotonic()))
            except Exception:
                break
            if is_keepalive_probe(packet):
                probes += 1
                peer.send_payload(bytes([sshconstants.SSH_MSG_REQUEST_FAILURE]))

        self.assertGreaterEqual(probes, 3)
        self.assertTrue(peer.transport.is_active())
        # Only the probes' answers are accepted: one more answer nobody asked for is SSH_MSG_UNIMPLEMENTED.
        peer.send_payload(bytes([sshconstants.SSH_MSG_REQUEST_SUCCESS]))
        while True:
            reply = peer.next_message(timeout=5)
            if not is_keepalive_probe(reply):
                break
            peer.send_payload(bytes([sshconstants.SSH_MSG_REQUEST_FAILURE]))
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_UNIMPLEMENTED)
        return

    def test_a_half_open_client_is_dropped_after_the_missed_probes(self):
        # A raw peer that reads but never answers: what the server sees of a client that vanished.
        server = self.start_server(aspects=probe_aspects(0.2, 3))
        peer = self.authenticated_peer(server)
        connection = server.connections[0]
        start = time.monotonic()

        self.assertTrue(peer.wait_closed(10), "the server did not drop a client that never answers")
        elapsed = time.monotonic() - start

        self.assertIn(DISCONNECT_CLIENT_NOT_RESPONDING, peer.close_reason())
        probes = 0
        while not peer.received.empty():
            if is_keepalive_probe(peer.received.get_nowait()):
                probes += 1
        self.assertEqual(probes, 3)
        # Three probes and the disconnect, each one interval apart: about 0.8 seconds, never before the last.
        self.assertGreaterEqual(elapsed, 0.6)
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
        self.assertTrue(wait_until(lambda: not connection.threads(), 10), connection.threads())
        return

    def test_any_message_counts_as_an_answer(self):
        server = self.start_server(aspects=probe_aspects(0.3, 1))
        peer = self.authenticated_peer(server)

        ignore = SshPacket(sshconstants.SSH_MSG_IGNORE)
        ignore.add_string(b"")
        deadline = time.monotonic() + 1.5
        while time.monotonic() < deadline:
            peer.transport.send_packet(ignore)
            time.sleep(0.1)

        self.assertTrue(peer.transport.is_active())
        self.assertFalse(any(is_keepalive_probe(packet) for packet in list(peer.received.queue)),
                         "a probe was sent although the client was not quiet")
        return

    def test_the_prober_is_a_named_thread_of_the_connection(self):
        server = self.start_server(aspects=probe_aspects(30, 3))
        self.connect_client(server)
        self.assertTrue(wait_until(lambda: len(server.connections) == 1, 10))
        connection = server.connections[0]

        self.assertTrue(wait_until(lambda: any(thread.name.startswith("ccai-ssh-server-client-alive-")
                                               for thread in connection.threads()), 10))

        remaining = connection.close(timeout=5)
        self.assertEqual(remaining, [])
        return


if __name__ == '__main__':
    unittest.main()
