import socket
import threading
import unittest

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshconnection import SshChannel, SshConnection
from ccai.protocols.ssh.sshtransport import SshTransport

from ccai_tests.protocols.ssh.fakepeertransport import FakePeerTransport


class TestChannelsWhenTheTransportCloses(unittest.TestCase):
    """
        MYT-571: a reader that waits on a channel without a timeout must be woken when the transport dies.
    """

    def setUp(self):
        self.transport = FakePeerTransport()
        self.connection = SshConnection(self.transport)
        self.transport.connection = self.connection
        return

    def start_reader(self, channel: SshChannel):
        results = []
        reader = threading.Thread(target=lambda: results.append(channel.recv(100)), daemon=True)
        reader.start()
        return reader, results

    def test_blocked_reader_sees_the_end_of_the_stream(self):
        channel = self.connection.open_channel("session")
        reader, results = self.start_reader(channel)
        reader.join(timeout=0.3)
        self.assertTrue(reader.is_alive(), "the reader should be waiting for data")

        self.connection.handle_transport_closed()

        reader.join(timeout=5)
        self.assertFalse(reader.is_alive(), "the reader should have been woken")
        self.assertEqual(results, [b""])
        self.assertTrue(channel.closed)
        self.assertEqual(self.connection.channels, {})
        return

    def test_data_received_before_the_transport_closed_stays_readable(self):
        channel = self.connection.open_channel("session")
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, channel.local_id, b"last words")

        self.connection.handle_transport_closed()

        self.assertEqual(channel.recv(100), b"last words")
        self.assertEqual(channel.recv(100), b"")
        self.assertEqual(channel.recv_stderr(100), b"")
        return

    def test_no_close_message_is_sent_for_a_dead_transport(self):
        self.connection.open_channel("session")

        self.connection.handle_transport_closed()

        self.assertEqual(self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_CLOSE), [])
        return

    def test_send_fails_after_the_transport_closed(self):
        channel = self.connection.open_channel("session")

        self.connection.handle_transport_closed()

        with self.assertRaises(ConnectionError):
            channel.send(b"data")
        return

    def test_real_transport_wakes_channel_readers_when_the_peer_goes_away(self):
        # The whole chain: peer closes the socket -> reader thread sees the end of the stream (MYT-066) ->
        # transport closes and runs its close handlers -> the connection ends its channels.
        local_sock, peer_sock = socket.socketpair()
        transport = SshTransport(local_sock)
        connection = SshConnection(transport)
        transport.register_close_handler(connection.handle_transport_closed)

        channel = SshChannel(connection, 0)
        channel.active = True
        connection.channels[0] = channel

        transport.active = True
        transport.start()
        try:
            reader, results = self.start_reader(channel)
            reader.join(timeout=0.3)
            self.assertTrue(reader.is_alive(), "the reader should be waiting for data")

            peer_sock.close()

            reader.join(timeout=5)
            self.assertFalse(reader.is_alive(), "the reader should have been woken")
            self.assertEqual(results, [b""])
            self.assertTrue(channel.closed)
        finally:
            transport.close()
            peer_sock.close()
        return


class TestClosedChannelsAreForgotten(unittest.TestCase):
    """
        MYT-761: a channel leaves the connection's table once both sides have sent SSH_MSG_CHANNEL_CLOSE.
    """

    def setUp(self):
        self.transport = FakePeerTransport()
        self.connection = SshConnection(self.transport)
        self.transport.connection = self.connection
        return

    def test_channel_closed_by_the_peer_is_removed(self):
        channel = self.connection.open_channel("session")
        self.assertIn(channel.local_id, self.connection.channels)

        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, channel.local_id)

        self.assertNotIn(channel.local_id, self.connection.channels)
        # Our answer to the peer's close went out once, and a later close() does not repeat it.
        channel.close()
        self.assertEqual(len(self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_CLOSE)), 1)
        return

    def test_channel_closed_locally_is_removed_when_the_peer_confirms(self):
        channel = self.connection.open_channel("session")

        channel.close()
        # Until the peer's close arrives, messages for the channel can still come in.
        self.assertIn(channel.local_id, self.connection.channels)

        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, channel.local_id)

        self.assertNotIn(channel.local_id, self.connection.channels)
        self.assertEqual(len(self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_CLOSE)), 1)
        return

    def test_data_of_a_removed_channel_stays_readable(self):
        channel = self.connection.open_channel("session")
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, channel.local_id, b"output")
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, channel.local_id)

        self.assertNotIn(channel.local_id, self.connection.channels)
        self.assertEqual(channel.recv(100), b"output")
        self.assertEqual(channel.recv(100), b"")
        return

    def test_table_does_not_grow_with_the_number_of_commands(self):
        for _ in range(20):
            channel = self.connection.open_channel("session")
            self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, channel.local_id)

        self.assertEqual(len(self.connection.channels), 0)
        return

    def test_late_message_for_a_removed_channel_is_ignored(self):
        channel = self.connection.open_channel("session")
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, channel.local_id)

        # Must not raise: the channel number is simply unknown now.
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_EOF, channel.local_id)
        return


if __name__ == '__main__':
    unittest.main()
