import socket
import struct
import threading
import unittest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import constant_time, hashes, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from ccai.errors.exceptions import ProtocolError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshtransport import SshTransport, MAX_PACKET_LENGTH


def frame_cleartext(payload: bytes) -> bytes:
    """
        Frames a message the way a peer sends it before any keys are in use (RFC 4253 section 6): the total
        length is a multiple of 8 and there are at least 4 bytes of padding.
    """
    pad_len = 8 - ((4 + 1 + len(payload)) % 8)
    if pad_len < 4:
        pad_len += 8
    packet_len = 1 + len(payload) + pad_len
    framed = struct.pack('>I', packet_len) + struct.pack('B', pad_len) + payload + (b'\x00' * pad_len)
    return framed


def read_cleartext_packet(sock: socket.socket) -> bytes:
    """
        Reads one cleartext packet from a socket and returns its payload, or ``b""`` at the end of the stream.
    """
    header = b""
    while len(header) < 5:
        chunk = sock.recv(5 - len(header))
        if not chunk:
            return b""
        header += chunk

    packet_len = struct.unpack('>I', header[:4])[0]
    pad_len = header[4]

    rest = b""
    while len(rest) < packet_len - 1:
        chunk = sock.recv(packet_len - 1 - len(rest))
        if not chunk:
            return b""
        rest += chunk

    payload = rest[:len(rest) - pad_len]
    return payload


class TestTransportLifecycle(unittest.TestCase):
    """
        The reader thread of :class:`SshTransport` over a local socket pair: how it ends when the transport is
        closed and when the peer goes away.  The socket pair is local to the process; no host is contacted.
    """

    def setUp(self):
        self.local_sock, self.peer_sock = socket.socketpair()
        self.peer_sock.settimeout(5)
        self.transport = SshTransport(self.local_sock)
        return

    def tearDown(self):
        self.transport.close()
        self.peer_sock.close()
        return

    def _start_reader(self):
        # What connect() does after the version exchange, without sending a KEXINIT.
        self.transport.active = True
        self.transport.start()
        return

    def test_reader_thread_is_a_daemon(self):
        # MYT-064: a transport that is never closed must not keep the interpreter alive.
        self.assertTrue(self.transport.daemon)
        return

    def test_close_wakes_the_reader_and_tells_the_peer(self):
        # MYT-064: the reader is blocked in recv(); close() must end it, send SSH_MSG_DISCONNECT and let the
        # peer see the end of the connection.
        self._start_reader()

        self.transport.close()

        self.assertFalse(self.transport.is_alive(), "close() should have stopped the reader thread")
        self.assertFalse(self.transport.is_active())

        payload = read_cleartext_packet(self.peer_sock)
        self.assertGreater(len(payload), 0, "the peer should have received a packet before the end of stream")
        self.assertEqual(payload[0], sshconstants.SSH_MSG_DISCONNECT)
        reason_code = struct.unpack('>I', payload[1:5])[0]
        self.assertEqual(reason_code, sshconstants.SSH_DISCONNECT_BY_APPLICATION)

        # After the disconnect message the peer sees the connection end.
        self.assertEqual(self.peer_sock.recv(1), b"")
        return

    def test_close_can_be_called_twice(self):
        self._start_reader()
        self.transport.close()
        self.transport.close()
        self.assertFalse(self.transport.is_alive())
        return

    def test_close_runs_the_close_handlers_once(self):
        calls = []
        self.transport.register_close_handler(lambda: calls.append("closed"))
        self._start_reader()

        self.transport.close()
        self.transport.close()

        self.assertEqual(calls, ["closed"])
        return

    def test_close_handler_registered_after_close_is_called_at_once(self):
        # MYT-571: the connection layer registers after authentication; a transport that died in between
        # must still be reported.
        self._start_reader()
        self.transport.close()

        calls = []
        self.transport.register_close_handler(lambda: calls.append("closed"))

        self.assertEqual(calls, ["closed"])
        return

    def test_peer_closing_the_connection_ends_the_reader(self):
        # MYT-066: recv() returning nothing is the end of the stream, not "no packet yet".
        closed = threading.Event()
        self.transport.register_close_handler(closed.set)
        self._start_reader()

        self.peer_sock.close()

        self.transport.join(timeout=5)
        self.assertFalse(self.transport.is_alive(), "the reader thread should end when the peer closes")
        self.assertFalse(self.transport.is_active())
        self.assertIsInstance(self.transport.close_error, ConnectionError)
        # A caller waiting for the key exchange is released with the reason.
        self.assertTrue(self.transport.kex_complete.is_set())
        self.assertIsInstance(self.transport.kex_error, ConnectionError)
        self.assertTrue(closed.is_set(), "the layers above should be told that the transport is gone")
        return

    def test_disconnect_from_the_peer_releases_the_key_exchange_waiter_with_the_reason(self):
        # MYT-065: a server that refuses the key exchange says why in SSH_MSG_DISCONNECT; the caller must get
        # that message at once instead of a timeout.
        self._start_reader()

        disconnect = SshPacket.create_disconnect(sshconstants.SSH_DISCONNECT_KEY_EXCHANGE_FAILED,
                                                 "no matching key exchange method found")
        self.peer_sock.sendall(frame_cleartext(disconnect.to_bytes()))

        self.assertTrue(self.transport.kex_complete.wait(timeout=5))
        self.transport.join(timeout=5)

        self.assertIsInstance(self.transport.kex_error, ConnectionError)
        message = str(self.transport.kex_error)
        self.assertIn("no matching key exchange method found", message)
        self.assertIn("SSH_DISCONNECT_KEY_EXCHANGE_FAILED", message)
        self.assertFalse(self.transport.is_active())
        return


class TestTransportPacketChecks(unittest.TestCase):

    def setUp(self):
        self.mock_sock = MagicMock(spec=socket.socket)
        self.transport = SshTransport(self.mock_sock)
        return

    def test_read_bytes_raises_at_end_of_stream(self):
        # MYT-066
        self.mock_sock.recv.side_effect = [b"ab", b""]
        with self.assertRaises(ConnectionError):
            self.transport._read_bytes(8)
        return

    def test_read_bytes_collects_partial_reads(self):
        self.mock_sock.recv.side_effect = [b"ab", b"cd", b"efgh"]
        self.assertEqual(self.transport._read_bytes(8), b"abcdefgh")
        return

    def test_oversize_packet_length_is_refused_before_anything_more_is_read(self):
        # MYT-220: the length field arrives before the MAC can be checked.
        first_block = struct.pack('>I', MAX_PACKET_LENGTH + 4) + b'\x04\x00\x00\x00'
        self.mock_sock.recv.side_effect = [first_block]

        with self.assertRaises(ProtocolError):
            self.transport._read_packet()

        self.assertEqual(self.mock_sock.recv.call_count, 1, "nothing may be read for a refused packet")
        return

    def test_huge_packet_length_is_refused(self):
        first_block = struct.pack('>I', 0xFFFFFFF4) + b'\x04\x00\x00\x00'
        self.mock_sock.recv.side_effect = [first_block]

        with self.assertRaises(ProtocolError):
            self.transport._read_packet()

        self.assertEqual(self.mock_sock.recv.call_count, 1)
        return

    def test_packet_length_below_the_minimum_is_refused(self):
        first_block = struct.pack('>I', 4) + b'\x04\x00\x00\x00'
        self.mock_sock.recv.side_effect = [first_block]

        with self.assertRaises(ProtocolError):
            self.transport._read_packet()
        return

    def test_packet_length_off_the_block_boundary_is_refused(self):
        first_block = struct.pack('>I', 13) + b'\x04\x00\x00\x00'
        self.mock_sock.recv.side_effect = [first_block]

        with self.assertRaises(ProtocolError):
            self.transport._read_packet()
        return

    def test_smallest_valid_cleartext_packet_is_read(self):
        framed = frame_cleartext(bytes([sshconstants.SSH_MSG_IGNORE]))
        self.mock_sock.recv.side_effect = [framed[:8], framed[8:]]

        packet = self.transport._read_packet()

        self.assertEqual(bytes(packet.payload), bytes([sshconstants.SSH_MSG_IGNORE]))
        self.assertEqual(self.transport.seqno_in, 1)
        return

    def test_process_disconnect_raises_with_reason_and_description(self):
        # MYT-065
        disconnect = SshPacket.create_disconnect(sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR, "bad packet")

        with self.assertRaises(ConnectionError) as raised:
            self.transport._process_packet(SshPacket(payload=disconnect.to_bytes()))

        self.assertIn("bad packet", str(raised.exception))
        self.assertIn("SSH_DISCONNECT_PROTOCOL_ERROR", str(raised.exception))
        return

    def _encrypted_packet(self):
        """
            Activates the inbound keys as test_transport.py does and builds one valid encrypted packet
            (placeholder suite before negotiation: hmac-sha2-256, SHA-256 key derivation).

            :returns: A tuple of the ciphertext and the MAC.
        """
        self.transport.shared_secret_K = 1234567890
        self.transport.exchange_hash_H = b'0' * 32
        self.transport.session_id = b'0' * 32
        self.transport._activate_incoming()

        s2c_iv = self.transport._compute_key(b'B', 16)
        s2c_key = self.transport._compute_key(b'D', 16)
        s2c_mac_key = self.transport._compute_key(b'F', 32)

        # SSH_MSG_IGNORE with 16 bytes of data: the packet spans two cipher blocks.
        payload = bytes([sshconstants.SSH_MSG_IGNORE]) + struct.pack('>I', 16) + (b'\x00' * 16)
        pad_len = 16 - ((4 + 1 + len(payload)) % 16)
        if pad_len < 4:
            pad_len += 16
        packet_len = 1 + len(payload) + pad_len
        cleartext = struct.pack('>I', packet_len) + struct.pack('B', pad_len) + payload + (b'\x00' * pad_len)

        cipher = Cipher(algorithms.AES(s2c_key), modes.CTR(s2c_iv), backend=default_backend())
        ciphertext = cipher.encryptor().update(cleartext)

        mac_maker = hmac.HMAC(s2c_mac_key, hashes.SHA256(), backend=default_backend())
        mac_maker.update(struct.pack('>I', 0))
        mac_maker.update(cleartext)
        mac = mac_maker.finalize()
        return ciphertext, mac

    def test_mac_is_compared_in_constant_time(self):
        # MYT-665
        ciphertext, mac = self._encrypted_packet()
        self.mock_sock.recv.side_effect = [ciphertext[:16], ciphertext[16:], mac]

        target = 'ccai.protocols.ssh.sshtransport.constant_time.bytes_eq'
        with patch(target, wraps=constant_time.bytes_eq) as mock_bytes_eq:
            packet = self.transport._read_packet()

        self.assertEqual(packet.payload[0], sshconstants.SSH_MSG_IGNORE)
        mock_bytes_eq.assert_called_once()
        return

    def test_wrong_mac_is_rejected(self):
        ciphertext, mac = self._encrypted_packet()
        wrong_mac = bytes([mac[0] ^ 0x01]) + mac[1:]
        self.mock_sock.recv.side_effect = [ciphertext[:16], ciphertext[16:], wrong_mac]

        with self.assertRaisesRegex(Exception, "MAC Verification Failed"):
            self.transport._read_packet()

        self.assertEqual(self.transport.seqno_in, 0)
        return


if __name__ == '__main__':
    unittest.main()
