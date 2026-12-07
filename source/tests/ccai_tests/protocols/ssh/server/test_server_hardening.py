"""
    W12 S4 negative tests: the gaps the S4 audit found in the S1-S3 negative tests.  Every malformed, out-of-place or
    abusive input gets the RFC outcome (SSH_MSG_UNIMPLEMENTED, SSH_MSG_DISCONNECT with the right reason, a refused
    channel, an SFTP status) and the server keeps serving other clients.

    - binary packet framing: padding too short, too long, not block aligned, empty payloads, length fields, truncation
    - MAC and cipher: a corrupted packet under every cipher and MAC is a MAC error, whichever byte is hit
    - message order in every state, before, during and after the key exchange and authentication
    - strict key exchange sequence numbers, and key exchange downgrades by a man in the middle
    - authentication flooding across methods and the authentication timeout in every phase
    - channel number and window abuse, the channel limit
    - accept() failures of the listener
"""

import errno
import socket
import struct
import threading
import time
import unittest

from unittest import mock

from cryptography.hazmat.primitives.asymmetric import x25519

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshauth import SshAuthAgent
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshtransport import (
    EXT_INFO_CLIENT,
    KEX_STRICT_CLIENT,
    KEX_STRICT_SERVER,
    MAX_PACKET_LENGTH,
)
from ccai.protocols.ssh.server import SshServerAspects, SshServerConfig

from ccai_tests.protocols.ssh.opensshfixture import wait_until
from ccai_tests.protocols.ssh.server.s4support import (
    KexRewritingProxy,
    build_kexinit,
    ignore_payload,
    parse_kexinit,
    send_frame,
)
from ccai_tests.protocols.ssh.server.serverfixture import (
    PASSWORD,
    USERNAME,
    RawPeer,
    cached_key,
    fields,
    frame_cleartext,
    kexinit_payload,
)
from ccai_tests.protocols.ssh.server.test_server_negative import (
    CLIENT_VERSION,
    ServerNegativeTestCase,
)

UNIMPLEMENTED = sshconstants.SSH_MSG_UNIMPLEMENTED
PROTOCOL_ERROR = "PROTOCOL_ERROR"
MAC_ERROR = "MAC_ERROR"

CIPHERS = ("aes128-ctr", "aes192-ctr", "aes256-ctr")
MACS = ("hmac-sha2-256", "hmac-sha2-512", "hmac-sha1")


def _ecdh_init(public: bytes) -> bytes:
    pkt = SshPacket(sshconstants.SSH_MSG_KEX_ECDH_INIT)
    pkt.add_string(public)
    rtnval = pkt.to_bytes()
    return rtnval


def _service_request(name: str = "ssh-userauth") -> bytes:
    pkt = SshPacket(sshconstants.SSH_MSG_SERVICE_REQUEST)
    pkt.add_string(name)
    rtnval = pkt.to_bytes()
    return rtnval


def _password_request(password: str = PASSWORD) -> bytes:
    pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
    pkt.add_string(USERNAME)
    pkt.add_string("ssh-connection")
    pkt.add_string("password")
    pkt.add_boolean(False)
    pkt.add_string(password)
    rtnval = pkt.to_bytes()
    return rtnval


class HardeningTestCase(ServerNegativeTestCase):

    def cleartext_peer(self, server):
        """
            A raw peer that exchanged identification strings and read the server's KEXINIT.
        """
        peer = self.raw_peer(server)
        self.assertTrue(peer.read_line().startswith(b"SSH-2.0-"))
        peer.send(CLIENT_VERSION)
        self.assertEqual(peer.read_packet_cleartext()[0], sshconstants.SSH_MSG_KEXINIT)
        return peer

    def read_cleartext_replies(self, peer, timeout: float = 1.5) -> list:
        """
            :returns: The payloads of the cleartext packets the server sends within ``timeout`` (or until it closes).
        """
        peer.sock.settimeout(timeout)
        payloads = []
        try:
            while True:
                payloads.append(peer.read_packet_cleartext())
        except (socket.timeout, ConnectionError, struct.error):
            pass
        return payloads

    def assert_no_handler_calls(self):
        self.assertEqual(self.settings.calls, [], "the handler was asked although nothing may reach it")
        return


# ----------------------------------------------------------------------------------------------------------------
# Binary packet framing (RFC 4253 section 6)


class TestPacketFramingNegative(HardeningTestCase):

    def test_cleartext_padding_errors_disconnect(self):
        server = self.start_server()
        # (padding_length byte, payload length, padding bytes sent): every packet is block aligned (packet_length
        # 12), so only the padding is wrong: shorter than the 4 bytes RFC 4253 section 6 requires, or longer
        # than the packet.
        cases = ((0, 11, 0), (2, 9, 2), (3, 8, 3), (255, 7, 4), (12, 7, 4))
        for padding_field, payload_length, padding_sent in cases:
            with self.subTest(padding_length=padding_field):
                peer = self.cleartext_peer(server)
                body = ignore_payload(payload_length)
                packet_length = 1 + len(body) + padding_sent
                peer.send(struct.pack(">IB", packet_length, padding_field) + body + b"\x00" * padding_sent)
                self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_cleartext_length_field_errors_disconnect(self):
        server = self.start_server()
        # Too small, not a multiple of the 8 byte block, larger than the maximum, the largest uint32.
        for packet_length in (0, 4, 13, MAX_PACKET_LENGTH + 4, 0xFFFFFFFC):
            with self.subTest(packet_length=packet_length):
                peer = self.cleartext_peer(server)
                peer.send(struct.pack(">IB", packet_length, 4) + b"\x00" * 11)
                self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_empty_payload_is_a_protocol_error(self):
        server = self.start_server()
        peer = self.cleartext_peer(server)
        # packet_length 12: the padding length byte and 11 bytes of padding, no message number.
        peer.send(struct.pack(">IB", 12, 11) + b"\x00" * 11)
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_empty_payload_cannot_slip_past_strict_kex(self):
        # Found by S4: an empty packet was skipped before the strict key exchange check counted it, so a man in
        # the middle could insert one ahead of the client's KEXINIT.
        server = self.start_server()
        peer = self.cleartext_peer(server)
        peer.send(struct.pack(">IB", 12, 11) + b"\x00" * 11)
        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256", KEX_STRICT_CLIENT])))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_encrypted_padding_and_length_errors_disconnect(self):
        server = self.start_server()
        # Encrypted packets use 16 byte blocks: (padding sent, padding_length byte, payload length, length delta).
        # The MAC is correct in every case, so each is refused for its framing.
        cases = (("padding 0", 0, None, 11, 0), ("padding 3", 3, None, 8, 0),
                 ("padding longer than the packet", None, 255, 10, 0),
                 ("length not block aligned", None, None, 20, 1), ("length below the minimum", None, None, 5, -4),
                 ("length above the maximum", None, None, 20, MAX_PACKET_LENGTH))
        for label, padding_length, padding_field, payload_length, length_delta in cases:
            with self.subTest(case=label):
                peer = self.authenticated_peer(server)
                send_frame(peer.transport, ignore_payload(payload_length), padding_length=padding_length,
                           padding_length_field=padding_field, length_delta=length_delta)
                self.assert_disconnected(peer, PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_encrypted_empty_payload_disconnects(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        send_frame(peer.transport, b"", padding_length=11)
        self.assert_disconnected(peer, PROTOCOL_ERROR)
        return

    def test_truncated_packets_end_the_connection_quietly(self):
        server = self.start_server()
        for cut in (2, 9, 20, 40):
            with self.subTest(cut=cut):
                peer = self.authenticated_peer(server)
                send_frame(peer.transport, ignore_payload(40), truncate_to=cut)
                peer.transport.sock.shutdown(socket.SHUT_WR)
                self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10),
                                "the server kept a connection whose client stopped in the middle of a packet")
                peer.close()
        self.assert_server_still_serves(server)
        return


# ----------------------------------------------------------------------------------------------------------------
# MAC and cipher (RFC 4253 section 6.4)


class TestMacNegative(HardeningTestCase):

    def corrupted_packet_disconnects(self, server, cipher: str, mac: str, flip: tuple, reason: str):
        disabled = {"ciphers": [name for name in CIPHERS if name != cipher],
                    "macs": [name for name in MACS if name != mac]}
        peer = self.connect_transport(server, disabled_algorithms=disabled,
                                      allow_legacy_algorithms=(mac == "hmac-sha1"))
        self.assertEqual((peer.transport.cipher_out_algorithm, peer.transport.mac_out_algorithm), (cipher, mac))
        send_frame(peer.transport, ignore_payload(40), flip=flip)
        self.assert_disconnected(peer, reason)
        return

    def test_corrupted_packets_under_every_cipher_and_mac(self):
        server = self.start_server(config=SshServerConfig(allow_legacy_algorithms=True))
        # A bit of the payload, of the padding length byte (with the MAC checked first it is a MAC error, not a
        # padding error that would leak a property of the plaintext) and of the MAC itself.
        flips = (("payload", ("wire", 20, 3)), ("padding length", ("wire", 4, 7)), ("mac", ("mac", 0, 0)),
                 ("last mac byte", ("mac", -1, 7)))
        for cipher in CIPHERS:
            for mac in MACS:
                for label, flip in flips:
                    with self.subTest(cipher=cipher, mac=mac, flip=label):
                        self.corrupted_packet_disconnects(server, cipher, mac, flip, MAC_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_corrupted_length_field_is_refused_before_it_is_used(self):
        server = self.start_server()
        # The top bit makes the length larger than the maximum, the low bit breaks the block alignment: either way
        # the packet is refused before anything is read for it.
        for bit in (31, 0):
            with self.subTest(bit=bit):
                byte_index, bit_in_byte = 3 - bit // 8, bit % 8
                peer = self.authenticated_peer(server)
                send_frame(peer.transport, ignore_payload(40), flip=("wire", byte_index, bit_in_byte))
                self.assert_disconnected(peer, PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_mac_error_after_authentication_leaves_other_clients_alone(self):
        server = self.start_server()
        bystander = self.connect_client(server)
        peer = self.authenticated_peer(server)
        send_frame(peer.transport, ignore_payload(64), flip=("mac", 3, 1))
        self.assert_disconnected(peer, MAC_ERROR)
        self.assertEqual(self.execute(bystander, "echo still"), (0, "still\n", ""))
        return


# ----------------------------------------------------------------------------------------------------------------
# Message order in every state


class TestMessageOrderNegative(HardeningTestCase):

    def test_kex_messages_before_kexinit_disconnect(self):
        server = self.start_server()
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        cases = (("NEWKEYS", bytes([sshconstants.SSH_MSG_NEWKEYS])),
                 ("KEX_ECDH_INIT", _ecdh_init(public)),
                 ("KEX_ECDH_REPLY", bytes([sshconstants.SSH_MSG_KEX_ECDH_REPLY]) + b"\x00" * 12),
                 ("KEX_DH_GEX_REQUEST", bytes([34]) + struct.pack(">III", 2048, 4096, 8192)),
                 ("method message 49", bytes([49])))
        for label, payload in cases:
            with self.subTest(message=label):
                peer = self.cleartext_peer(server)
                peer.send(frame_cleartext(payload))
                self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_authentication_before_the_key_exchange_is_unimplemented(self):
        # Found by S4: without strict key exchange a client could send SERVICE_REQUEST and a password in the clear
        # before KEXINIT, and the server checked the password with the handler before anything was encrypted.
        server = self.start_server()
        peer = self.cleartext_peer(server)
        peer.send(frame_cleartext(_service_request()))
        peer.send(frame_cleartext(_password_request()))
        open_pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        open_pkt.add_string("session")
        open_pkt.add_uint32(0)
        open_pkt.add_uint32(1 << 20)
        open_pkt.add_uint32(32768)
        peer.send(frame_cleartext(open_pkt.to_bytes()))
        replies = self.read_cleartext_replies(peer)
        self.assertEqual([reply[0] for reply in replies], [UNIMPLEMENTED] * 3)
        # Each names the sequence number of the message it answers (the version line is not a packet).
        self.assertEqual([struct.unpack(">I", reply[1:5])[0] for reply in replies], [0, 1, 2])
        self.assert_no_handler_calls()
        self.assert_server_still_serves(server)
        return

    def test_authentication_during_the_key_exchange_is_unimplemented(self):
        server = self.start_server()
        peer = self.cleartext_peer(server)
        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])))
        peer.send(frame_cleartext(_service_request()))
        peer.send(frame_cleartext(_password_request()))
        replies = self.read_cleartext_replies(peer)
        self.assertEqual([reply[0] for reply in replies], [UNIMPLEMENTED] * 2)
        self.assert_no_handler_calls()
        # The key exchange still completes.
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        peer.sock.settimeout(10)
        peer.send(frame_cleartext(_ecdh_init(public)))
        self.assertEqual(peer.read_packet_cleartext()[0], sshconstants.SSH_MSG_KEX_ECDH_REPLY)
        return

    def test_cleartext_messages_after_the_servers_newkeys_reach_nothing(self):
        server = self.start_server()
        peer = self.cleartext_peer(server)
        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])))
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        peer.send(frame_cleartext(_ecdh_init(public)))
        self.assertEqual(peer.read_packet_cleartext()[0], sshconstants.SSH_MSG_KEX_ECDH_REPLY)
        self.assertEqual(peer.read_packet_cleartext()[0], sshconstants.SSH_MSG_NEWKEYS)
        # The client never sends its NEWKEYS: its messages are still cleartext and must not be served.
        peer.send(frame_cleartext(_service_request()))
        peer.send(frame_cleartext(_password_request()))
        time.sleep(0.5)
        self.assert_no_handler_calls()
        return

    def test_kex_messages_out_of_place_during_the_exchange_disconnect(self):
        server = self.start_server()
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        for label in ("NEWKEYS before the method message", "second KEX_ECDH_INIT", "KEXINIT after the reply"):
            with self.subTest(case=label):
                peer = self.cleartext_peer(server)
                peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])))
                if label.startswith("NEWKEYS"):
                    peer.send(frame_cleartext(bytes([sshconstants.SSH_MSG_NEWKEYS])))
                    self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
                    continue
                peer.send(frame_cleartext(_ecdh_init(public)))
                self.assertEqual(peer.read_packet_cleartext()[0], sshconstants.SSH_MSG_KEX_ECDH_REPLY)
                self.assertEqual(peer.read_packet_cleartext()[0], sshconstants.SSH_MSG_NEWKEYS)
                if label.startswith("second"):
                    peer.send(frame_cleartext(_ecdh_init(public)))
                else:
                    peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])))
                # The server's DISCONNECT is encrypted by now: the connection simply ends.
                peer.read_until_closed()
                self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
        self.assert_no_handler_calls()
        self.assert_server_still_serves(server)
        return

    def test_kex_messages_after_the_exchange_disconnect(self):
        server = self.start_server()
        cases = (("NEWKEYS", bytes([sshconstants.SSH_MSG_NEWKEYS])),
                 ("KEX_ECDH_INIT", _ecdh_init(b"\x01" * 32)),
                 ("KEX_ECDH_REPLY", bytes([sshconstants.SSH_MSG_KEX_ECDH_REPLY])),
                 ("KEX_DH_GEX_REQUEST", bytes([34]) + struct.pack(">III", 2048, 4096, 8192)),
                 ("method message 40", bytes([40])))
        for label, payload in cases:
            with self.subTest(message=label):
                peer = self.connect_transport(server)
                peer.send_payload(payload)
                self.assert_disconnected(peer, PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_unexpected_messages_before_authentication_are_unimplemented(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        # Server-to-client messages, unassigned numbers and the local extension range, each answered without
        # disturbing the connection; then authentication works.
        for msg_id in (0, sshconstants.SSH_MSG_SERVICE_ACCEPT, sshconstants.SSH_MSG_EXT_INFO, 8, 19,
                       sshconstants.SSH_MSG_USERAUTH_FAILURE, sshconstants.SSH_MSG_USERAUTH_SUCCESS,
                       sshconstants.SSH_MSG_USERAUTH_BANNER, sshconstants.SSH_MSG_USERAUTH_PK_OK, 79, 80, 127, 128,
                       192, 255):
            with self.subTest(msg_id=msg_id):
                peer.send_payload(bytes([msg_id]) + b"\x00\x00\x00\x00")
                reply = peer.next_message()
                self.assertEqual(reply.payload[0], UNIMPLEMENTED)
                self.assertEqual(reply.get_uint32(), peer.transport.seqno_out - 1)
        self.assert_no_handler_calls()
        peer.request_userauth_service()
        return

    def test_generic_transport_messages_are_harmless_in_every_state(self):
        server = self.start_server()
        debug = SshPacket(sshconstants.SSH_MSG_DEBUG)
        debug.add_boolean(True)
        debug.add_string("debug text")
        debug.add_string("")
        messages = (("IGNORE", SshPacket.create_ignore(b"x" * 30000).to_bytes()),
                    ("IGNORE empty body", bytes([sshconstants.SSH_MSG_IGNORE])),
                    ("DEBUG", debug.to_bytes()),
                    ("DEBUG truncated", bytes([sshconstants.SSH_MSG_DEBUG, 1])),
                    ("UNIMPLEMENTED", bytes([UNIMPLEMENTED]) + struct.pack(">I", 7)),
                    ("UNIMPLEMENTED truncated", bytes([UNIMPLEMENTED])))
        # Before authentication, then after it: the connection goes on and answers the next request.
        peer = self.connect_transport(server)
        for label, payload in messages:
            with self.subTest(state="before authentication", message=label):
                peer.send_payload(payload)
        peer.request_userauth_service()

        peer = self.authenticated_peer(server)
        for label, payload in messages:
            with self.subTest(state="after authentication", message=label):
                peer.send_payload(payload)
        self.assertEqual(peer.open_channel().payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        self.assertTrue(peer.received.empty())
        return

    def test_client_disconnect_in_every_state_is_handled(self):
        server = self.start_server()
        disconnect = SshPacket.create_disconnect(sshconstants.SSH_DISCONNECT_BY_APPLICATION, "bye").to_bytes()
        malformed = bytes([sshconstants.SSH_MSG_DISCONNECT, 0, 0])
        huge_description = bytes([sshconstants.SSH_MSG_DISCONNECT]) + struct.pack(">II", 11, 0xFFFFFFF0) + b"x"

        for label, payload in (("well formed", disconnect), ("truncated", malformed),
                               ("description length past the end", huge_description)):
            with self.subTest(state="before the key exchange", message=label):
                peer = self.cleartext_peer(server)
                peer.send(frame_cleartext(payload))
                peer.read_until_closed()
                self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
            with self.subTest(state="after authentication", message=label):
                peer = self.authenticated_peer(server)
                peer.send_payload(payload)
                self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
        self.assert_server_still_serves(server)
        return

    def test_unexpected_messages_after_authentication(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        # Global request answers nobody asked for, a SERVICE_REQUEST and a KEXINIT-range neighbour: answered with
        # UNIMPLEMENTED.  Channel request answers for a channel without a pending request: ignored.
        for msg_id in (sshconstants.SSH_MSG_REQUEST_SUCCESS, sshconstants.SSH_MSG_REQUEST_FAILURE,
                       sshconstants.SSH_MSG_SERVICE_REQUEST, sshconstants.SSH_MSG_EXT_INFO):
            with self.subTest(msg_id=msg_id):
                peer.send_payload(bytes([msg_id]) + fields("x"))
                self.assertEqual(peer.next_message().payload[0], UNIMPLEMENTED)
        channel_id = peer.open_session()
        for msg_id in (sshconstants.SSH_MSG_CHANNEL_SUCCESS, sshconstants.SSH_MSG_CHANNEL_FAILURE):
            with self.subTest(msg_id=msg_id):
                peer.send_payload(bytes([msg_id]) + struct.pack(">I", channel_id))
        self.assertEqual(peer.channel_request(channel_id, "exec", fields("echo ok")),
                         sshconstants.SSH_MSG_CHANNEL_SUCCESS)
        self.assertTrue(peer.transport.is_active())
        return


# ----------------------------------------------------------------------------------------------------------------
# Strict key exchange sequence numbers and downgrades


class TestStrictKexAndDowngrades(HardeningTestCase):

    def test_client_that_keeps_counting_under_strict_kex_fails_the_mac(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        self.assertTrue(peer.transport.strict_kex)
        # Without the reset at NEWKEYS the client's next sequence number would be 3 (KEXINIT, KEX_ECDH_INIT,
        # NEWKEYS); the server reset its count, so the MAC no longer matches.
        peer.transport.seqno_out += 3
        peer.send_payload(SshPacket.create_ignore(b"x").to_bytes())
        self.assert_disconnected(peer, MAC_ERROR)
        return

    def test_client_that_resets_without_strict_kex_fails_the_mac(self):
        server = self.start_server()
        peer = self.connect_transport(server, offer_strict_kex=False)
        self.assertFalse(peer.transport.strict_kex)
        peer.transport.seqno_out -= 3
        peer.send_payload(SshPacket.create_ignore(b"x").to_bytes())
        self.assert_disconnected(peer, MAC_ERROR)
        return

    def test_strict_kex_refuses_every_kind_of_extra_message_during_the_initial_exchange(self):
        server = self.start_server()
        debug = SshPacket(sshconstants.SSH_MSG_DEBUG)
        debug.add_boolean(False)
        debug.add_string("x")
        debug.add_string("")
        cases = (("DEBUG", debug.to_bytes()), ("UNIMPLEMENTED", bytes([UNIMPLEMENTED]) + struct.pack(">I", 1)),
                 ("SERVICE_REQUEST", _service_request()), ("USERAUTH_REQUEST", _password_request()),
                 ("unassigned 200", bytes([200])))
        for label, payload in cases:
            for position in ("before KEXINIT", "after KEXINIT"):
                with self.subTest(message=label, position=position):
                    peer = self.cleartext_peer(server)
                    if position == "after KEXINIT":
                        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256", KEX_STRICT_CLIENT])))
                        peer.send(frame_cleartext(payload))
                    else:
                        peer.send(frame_cleartext(payload))
                        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256", KEX_STRICT_CLIENT])))
                    self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        self.assert_no_handler_calls()
        return

    def test_strict_kex_marker_in_a_later_kexinit_changes_nothing(self):
        # The marker counts only in the first KEXINIT (OpenSSH PROTOCOL 1.10): a rekey that offers it from a
        # non-strict client does not switch strict mode (and its sequence number resets) on.
        server = self.start_server()
        peer = self.connect_transport(server, offer_strict_kex=False)
        peer.transport._kex_name_list = lambda: ["curve25519-sha256", KEX_STRICT_CLIENT]
        peer.transport.kex_complete.clear()
        peer.transport.send_kex_init()
        self.assertTrue(peer.transport.kex_complete.wait(10))
        self.assertFalse(peer.transport.strict_kex)
        peer.request_userauth_service()
        return

    def man_in_the_middle(self, server, rewrite_client=None, rewrite_server=None, **peer_attributes):
        """
            Connects a raw peer through a proxy that rewrites the cleartext key exchange.

            :returns: ``(peer, error)``: the error the peer's key exchange failed with (None if it succeeded).
        """
        proxy = KexRewritingProxy(server.port, rewrite_client=rewrite_client, rewrite_server=rewrite_server)
        self.track(proxy.close)
        peer = RawPeer(proxy.port, **peer_attributes)
        self.track(peer.close)
        error = None
        try:
            peer.connect(timeout=20)
        except Exception as kex_err:
            error = kex_err
        return peer, error

    @staticmethod
    def rewrite_kexinit(transform):
        def rewrite(payload):
            if payload[0] != sshconstants.SSH_MSG_KEXINIT:
                return payload
            cookie, name_lists, follows, reserved = parse_kexinit(payload)
            transform(name_lists)
            return build_kexinit(cookie, name_lists, follows, reserved)
        return rewrite

    def assert_downgrade_failed(self, server, peer, error):
        self.assertIsNotNone(error, "the key exchange succeeded through a man in the middle that changed a KEXINIT")
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
        self.assert_no_handler_calls()
        self.assert_server_still_serves(server)
        return

    def test_stripping_strict_kex_from_the_clients_kexinit_breaks_the_exchange(self):
        server = self.start_server()

        def strip(name_lists):
            name_lists[0] = [name for name in name_lists[0] if name != KEX_STRICT_CLIENT]
        peer, error = self.man_in_the_middle(server, rewrite_client=self.rewrite_kexinit(strip))
        # The KEXINIT payloads are part of the exchange hash: the server signed a different hash than the client
        # computed, so the client refuses the host key signature.
        self.assertIn("Verification Failed", str(error))
        self.assert_downgrade_failed(server, peer, error)
        return

    def test_stripping_strict_kex_from_the_servers_kexinit_breaks_the_exchange(self):
        server = self.start_server()

        def strip(name_lists):
            name_lists[0] = [name for name in name_lists[0] if name != KEX_STRICT_SERVER]
        peer, error = self.man_in_the_middle(server, rewrite_server=self.rewrite_kexinit(strip))
        self.assertIn("Verification Failed", str(error))
        self.assert_downgrade_failed(server, peer, error)
        return

    def test_server_offer_rewritten_to_sha1_only_is_refused_by_default(self):
        server = self.start_server(host_keys=[cached_key("ssh-rsa")])

        def sha1_only(name_lists):
            name_lists[0] = ["diffie-hellman-group14-sha1", KEX_STRICT_SERVER]
            name_lists[1] = ["ssh-rsa"]
            name_lists[4] = name_lists[5] = ["hmac-sha1"]
        peer, error = self.man_in_the_middle(server, rewrite_server=self.rewrite_kexinit(sha1_only))
        self.assertIn("in common", str(error))
        self.assert_downgrade_failed(server, peer, error)
        return

    def test_server_offer_rewritten_to_sha1_only_fails_even_for_a_legacy_client(self):
        server = self.start_server(host_keys=[cached_key("ssh-rsa")])

        def sha1_only(name_lists):
            name_lists[0] = ["diffie-hellman-group14-sha1", KEX_STRICT_SERVER]
            name_lists[1] = ["ssh-rsa"]
            name_lists[4] = name_lists[5] = ["hmac-sha1"]
        peer, error = self.man_in_the_middle(server, rewrite_server=self.rewrite_kexinit(sha1_only),
                                             allow_legacy_algorithms=True)
        self.assert_downgrade_failed(server, peer, error)
        return

    def test_client_offer_of_sha1_only_algorithms_is_refused(self):
        server = self.start_server(host_keys=[cached_key("ssh-rsa"), cached_key("ssh-ed25519")])
        cases = (("kex", dict(kex=["diffie-hellman-group14-sha1"])),
                 ("host key", dict(kex=["curve25519-sha256"], host_keys=["ssh-rsa"])),
                 ("mac", dict(kex=["curve25519-sha256"], macs=["hmac-sha1"])))
        for label, offer in cases:
            with self.subTest(category=label):
                peer = self.cleartext_peer(server)
                peer.send(frame_cleartext(kexinit_payload(**offer)))
                self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_KEY_EXCHANGE_FAILED)
        self.assert_server_still_serves(server)
        return

    def test_injected_message_ahead_of_the_clients_kexinit_is_caught_by_strict_kex(self):
        # Terrapin: a man in the middle inserts a packet so the sequence numbers shift.  Under strict key exchange
        # the server refuses anything before the client's KEXINIT.
        server = self.start_server()
        injected = {"done": False}

        def inject(payload):
            if payload[0] == sshconstants.SSH_MSG_KEXINIT and injected["done"] is False:
                injected["done"] = True
                return [SshPacket.create_ignore(b"terrapin").to_bytes(), payload]
            return payload
        peer, error = self.man_in_the_middle(server, rewrite_client=inject)
        self.assertIn("PROTOCOL_ERROR", str(error))
        self.assert_downgrade_failed(server, peer, error)
        return

    def test_ext_info_request_in_a_rekey_is_not_answered_again(self):
        server = self.start_server()
        peer = self.connect_transport(server, _kex_name_list=lambda: ["curve25519-sha256", KEX_STRICT_CLIENT,
                                                                      EXT_INFO_CLIENT])
        self.assertEqual(peer.next_message(skip=()).payload[0], sshconstants.SSH_MSG_EXT_INFO)
        peer.transport.kex_complete.clear()
        peer.transport.send_kex_init()
        self.assertTrue(peer.transport.kex_complete.wait(10))
        peer.request_userauth_service()
        self.assertTrue(peer.received.empty())
        return


# ----------------------------------------------------------------------------------------------------------------
# Authentication flooding and timeouts


class TestAuthenticationAbuse(HardeningTestCase):

    def test_failures_of_every_method_count_toward_one_limit(self):
        server = self.start_server(config=SshServerConfig(max_auth_attempts=6))
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        stranger = cached_key("ssh-ed25519/stranger")
        failures = []

        def expect_failure():
            reply = peer.next_message()
            self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
            failures.append(reply)

        self.send_userauth(peer, "none")                  # the first none is not counted
        expect_failure()
        self.send_userauth(peer, "none")                  # 1
        expect_failure()
        self.send_userauth(peer, "password", False, "wrong")  # 2
        expect_failure()
        self.send_userauth(peer, "publickey", False, "ssh-ed25519", bytes(stranger.as_bytes()))  # 3
        expect_failure()
        self.send_userauth(peer, "keyboard-interactive", "", "")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_INFO_REQUEST)
        response = SshPacket(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE)
        response.add_uint32(2)
        response.add_string("wrong")
        response.add_string("wrong")
        peer.transport.send_packet(response)              # 4
        expect_failure()
        self.send_userauth(peer, "hostbased")             # 5
        expect_failure()
        self.send_userauth(peer, "password", False, PASSWORD + "x")  # 6: the limit
        self.assert_disconnected(peer, "NO_MORE_AUTH_METHODS_AVAILABLE")
        self.assertEqual(len(failures), 6)
        self.assertEqual(len(self.settings.calls_named("password")), 2)
        self.assert_server_still_serves(server)
        return

    def test_pipelined_flood_stops_at_the_limit(self):
        server = self.start_server(config=SshServerConfig(max_auth_attempts=4))
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        try:
            for _ in range(200):
                self.send_userauth(peer, "password", False, "wrong")
        except OSError:
            # The server dropped the connection while the flood was still being written: expected.
            pass
        self.assert_disconnected(peer, "NO_MORE_AUTH_METHODS_AVAILABLE")
        # Nothing after the limit reached the handler.
        self.assertEqual(len(self.settings.calls_named("password")), 4)
        return

    def test_flood_spread_over_connections_is_bounded_per_connection(self):
        server = self.start_server(config=SshServerConfig(max_auth_attempts=3, max_connections=4))
        for _ in range(3):
            peer = self.connect_transport(server)
            peer.request_userauth_service()
            for _ in range(10):
                try:
                    self.send_userauth(peer, "password", False, "wrong")
                except OSError:
                    break
            self.assert_disconnected(peer, "NO_MORE_AUTH_METHODS_AVAILABLE")
        self.assertEqual(len(self.settings.calls_named("password")), 9)
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
        self.assert_server_still_serves(server)
        return

    def test_publickey_queries_are_not_failures_but_the_timeout_bounds_them(self):
        # Like OpenSSH, a query for an acceptable key (PK_OK) is not a failure, so a client that knows a public
        # key can keep asking; the authentication timeout ends it.
        server = self.start_server(aspects=SshServerAspects(auth_timeout=3.0))
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        key = cached_key("ssh-ed25519/user")
        for _ in range(50):
            self.send_userauth(peer, "publickey", False, "ssh-ed25519", bytes(key.as_bytes()))
            self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_PK_OK)
        self.assertTrue(peer.wait_closed(15))
        self.assertIn("Authentication timeout", peer.close_reason())
        return

    def test_auth_timeout_in_every_phase(self):
        server = self.start_server(aspects=SshServerAspects(auth_timeout=1.0))
        phases = ("silent TCP connection", "identification only", "KEXINIT sent", "keys exchanged",
                  "keyboard-interactive pending")
        for phase in phases:
            with self.subTest(phase=phase):
                started = time.monotonic()
                if phase == "silent TCP connection":
                    peer = self.raw_peer(server)
                elif phase == "identification only":
                    peer = self.raw_peer(server)
                    peer.send(CLIENT_VERSION)
                elif phase == "KEXINIT sent":
                    peer = self.cleartext_peer(server)
                    peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])))
                elif phase == "keys exchanged":
                    peer = self.connect_transport(server)
                else:
                    peer = self.connect_transport(server)
                    peer.request_userauth_service()
                    self.send_userauth(peer, "keyboard-interactive", "", "")
                    self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_INFO_REQUEST)
                # Wait for the server to hold the connection before waiting for it to drop it.
                self.assertTrue(wait_until(lambda: len(server.connections) == 1, 10))
                self.assertTrue(wait_until(lambda: len(server.connections) == 0, 15),
                                "the server kept an unauthenticated client past the authentication timeout")
                self.assertGreaterEqual(time.monotonic() - started, 0.9)
                peer.close()
        self.assert_server_still_serves(server)
        return

    def test_idle_clients_at_the_connection_limit_are_dropped_by_the_timeout(self):
        server = self.start_server(config=SshServerConfig(max_connections=2),
                                   aspects=SshServerAspects(auth_timeout=1.5))
        idle = [self.raw_peer(server) for _ in range(2)]
        self.assertTrue(wait_until(lambda: len(server.connections) == 2, 10))
        refused = self.raw_peer(server)
        self.assertTrue(refused.read_line().startswith(b"SSH-2.0-"))
        self.assert_cleartext_disconnect(refused, sshconstants.SSH_DISCONNECT_TOO_MANY_CONNECTIONS)
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 15))
        for peer in idle:
            peer.close()
        self.assert_server_still_serves(server)
        return


# ----------------------------------------------------------------------------------------------------------------
# Channels and windows (RFC 4254 section 5)


class TestChannelAbuse(HardeningTestCase):

    def window_adjust(self, peer, channel_id: int, amount: int):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST)
        pkt.add_uint32(channel_id)
        pkt.add_uint32(amount)
        peer.transport.send_packet(pkt)
        return

    def server_channel(self, server, local_id: int):
        connection = server.connections[0]
        with connection.connection_layer.lock:
            rtnval = connection.connection_layer.channels.get(local_id)
        return rtnval

    def collect_until_close(self, peer, timeout: float = 10) -> list:
        messages = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            message = peer.next_message(timeout=max(0.1, deadline - time.monotonic()), skip=())
            messages.append(message)
            if message.payload[0] == sshconstants.SSH_MSG_CHANNEL_CLOSE:
                break
        return messages

    def test_window_adjust_past_the_maximum_is_clamped(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        channel_id = peer.open_session(window=0xFFFFFFF0)
        for amount in (0xFFFFFFFF, 0xFFFFFFFF, 1):
            self.window_adjust(peer, channel_id, amount)
        self.assertTrue(wait_until(lambda: self.server_channel(server, channel_id).remote_window == 0xFFFFFFFF, 5))
        # The channel still works.
        self.assertEqual(peer.channel_request(channel_id, "exec", fields("big 100000")),
                         sshconstants.SSH_MSG_CHANNEL_SUCCESS)
        received = bytearray()
        for message in self.collect_until_close(peer):
            if message.payload[0] == sshconstants.SSH_MSG_CHANNEL_DATA:
                message.get_uint32()
                received.extend(message.get_string())
        self.assertEqual(len(received), 100000)
        self.assertTrue(peer.transport.is_active())
        return

    def test_window_adjust_and_data_after_close(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        channel_id = peer.open_session()
        self.assertEqual(peer.channel_request(channel_id, "exec", fields("echo bye")),
                         sshconstants.SSH_MSG_CHANNEL_SUCCESS)
        self.collect_until_close(peer)
        # The server closed the channel and the client has not: an adjust or data in flight is harmless.
        self.window_adjust(peer, channel_id, 4096)
        peer.send_channel_data(channel_id, b"in flight")
        close = SshPacket(sshconstants.SSH_MSG_CHANNEL_CLOSE)
        close.add_uint32(channel_id)
        peer.transport.send_packet(close)
        peer.send_payload(bytes([200]))
        self.assertEqual(peer.next_message().payload[0], UNIMPLEMENTED)
        self.assertTrue(peer.transport.is_active())
        # Both sides closed: the number is free, and a message for it is a protocol error (as in sshd).
        self.window_adjust(peer, channel_id, 4096)
        self.assert_disconnected(peer, PROTOCOL_ERROR)
        return

    def test_data_on_a_closed_channel_disconnects(self):
        server = self.start_server()
        for msg_id in (sshconstants.SSH_MSG_CHANNEL_DATA, sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA,
                       sshconstants.SSH_MSG_CHANNEL_EOF, sshconstants.SSH_MSG_CHANNEL_REQUEST):
            with self.subTest(msg_id=msg_id):
                peer = self.authenticated_peer(server)
                channel_id = peer.open_session()
                close = SshPacket(sshconstants.SSH_MSG_CHANNEL_CLOSE)
                close.add_uint32(channel_id)
                peer.transport.send_packet(close)
                self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_CHANNEL_CLOSE)
                pkt = SshPacket(msg_id)
                pkt.add_uint32(channel_id)
                if msg_id == sshconstants.SSH_MSG_CHANNEL_DATA:
                    pkt.add_string(b"late")
                elif msg_id == sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA:
                    pkt.add_uint32(1)
                    pkt.add_string(b"late")
                elif msg_id == sshconstants.SSH_MSG_CHANNEL_REQUEST:
                    pkt.add_bytes(fields("exec", True, "echo x"))
                peer.transport.send_packet(pkt)
                self.assert_disconnected(peer, PROTOCOL_ERROR)
        self.assert_server_still_serves(server)
        return

    def test_extended_data_in_flight_after_the_server_closed_is_discarded(self):
        # Found by S4: SSH_MSG_CHANNEL_EXTENDED_DATA that crossed the server's CLOSE was charged to a window that
        # is never given back after the close, so in-flight stderr from the client ended the connection as a
        # window overrun (the S2 fix covered SSH_MSG_CHANNEL_DATA only).
        server = self.start_server(config=SshServerConfig(max_packet_size=1024, window_size=4096))
        peer = self.authenticated_peer(server)
        channel_id = peer.open_session()
        self.assertEqual(peer.channel_request(channel_id, "exec", fields("echo bye")),
                         sshconstants.SSH_MSG_CHANNEL_SUCCESS)
        self.collect_until_close(peer)
        for _ in range(8):
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA)
            pkt.add_uint32(channel_id)
            pkt.add_uint32(sshconstants.SSH_EXTENDED_DATA_STDERR)
            pkt.add_string(b"e" * 1024)
            peer.transport.send_packet(pkt)
        peer.send_payload(bytes([200]))
        self.assertEqual(peer.next_message().payload[0], UNIMPLEMENTED)
        self.assertTrue(peer.transport.is_active())
        return

    def test_channel_limit_refuses_and_recovers(self):
        server = self.start_server(config=SshServerConfig(max_channels_per_connection=3))
        peer = self.authenticated_peer(server)
        for round_number in range(20):
            with self.subTest(round=round_number):
                opened = [peer.open_session(sender_channel=index) for index in range(3)]
                reply = peer.open_channel(sender_channel=99)
                self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
                reply.get_uint32()
                self.assertEqual(reply.get_uint32(), sshconstants.SSH_OPEN_RESOURCE_SHORTAGE)
                for channel_id in opened:
                    close = SshPacket(sshconstants.SSH_MSG_CHANNEL_CLOSE)
                    close.add_uint32(channel_id)
                    peer.transport.send_packet(close)
                    self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_CHANNEL_CLOSE)
        layer = server.connections[0].connection_layer
        # The server forgets a channel just after it sent its CLOSE: wait on the table, not on the message.
        self.assertTrue(wait_until(lambda: len(layer.channels) == 0, 10), "channels left: {}".format(layer.channels))
        return

    def test_extreme_channel_numbers_windows_and_packet_sizes(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        for sender_channel, window, max_packet in ((0xFFFFFFFF, 0, 1), (0x80000000, 0xFFFFFFFF, 0xFFFFFFFF),
                                                   (7, 1, 0x7FFFFFFF)):
            with self.subTest(sender=sender_channel, window=window, max_packet=max_packet):
                reply = peer.open_channel(sender_channel=sender_channel, window=window, max_packet=max_packet)
                self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
                self.assertEqual(reply.get_uint32(), sender_channel)
        # A window of 0 and a 1-byte packet limit: the output waits for window and comes in 1-byte packets.
        layer = server.connections[0].connection_layer
        tiny = [channel for channel in layer.channels.values() if channel.remote_id == 0xFFFFFFFF][0]
        self.assertEqual(peer.channel_request(tiny.local_id, "exec", fields("echo ab")),
                         sshconstants.SSH_MSG_CHANNEL_SUCCESS)
        self.window_adjust(peer, tiny.local_id, 3)
        data = bytearray()
        deadline = time.monotonic() + 10
        while len(data) < 3 and time.monotonic() < deadline:
            message = peer.next_message(skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,))
            if message.payload[0] == sshconstants.SSH_MSG_CHANNEL_DATA:
                message.get_uint32()
                chunk = message.get_string()
                self.assertEqual(len(chunk), 1)
                data.extend(chunk)
        self.assertEqual(bytes(data), b"ab\n")
        return


# ----------------------------------------------------------------------------------------------------------------
# The listener


class TestListenerFailures(HardeningTestCase):

    def test_accept_errors_do_not_stop_the_server(self):
        # Found by S4: an accept() error other than EAGAIN/EINTR ended the accept thread, so the server stopped
        # accepting for good.  ECONNABORTED happens on BSD and macOS when a client resets before it is accepted;
        # EMFILE when the process is out of descriptors.
        server = self.start_server()
        original_accept = socket.socket.accept
        failures = [ConnectionAbortedError(errno.ECONNABORTED, "Software caused connection abort"),
                    OSError(errno.EPROTO, "Protocol error"),
                    OSError(errno.EMFILE, "Too many open files")]
        raised = []
        lock = threading.Lock()

        def flaky_accept(sock):
            with lock:
                failure = failures.pop(0) if sock is server._listener and len(failures) > 0 else None
            if failure is not None:
                raised.append(failure)
                raise failure
            return original_accept(sock)

        with mock.patch.object(socket.socket, "accept", flaky_accept):
            client = self.connect_client(server)
            self.assertEqual(self.execute(client, "echo alive"), (0, "alive\n", ""))
        self.assertEqual(len(raised), 3)
        self.assertTrue(server._accept_thread.is_alive())
        self.assert_server_still_serves(server)
        return

    def test_failure_to_start_a_connection_frees_its_slot(self):
        server = self.start_server(config=SshServerConfig(max_connections=1))
        from ccai.protocols.ssh.server.sshserverconnection import SshServerConnection
        original_start = SshServerConnection.start
        calls = {"count": 0}

        def failing_start(connection):
            calls["count"] += 1
            if calls["count"] == 1:
                raise RuntimeError("can't start new thread")
            return original_start(connection)

        with mock.patch.object(SshServerConnection, "start", failing_start):
            sock = socket.create_connection(("127.0.0.1", server.port), timeout=10)
            self.track(sock.close)
            sock.settimeout(10)
            try:
                data = sock.recv(100)
            except ConnectionResetError:
                # Windows reports the close of an unread connection as a reset (WinError 10054).
                data = b""
            self.assertEqual(data, b"")
            self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
            self.assert_server_still_serves(server)
        self.assertTrue(server._accept_thread.is_alive())
        return


# ----------------------------------------------------------------------------------------------------------------
# Shared client code


class TestClientRobustness(unittest.TestCase):

    def test_banner_that_is_not_utf8_does_not_end_the_client(self):
        # Found by S4: a server's SSH_MSG_USERAUTH_BANNER that was not UTF-8 raised UnicodeDecodeError on the
        # client's reader thread, which ended the connection before authentication.
        class Transport:
            session_id = b"x" * 32

            def send_packet(self, packet):
                return

        agent = SshAuthAgent(Transport())
        for text in (b"Welcome \xff\xfe\x80", b"\xc3", "Grüße".encode("latin-1"), b""):
            with self.subTest(banner=text):
                banner = SshPacket(sshconstants.SSH_MSG_USERAUTH_BANNER)
                banner.add_string(text)
                banner.add_string("")
                agent.dispatch_message(SshPacket(payload=banner.to_bytes()))
        return


if __name__ == "__main__":
    unittest.main()
