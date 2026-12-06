"""
    W12 S1 negative tests: every message the server parses, malformed or out of place.  A malformed message ends the
    connection with SSH_MSG_DISCONNECT (never a crash or a hang), an unexpected one is answered with
    SSH_MSG_UNIMPLEMENTED, and the server keeps serving other clients either way.
"""

import os
import socket
import struct
import time
import unittest

from cryptography.hazmat.primitives.asymmetric import x25519

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshtransport import DH_GROUP14_PRIME, KEX_STRICT_CLIENT
from ccai.protocols.ssh.server import SshServerConfig

from ccai_tests.protocols.ssh.opensshfixture import wait_until
from ccai_tests.protocols.ssh.server.serverfixture import (
    PASSWORD,
    USERNAME,
    RawSocketPeer,
    SshServerTestCase,
    cached_key,
    frame_cleartext,
    kexinit_payload,
)

CLIENT_VERSION = b"SSH-2.0-ccai_negative_test\r\n"


def _disconnects_in(data: bytes) -> list:
    """
        :returns: The (reason, description) of every cleartext SSH_MSG_DISCONNECT in a stream of packets.
    """
    found = []
    position = 0
    while position + 5 <= len(data):
        packet_length, padding_length = struct.unpack(">IB", data[position:position + 5])
        if packet_length > 35000 or position + 4 + packet_length > len(data):
            break
        payload = data[position + 5:position + 4 + packet_length - padding_length]
        if len(payload) > 0 and payload[0] == sshconstants.SSH_MSG_DISCONNECT:
            pkt = SshPacket(payload=payload)
            pkt._position = 1
            reason = pkt.get_uint32()
            description = pkt.get_string().decode("utf-8", errors="replace")
            found.append((reason, description))
        position += 4 + packet_length
    return found


class ServerNegativeTestCase(SshServerTestCase):

    def raw_peer(self, server) -> RawSocketPeer:
        peer = RawSocketPeer(server.port)
        self.track(peer.close)
        return peer

    def begin_cleartext_kex(self, server, kex, first_kex_packet_follows=False) -> RawSocketPeer:
        """
            A raw peer that exchanged versions and KEXINIT (with ``kex``) in the clear.
        """
        peer = self.raw_peer(server)
        self.assertTrue(peer.read_line().startswith(b"SSH-2.0-"))
        peer.send(CLIENT_VERSION)
        server_kexinit = peer.read_packet_cleartext()
        self.assertEqual(server_kexinit[0], sshconstants.SSH_MSG_KEXINIT)
        peer.send(frame_cleartext(kexinit_payload(kex, first_kex_packet_follows=first_kex_packet_follows)))
        return peer

    def assert_cleartext_disconnect(self, peer: RawSocketPeer, reason: int):
        data = peer.read_until_closed()
        disconnects = _disconnects_in(data)
        self.assertTrue(len(disconnects) > 0, "no SSH_MSG_DISCONNECT before the server closed: {!r}".format(data[-80:]))
        self.assertEqual(disconnects[-1][0], reason, disconnects[-1][1])
        return

    def assert_disconnected(self, peer, reason_name: str):
        self.assertTrue(peer.wait_closed(10), "the server did not disconnect")
        self.assertIn(reason_name, peer.close_reason())
        return

    def assert_server_still_serves(self, server):
        client = self.connect_client(server)
        self.assertEqual(self.execute(client, "echo alive"), (0, "alive\n", ""))
        client.close()
        return

    def send_userauth(self, peer, method: str, *fields, username: str = USERNAME, service: str = "ssh-connection"):
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        pkt.add_string(username)
        pkt.add_string(service)
        pkt.add_string(method)
        for field in fields:
            if isinstance(field, bool):
                pkt.add_boolean(field)
            elif isinstance(field, int):
                pkt.add_uint32(field)
            else:
                pkt.add_string(field)
        peer.transport.send_packet(pkt)
        return

    def open_session(self, peer, sender_channel=0, window=1 << 20, max_packet=32768, kind="session", extra=b""):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string(kind)
        pkt.add_uint32(sender_channel)
        pkt.add_uint32(window)
        pkt.add_uint32(max_packet)
        pkt.add_bytes(extra)
        peer.transport.send_packet(pkt)
        reply = peer.next_message()
        return reply


class TestVersionExchangeNegative(ServerNegativeTestCase):

    def test_ssh1_version_is_refused(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        peer.send(b"SSH-1.5-old_client\r\n")
        peer.read_until_closed()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        self.assert_server_still_serves(server)
        return

    def test_overlong_version_line_is_refused(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        peer.send(b"SSH-2.0-" + b"x" * 400 + b"\r\n")
        peer.read_until_closed()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        return

    def test_version_with_nul_is_refused(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        peer.send(b"SSH-2.0-bad\x00client\r\n")
        peer.read_until_closed()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        return

    def test_endless_banner_lines_are_bounded(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        try:
            for _ in range(2000):
                peer.send(b"not a version line\r\n")
        except OSError:
            # The server gave up and closed the connection: what this test expects.
            pass
        peer.read_until_closed()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 10))
        return

    def test_client_that_closes_at_once(self):
        server = self.start_server()
        sock = socket.create_connection(("127.0.0.1", server.port), timeout=5)
        sock.close()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        self.assert_server_still_serves(server)
        return


class TestKeyExchangeNegative(ServerNegativeTestCase):

    def test_no_common_kex_algorithm(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["diffie-hellman-group1-sha1"])
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_KEY_EXCHANGE_FAILED)
        return

    def test_truncated_kexinit(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        peer.send(CLIENT_VERSION)
        peer.read_packet_cleartext()
        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])[:40]))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_second_kexinit_during_the_exchange(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256"])
        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256"])))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_strict_kex_refuses_a_message_before_kexinit(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        peer.send(CLIENT_VERSION)
        peer.read_packet_cleartext()
        ignore = SshPacket.create_ignore(b"early").to_bytes()
        peer.send(frame_cleartext(ignore))
        peer.send(frame_cleartext(kexinit_payload(["curve25519-sha256", KEX_STRICT_CLIENT])))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_strict_kex_refuses_a_message_during_the_initial_exchange(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256", KEX_STRICT_CLIENT])
        peer.send(frame_cleartext(SshPacket.create_ignore(b"during").to_bytes()))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_ignore_during_the_exchange_is_allowed_without_strict_kex(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256"])
        peer.send(frame_cleartext(SshPacket.create_ignore(b"during").to_bytes()))
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        peer.send(frame_cleartext(self._ecdh_init(public)))
        reply = peer.read_packet_cleartext()
        self.assertEqual(reply[0], sshconstants.SSH_MSG_KEX_ECDH_REPLY)
        return

    def test_curve25519_public_key_of_the_wrong_length(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256"])
        peer.send(frame_cleartext(self._ecdh_init(os.urandom(31))))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_curve25519_all_zero_public_key(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256"])
        peer.send(frame_cleartext(self._ecdh_init(b"\x00" * 32)))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_nist_point_not_on_the_curve(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["ecdh-sha2-nistp256"])
        peer.send(frame_cleartext(self._ecdh_init(b"\x04" + b"\x01" * 64)))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_nist_compressed_point_is_refused(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["ecdh-sha2-nistp384"])
        peer.send(frame_cleartext(self._ecdh_init(b"\x02" + b"\x01" * 48)))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_dh_public_value_out_of_range(self):
        server = self.start_server()
        for value in (0, 1, DH_GROUP14_PRIME - 1, DH_GROUP14_PRIME, DH_GROUP14_PRIME + 5):
            with self.subTest(e=value):
                peer = self.begin_cleartext_kex(server, ["diffie-hellman-group14-sha256"])
                pkt = SshPacket(sshconstants.SSH_MSG_KEXDH_INIT)
                pkt.add_mpint(value)
                peer.send(frame_cleartext(pkt.to_bytes()))
                self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_kex_init_with_trailing_bytes(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256"])
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
        peer.send(frame_cleartext(self._ecdh_init(public) + b"junk"))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_kex_reply_from_the_client_is_refused(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256"])
        peer.send(frame_cleartext(bytes([sshconstants.SSH_MSG_KEX_ECDH_REPLY]) + b"\x00" * 12))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_wrong_guess_is_ignored(self):
        server = self.start_server()
        # The client's first choice (nistp521) is not the server's first (curve25519-sha256), so the guessed
        # packet is wrong (RFC 4253 section 7) and ignored, even though it would be refused.
        peer = self.begin_cleartext_kex(server, ["ecdh-sha2-nistp521", "curve25519-sha256"],
                                        first_kex_packet_follows=True)
        peer.send(frame_cleartext(self._ecdh_init(b"\x04" + b"\x00" * 132)))
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization
        point = ec.generate_private_key(ec.SECP521R1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        peer.send(frame_cleartext(self._ecdh_init(point)))
        reply = peer.read_packet_cleartext()
        self.assertEqual(reply[0], sshconstants.SSH_MSG_KEX_ECDH_REPLY)
        return

    def test_right_guess_is_used(self):
        server = self.start_server()
        peer = self.begin_cleartext_kex(server, ["curve25519-sha256", "ecdh-sha2-nistp256"],
                                        first_kex_packet_follows=True)
        peer.send(frame_cleartext(self._ecdh_init(os.urandom(31))))
        self.assert_cleartext_disconnect(peer, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return

    def test_oversized_packet_length(self):
        server = self.start_server()
        peer = self.raw_peer(server)
        peer.read_line()
        peer.send(CLIENT_VERSION)
        peer.read_packet_cleartext()
        peer.send(struct.pack(">IB", 0x7FFFFFF0, 4) + b"\x00" * 16)
        peer.read_until_closed()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        self.assert_server_still_serves(server)
        return

    @staticmethod
    def _ecdh_init(public: bytes) -> bytes:
        pkt = SshPacket(sshconstants.SSH_MSG_KEX_ECDH_INIT)
        pkt.add_string(public)
        rtnval = pkt.to_bytes()
        return rtnval


class TestTransportNegativeAfterKex(ServerNegativeTestCase):

    def test_unknown_message_is_answered_with_unimplemented(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.send_payload(bytes([200]) + b"hello")
        reply = peer.next_message()
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_UNIMPLEMENTED)
        self.assertTrue(peer.transport.is_active())
        return

    def test_ext_info_names_the_signature_algorithms_when_asked(self):
        server = self.start_server()
        # The client's kex list, replaced to ask for EXT_INFO; it keeps the strict kex marker, which the client
        # side assumes it sent.
        peer = self.connect_transport(server, _kex_name_list=lambda: ["curve25519-sha256", KEX_STRICT_CLIENT,
                                                                      "ext-info-c"])
        ext_info = peer.next_message(skip=())
        self.assertEqual(ext_info.payload[0], sshconstants.SSH_MSG_EXT_INFO)
        extensions = {}
        for _ in range(ext_info.get_uint32()):
            name = ext_info.get_string().decode("ascii")
            extensions[name] = ext_info.get_string().decode("ascii")
        self.assertEqual(list(extensions), ["server-sig-algs"])
        algorithms = extensions["server-sig-algs"].split(",")
        for name in ("ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256"):
            self.assertIn(name, algorithms)
        self.assertNotIn("ssh-rsa", algorithms)
        return

    def test_no_ext_info_unless_asked(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.assertTrue(peer.received.empty())
        return


class TestAuthenticationNegative(ServerNegativeTestCase):

    def test_unknown_service_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        pkt = SshPacket(sshconstants.SSH_MSG_SERVICE_REQUEST)
        pkt.add_string("ssh-connection")
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "SERVICE_NOT_AVAILABLE")
        return

    def test_userauth_before_the_service_request_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        self.send_userauth(peer, "none")
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_change_of_username_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "none")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        self.send_userauth(peer, "none", username="other")
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_other_service_in_userauth_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "none", service="ssh-userauth")
        self.assert_disconnected(peer, "SERVICE_NOT_AVAILABLE")
        return

    def test_truncated_userauth_request_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        pkt.add_string(USERNAME)
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_invalid_utf8_username_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        pkt.add_string(b"\xff\xfe")
        pkt.add_string("ssh-connection")
        pkt.add_string("none")
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_unknown_method_fails(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "hostbased")
        reply = peer.next_message()
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        self.assertEqual(reply.get_name_list(), ["publickey", "password", "keyboard-interactive"])
        return

    def test_publickey_query_gets_pk_ok_only_for_an_authorized_key(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        authorized = cached_key("ssh-ed25519/user")
        self.send_userauth(peer, "publickey", False, "ssh-ed25519", bytes(authorized.as_bytes()))
        reply = peer.next_message()
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_USERAUTH_PK_OK)
        self.assertEqual(reply.get_string(), b"ssh-ed25519")
        self.assertEqual(reply.get_string(), bytes(authorized.as_bytes()))

        stranger = cached_key("ssh-ed25519/stranger")
        self.send_userauth(peer, "publickey", False, "ssh-ed25519", bytes(stranger.as_bytes()))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_publickey_with_a_bad_signature_fails(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        key = cached_key("ssh-ed25519/user")
        signature = SshPacket()
        signature.add_string("ssh-ed25519")
        signature.add_string(key.sign(b"not the session data"))
        self.send_userauth(peer, "publickey", True, "ssh-ed25519", bytes(key.as_bytes()), bytes(signature.payload))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_publickey_with_a_malformed_signature_blob_fails(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        key = cached_key("ssh-ed25519/user")
        self.send_userauth(peer, "publickey", True, "ssh-ed25519", bytes(key.as_bytes()), b"\x00\x00\xff\xff")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_publickey_algorithm_and_key_mismatch_fails(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        rsa_key = cached_key("ssh-rsa/user")
        self.settings.authorize(rsa_key)
        self.send_userauth(peer, "publickey", False, "ssh-ed25519", bytes(rsa_key.as_bytes()))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        self.assertEqual(self.settings.calls_named("publickey"), [])
        return

    def test_publickey_legacy_ssh_rsa_is_refused_by_default(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        rsa_key = cached_key("ssh-rsa/user")
        self.settings.authorize(rsa_key)
        self.send_userauth(peer, "publickey", False, "ssh-rsa", bytes(rsa_key.as_bytes()))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        self.send_userauth(peer, "publickey", False, "rsa-sha2-256", bytes(rsa_key.as_bytes()))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_PK_OK)
        return

    def test_publickey_malformed_key_blob_fails(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "publickey", False, "ssh-ed25519", b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x05short")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_publickey_request_with_trailing_bytes_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        key = cached_key("ssh-ed25519/user")
        self.send_userauth(peer, "publickey", False, "ssh-ed25519", bytes(key.as_bytes()), 7)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_password_change_is_denied_when_the_handler_does_not_support_it(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "password", True, PASSWORD, "new-password")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_password_change_request_flow(self):
        from ccai_tests.protocols.ssh.server.serverfixture import NEW_PASSWORD
        self.settings.password_change = True
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "password", False, PASSWORD)
        change_request = peer.next_message()
        self.assertEqual(change_request.payload[0], sshconstants.SSH_MSG_USERAUTH_PASSWD_CHANGEREQ)
        self.send_userauth(peer, "password", True, PASSWORD, "wrong-new")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        self.send_userauth(peer, "password", True, PASSWORD, NEW_PASSWORD)
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_SUCCESS)
        return

    def test_info_response_without_a_request_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE)
        pkt.add_uint32(0)
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_info_response_with_the_wrong_count_fails(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "keyboard-interactive", "", "")
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_INFO_REQUEST)
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE)
        pkt.add_uint32(0xFFFFFFFF)
        peer.transport.send_packet(pkt)
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_info_response_with_trailing_bytes_disconnects(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "keyboard-interactive", "", "")
        peer.next_message()
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE)
        pkt.add_uint32(2)
        pkt.add_string("a")
        pkt.add_string("b")
        pkt.add_string("extra")
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_connection_message_before_authentication_is_unimplemented(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string("session")
        pkt.add_uint32(0)
        pkt.add_uint32(1 << 20)
        pkt.add_uint32(32768)
        peer.transport.send_packet(pkt)
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_UNIMPLEMENTED)
        self.assertEqual(self.settings.calls_named("channel-open"), [])
        return

    def test_partial_success_lists_the_remaining_methods(self):
        from ccai.protocols.ssh.server import SshAuthResult
        from ccai_tests.protocols.ssh.server.serverfixture import FixtureHandler
        settings = self.settings

        class TwoFactor(FixtureHandler):
            def check_auth_password(self, username, password):
                result = FixtureHandler.check_auth_password(self, username, password)
                if result == SshAuthResult.SUCCESS:
                    result = SshAuthResult.PARTIAL_SUCCESS
                    settings.allowed_auths = ["publickey"]
                return result

        server = self.start_server(handler_factory=lambda: TwoFactor(settings))
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        self.send_userauth(peer, "password", False, PASSWORD)
        reply = peer.next_message()
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        self.assertEqual(reply.get_name_list(), ["publickey"])
        self.assertTrue(reply.get_boolean())
        return


class TestConnectionNegative(ServerNegativeTestCase):

    def test_other_channel_types_are_administratively_prohibited(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        extra = SshPacket()
        extra.add_string("127.0.0.1")
        extra.add_uint32(22)
        extra.add_string("127.0.0.1")
        extra.add_uint32(5555)
        for kind in ("direct-tcpip", "x11", "forwarded-tcpip", "auth-agent@openssh.com", "nonsense"):
            with self.subTest(kind=kind):
                reply = self.open_session(peer, kind=kind, extra=bytes(extra.payload))
                self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
                reply.get_uint32()
                self.assertEqual(reply.get_uint32(), sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
        return

    def test_handler_can_refuse_sessions(self):
        self.settings.allow_sessions = False
        server = self.start_server()
        peer = self.authenticated_peer(server)
        reply = self.open_session(peer)
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        return

    def test_session_open_with_trailing_bytes_disconnects(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string("session")
        pkt.add_uint32(0)
        pkt.add_uint32(1 << 20)
        pkt.add_uint32(32768)
        pkt.add_string("junk")
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_session_open_with_zero_max_packet_is_refused(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        reply = self.open_session(peer, max_packet=0)
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        return

    def test_message_for_an_unknown_channel_disconnects(self):
        server = self.start_server()
        for msg_id in (sshconstants.SSH_MSG_CHANNEL_DATA, sshconstants.SSH_MSG_CHANNEL_EOF,
                       sshconstants.SSH_MSG_CHANNEL_CLOSE, sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,
                       sshconstants.SSH_MSG_CHANNEL_REQUEST):
            with self.subTest(msg_id=msg_id):
                peer = self.authenticated_peer(server)
                pkt = SshPacket(msg_id)
                pkt.add_uint32(42)
                if msg_id == sshconstants.SSH_MSG_CHANNEL_DATA:
                    pkt.add_string(b"data")
                elif msg_id == sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST:
                    pkt.add_uint32(1000)
                elif msg_id == sshconstants.SSH_MSG_CHANNEL_REQUEST:
                    pkt.add_string("exec")
                    pkt.add_boolean(True)
                    pkt.add_string("echo x")
                peer.transport.send_packet(pkt)
                self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_open_confirmation_from_the_client_disconnects(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        for value in (0, 0, 1000, 1000):
            pkt.add_uint32(value)
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_data_larger_than_the_maximum_packet_disconnects(self):
        server = self.start_server(config=SshServerConfig(max_packet_size=1024, window_size=8192))
        peer = self.authenticated_peer(server)
        confirmation = self.open_session(peer)
        confirmation.get_uint32()
        local_id = confirmation.get_uint32()
        self.assertEqual((confirmation.get_uint32(), confirmation.get_uint32()), (8192, 1024))
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_DATA)
        pkt.add_uint32(local_id)
        pkt.add_string(b"x" * 1025)
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_window_overrun_disconnects(self):
        server = self.start_server(config=SshServerConfig(max_packet_size=1024, window_size=4096))
        peer = self.authenticated_peer(server)
        confirmation = self.open_session(peer)
        confirmation.get_uint32()
        local_id = confirmation.get_uint32()
        for _ in range(5):
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_DATA)
            pkt.add_uint32(local_id)
            pkt.add_string(b"x" * 1024)
            peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_extended_data_from_the_client_is_discarded(self):
        server = self.start_server(config=SshServerConfig(max_packet_size=1024, window_size=4096))
        peer = self.authenticated_peer(server)
        confirmation = self.open_session(peer)
        confirmation.get_uint32()
        local_id = confirmation.get_uint32()
        for _ in range(8):
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA)
            pkt.add_uint32(local_id)
            pkt.add_uint32(sshconstants.SSH_EXTENDED_DATA_STDERR)
            pkt.add_string(b"e" * 1024)
            peer.transport.send_packet(pkt)
        # The window is given back as the data is discarded, so twice the window passes without an overrun.
        adjusts = 0
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and adjusts == 0:
            message = peer.next_message()
            if message.payload[0] == sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST:
                adjusts += 1
        self.assertGreater(adjusts, 0)
        self.assertTrue(peer.transport.is_active())
        return

    def test_channel_requests_other_than_exec_are_refused(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        confirmation = self.open_session(peer)
        confirmation.get_uint32()
        local_id = confirmation.get_uint32()
        for request in ("pty-req", "shell", "env", "subsystem", "x11-req", "auth-agent-req@openssh.com",
                        "signal", "window-change", "unknown@example.com"):
            with self.subTest(request=request):
                pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
                pkt.add_uint32(local_id)
                pkt.add_string(request)
                pkt.add_boolean(True)
                pkt.add_string("ignored")
                peer.transport.send_packet(pkt)
                self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_CHANNEL_FAILURE)
        return

    def test_second_exec_on_one_channel_is_refused(self):
        self.settings.release.clear()
        server = self.start_server()
        peer = self.authenticated_peer(server)
        confirmation = self.open_session(peer)
        confirmation.get_uint32()
        local_id = confirmation.get_uint32()
        for expected in (sshconstants.SSH_MSG_CHANNEL_SUCCESS, sshconstants.SSH_MSG_CHANNEL_FAILURE):
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
            pkt.add_uint32(local_id)
            pkt.add_string("exec")
            pkt.add_boolean(True)
            pkt.add_string("wait-for-release")
            peer.transport.send_packet(pkt)
            self.assertEqual(peer.next_message(skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,)).payload[0],
                             expected)
        self.settings.release.set()
        return

    def test_exec_request_with_trailing_bytes_disconnects(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        confirmation = self.open_session(peer)
        confirmation.get_uint32()
        local_id = confirmation.get_uint32()
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
        pkt.add_uint32(local_id)
        pkt.add_string("exec")
        pkt.add_boolean(True)
        pkt.add_string("echo x")
        pkt.add_string("junk")
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        return

    def test_global_requests(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        for name, expected in (("keepalive@openssh.com", sshconstants.SSH_MSG_REQUEST_FAILURE),
                               ("tcpip-forward", sshconstants.SSH_MSG_REQUEST_FAILURE),
                               ("unknown@example.com", sshconstants.SSH_MSG_REQUEST_FAILURE),
                               ("no-more-sessions@openssh.com", sshconstants.SSH_MSG_REQUEST_SUCCESS)):
            with self.subTest(request=name):
                pkt = SshPacket(sshconstants.SSH_MSG_GLOBAL_REQUEST)
                pkt.add_string(name)
                pkt.add_boolean(True)
                peer.transport.send_packet(pkt)
                self.assertEqual(peer.next_message().payload[0], expected)

        reply = self.open_session(peer)
        self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        return

    def test_global_request_without_want_reply_gets_no_answer(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        pkt = SshPacket(sshconstants.SSH_MSG_GLOBAL_REQUEST)
        pkt.add_string("keepalive@openssh.com")
        pkt.add_boolean(False)
        peer.transport.send_packet(pkt)
        peer.send_payload(bytes([200]))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_UNIMPLEMENTED)
        return

    def test_authentication_messages_after_success_are_ignored(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        self.send_userauth(peer, "password", False, PASSWORD)
        peer.send_payload(bytes([200]))
        self.assertEqual(peer.next_message().payload[0], sshconstants.SSH_MSG_UNIMPLEMENTED)
        self.assertTrue(peer.transport.is_active())
        return

    def test_unknown_message_after_authentication_is_unimplemented(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        for msg_id in (8, 150, 255):
            with self.subTest(msg_id=msg_id):
                peer.send_payload(bytes([msg_id]) + b"\x00\x00")
                reply = peer.next_message()
                self.assertEqual(reply.payload[0], sshconstants.SSH_MSG_UNIMPLEMENTED)
        return

    def test_truncated_channel_open_disconnects(self):
        server = self.start_server()
        peer = self.authenticated_peer(server)
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string("session")
        pkt.add_uint32(0)
        peer.transport.send_packet(pkt)
        self.assert_disconnected(peer, "PROTOCOL_ERROR")
        self.assert_server_still_serves(server)
        return


if __name__ == "__main__":
    unittest.main()
