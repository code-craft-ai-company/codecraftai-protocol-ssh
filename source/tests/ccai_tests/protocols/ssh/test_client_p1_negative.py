"""
    W12 P1: negative tests of what the client's new code parses, and of its hardening against a malicious server
    (D63).

    - The ssh-agent client: answers that are empty, oversized, truncated, have trailing bytes, list too many keys,
      refuse, sign with another algorithm, or end the connection; unsupported key types are skipped; no secrets
      in reprs.
    - Global request replies ("tcpip-forward" port allocation) and the server's channel opens (only
      "forwarded-tcpip" for a requested forward; trailing bytes, a zero packet size, a full accept queue).
    - SSH_FXP_VERSION extensions.
    - Transport: padding shorter than 4 bytes and empty payloads in the client role, DH f of 0, 1, p-1, p and
      beyond, the first-entry kex guess rule in the client role, the typed host key exceptions and the DISCONNECT
      reason each maps to.
    - Channel data beyond the receive window: OpenSSH's grace of a tenth of the window, then ProtocolError.
    - The channel file and socket adapters, and SshProxyCommand.
"""

import os
import socket
import struct
import sys
import threading
import time
import unittest

from unittest.mock import MagicMock, patch

from ccai.errors.exceptions import ProtocolError, SemanticError
from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshagentclient import (
    MAX_AGENT_IDENTITIES,
    MAX_AGENT_MESSAGE_LENGTH,
    SSH_AGENT_FAILURE,
    SSH_AGENT_IDENTITIES_ANSWER,
    SSH_AGENT_SIGN_RESPONSE,
    SshAgentClient,
    SshAgentError,
    SshAgentKey,
)
from ccai.protocols.ssh.sshconnection import (
    MAX_PENDING_FORWARDED_CHANNELS,
    SshChannelSocket,
    SshChannelStderrFile,
    SshChannelStdinFile,
    SshConnection,
)
from ccai.protocols.ssh.sshkeys import SshEd25519Key
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshproxy import SshProxyCommand
from ccai.protocols.ssh.sshsftp import MAX_SFTP_EXTENSIONS, SshSFTPClient, SshSFTPError
from ccai.protocols.ssh.sshtransport import (
    DH_GROUP14_PRIME,
    SshHostKeySignatureError,
    SshNegotiationError,
    SshSignatureAlgorithmError,
    SshTransport,
    SshUntrustedHostKeyError,
)

from ccai_tests.protocols.ssh.fakepeertransport import FakePeerTransport


def ssh_string(data) -> bytes:
    if isinstance(data, str):
        data = data.encode("utf-8")
    rtnval = struct.pack(">I", len(data)) + bytes(data)
    return rtnval


# ------------------------------------------------------------------------------------------------------------------
# ssh-agent client


class FakeAgent:
    """
        The agent end of a socket pair: answers each request with the next canned answer (raw bytes, length field
        included, so malformed lengths can be sent), or closes the connection for ``None``.
    """

    def __init__(self, answers):
        self.client_sock, self.agent_sock = socket.socketpair()
        self.answers = list(answers)
        self.requests = []
        self.thread = threading.Thread(target=self._serve, name="ccai-test-fake-agent", daemon=True)
        self.thread.start()
        return

    def _serve(self):
        try:
            for answer in self.answers:
                header = self._read(4)
                if header is None:
                    break
                body = self._read(struct.unpack(">I", header)[0])
                self.requests.append(body)
                if answer is None:
                    break
                self.agent_sock.sendall(answer)
        finally:
            self.agent_sock.close()
        return

    def _read(self, length):
        data = bytearray()
        while len(data) < length:
            chunk = self.agent_sock.recv(length - len(data))
            if not chunk:
                return None
            data.extend(chunk)
        return bytes(data)

    def client(self, timeout=5) -> SshAgentClient:
        client = SshAgentClient(path="unused-by-the-test", timeout=timeout)
        self.client_sock.settimeout(timeout)
        client._sock = self.client_sock
        return client

    def close(self):
        self.client_sock.close()
        self.thread.join(5)
        return


def agent_message(message_type: int, body: bytes = b"") -> bytes:
    message = bytes([message_type]) + body
    rtnval = struct.pack(">I", len(message)) + message
    return rtnval


def identities_answer(entries, count=None) -> bytes:
    body = struct.pack(">I", len(entries) if count is None else count)
    for blob, comment in entries:
        body += ssh_string(blob) + ssh_string(comment)
    rtnval = agent_message(SSH_AGENT_IDENTITIES_ANSWER, body)
    return rtnval


class TestAgentClientParsing(unittest.TestCase):

    def setUp(self):
        self.key_blob = SshEd25519Key().as_bytes()
        return

    def run_agent(self, *answers) -> SshAgentClient:
        agent = FakeAgent(answers)
        self.addCleanup(agent.close)
        rtnval = agent.client()
        return rtnval

    def test_keys_are_listed_and_unsupported_types_skipped(self):
        dss_blob = ssh_string("ssh-dss") + b"\x00" * 8
        client = self.run_agent(identities_answer([(dss_blob, "old"), (self.key_blob, "secret-comment")]))

        keys = client.get_keys()

        self.assertEqual([key.get_name() for key in keys], ["ssh-ed25519"])
        self.assertNotIn("secret-comment", repr(keys[0]))
        self.assertIn("SHA256:", repr(keys[0]))
        return

    def test_malformed_identity_answers(self):
        cases = {
            "empty answer": struct.pack(">I", 0),
            "oversized answer": struct.pack(">I", MAX_AGENT_MESSAGE_LENGTH + 1),
            "truncated list": identities_answer([(self.key_blob, "a")], count=2),
            "too many keys": identities_answer([], count=MAX_AGENT_IDENTITIES + 1),
            "empty key blob": identities_answer([(b"", "a")]),
        }
        trailing = bytearray(identities_answer([(self.key_blob, "a")]))
        trailing += b"\x00"
        trailing[0:4] = struct.pack(">I", len(trailing) - 4)
        cases["trailing bytes"] = bytes(trailing)

        for label, answer in cases.items():
            with self.subTest(case=label):
                client = self.run_agent(answer)
                with self.assertRaises(ProtocolError):
                    client.get_keys()
        return

    def test_refusals_and_closed_connections_are_agent_errors(self):
        for label, answers in (("failure", [agent_message(SSH_AGENT_FAILURE)]), ("closed", [None]),
                               ("closed mid-answer", [struct.pack(">I", 100) + b"\x0c"])):
            with self.subTest(case=label):
                client = self.run_agent(*answers)
                with self.assertRaises(SshAgentError):
                    client.get_keys()
        return

    def test_an_agent_that_does_not_answer_times_out(self):
        agent = FakeAgent([])
        self.addCleanup(agent.close)
        client = agent.client(timeout=0.2)
        with self.assertRaises(SshAgentError):
            client.get_keys()
        return

    def signature_answer(self, algorithm: str, signature: bytes = b"sig", trailer: bytes = b"") -> bytes:
        blob = ssh_string(algorithm) + ssh_string(signature) + trailer
        rtnval = agent_message(SSH_AGENT_SIGN_RESPONSE, ssh_string(blob))
        return rtnval

    def test_sign_returns_the_raw_signature(self):
        client = self.run_agent(self.signature_answer("ssh-ed25519", b"raw-signature"))
        key = SshAgentKey(client, self.key_blob, "")

        self.assertEqual(key.sign(b"data"), b"raw-signature")
        return

    def test_sign_negatives(self):
        cases = (("refused", agent_message(SSH_AGENT_FAILURE), SshAgentError),
                 ("other algorithm", self.signature_answer("ssh-rsa"), SshAgentError),
                 ("trailing bytes in the blob", self.signature_answer("ssh-ed25519", trailer=b"x"), ProtocolError),
                 ("truncated blob", agent_message(SSH_AGENT_SIGN_RESPONSE, ssh_string(ssh_string("ssh-ed25519"))),
                  ProtocolError),
                 ("no blob", agent_message(SSH_AGENT_SIGN_RESPONSE), ProtocolError))
        for label, answer, error in cases:
            with self.subTest(case=label):
                client = self.run_agent(answer)
                key = SshAgentKey(client, self.key_blob, "")
                with self.assertRaises(error):
                    key.sign(b"data")
        return

    def test_rsa_sign_requests_carry_the_sha2_flags(self):
        rsa_blob = ssh_string("ssh-rsa") + ssh_string(b"\x01\x00\x01") + ssh_string(b"\x00\xc5")
        for algorithm, flags in (("rsa-sha2-256", 2), ("rsa-sha2-512", 4), ("ssh-rsa", 0)):
            with self.subTest(algorithm=algorithm):
                agent = FakeAgent([self.signature_answer(algorithm)])
                self.addCleanup(agent.close)
                key = SshAgentKey(agent.client(), rsa_blob, "")
                key.sign(b"data", algorithm)
                agent.thread.join(5)
                self.assertEqual(struct.unpack(">I", agent.requests[0][-4:])[0], flags)
        key = SshAgentKey(MagicMock(), rsa_blob, "")
        with self.assertRaises(SshAgentError):
            key.sign(b"data", "ssh-ed25519")
        return

    def test_no_agent_configured(self):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SSH_AUTH_SOCK", None)
            client = SshAgentClient(path=None)
            if client.path is None:
                with self.assertRaises(SshAgentError):
                    client.connect()
        unconnected = SshAgentClient(path="never-connected")
        with self.assertRaises(SshAgentError):
            unconnected.get_keys()
        return


# ------------------------------------------------------------------------------------------------------------------
# Global requests and the server's channel opens


class GlobalRequestPeer(FakePeerTransport):
    """
        A FakePeerTransport that also answers SSH_MSG_GLOBAL_REQUEST with ``global_answer``: ``None`` for
        SSH_MSG_REQUEST_FAILURE, otherwise the bytes of an SSH_MSG_REQUEST_SUCCESS after its message number.
    """

    def __init__(self):
        super().__init__()
        self.global_answer = b""
        return

    def send_packet(self, pkt):
        super().send_packet(pkt)
        if pkt.message_id == sshconstants.SSH_MSG_GLOBAL_REQUEST:
            pkt._position = 0
            pkt.get_string()
            if pkt.get_boolean() is True:
                if self.global_answer is None:
                    reply = bytes([sshconstants.SSH_MSG_REQUEST_FAILURE])
                else:
                    reply = bytes([sshconstants.SSH_MSG_REQUEST_SUCCESS]) + self.global_answer
                self.connection.dispatch_message(SshPacket(payload=reply))
        return


def channel_open(kind: str, sender: int = 7, window: int = 65536, max_packet: int = 32768,
                 extra: bytes = b"") -> SshPacket:
    payload = bytes([sshconstants.SSH_MSG_CHANNEL_OPEN]) + ssh_string(kind) + struct.pack(">III", sender, window,
                                                                                          max_packet) + extra
    rtnval = SshPacket(payload=payload)
    return rtnval


def forwarded_fields(port: int, address: str = "127.0.0.1") -> bytes:
    rtnval = ssh_string(address) + struct.pack(">I", port) + ssh_string("127.0.0.1") + struct.pack(">I", 40000)
    return rtnval


class TestGlobalRequestsAndForwardedChannels(unittest.TestCase):

    def setUp(self):
        self.transport = GlobalRequestPeer()
        self.connection = SshConnection(self.transport)
        self.transport.connection = self.connection
        self.connection.channel_timeout = 5
        return

    def open_failures(self) -> list:
        rtnval = []
        for pkt in self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE):
            pkt._position = 0
            rtnval.append((pkt.get_uint32(), pkt.get_uint32()))
        return rtnval

    def test_port_allocation_replies(self):
        self.transport.global_answer = struct.pack(">I", 40123)
        self.assertEqual(self.connection.request_port_forward("127.0.0.1", 0), 40123)

        for label, answer in (("no port", b""), ("trailing bytes", struct.pack(">II", 40124, 1)),
                              ("port 0", struct.pack(">I", 0)), ("port beyond 65535", struct.pack(">I", 70000)),
                              ("truncated", b"\x00\x01")):
            with self.subTest(case=label):
                self.transport.global_answer = answer
                with self.assertRaises(ProtocolError):
                    self.connection.request_port_forward("127.0.0.1", 0)
        return

    def test_a_fixed_port_reply_and_a_refusal(self):
        self.transport.global_answer = b""
        self.assertEqual(self.connection.request_port_forward("127.0.0.1", 2222), 2222)
        self.transport.global_answer = None
        with self.assertRaises(ConnectionError):
            self.connection.request_port_forward("127.0.0.1", 2223)
        return

    def test_a_reply_nobody_asked_for_is_ignored(self):
        self.connection.dispatch_message(SshPacket(payload=bytes([sshconstants.SSH_MSG_REQUEST_SUCCESS])))
        self.connection.dispatch_message(SshPacket(payload=bytes([sshconstants.SSH_MSG_REQUEST_FAILURE])))
        self.transport.global_answer = b""
        self.assertEqual(self.connection.request_port_forward("127.0.0.1", 2222), 2222)
        return

    def test_a_silent_peer_times_out(self):
        transport = FakePeerTransport()
        connection = SshConnection(transport)
        transport.connection = connection
        with self.assertRaises(TimeoutError):
            connection.global_request("keepalive@openssh.com", wait=True, timeout=0.2)
        return

    def test_channel_types_the_client_never_accepts(self):
        for kind in ("session", "x11", "auth-agent@openssh.com", "direct-tcpip"):
            with self.subTest(kind=kind):
                self.transport.sent.clear()
                self.connection.dispatch_message(channel_open(kind))
                self.assertEqual(self.open_failures(), [(7, sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)])
        return

    def test_a_forward_that_was_never_requested_is_refused(self):
        self.connection.dispatch_message(channel_open("forwarded-tcpip", extra=forwarded_fields(9999)))
        self.assertEqual(self.open_failures(), [(7, sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)])
        return

    def test_malformed_channel_opens(self):
        self.transport.global_answer = b""
        self.connection.request_port_forward("127.0.0.1", 2222)
        for label, packet in (("trailing bytes", channel_open("forwarded-tcpip",
                                                              extra=forwarded_fields(2222) + b"x")),
                              ("zero maximum packet", channel_open("forwarded-tcpip", max_packet=0,
                                                                   extra=forwarded_fields(2222))),
                              ("truncated", channel_open("forwarded-tcpip", extra=forwarded_fields(2222)[:-2]))):
            with self.subTest(case=label):
                with self.assertRaises((ProtocolError, IndexError, struct.error)):
                    self.connection.dispatch_message(packet)
        return

    def test_a_full_accept_queue_refuses_with_resource_shortage(self):
        self.transport.global_answer = b""
        self.connection.request_port_forward("127.0.0.1", 2222)
        for sender in range(MAX_PENDING_FORWARDED_CHANNELS):
            self.connection.dispatch_message(channel_open("forwarded-tcpip", sender=sender,
                                                          extra=forwarded_fields(2222)))
        self.assertEqual(self.open_failures(), [])

        self.connection.dispatch_message(channel_open("forwarded-tcpip", sender=99, extra=forwarded_fields(2222)))

        self.assertEqual(self.open_failures(), [(99, sshconstants.SSH_OPEN_RESOURCE_SHORTAGE)])
        channel = self.connection.accept(1)
        self.assertEqual((channel.kind, channel.remote_id), ("forwarded-tcpip", 0))
        return


# ------------------------------------------------------------------------------------------------------------------
# SFTP


class TestSftpVersionParsing(unittest.TestCase):

    def test_extensions_are_parsed(self):
        payload = struct.pack(">I", 3) + ssh_string("posix-rename@openssh.com") + ssh_string("1")
        self.assertEqual(SshSFTPClient._parse_version(payload), (3, {"posix-rename@openssh.com": b"1"}))
        self.assertEqual(SshSFTPClient._parse_version(struct.pack(">I", 3)), (3, {}))
        return

    def test_malformed_versions(self):
        too_many = struct.pack(">I", 3) + b"".join(ssh_string("e{}".format(index)) + ssh_string("")
                                                   for index in range(MAX_SFTP_EXTENSIONS + 1))
        for label, payload in (("empty", b""), ("short version", b"\x00\x00"),
                               ("name without data", struct.pack(">I", 3) + ssh_string("ext")),
                               ("truncated name", struct.pack(">I", 3) + struct.pack(">I", 50) + b"abc"),
                               ("too many extensions", too_many)):
            with self.subTest(case=label):
                with self.assertRaises(SshSFTPError):
                    SshSFTPClient._parse_version(payload)
        return


# ------------------------------------------------------------------------------------------------------------------
# Transport hardening (D63)


class TestClientTransportHardening(unittest.TestCase):

    def setUp(self):
        self.transport = SshTransport(MagicMock(spec=socket.socket))
        return

    def test_short_padding_is_refused_in_the_client_role(self):
        for pad_len in (0, 1, 3):
            with self.subTest(pad_len=pad_len):
                body = bytes([pad_len]) + bytes([sshconstants.SSH_MSG_IGNORE]) + b"\x00" * 7
                with self.assertRaises(ProtocolError):
                    self.transport._payload_from_packet(body)
        self.assertEqual(self.transport._payload_from_packet(bytes([4]) + b"\x02abc" + b"\x00" * 4), b"\x02abc")
        with self.assertRaises(ProtocolError):
            self.transport._payload_from_packet(bytes([200]) + b"\x02abc")
        return

    def test_an_empty_payload_is_refused_in_the_client_role(self):
        with self.assertRaises(ProtocolError):
            self.transport._process_packet(SshPacket(payload=b""))
        return

    def test_dh_f_out_of_range(self):
        from cryptography.hazmat.primitives.asymmetric import dh
        self.transport.dh_parameters = dh.DHParameterNumbers(DH_GROUP14_PRIME, 2).parameters()
        for label, value in (("0", 0), ("1", 1), ("p-1", DH_GROUP14_PRIME - 1), ("p", DH_GROUP14_PRIME),
                             ("p+1", DH_GROUP14_PRIME + 1), ("negative", -5)):
            with self.subTest(f=label):
                with self.assertRaises(ProtocolError) as raised:
                    self.transport._compute_shared_secret(value)
                self.assertIn("out of range", str(raised.exception))
        return

    def test_the_kex_guess_rule_in_the_client_role(self):
        from ccai_tests.protocols.ssh.server.serverfixture import kexinit_payload
        our_kex = self.transport._offered_algorithms("kex")
        our_keys = self.transport._offered_algorithms("keys")
        self.transport.hostname = "srv"
        self.transport.remote_version = "SSH-2.0-Srv"
        cases = (("both first entries match", our_kex, our_keys, False),
                 ("the kex differs", [our_kex[1], our_kex[0]], our_keys, True),
                 ("the host key differs", our_kex, [our_keys[1], our_keys[0]], True))
        for label, kex, keys, ignored in cases:
            with self.subTest(case=label):
                with patch.object(self.transport, "send_packet"):
                    self.transport.send_kex_init()
                    payload = kexinit_payload(kex, host_keys=keys, first_kex_packet_follows=True)
                    self.transport._handle_kex_init(SshPacket(payload=payload))
                self.assertIs(self.transport._ignore_next_kex_packet, ignored)
        return

    def test_typed_host_key_errors_and_their_disconnect_reasons(self):
        cases = ((SshHostKeySignatureError("Host Key Verification Failed!"),
                  sshconstants.SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE),
                 (SshUntrustedHostKeyError("not trusted"), sshconstants.SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE),
                 (SshSignatureAlgorithmError("Signature algorithm mismatch"),
                  sshconstants.SSH_DISCONNECT_KEY_EXCHANGE_FAILED),
                 (ProtocolError("x"), sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR))
        for error, reason in cases:
            with self.subTest(error=type(error).__name__):
                self.assertIsInstance(error, ProtocolError)
                self.assertNotEqual(type(error), Exception)
                self.assertEqual(SshTransport._disconnect_reason_for(error)[0], reason)
        self.assertTrue(issubclass(SshSignatureAlgorithmError, SshNegotiationError))
        return


# ------------------------------------------------------------------------------------------------------------------
# Channels: the receive window, the file and socket adapters


class ChannelTestCase(unittest.TestCase):

    def setUp(self):
        self.transport = FakePeerTransport()
        self.connection = SshConnection(self.transport)
        self.transport.connection = self.connection
        self.channel = self.connection.open_channel()
        return

    def send_data(self, data: bytes):
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, self.channel.local_id, data)
        return


class TestReceiveWindow(ChannelTestCase):

    def test_an_overrun_within_the_grace_is_tolerated(self):
        window = self.channel.window_size
        grace = window // 10
        with self.assertLogs("ccai.protocols.ssh.sshconnection", level="WARNING"):
            self.send_data(b"a" * (window + grace))
        self.assertEqual(len(self.channel.recv(window + grace, timeout=1)) > 0, True)
        return

    def test_an_overrun_beyond_the_grace_is_a_protocol_error(self):
        window = self.channel.window_size
        self.send_data(b"a" * window)
        with self.assertRaises(ProtocolError) as raised:
            self.send_data(b"b" * (window // 10 + 1))
        self.assertIn("window", str(raised.exception))
        return

    def test_the_client_role_disconnects_with_protocol_error(self):
        reason, _ = SshTransport._disconnect_reason_for(ProtocolError("window"))
        self.assertEqual(reason, sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR)
        return


class TestChannelAdapters(ChannelTestCase):

    def test_stdin_file_writes_and_closes_without_showing_data(self):
        stdin = SshChannelStdinFile(self.channel)
        stdin.write("secret-input")
        stdin.writelines([b"a", "b"])
        stdin.flush()
        self.assertNotIn("secret", repr(stdin))
        stdin.close()
        self.assertEqual(len(self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_EOF)), 1)
        self.assertIs(stdin.channel, self.channel)
        return

    def test_stderr_file_reads_the_stderr_stream(self):
        stderr = SshChannelStderrFile(self.channel)
        self.transport.dispatch_raw(sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA, self.channel.local_id,
                                    struct.pack(">I", 1) + ssh_string(b"line one\nline two\n"))
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_EOF, self.channel.local_id)
        self.assertEqual(stderr.readline(), "line one\n")
        self.assertEqual(stderr.readlines(), ["line two\n"])
        return

    def test_combine_stderr_routes_stderr_into_stdout(self):
        self.channel.set_combine_stderr(True)
        self.transport.dispatch_raw(sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA, self.channel.local_id,
                                    struct.pack(">I", 1) + ssh_string(b"err"))
        self.assertEqual(self.channel.recv(10, timeout=1), b"err")
        return

    def test_channel_socket(self):
        sock = SshChannelSocket(self.channel)
        sock.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            sock.recv(10)
        self.send_data(b"payload")
        self.assertEqual(sock.recv(10), b"payload")
        sock.sendall(b"out")
        self.assertEqual(len(self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_DATA)), 1)
        sock.shutdown(socket.SHUT_WR)
        self.assertEqual(len(self.transport.sent_of_type(sshconstants.SSH_MSG_CHANNEL_EOF)), 1)
        sock.close()
        self.assertEqual(sock.recv(10), b"")
        return

    def test_settimeout_on_the_channel(self):
        self.channel.settimeout(0.05)
        with self.assertRaises(socket.timeout):
            self.channel.recv(10)
        self.channel.setblocking(True)
        self.assertIsNone(self.channel.gettimeout())
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_EOF, self.channel.local_id)
        self.assertEqual(self.channel.recv(10), b"")
        return


# ------------------------------------------------------------------------------------------------------------------
# ProxyCommand


ECHO_SCRIPT = "import sys\nsource = sys.stdin.buffer.raw\nwhile True:\n    data = source.read(4096)\n" \
              "    if not data:\n        break\n    sys.stdout.buffer.write(data)\n    sys.stdout.buffer.flush()\n"


class TestProxyCommand(unittest.TestCase):

    def test_an_empty_command_is_refused(self):
        for command in ("", "   ", []):
            with self.subTest(command=command):
                with self.assertRaises(SemanticError):
                    SshProxyCommand(command)
        return

    def test_data_round_trip_and_close(self):
        proxy = SshProxyCommand([sys.executable, "-B", "-c", ECHO_SCRIPT], peer_name=("example", 22))
        self.addCleanup(proxy.close)

        proxy.sendall(b"hello")
        received = bytearray()
        deadline = time.monotonic() + 20
        while len(received) < 5 and time.monotonic() < deadline:
            received.extend(proxy.recv(10))
        self.assertEqual(bytes(received), b"hello")
        self.assertEqual(proxy.getpeername(), ("example", 22))
        self.assertIn("SshProxyCommand", repr(proxy))

        proxy.close()
        self.assertIsNotNone(proxy.process.poll())
        self.assertEqual(proxy.recv(10), b"")
        with self.assertRaises(BrokenPipeError):
            proxy.sendall(b"late")
        proxy.close()
        return

    def test_the_end_of_the_output_reads_as_end_of_stream(self):
        proxy = SshProxyCommand([sys.executable, "-B", "-c", "pass"])
        self.addCleanup(proxy.close)
        deadline = time.monotonic() + 20
        data = proxy.recv(10)
        while len(data) > 0 and time.monotonic() < deadline:
            data = proxy.recv(10)
        self.assertEqual(data, b"")
        return

    def test_a_missing_program_is_an_oserror(self):
        with self.assertRaises(OSError):
            SshProxyCommand(["ccai-no-such-proxy-program-p1"])
        return


if __name__ == '__main__':
    unittest.main()
