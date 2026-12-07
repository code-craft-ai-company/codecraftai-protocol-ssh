"""
    W12 S4 property-based fuzzing of every packet and message parser of the server and of the shared client code.

    Every input is random or a mutation of a valid message (bit flips, truncation, a length field inflated to a huge
    value, inserted and deleted bytes, splices of two valid messages).  The properties, for every input:

    - only documented protocol errors come out: ProtocolError (with SshNegotiationError and SshMacError),
      IndexError, ValueError, struct.error and ConnectionError on the transport (the errors the server maps to a
      DISCONNECT reason other than "Closed by server"), SshSFTPError on the SFTP client; the SFTP server answers
      with a status and never raises;
    - no hang: every example finishes within its time bound;
    - no allocation beyond the declared bounds (tracemalloc), so a length field is never trusted before it is
      checked;
    - no thread left behind: a server connection's close() returns no stragglers;
    - integrity: an encrypted packet is only ever returned exactly as it was sent;
    - confinement: nothing the SFTP server does for a confined root touches, or reveals, a file outside it.

    Seeds are deterministic (derived from a job seed and the property name; see s4support.run_fuzz) and every
    failure names the seed.  CCAI_SSH_FUZZ_SCALE multiplies the example counts for a deep run, CCAI_SSH_FUZZ_SEED
    changes the job seed.  The engine is testbase's property runner; without it these tests skip.
"""

import os
import random
import shutil
import struct
import threading
import unittest

from unittest import mock

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshauth import SshAuthAgent, SshAuthError
from ccai.protocols.ssh.sshconnection import SshChannel, SshConnection
from ccai.errors.exceptions import ProtocolError
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshsftp import SshSFTPClient, SshSFTPError
from ccai.protocols.ssh.sshtransport import (
    CIPHER_ALGORITHM_KEY_LENGTHS,
    CIPHER_BLOCK_SIZE,
    EXT_INFO_CLIENT,
    KEX_STRICT_CLIENT,
    MAC_ALGORITHM_HASHES,
    MAX_PACKET_LENGTH,
    SshTransport,
)
from ccai.protocols.ssh.server import SshServerAspects, SshServerConfig
from ccai.protocols.ssh.server import sshsftpconfined
from ccai.protocols.ssh.server.sshserverconnection import SshServerConnection
from ccai.protocols.ssh.server.sshsftpconfined import SshConfinedSftpHandler
from ccai.protocols.ssh.server.sshsftpserver import SshSftpServer

from ccai_tests.protocols.ssh.opensshfixture import make_private_dir, wait_until
from ccai_tests.protocols.ssh.server.s4support import (
    PROPERTIES_AVAILABLE,
    PROPERTY_SKIP_REASON,
    MutatedMessage,
    live_threads,
    run_fuzz,
    st,
)
from ccai_tests.protocols.ssh.server.serverfixture import (
    KBD_ANSWERS,
    PASSWORD,
    USERNAME,
    FixtureHandler,
    HandlerSettings,
    cached_key,
    fields,
    kexinit_payload,
    pty_fields,
    tcpip_fields,
)

# The errors a transport reader may raise for bad input: the server maps each to a DISCONNECT reason other than
# BY_APPLICATION "Closed by server" (SshTransport._disconnect_reason_for), the client closes the connection.
TRANSPORT_ERRORS = (ProtocolError, IndexError, ValueError, struct.error, ConnectionError)
# The client role has no DISCONNECT reasons to choose: its reader closes the connection on any error.  Its own
# deliberate refusals count as documented: SshAuthError (for example too many keyboard-interactive prompts) and the
# bare Exception its key exchange raises for a host key signature that does not verify or names another algorithm
# (exactly Exception, so an accidental TypeError or KeyError still fails the property; see needs_decision).
CLIENT_ERRORS = TRANSPORT_ERRORS + (SshAuthError,)
# EOFError is how the SFTP client reports an SSH_FX_EOF status.
CLIENT_SFTP_ERRORS = (SshSFTPError, EOFError, IndexError, ValueError, struct.error)

SESSION_ID = bytes(range(32))
CLIENT_VERSION_LINE = b"SSH-2.0-ccai_fuzz_client"
SERVER_VERSION_LINE = b"SSH-2.0-ccai_fuzz_server"

# Allocation bounds (bytes at the peak of one example): a few times the input plus the parsers' fixed overhead.
# A length field honoured before it is checked (up to 4 GiB) exceeds them by orders of magnitude.
SMALL_ALLOCATION_BOUND = 512 * 1024
PACKET_ALLOCATION_BOUND = 4 * MAX_PACKET_LENGTH


class FakeSocket:
    """
        A socket stand-in: ``recv`` hands out ``data`` and then the end of the stream, ``sendall`` collects what is
        written.  Thread safe; after ``close`` sends fail like a real closed socket.
    """

    def __init__(self, data: bytes = b"", chunk: int = 0):
        self._input = bytearray(data)
        self._chunk = chunk
        self.output = bytearray()
        self.closed = False
        self._lock = threading.Lock()
        return

    def feed(self, data: bytes):
        with self._lock:
            self._input.extend(data)
        return

    def recv(self, size: int) -> bytes:
        with self._lock:
            if self._chunk > 0:
                size = min(size, self._chunk)
            rtnval = bytes(self._input[:size])
            del self._input[:size]
        return rtnval

    def sendall(self, data) -> None:
        with self._lock:
            if self.closed is True:
                raise BrokenPipeError(32, "Broken pipe")
            self.output.extend(data)
        return

    def send(self, data) -> int:
        self.sendall(data)
        return len(data)

    def take_output(self) -> bytes:
        with self._lock:
            rtnval = bytes(self.output)
            self.output.clear()
        return rtnval

    def settimeout(self, timeout):
        return

    def gettimeout(self):
        return None

    def shutdown(self, how):
        return

    def close(self):
        with self._lock:
            self.closed = True
        return

    def fileno(self) -> int:
        return -1


def cleartext_frames(data: bytes) -> list:
    """
        :returns: The payloads of the unencrypted packets in ``data`` (an identification line first is skipped).
    """
    payloads = []
    position = 0
    if data.startswith(b"SSH-"):
        position = data.index(b"\n") + 1
    while position + 5 <= len(data):
        packet_length, padding_length = struct.unpack(">IB", data[position:position + 5])
        body = data[position + 5:position + 4 + packet_length]
        payloads.append(bytes(body[:len(body) - padding_length]))
        position += 4 + packet_length
    return payloads


def frame(payload: bytes, block: int = 8) -> bytes:
    padding_length = block - ((5 + len(payload)) % block)
    if padding_length < 4:
        padding_length += block
    rtnval = struct.pack(">IB", 1 + len(payload) + padding_length, padding_length) + payload + \
        b"\x00" * padding_length
    return rtnval


def message(msg_id: int, *values) -> bytes:
    rtnval = bytes([msg_id]) + fields(*values)
    return rtnval


def sftp_frame(msg_type: int, *values) -> bytes:
    body = bytes([msg_type]) + fields(*values)
    rtnval = struct.pack(">I", len(body)) + body
    return rtnval


def userauth(method: str, *values, username: str = USERNAME) -> bytes:
    rtnval = message(sshconstants.SSH_MSG_USERAUTH_REQUEST, username, "ssh-connection", method, *values)
    return rtnval


class FuzzTestCase(unittest.TestCase):

    def setUp(self):
        if PROPERTIES_AVAILABLE is not True:
            self.skipTest(PROPERTY_SKIP_REASON)
        self.threads_before = set(threading.enumerate())
        return

    def tearDown(self):
        def leftovers():
            return [thread for thread in live_threads() if thread not in self.threads_before]
        wait_until(lambda: len(leftovers()) == 0, 10)
        self.assertEqual(leftovers(), [], "threads left behind by the fuzzed inputs")
        return

    def assert_transport_error(self, error: BaseException):
        if not isinstance(error, TRANSPORT_ERRORS):
            raise AssertionError("undocumented error {!r} (a server would answer it with 'Closed by server' "
                                 "instead of a protocol error)".format(error)) from error
        return

    def assert_client_error(self, error: BaseException):
        if not (isinstance(error, CLIENT_ERRORS) or type(error) is Exception):
            raise AssertionError("undocumented client error {!r}".format(error)) from error
        return


# ----------------------------------------------------------------------------------------------------------------
# The packet reader and the field getters


class TestPacketParserFuzz(FuzzTestCase):

    GETTERS = ("byte", "boolean", "uint32", "uint64", "string", "mpint", "name_list", "bytes")

    def test_field_getters_only_raise_index_or_value_errors(self):
        samples = [fields("name", 7, True, b"\x00\x01", "a,b"),
                   SshPacket.create_disconnect(2, "x").to_bytes(),
                   kexinit_payload(["curve25519-sha256"])]
        mutator = MutatedMessage(samples)

        def check(data, getters):
            pkt = SshPacket(payload=data)
            for getter in getters:
                try:
                    if getter == "bytes":
                        pkt.get_bytes(pkt.get_uint32() if len(pkt.remaining) >= 4 else 1)
                    else:
                        getattr(pkt, "get_" + getter)()
                except (IndexError, ValueError):
                    return
        run_fuzz(self, "packet-getters", check, 1000, allocation_bound=SMALL_ALLOCATION_BOUND,
                 data=mutator.strategy(), getters=st.lists(st.sampled_from(self.GETTERS), 1, 12))
        return

    def test_cleartext_packet_reader(self):
        payloads = [kexinit_payload(["curve25519-sha256"]), SshPacket.create_ignore(b"x" * 300).to_bytes(),
                    message(sshconstants.SSH_MSG_SERVICE_REQUEST, "ssh-userauth")]
        samples = [b"".join(frame(payload) for payload in payloads[:count]) for count in (1, 2, 3)]
        mutator = MutatedMessage(samples)

        def check(data, server_mode):
            transport = SshTransport(FakeSocket(data), server_mode=server_mode)
            while True:
                try:
                    transport._read_packet()
                except BaseException as read_err:
                    self.assert_transport_error(read_err)
                    return
        run_fuzz(self, "cleartext-packet-reader", check, 800, allocation_bound=PACKET_ALLOCATION_BOUND,
                 data=mutator.strategy(), server_mode=st.booleans())
        return

    def test_encrypted_packet_reader_never_returns_a_modified_packet(self):
        rng = random.Random(4253)
        keys = {direction: bytes(rng.getrandbits(8) for _ in range(64)) for direction in ("key", "iv", "mac")}
        combinations = [(cipher, mac) for cipher in ("aes128-ctr", "aes256-ctr")
                        for mac in ("hmac-sha2-256", "hmac-sha2-512", "hmac-sha1")]
        payloads = [SshPacket.create_ignore(b"y" * size).to_bytes() for size in (0, 11, 100, 1000)] + \
            [message(sshconstants.SSH_MSG_CHANNEL_DATA, 0, b"data")]

        def keyed(transport, cipher, mac, outgoing):
            key = keys["key"][:CIPHER_ALGORITHM_KEY_LENGTHS[cipher]]
            context = Cipher(algorithms.AES(key), modes.CTR(keys["iv"][:CIPHER_BLOCK_SIZE]),
                             backend=default_backend())
            mac_hash, mac_len = MAC_ALGORITHM_HASHES[mac]
            if outgoing is True:
                transport.encryptor = context.encryptor()
                transport.hmac_out_key, transport.mac_len_out, transport._mac_hash_out = keys["mac"][:mac_len], \
                    mac_len, mac_hash
            else:
                transport.decryptor = context.decryptor()
                transport.hmac_in_key, transport.mac_len_in, transport._mac_hash_in = keys["mac"][:mac_len], \
                    mac_len, mac_hash
            return transport

        def check(combination, count, seed):
            cipher, mac = combinations[combination]
            sender_sock = FakeSocket()
            sender = keyed(SshTransport(sender_sock), cipher, mac, True)
            sent = [payloads[(seed + index) % len(payloads)] for index in range(count)]
            for payload in sent:
                sender._write_payload_locked(payload)
            wire = sender_sock.take_output()
            mutated = MutatedMessage([wire]).mutate(wire, seed)
            receiver = keyed(SshTransport(FakeSocket(mutated), server_mode=True), cipher, mac, False)
            for index in range(count + 1):
                try:
                    packet = receiver._read_packet()
                except BaseException as read_err:
                    self.assert_transport_error(read_err)
                    return
                if index >= count or packet.payload != sent[index]:
                    raise AssertionError("the reader returned a packet that was not sent: {!r}".format(
                        packet.payload[:64]))
        run_fuzz(self, "encrypted-packet-reader", check, 500, allocation_bound=PACKET_ALLOCATION_BOUND,
                 combination=st.integers(0, len(combinations) - 1), count=st.integers(1, 4),
                 seed=st.integers(0, 2 ** 62))
        return

    def test_identification_lines(self):
        samples = [b"SSH-2.0-OpenSSH_9.6\r\n", b"banner line\r\nSSH-2.0-x\r\n", b"SSH-1.99-old\n",
                   b"x" * 300 + b"\r\nSSH-2.0-y\r\n"]
        mutator = MutatedMessage(samples)

        def check(data, server_mode):
            transport = SshTransport(FakeSocket(data), server_mode=server_mode)
            try:
                if server_mode is True:
                    transport._receive_client_version()
                else:
                    transport._receive_version()
            except BaseException as version_err:
                self.assert_transport_error(version_err)
        run_fuzz(self, "identification-lines", check, 500, allocation_bound=SMALL_ALLOCATION_BOUND,
                 data=mutator.strategy(), server_mode=st.booleans())
        return

    def test_unbounded_pre_version_lines_are_refused(self):
        # A client that never ends its identification line, or sends endless banner lines, is refused within a
        # bounded amount of input (found by S4: the client role read forever).
        endless_line = FakeSocket(b"x" * (1 << 20))
        with self.assertRaises(ProtocolError):
            SshTransport(endless_line)._receive_version()
        endless_lines = FakeSocket(b"banner\r\n" * 100000)
        with self.assertRaises(ProtocolError):
            SshTransport(endless_lines)._receive_version()
        with self.assertRaises(ProtocolError):
            SshTransport(FakeSocket(b"y" * (1 << 20)), server_mode=True)._receive_client_version()
        return


# ----------------------------------------------------------------------------------------------------------------
# The server's key exchange


def server_transport(input_data: bytes = CLIENT_VERSION_LINE + b"\r\n", host_key: str = "ssh-ed25519"):
    """
        A server-role transport on a FakeSocket that exchanged identification strings and sent its KEXINIT, its
        reader thread not started: the test calls _process_packet itself.
    """
    sock = FakeSocket(input_data)
    transport = SshTransport(sock, server_mode=True)
    transport.server_host_keys = [cached_key(host_key)]
    transport.active = True
    transport._server_handshake()
    return transport, sock


def client_transport(input_data: bytes = SERVER_VERSION_LINE + b"\r\n"):
    sock = FakeSocket(input_data)
    transport = SshTransport(sock)
    transport.hostname = "fuzz.invalid"
    transport.host_key_verifier = lambda hostname, key_type, blob: True
    transport.active = True
    transport._send_version()
    transport._receive_version()
    transport.send_kex_init()
    return transport, sock


def method_message(kex: str) -> bytes:
    if kex.startswith("curve25519"):
        public = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
    elif kex.startswith("ecdh-sha2-nistp256"):
        from cryptography.hazmat.primitives import serialization
        public = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    else:
        pkt = SshPacket(sshconstants.SSH_MSG_KEXDH_INIT)
        pkt.add_mpint(random.Random(kex).getrandbits(2040) | 1)
        return pkt.to_bytes()
    pkt = SshPacket(sshconstants.SSH_MSG_KEX_ECDH_INIT)
    pkt.add_string(public)
    rtnval = pkt.to_bytes()
    return rtnval


class TestKeyExchangeFuzz(FuzzTestCase):

    KEX_CHOICES = ("curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256")

    def test_server_key_exchange_messages(self):
        kexinits = [kexinit_payload([kex, KEX_STRICT_CLIENT, EXT_INFO_CLIENT]) for kex in self.KEX_CHOICES] + \
            [kexinit_payload(["curve25519-sha256"], first_kex_packet_follows=True),
             kexinit_payload(["curve25519-sha256"], ciphers=["aes256-ctr"], macs=["hmac-sha2-512"])]
        kexinit_mutator = MutatedMessage(kexinits, keep_first=1)

        def check(kexinit_index, mutate_kexinit, seed, extra):
            transport, sock = server_transport()
            kexinit = kexinits[kexinit_index]
            if mutate_kexinit is True:
                kexinit = kexinit_mutator.mutate(kexinit, seed)
            try:
                transport._process_packet(SshPacket(payload=kexinit))
                kex = transport.kex_algorithm or "curve25519-sha256"
                init = method_message(kex)
                if mutate_kexinit is False:
                    init = MutatedMessage([init]).mutate(init, seed)
                transport._process_packet(SshPacket(payload=init))
                for msg in extra:
                    transport._process_packet(SshPacket(payload=msg))
            except BaseException as kex_err:
                self.assert_transport_error(kex_err)
            finally:
                transport.close()
        extras = st.lists(st.sampled_from([bytes([sshconstants.SSH_MSG_NEWKEYS]), kexinits[0],
                                           message(sshconstants.SSH_MSG_SERVICE_REQUEST, "ssh-userauth"),
                                           bytes([34, 0, 0]), bytes([sshconstants.SSH_MSG_IGNORE])]), 0, 2)
        run_fuzz(self, "server-kex", check, 400, time_bound=10.0,
                 kexinit_index=st.integers(0, len(kexinits) - 1), mutate_kexinit=st.booleans(),
                 seed=st.integers(0, 2 ** 62), extra=extras)
        return

    def test_client_key_exchange_replies(self):
        # A real exchange between a client and a server transport, pumped by hand; the server's KEXINIT, its reply
        # or its NEWKEYS / EXT_INFO is mutated on the way to the client.
        def check(target, seed):
            client, client_sock = client_transport()
            server, server_sock = server_transport(CLIENT_VERSION_LINE + b"\r\n")
            try:
                server_messages = cleartext_frames(server_sock.take_output())
                client_messages = cleartext_frames(client_sock.take_output())
                server_kexinit = server_messages[0]
                if target == "kexinit":
                    server_kexinit = MutatedMessage([server_kexinit], keep_first=1).mutate(server_kexinit, seed)
                client._process_packet(SshPacket(payload=server_kexinit))
                client_messages += cleartext_frames(client_sock.take_output())
                for payload in client_messages:
                    server._process_packet(SshPacket(payload=payload))
                for payload in cleartext_frames(server_sock.take_output()):
                    if target == "reply" and payload[0] == sshconstants.SSH_MSG_KEX_ECDH_REPLY or \
                            target == "newkeys" and payload[0] == sshconstants.SSH_MSG_NEWKEYS:
                        payload = MutatedMessage([payload]).mutate(payload, seed)
                    client._process_packet(SshPacket(payload=payload))
            except BaseException as kex_err:
                self.assert_client_error(kex_err)
            finally:
                client.close()
                server.close()
        run_fuzz(self, "client-kex", check, 300, time_bound=10.0,
                 target=st.sampled_from(("kexinit", "reply", "reply", "newkeys")), seed=st.integers(0, 2 ** 62))
        return


# ----------------------------------------------------------------------------------------------------------------
# The server's authentication and connection protocols


class ServerConnectionHarness:
    """
        A server connection on a FakeSocket whose key exchange is taken as done (the session identifier is fixed),
        so messages go straight to the authenticator or, after ``authenticate()``, the connection layer.  Nothing
        listens and no thread runs except the ones the fuzzed messages start (sessions, SFTP).
    """

    def __init__(self, settings: HandlerSettings, config: SshServerConfig):
        self.sock = FakeSocket()
        self.connection = SshServerConnection(self.sock, ("127.0.0.1", 50000), FixtureHandler(settings),
                                              [cached_key("ssh-ed25519")], config=config,
                                              aspects=SshServerAspects(shutdown_timeout=5.0))
        transport = self.connection.transport
        transport.active = True
        transport.session_id = SESSION_ID
        transport.kex_complete.set()
        return

    def authenticate(self):
        self.connection.on_authenticated(USERNAME, "password")
        return

    def feed(self, payload: bytes):
        self.connection.transport._process_packet(SshPacket(payload=payload))
        return

    def close(self) -> list:
        rtnval = self.connection.close(timeout=5.0)
        return rtnval


class TestServerProtocolFuzz(FuzzTestCase):

    def setUp(self):
        super().setUp()
        self.root = make_private_dir("ccai-s4-fuzz-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        return

    def settings(self) -> HandlerSettings:
        settings = HandlerSettings()
        settings.authorize(cached_key("ssh-ed25519/user"))
        settings.allow_pty = settings.allow_shell = settings.allow_signals = settings.allow_break = True
        settings.allow_env = ("CCAI_TEST_",)
        settings.allow_subsystems = ("sftp",)
        settings.sftp_root = self.root
        settings.kbd_rounds = 2
        settings.password_change = False
        return settings

    def signed_publickey_request(self) -> bytes:
        key = cached_key("ssh-ed25519/user")
        blob = bytes(key.as_bytes())
        signed = SshPacket()
        signed.add_string(SESSION_ID)
        signed.add_byte(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        signed.add_bytes(fields(USERNAME, "ssh-connection", "publickey", True, "ssh-ed25519", blob))
        signature = SshPacket()
        signature.add_string("ssh-ed25519")
        signature.add_string(key.sign(bytes(signed.payload)))
        rtnval = userauth("publickey", True, "ssh-ed25519", blob, bytes(signature.payload))
        return rtnval

    def run_messages(self, settings, config, authenticate: bool, prefix: list, messages: list):
        harness = ServerConnectionHarness(settings, config)
        try:
            if authenticate is True:
                harness.authenticate()
            for payload in prefix + messages:
                if harness.connection.transport.is_active() is False:
                    break
                try:
                    harness.feed(payload)
                except BaseException as dispatch_err:
                    self.assert_transport_error(dispatch_err)
                    break
        finally:
            stragglers = harness.close()
        if len(stragglers) > 0:
            raise AssertionError("close() left threads running: {}".format([thread.name for thread in stragglers]))
        return harness

    def test_authentication_messages(self):
        info_response = message(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE, 2, KBD_ANSWERS[0], KBD_ANSWERS[1])
        key = cached_key("ssh-ed25519/user")
        samples = [userauth("none"), userauth("password", False, PASSWORD), userauth("password", False, "nope"),
                   userauth("password", True, PASSWORD, "n3w-s3cret-pass"),
                   userauth("publickey", False, "ssh-ed25519", bytes(key.as_bytes())),
                   self.signed_publickey_request(), userauth("keyboard-interactive", "", ""), info_response,
                   message(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE, 0),
                   userauth("hostbased", "ssh-ed25519", bytes(key.as_bytes()), "host", "user", b"sig"),
                   message(sshconstants.SSH_MSG_SERVICE_REQUEST, "ssh-userauth"),
                   message(sshconstants.SSH_MSG_SERVICE_REQUEST, "ssh-connection")]
        mutator = MutatedMessage(samples, keep_first=1)
        config = SshServerConfig(max_auth_attempts=4)
        service_request = message(sshconstants.SSH_MSG_SERVICE_REQUEST, "ssh-userauth")

        def check(choices, seeds, mutate):
            batch = []
            for choice, seed, change in zip(choices, seeds, mutate):
                sample = samples[choice]
                batch.append(mutator.mutate(sample, seed) if change else sample)
            self.run_messages(self.settings(), config, False, [service_request], batch)
        run_fuzz(self, "server-auth", check, 600, time_bound=10.0,
                 choices=st.lists(st.integers(0, len(samples) - 1), 1, 5),
                 seeds=st.lists(st.integers(0, 2 ** 62), 5, 5), mutate=st.lists(st.booleans(), 5, 5))
        return

    def connection_samples(self) -> list:
        msg = sshconstants
        open_session = message(msg.SSH_MSG_CHANNEL_OPEN, "session", 0, 1 << 21, 32768)
        samples = [
            open_session,
            message(msg.SSH_MSG_CHANNEL_OPEN, "direct-tcpip", 1, 1 << 21, 32768) + tcpip_fields("127.0.0.1", 9),
            message(msg.SSH_MSG_CHANNEL_OPEN, "x11", 2, 1 << 21, 32768, "127.0.0.1", 6000),
            message(msg.SSH_MSG_CHANNEL_OPEN, "auth-agent@openssh.com", 3, 1 << 21, 32768),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "pty-req", True) + pty_fields(),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "env", True, "CCAI_TEST_A", "1"),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "exec", True, "echo hi"),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "exec", True, "cat"),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "exec", True, "stderr oops"),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "shell", True),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "subsystem", True, "sftp"),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "window-change", False, 100, 40, 0, 0),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "signal", False, "TERM"),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "break", True, 500),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "x11-req", True, False, "MIT-MAGIC-COOKIE-1", "00", 0),
            message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "keepalive@openssh.com", True),
            message(msg.SSH_MSG_CHANNEL_WINDOW_ADJUST, 0, 4096),
            message(msg.SSH_MSG_CHANNEL_DATA, 0, b"\x00\x00\x00\x05\x01\x00\x00\x00\x03input"),
            message(msg.SSH_MSG_CHANNEL_EXTENDED_DATA, 0, 1, b"err"),
            message(msg.SSH_MSG_CHANNEL_EOF, 0),
            message(msg.SSH_MSG_CHANNEL_CLOSE, 0),
            message(msg.SSH_MSG_CHANNEL_SUCCESS, 0),
            message(msg.SSH_MSG_GLOBAL_REQUEST, "tcpip-forward", True, "127.0.0.1", 0),
            message(msg.SSH_MSG_GLOBAL_REQUEST, "cancel-tcpip-forward", True, "127.0.0.1", 1),
            message(msg.SSH_MSG_GLOBAL_REQUEST, "keepalive@openssh.com", True),
            message(msg.SSH_MSG_GLOBAL_REQUEST, "no-more-sessions@openssh.com", False),
            message(msg.SSH_MSG_REQUEST_FAILURE),
        ]
        return samples

    def test_connection_protocol_messages(self):
        samples = self.connection_samples()
        mutator = MutatedMessage(samples, keep_first=1)
        config = SshServerConfig(max_channels_per_connection=3, window_size=65536, max_packet_size=4096)

        def check(open_first, choices, seeds, mutate):
            batch = []
            for choice, seed, change in zip(choices, seeds, mutate):
                sample = samples[choice]
                batch.append(mutator.mutate(sample, seed) if change else sample)
            prefix = [samples[0]] if open_first is True else []
            self.run_messages(self.settings(), config, True, prefix, batch)
        run_fuzz(self, "server-connection", check, 400, time_bound=20.0, open_first=st.booleans(),
                 choices=st.lists(st.integers(0, len(samples) - 1), 1, 6),
                 seeds=st.lists(st.integers(0, 2 ** 62), 6, 6), mutate=st.lists(st.booleans(), 6, 6))
        return


# ----------------------------------------------------------------------------------------------------------------
# SFTP


class FakeServerChannel:
    """
        The part of an SshServerChannel the SFTP server uses: ``recv`` from the client's bytes, ``send`` collects
        the replies.
    """

    def __init__(self, data: bytes):
        self._input = bytearray(data)
        self.output = bytearray()
        self.local_id = 0
        self.username = USERNAME
        self.connection = None
        return

    def recv(self, size: int) -> bytes:
        rtnval = bytes(self._input[:size])
        del self._input[:size]
        return rtnval

    def send(self, data) -> int:
        self.output.extend(data)
        return len(data)


class TestSftpFuzz(FuzzTestCase):

    SECRET = b"OUTSIDE-SECRET-CONTENT"

    def setUp(self):
        super().setUp()
        self.base = make_private_dir("ccai-s4-sftp-")
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.root = os.path.join(self.base, "root")
        self.outside = os.path.join(self.base, "outside")
        os.makedirs(os.path.join(self.root, "dir", "sub"))
        os.makedirs(self.outside)
        with open(os.path.join(self.root, "file"), "wb") as inside_file:
            inside_file.write(b"inside data")
        with open(os.path.join(self.outside, "secret"), "wb") as secret_file:
            secret_file.write(self.SECRET)
        self.symlinks = False
        if hasattr(os, "symlink") and os.name != "nt":
            os.symlink(self.outside, os.path.join(self.root, "out"))
            os.symlink(os.path.join(self.outside, "secret"), os.path.join(self.root, "dir", "abs"))
            os.symlink("../../outside/secret", os.path.join(self.root, "dir", "rel"))
            os.symlink("loop", os.path.join(self.root, "loop"))
            self.symlinks = True
        self.outside_before = self.snapshot(self.outside)
        return

    @staticmethod
    def snapshot(directory: str) -> dict:
        rtnval = {}
        for parent, dirs, files in os.walk(directory):
            for name in dirs + files:
                path = os.path.join(parent, name)
                info = os.lstat(path)
                rtnval[os.path.relpath(path, directory)] = (info.st_mode, info.st_size, info.st_mtime_ns)
        return rtnval

    def sftp_samples(self) -> list:
        fxp = sshconstants
        paths = ["file", "/file", "dir/sub", "../outside/secret", "/../../outside/secret", "out/secret",
                 "dir/abs", "dir/rel", "loop", "dir/../../outside", "new", "dir/new"]
        samples = []
        for request_id, path in enumerate(paths, 1):
            samples.append(sftp_frame(fxp.SSH_FXP_STAT, request_id, path))
            samples.append(sftp_frame(fxp.SSH_FXP_OPEN, request_id, path, 0x1a, 0))
            samples.append(sftp_frame(fxp.SSH_FXP_OPEN, request_id, path, 0x01, 0))
        samples += [
            sftp_frame(fxp.SSH_FXP_READ, 50, b"\x00\x00\x00\x01", 0, 0, 4096),
            sftp_frame(fxp.SSH_FXP_WRITE, 51, b"\x00\x00\x00\x01", 0, 0, b"written"),
            sftp_frame(fxp.SSH_FXP_CLOSE, 52, b"\x00\x00\x00\x01"),
            sftp_frame(fxp.SSH_FXP_OPENDIR, 53, "/"),
            sftp_frame(fxp.SSH_FXP_OPENDIR, 54, "out"),
            sftp_frame(fxp.SSH_FXP_READDIR, 55, b"\x00\x00\x00\x02"),
            sftp_frame(fxp.SSH_FXP_SETSTAT, 56, "file", 0x04, 0o600),
            sftp_frame(fxp.SSH_FXP_SETSTAT, 57, "out/secret", 0x04, 0o777),
            sftp_frame(fxp.SSH_FXP_REMOVE, 58, "dir/rel"),
            sftp_frame(fxp.SSH_FXP_MKDIR, 59, "out/made", 0),
            sftp_frame(fxp.SSH_FXP_RMDIR, 60, "dir/sub"),
            sftp_frame(fxp.SSH_FXP_REALPATH, 61, "../../.."),
            sftp_frame(fxp.SSH_FXP_RENAME, 62, "file", "out/stolen"),
            sftp_frame(fxp.SSH_FXP_RENAME, 63, "out/secret", "taken"),
            sftp_frame(fxp.SSH_FXP_READLINK, 64, "dir/abs"),
            sftp_frame(fxp.SSH_FXP_SYMLINK, 65, "lnk", "/etc/passwd"),
            sftp_frame(fxp.SSH_FXP_EXTENDED, 66, "posix-rename@openssh.com", "file", "out/x"),
            sftp_frame(fxp.SSH_FXP_EXTENDED, 67, "hardlink@openssh.com", "out/secret", "hard"),
            sftp_frame(fxp.SSH_FXP_EXTENDED, 68, "statvfs@openssh.com", "/"),
            sftp_frame(fxp.SSH_FXP_EXTENDED, 69, "limits@openssh.com"),
            sftp_frame(fxp.SSH_FXP_EXTENDED, 70, "fsync@openssh.com", b"\x00\x00\x00\x01"),
            sftp_frame(fxp.SSH_FXP_FSETSTAT, 71, b"\x00\x00\x00\x01", 0x01, 0, 1 << 20),
        ]
        return samples

    def test_sftp_server_requests_stay_inside_the_root(self):
        samples = self.sftp_samples()
        mutator = MutatedMessage(samples)
        init = sftp_frame(sshconstants.SSH_FXP_INIT, 3)

        def check(choices, seeds, mutate, read_only):
            stream = bytearray(init)
            for choice, seed, change in zip(choices, seeds, mutate):
                sample = samples[choice]
                stream += mutator.mutate(sample, seed) if change else sample
            channel = FakeServerChannel(bytes(stream))
            handler = SshConfinedSftpHandler(self.root, read_only=read_only)
            try:
                status = SshSftpServer(channel, handler).serve()
            finally:
                handler.close()
            if status != 0:
                raise AssertionError("serve() returned {}".format(status))
            if self.SECRET in channel.output:
                raise AssertionError("a reply carried the content of a file outside the root")
            after = self.snapshot(self.outside)
            if after != self.outside_before:
                raise AssertionError("the directory outside the root changed: {!r}".format(
                    set(after.items()) ^ set(self.outside_before.items())))
            leaked = [name for name in os.listdir(self.base) if name not in ("root", "outside")]
            if len(leaked) > 0:
                raise AssertionError("files appeared next to the root: {}".format(leaked))
        # Writes far past the end would make sparse (or, on Windows, real) multi-gigabyte files: the test caps
        # the confined handler's file offsets at 1 MiB.
        with mock.patch.object(sshsftpconfined, "MAX_FILE_OFFSET", 1 << 20):
            run_fuzz(self, "sftp-server", check, 400, time_bound=10.0,
                     choices=st.lists(st.integers(0, len(samples) - 1), 1, 8),
                     seeds=st.lists(st.integers(0, 2 ** 62), 8, 8), mutate=st.lists(st.booleans(), 8, 8),
                     read_only=st.booleans())
        return

    def test_sftp_server_random_streams(self):
        init = sftp_frame(sshconstants.SSH_FXP_INIT, 3)

        def check(data, with_init):
            channel = FakeServerChannel((init if with_init else b"") + data)
            handler = SshConfinedSftpHandler(self.root, read_only=True)
            try:
                SshSftpServer(channel, handler).serve()
            finally:
                handler.close()
        run_fuzz(self, "sftp-server-random", check, 400, allocation_bound=SMALL_ALLOCATION_BOUND * 4,
                 data=st.binary(0, 400), with_init=st.booleans())
        return

    def test_sftp_client_responses(self):
        fxp = sshconstants
        version = sftp_frame(fxp.SSH_FXP_VERSION, 3, "limits@openssh.com", "1")
        # size, uid/gid, permissions and times, plus one extended pair.
        attrs = struct.pack(">IQIIIII", 0x8000000f, 10, 1000, 1000, 0o100644, 1, 2) + fields(1, "ext", "data")
        name_entry = fields("a", "-rw-r--r-- 1 u u 10 a") + attrs
        responses = {
            "stat": [sftp_frame(fxp.SSH_FXP_ATTRS, 1)],
            "listdir": [sftp_frame(fxp.SSH_FXP_HANDLE, 1, b"h"),
                        sftp_frame(fxp.SSH_FXP_NAME, 2, 2),
                        sftp_frame(fxp.SSH_FXP_STATUS, 3, fxp.SSH_FX_EOF, "eof", ""),
                        sftp_frame(fxp.SSH_FXP_STATUS, 4, fxp.SSH_FX_OK, "", "")],
            "read": [sftp_frame(fxp.SSH_FXP_DATA, 1, b"content")],
            "normalize": [sftp_frame(fxp.SSH_FXP_NAME, 1, 1)],
        }

        def fix(frames, op):
            # Append the attribute and name bodies after the fixed fields, with the frame length corrected.
            fixed = []
            for item in frames:
                body = item[4:]
                if op == "stat" and body[0] == fxp.SSH_FXP_ATTRS:
                    body += attrs
                elif body[0] == fxp.SSH_FXP_NAME:
                    count = struct.unpack(">I", body[5:9])[0]
                    body += name_entry * count
                fixed.append(struct.pack(">I", len(body)) + body)
            return b"".join(fixed)
        streams = {op: version + fix(frames, op) for op, frames in responses.items()}
        operations = sorted(streams)

        class FakeClientChannel:
            def __init__(self, data):
                self._input = bytearray(data)

            def request_subsystem(self, name):
                return True

            def send(self, data):
                return len(data)

            def recv(self, size):
                rtnval = bytes(self._input[:size])
                del self._input[:size]
                return rtnval

        def check(op_index, seed):
            op = operations[op_index]
            stream = streams[op]
            mutated = MutatedMessage([stream]).mutate(stream, seed)
            try:
                client = SshSFTPClient(FakeClientChannel(mutated))
                if op == "stat":
                    client.stat("/x")
                elif op == "listdir":
                    client.listdir("/")
                elif op == "read":
                    client.read(b"h", 0, 100)
                else:
                    client.normalize(".")
            except BaseException as client_err:
                if not isinstance(client_err, CLIENT_SFTP_ERRORS):
                    raise AssertionError("undocumented SFTP client error {!r}".format(client_err)) from client_err
        run_fuzz(self, "sftp-client", check, 600, allocation_bound=SMALL_ALLOCATION_BOUND * 4,
                 op_index=st.integers(0, len(operations) - 1), seed=st.integers(0, 2 ** 62))
        return


# ----------------------------------------------------------------------------------------------------------------
# The client's authentication and connection protocols


class FakeClientTransport:

    def __init__(self):
        self.sent = []
        self.session_id = SESSION_ID
        self.active = True
        return

    def send_packet(self, packet):
        self.sent.append(packet.to_bytes())
        return

    def is_active(self):
        return self.active


class TestClientProtocolFuzz(FuzzTestCase):

    def test_client_authentication_messages(self):
        samples = [bytes([sshconstants.SSH_MSG_SERVICE_ACCEPT]) + fields("ssh-userauth"),
                   bytes([sshconstants.SSH_MSG_USERAUTH_SUCCESS]),
                   message(sshconstants.SSH_MSG_USERAUTH_FAILURE, "publickey,password", False),
                   message(sshconstants.SSH_MSG_USERAUTH_BANNER, b"Welcome \xff\xfe", ""),
                   message(sshconstants.SSH_MSG_USERAUTH_INFO_REQUEST, "title", "instr", "", 2, "Password: ", False,
                           "Code: ", True),
                   message(sshconstants.SSH_MSG_USERAUTH_PK_OK, "ssh-ed25519", b"blob"),
                   message(sshconstants.SSH_MSG_USERAUTH_PASSWD_CHANGEREQ, "change it", "")]
        mutator = MutatedMessage(samples, keep_first=1)

        def check(choices, seeds, keyboard_interactive):
            agent = SshAuthAgent(FakeClientTransport())
            agent._keyboard_interactive_active = keyboard_interactive
            for choice, seed in zip(choices, seeds):
                try:
                    agent.dispatch_message(SshPacket(payload=mutator.mutate(samples[choice], seed)))
                except BaseException as auth_err:
                    self.assert_client_error(auth_err)
                    return
        run_fuzz(self, "client-auth", check, 600, allocation_bound=SMALL_ALLOCATION_BOUND,
                 choices=st.lists(st.integers(0, len(samples) - 1), 1, 4),
                 seeds=st.lists(st.integers(0, 2 ** 62), 4, 4), keyboard_interactive=st.booleans())
        return

    def test_client_connection_messages(self):
        msg = sshconstants
        samples = [message(msg.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, 0, 7, 1 << 20, 32768),
                   message(msg.SSH_MSG_CHANNEL_OPEN_FAILURE, 0, 1, "no", ""),
                   message(msg.SSH_MSG_CHANNEL_WINDOW_ADJUST, 0, 0xFFFFFFFF),
                   message(msg.SSH_MSG_CHANNEL_DATA, 0, b"out"),
                   message(msg.SSH_MSG_CHANNEL_EXTENDED_DATA, 0, 1, b"err"),
                   message(msg.SSH_MSG_CHANNEL_EOF, 0),
                   message(msg.SSH_MSG_CHANNEL_CLOSE, 0),
                   message(msg.SSH_MSG_CHANNEL_SUCCESS, 0),
                   message(msg.SSH_MSG_CHANNEL_FAILURE, 0),
                   message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "exit-status", False, 3),
                   message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "exit-signal", False, "KILL", True, "boom", ""),
                   message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "keepalive@openssh.com", True),
                   message(msg.SSH_MSG_CHANNEL_REQUEST, 0, "eow@openssh.com", False),
                   message(msg.SSH_MSG_GLOBAL_REQUEST, "hostkeys-00@openssh.com", False, b"k"),
                   message(msg.SSH_MSG_GLOBAL_REQUEST, "keepalive@openssh.com", True)]
        mutator = MutatedMessage(samples, keep_first=1)

        def check(choices, seeds, confirmed):
            transport = FakeClientTransport()
            connection = SshConnection(transport)
            channel = SshChannel(connection, 0)
            channel.send_timeout = 1.0
            connection.channels[0] = channel
            connection.next_channel_id = 1
            if confirmed is True:
                channel.handle_open_confirmation(7, 1 << 20, 32768)
            for choice, seed in zip(choices, seeds):
                try:
                    connection.dispatch_message(SshPacket(payload=mutator.mutate(samples[choice], seed)))
                except BaseException as dispatch_err:
                    self.assert_client_error(dispatch_err)
                    break
            connection.handle_transport_closed()
        run_fuzz(self, "client-connection", check, 600, allocation_bound=SMALL_ALLOCATION_BOUND,
                 choices=st.lists(st.integers(0, len(samples) - 1), 1, 6),
                 seeds=st.lists(st.integers(0, 2 ** 62), 6, 6), confirmed=st.booleans())
        return


if __name__ == "__main__":
    unittest.main()
