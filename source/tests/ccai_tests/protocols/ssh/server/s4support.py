"""
    Shared helpers of the W12 S4 hardening tests: hand-framed (and deliberately broken) binary packets on a live
    transport, a man-in-the-middle proxy that rewrites the cleartext key exchange, file descriptor and thread
    accounting for the leak checks, and the deterministic property runner and mutation strategies of the fuzz tests.

    The property tests use the testbase property engine (``ccai.testbase.properties``), which protocol-ssh only gets
    transitively (through codecraftai-interop).  It is imported guarded: without it the fuzz tests skip with
    ``PROPERTY_SKIP_REASON``.
"""

import hashlib
import os
import random
import socket
import struct
import sys
import threading
import time
import tracemalloc

from typing import Callable, List, Optional, Sequence

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hmac

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshtransport import CIPHER_BLOCK_SIZE

try:
    from ccai.testbase.properties import strategies as st
    from ccai.testbase.properties.propertyrunner import derive_test_seed
    from ccai.testbase.properties.unittestsupport import run_property
    PROPERTIES_AVAILABLE = True
except ImportError:  # pragma: no cover - depends on the installed dependencies
    st = None
    derive_test_seed = None
    run_property = None
    PROPERTIES_AVAILABLE = False

PROPERTY_SKIP_REASON = ("ccai.testbase.properties is not installed: protocol-ssh gets codecraftai-testbase only "
                        "transitively through codecraftai-interop (W12 P1 removes that dependency); the property "
                        "tests need it")

LOOPBACK = "127.0.0.1"

# ------------------------------------------------------------------------------------------------------------------
# Sizes of the runs: small defaults for the 3-OS gate, environment variables for deep local runs.

# The fuzz example counts are multiplied by CCAI_SSH_FUZZ_SCALE (default 1); 50 is a deep local run.
FUZZ_SCALE_VARIABLE = "CCAI_SSH_FUZZ_SCALE"
# The job seed every property seed is derived from (with the test name), so the gate is deterministic; set
# CCAI_SSH_FUZZ_SEED to explore other inputs locally.  Every failure message names the seed to reproduce it.
FUZZ_SEED_VARIABLE = "CCAI_SSH_FUZZ_SEED"
DEFAULT_FUZZ_JOB_SEED = "w12-s4-fuzz"

# The stress sizes are multiplied by CCAI_SSH_STRESS_SCALE (default 1); 4 or more is a heavy local run.
STRESS_SCALE_VARIABLE = "CCAI_SSH_STRESS_SCALE"


def _positive_int_from_environment(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    rtnval = default
    if len(raw) > 0:
        try:
            value = int(raw)
        except ValueError:
            value = default
        if value > 0:
            rtnval = value
    return rtnval


def fuzz_scale() -> int:
    """
        :returns: The multiplier of the fuzz example counts (CCAI_SSH_FUZZ_SCALE, default 1).
    """
    rtnval = _positive_int_from_environment(FUZZ_SCALE_VARIABLE, 1)
    return rtnval


def stress_scale() -> int:
    """
        :returns: The multiplier of the stress sizes (CCAI_SSH_STRESS_SCALE, default 1).
    """
    rtnval = _positive_int_from_environment(STRESS_SCALE_VARIABLE, 1)
    return rtnval


def fuzz_job_seed() -> str:
    rtnval = os.environ.get(FUZZ_SEED_VARIABLE, "").strip() or DEFAULT_FUZZ_JOB_SEED
    return rtnval


# ------------------------------------------------------------------------------------------------------------------
# Hand-framed packets


def ignore_payload(total_length: int) -> bytes:
    """
        :returns: An SSH_MSG_IGNORE payload of exactly ``total_length`` bytes (at least 5).
    """
    pkt = SshPacket(sshconstants.SSH_MSG_IGNORE)
    pkt.add_string(b"i" * (total_length - 5))
    rtnval = pkt.to_bytes()
    return rtnval


def send_frame(transport, payload: bytes, *, padding_length: Optional[int] = None,
               padding_length_field: Optional[int] = None, length_delta: int = 0, flip: Optional[tuple] = None,
               truncate_to: Optional[int] = None):
    """
        Writes one binary packet (RFC 4253 section 6) on a live client-role transport, framed by hand so that it can
        break the rules: any padding length, a padding_length or packet_length field that does not match the bytes
        sent, a bit flipped on the wire after encryption and MAC, or only the first ``truncate_to`` bytes.  The MAC
        covers the packet as sent, so the server's check passes unless a bit is flipped.  The transport's keys, MAC
        and sequence number are used and advanced as for a real packet.

        :param transport: The client-role SshTransport (after its key exchange, or before it for cleartext).
        :param payload: The payload, message number first.
        :param padding_length: The padding sent; ``None`` for the normal (block-aligned, at least 4) amount.
        :param padding_length_field: The padding_length byte, if it must differ from the padding sent.
        :param length_delta: Added to the packet_length field (the bytes sent do not change).
        :param flip: ``(region, index, bit)``: flips a bit of the wire bytes ("wire", index into the encrypted
                     packet, 0 is the first byte of the length field) or of the MAC ("mac").
        :param truncate_to: Send only this many bytes of the packet and MAC.
    """
    with transport._send_condition:
        block = CIPHER_BLOCK_SIZE if transport.encryptor is not None else 8
        if padding_length is None:
            padding_length = block - ((5 + len(payload)) % block)
            if padding_length < 4:
                padding_length += block
        packet_length = 1 + len(payload) + padding_length
        if padding_length_field is None:
            padding_length_field = padding_length
        plain = struct.pack(">IB", packet_length + length_delta, padding_length_field) + bytes(payload) + \
            b"\x5a" * padding_length

        mac = b""
        if transport.hmac_out_key is not None:
            digest = hmac.HMAC(transport.hmac_out_key, transport._mac_hash_out(), backend=default_backend())
            digest.update(struct.pack(">I", transport.seqno_out))
            digest.update(plain)
            mac = digest.finalize()

        wire = bytearray(transport.encryptor.update(plain) if transport.encryptor is not None else plain)
        mac = bytearray(mac)
        if flip is not None:
            region, index, bit = flip
            target = mac if region == "mac" else wire
            target[index] ^= (1 << bit)

        data = bytes(wire) + bytes(mac)
        if truncate_to is not None:
            data = data[:truncate_to]
        transport.sock.sendall(data)
        transport.seqno_out = (transport.seqno_out + 1) & 0xFFFFFFFF
    return


# ------------------------------------------------------------------------------------------------------------------
# A man in the middle of the cleartext key exchange


def read_cleartext_frame(sock: socket.socket) -> Optional[tuple]:
    """
        :returns: ``(raw frame bytes, payload)`` of the next unencrypted packet, or ``None`` at the end of the stream.
    """
    header = _recv_exactly(sock, 5)
    if header is None:
        return None
    packet_length, padding_length = struct.unpack(">IB", header)
    if packet_length > 35000 or packet_length < 5:
        raise ValueError("not a cleartext SSH packet (length {})".format(packet_length))
    body = _recv_exactly(sock, packet_length - 1)
    if body is None:
        return None
    payload = body[:len(body) - padding_length]
    rtnval = (header + body, payload)
    return rtnval


def _recv_exactly(sock: socket.socket, size: int) -> Optional[bytes]:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if len(chunk) == 0:
            return None
        data.extend(chunk)
    return bytes(data)


def frame_payload(payload: bytes) -> bytes:
    """
        :returns: ``payload`` framed as an unencrypted packet.
    """
    padding_length = 8 - ((5 + len(payload)) % 8)
    if padding_length < 4:
        padding_length += 8
    rtnval = struct.pack(">IB", 1 + len(payload) + padding_length, padding_length) + bytes(payload) + \
        b"\x00" * padding_length
    return rtnval


def parse_kexinit(payload: bytes) -> tuple:
    """
        :returns: ``(cookie, [10 name-lists], first_kex_packet_follows, reserved)`` of a KEXINIT payload.
    """
    pkt = SshPacket(payload=payload)
    pkt.get_byte()
    cookie = pkt.get_bytes(16)
    name_lists = [pkt.get_name_list() for _ in range(10)]
    follows = pkt.get_boolean()
    reserved = pkt.get_uint32()
    rtnval = (cookie, name_lists, follows, reserved)
    return rtnval


def build_kexinit(cookie: bytes, name_lists: Sequence[Sequence[str]], follows: bool = False,
                  reserved: int = 0) -> bytes:
    pkt = SshPacket(sshconstants.SSH_MSG_KEXINIT)
    pkt.add_bytes(cookie)
    for names in name_lists:
        pkt.add_name_list(list(names))
    pkt.add_boolean(follows)
    pkt.add_uint32(reserved)
    rtnval = pkt.to_bytes()
    return rtnval


class KexRewritingProxy:
    """
        A one-connection TCP proxy between a client and a server on 127.0.0.1 that plays a man in the middle of the
        cleartext key exchange: ``rewrite_client`` / ``rewrite_server`` get each cleartext payload in that direction
        until its SSH_MSG_NEWKEYS and return the payload to forward (or a list of payloads, to inject extra packets).
        After NEWKEYS the bytes are relayed untouched.  The threads are named and end when either side closes.
    """

    def __init__(self, server_port: int, rewrite_client: Optional[Callable] = None,
                 rewrite_server: Optional[Callable] = None):
        self.server_port = server_port
        self.rewrite_client = rewrite_client
        self.rewrite_server = rewrite_server
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        self.client_sock = None
        self.server_sock = None
        self.threads = []
        self.errors = []
        self._accept_thread = threading.Thread(target=self._accept, name="ccai-s4-mitm-accept", daemon=True)
        self._accept_thread.start()
        return

    def _accept(self):
        try:
            self.listener.settimeout(30)
            client_sock, _ = self.listener.accept()
        except OSError as accept_err:
            self.errors.append(accept_err)
            return
        finally:
            self.listener.close()
        self.client_sock = client_sock
        self.server_sock = socket.create_connection((LOOPBACK, self.server_port), timeout=10)
        self.server_sock.settimeout(None)
        self.client_sock.settimeout(None)
        for name, source, target, rewrite in (("c2s", self.client_sock, self.server_sock, self.rewrite_client),
                                              ("s2c", self.server_sock, self.client_sock, self.rewrite_server)):
            thread = threading.Thread(target=self._relay, args=(source, target, rewrite),
                                      name="ccai-s4-mitm-" + name, daemon=True)
            self.threads.append(thread)
            thread.start()
        return

    def _relay(self, source: socket.socket, target: socket.socket, rewrite: Optional[Callable]):
        try:
            line = bytearray()
            while not line.endswith(b"\n"):
                chunk = source.recv(1)
                if len(chunk) == 0:
                    return
                line.extend(chunk)
            target.sendall(bytes(line))

            while True:
                frame = read_cleartext_frame(source)
                if frame is None:
                    return
                raw, payload = frame
                if rewrite is None:
                    target.sendall(raw)
                else:
                    replacement = rewrite(payload)
                    if isinstance(replacement, (bytes, bytearray)):
                        replacement = [replacement]
                    for item in replacement:
                        target.sendall(frame_payload(item))
                if len(payload) > 0 and payload[0] == sshconstants.SSH_MSG_NEWKEYS:
                    break

            while True:
                chunk = source.recv(65536)
                if len(chunk) == 0:
                    return
                target.sendall(chunk)
        except (OSError, ValueError) as relay_err:
            self.errors.append(relay_err)
        finally:
            for sock in (source, target):
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    # Already shut down by the other direction.
                    pass
        return

    def close(self):
        for sock in (self.listener, self.client_sock, self.server_sock):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        for thread in [self._accept_thread] + self.threads:
            thread.join(10)
        return


# ------------------------------------------------------------------------------------------------------------------
# Leak accounting


def fd_count_reason() -> Optional[str]:
    """
        :returns: ``None`` where open file descriptors can be counted (/proc/self/fd on Linux, /dev/fd on macOS and
                  the BSDs), otherwise the reason they cannot.
    """
    rtnval = None
    if os.name == "nt":
        rtnval = "Windows has no per-process file descriptor directory to count open descriptors"
    elif not (os.path.isdir("/proc/self/fd") or os.path.isdir("/dev/fd")):
        rtnval = "neither /proc/self/fd nor /dev/fd exists"
    return rtnval


def open_fd_count() -> int:
    """
        :returns: The number of file descriptors this process has open.
    """
    directory = "/proc/self/fd" if os.path.isdir("/proc/self/fd") else "/dev/fd"
    # Listing the directory opens one descriptor itself; it is the same in every count.
    rtnval = len(os.listdir(directory))
    return rtnval


def is_process_wide_thread(thread: threading.Thread) -> bool:
    """
        True for threads that belong to the process rather than to a test's servers and clients: xmodules'
        ScopeMonitor timer (see opensshfixture.is_scope_monitor_timer).
    """
    from ccai_tests.protocols.ssh.opensshfixture import is_scope_monitor_timer
    rtnval = is_scope_monitor_timer(thread)
    return rtnval


def live_threads(exclude: Sequence[threading.Thread] = ()) -> List[threading.Thread]:
    rtnval = [thread for thread in threading.enumerate()
              if thread.is_alive() and thread not in exclude and not is_process_wide_thread(thread)]
    return rtnval


# ------------------------------------------------------------------------------------------------------------------
# Property runner


STRATEGY_PREFIX = "fuzz_"


class FuzzFailure(AssertionError):
    """
        A property was falsified; the message names the test, the seed, the example and the input.
    """


def run_fuzz(case, name: str, check: Callable, examples: int, *, time_bound: float = 5.0,
             allocation_bound: Optional[int] = None, **strategies) -> int:
    """
        Runs ``check`` on ``examples * fuzz_scale()`` inputs drawn from ``strategies`` with the testbase property
        engine.  The seed is derived (testbase ``derive_test_seed``) from the job seed and ``name``, so the gate is
        deterministic; every failure message carries the seed and the example index to reproduce it.

        Each example must finish within ``time_bound`` seconds (no hang) and, when ``allocation_bound`` is given,
        allocate at most that many bytes at its peak (tracemalloc), so a large length field that is honoured before
        it is checked fails the property.

        :param case: The test case (for skipTest).
        :param name: The property's stable name (part of the seed).
        :param check: Called with the generated values as keyword arguments; raises on a violated property.
        :param examples: The default example count.

        :returns: The number of examples run.
    """
    if PROPERTIES_AVAILABLE is not True:
        case.skipTest(PROPERTY_SKIP_REASON)

    job_seed = fuzz_job_seed()
    seed = derive_test_seed(job_seed, name)
    count = examples * fuzz_scale()
    state = {"index": 0}

    def bounded_check(**prefixed):
        # The strategies are passed with a prefix so that their names cannot collide with run_property's own
        # keyword arguments (seed, case).
        values = {key[len(STRATEGY_PREFIX):]: value for key, value in prefixed.items()}
        index = state["index"]
        state["index"] += 1
        tracing = allocation_bound is not None
        if tracing:
            tracemalloc.start()
        started = time.monotonic()
        try:
            check(**values)
        except FuzzFailure:
            raise
        except BaseException as check_err:
            raise FuzzFailure(_fuzz_message(name, job_seed, seed, index, values, "raised {!r}".format(check_err))) \
                from check_err
        finally:
            if tracing:
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
        elapsed = time.monotonic() - started
        if elapsed > time_bound:
            raise FuzzFailure(_fuzz_message(name, job_seed, seed, index, values,
                                            "took {:.2f} s (bound {} s)".format(elapsed, time_bound)))
        if tracing and peak > allocation_bound:
            raise FuzzFailure(_fuzz_message(name, job_seed, seed, index, values,
                                            "allocated {} bytes at its peak (bound {})".format(peak,
                                                                                              allocation_bound)))
        return

    prefixed_strategies = {STRATEGY_PREFIX + name: strategy for name, strategy in strategies.items()}
    rtnval = run_property(bounded_check, count, seed=seed, **prefixed_strategies)
    return rtnval


def _fuzz_message(name: str, job_seed: str, seed: int, index: int, values: dict, problem: str) -> str:
    shown = {key: (value.hex() if isinstance(value, (bytes, bytearray)) else value) for key, value in values.items()}
    text = repr(shown)
    if len(text) > 1500:
        text = text[:1500] + "..."
    lines = [
        "PROPERTY FALSIFIED: {} {}".format(name, problem),
        "SEED: {} (job seed {!r}, set {} to change; example {} of the run)".format(seed, job_seed,
                                                                                  FUZZ_SEED_VARIABLE, index),
        "INPUT: {}".format(text),
    ]
    rtnval = os.linesep.join(lines)
    return rtnval


# ------------------------------------------------------------------------------------------------------------------
# Mutation strategies


class MutatedMessage:
    """
        A strategy-like source of mutated messages: a valid sample (chosen from ``samples``) with up to three
        mutations: bit flips, truncation, a uint32 overwritten with a large length (inflation), bytes inserted or
        deleted, or a splice with another sample.  Purely random byte strings are mixed in too.
    """

    LARGE_VALUES = (0xFFFFFFFF, 0x7FFFFFFF, 0x80000000, 0x00FFFFFF, 0x0100000, 35000, 262144, 262145, 1 << 20)

    def __init__(self, samples: Sequence[bytes], keep_first: int = 0, max_random: int = 300):
        self.samples = [bytes(sample) for sample in samples]
        self.keep_first = keep_first
        self.max_random = max_random
        return

    def strategy(self):
        """
            :returns: A testbase strategy that produces the mutated messages.
        """
        rtnval = st.builds(self._generate, st.integers(0, 2 ** 62))
        return rtnval

    def _generate(self, seed: int) -> bytes:
        rng = random.Random(seed)
        sample = self.samples[rng.randrange(len(self.samples))]
        rtnval = self.mutate(sample, rng.getrandbits(62))
        return rtnval

    def mutate(self, sample: bytes, seed: int) -> bytes:
        """
            :returns: ``sample`` with one to three mutations chosen by ``seed`` (deterministic), or, one time in
                      ten, random bytes after the sample's first ``keep_first`` bytes.  The first ``keep_first``
                      bytes (a message number) are kept.
        """
        rng = random.Random(seed)
        prefix = bytes(sample[:self.keep_first])
        if rng.random() < 0.1:
            rtnval = prefix + bytes(rng.getrandbits(8) for _ in range(rng.randrange(self.max_random)))
            return rtnval

        data = bytearray(sample)
        for _ in range(rng.randint(1, 3)):
            data = self._mutate(rng, data)
        if self.keep_first > 0:
            data[:self.keep_first] = prefix
        rtnval = bytes(data)
        return rtnval

    def _mutate(self, rng, data: bytearray) -> bytearray:
        kind = rng.randrange(6)
        start = self.keep_first
        if len(data) <= start:
            kind = 3
        if kind == 0:
            index = rng.randrange(start, len(data))
            data[index] ^= 1 << rng.randrange(8)
        elif kind == 1:
            del data[rng.randrange(start, len(data) + 1):]
        elif kind == 2 and len(data) >= start + 4:
            index = rng.randrange(start, len(data) - 3)
            data[index:index + 4] = struct.pack(">I", rng.choice(self.LARGE_VALUES))
        elif kind == 3:
            index = rng.randrange(start, len(data) + 1)
            data[index:index] = bytes(rng.getrandbits(8) for _ in range(rng.randrange(1, 9)))
        elif kind == 4:
            index = rng.randrange(start, len(data))
            del data[index:index + rng.randrange(1, 9)]
        else:
            other = self.samples[rng.randrange(len(self.samples))]
            cut = rng.randrange(start, len(data) + 1)
            other_cut = rng.randrange(0, len(other) + 1)
            data = data[:cut] + bytearray(other[other_cut:])
        return data


def stable_digest(data: bytes) -> str:
    rtnval = hashlib.sha256(data).hexdigest()[:16]
    return rtnval


def python_is_debug_build() -> bool:
    return hasattr(sys, "gettotalrefcount")
