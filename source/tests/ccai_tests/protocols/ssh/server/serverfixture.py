"""
    Shared fixtures of the W12 S1/S2/S3 server tests: cached host and user keys, a handler that answers exec and shell
    requests in Python (no process is run) and makes the S2 decisions (PTY, env,
    signals, forwarding) as each test sets them, a bounded test case base class that checks for leftover threads,
    and helpers for our client, raw protocol peers and the OpenSSH ``ssh`` client.
"""

import dataclasses
import os
import queue
import shutil
import socket
import struct
import subprocess
import threading
import time
import unittest

from typing import Callable, Dict, List, Optional, Sequence

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshauth import SshAuthAgent
from ccai.protocols.ssh.sshclient import AutoAddPolicy, RejectPolicy, SshClient
from ccai.protocols.ssh.sshhostkeys import format_known_hosts_name
from ccai.protocols.ssh.sshkeys import SshECDSAKey, SshEd25519Key, SshRSAKey
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshtransport import SshTransport
from ccai.protocols.ssh.server import (
    SshAuthorizedKeys,
    SshConfinedSftpHandler,
    SshAuthResult,
    SshExitSignal,
    SshKeyboardInteractiveQuery,
    SshServer,
    SshServerAspects,
    SshServerConfig,
    SshProcessHandler,
    SshServerHandler,
    secrets_equal,
)

from ccai_tests.protocols.ssh.opensshfixture import (
    THREAD_EXIT_GRACE,
    _bounded,
    is_scope_monitor_timer,
    make_private_dir,
    wait_until,
)

LOOPBACK = "127.0.0.1"
USERNAME = "tester"
PASSWORD = "s3cret-pass"
NEW_PASSWORD = "n3w-s3cret-pass"
KBD_ANSWERS = ("s3cret-pass", "4242")
KBD_PROMPTS = [("Password: ", False), ("Verification code: ", True)]
BANNER = "Authorized use only.\r\n"

# The host key types of the server, by label.
HOST_KEY_LABELS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "ssh-rsa")

# The key exchange methods of the server's default offer and the legacy one.
SERVER_KEX_ALGORITHMS = ("curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
                         "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512",
                         "diffie-hellman-group14-sha256")
LEGACY_KEX_ALGORITHM = "diffie-hellman-group14-sha1"

# The host key algorithms of each key type.
HOST_KEY_ALGORITHMS = {
    "ssh-ed25519": ("ssh-ed25519",),
    "ecdsa-sha2-nistp256": ("ecdsa-sha2-nistp256",),
    "ecdsa-sha2-nistp384": ("ecdsa-sha2-nistp384",),
    "ecdsa-sha2-nistp521": ("ecdsa-sha2-nistp521",),
    "ssh-rsa": ("rsa-sha2-512", "rsa-sha2-256"),
}

DEFAULT_TEST_TIMEOUT = 60.0

# A relay between its standard input / output and a TCP connection: the ProxyCommand of the tests.  Binary,
# unbuffered I/O, so it behaves the same on POSIX and Windows.
RELAY_SCRIPT = """
import socket
import sys
import threading

sock = socket.create_connection((sys.argv[1], int(sys.argv[2])))


def upstream():
    source = sys.stdin.buffer.raw
    while True:
        data = source.read(65536)
        if not data:
            break
        sock.sendall(data)
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass


threading.Thread(target=upstream, name="relay-upstream", daemon=True).start()
sink = sys.stdout.buffer
while True:
    data = sock.recv(65536)
    if not data:
        break
    sink.write(data)
    sink.flush()
"""

_KEY_CACHE = {}
_KEY_LOCK = threading.Lock()


def cached_key(label: str):
    """
        A private key generated once per test process (RSA generation is slow).

        :param label: A key type from HOST_KEY_LABELS, optionally with a suffix (for example "ssh-ed25519/user")
                      to get a different key of that type.

        :returns: The key object.
    """
    with _KEY_LOCK:
        key = _KEY_CACHE.get(label)
        if key is None:
            key_type = label.split("/")[0]
            if key_type == "ssh-ed25519":
                key = SshEd25519Key()
            elif key_type == "ssh-rsa":
                key = SshRSAKey()
            else:
                key = SshECDSAKey(key_type=key_type)
            _KEY_CACHE[label] = key
    return key


class HandlerSettings:
    """
        What the fixture handler allows; a test changes it before connecting.
    """

    def __init__(self):
        self.allowed_auths = ["publickey", "password", "keyboard-interactive"]
        self.authorized_keys = SshAuthorizedKeys()
        self.banner = None
        self.password_change = False
        self.kbd_rounds = 1
        # The keyboard-interactive prompts the handler sends and the answers it accepts.
        self.kbd_prompts = list(KBD_PROMPTS)
        self.kbd_answers = tuple(KBD_ANSWERS)
        self.allow_sessions = True
        # Every handler call, as (method name, details); secrets are not recorded.
        self.calls = []
        self.calls_lock = threading.Lock()
        # Set by "wait-for-release" commands.
        self.release = threading.Event()
        # S2 decisions; everything is refused unless a test allows it.
        self.allow_pty = False
        self.allow_shell = False
        self.allow_env = ()
        self.allow_signals = False
        self.allow_break = False
        # The (host, port) destinations direct-tcpip may reach, or "any".
        self.allow_direct = ()
        self.allow_forward = False
        # None for the server's default bind policy, otherwise a callable(address) -> bind address or None.
        self.forward_bind_policy = None
        # S3: the subsystems the handler accepts, and the SFTP filesystem: a callable(channel) -> SshSftpHandler,
        # or a confined root directory (with sftp_read_only); neither leaves the server's deny-all default.
        self.allow_subsystems = ()
        self.sftp_handler_factory = None
        self.sftp_root = None
        self.sftp_read_only = False
        # The SFTP handlers made, in order (tests inspect them after the session).
        self.sftp_handlers = []
        return

    def make_sftp_handler(self, channel, default):
        """
            :returns: The SFTP filesystem of a new session, as the settings say (``default()`` otherwise).
        """
        if self.sftp_handler_factory is not None:
            handler = self.sftp_handler_factory(channel)
        elif self.sftp_root is not None:
            handler = SshConfinedSftpHandler(self.sftp_root, read_only=self.sftp_read_only)
        else:
            handler = default()
        with self.calls_lock:
            self.sftp_handlers.append(handler)
        return handler

    def authorize(self, key):
        """
            Adds a public key to the authorized keys.
        """
        self.authorized_keys.add_line("{} {} test-key".format(key.get_name(), _b64(key.as_bytes())))
        return

    def record(self, name: str, detail=None):
        with self.calls_lock:
            self.calls.append((name, detail))
        return

    def calls_named(self, name: str) -> list:
        with self.calls_lock:
            rtnval = [detail for call_name, detail in self.calls if call_name == name]
        return rtnval


def _b64(blob) -> str:
    import base64
    rtnval = base64.b64encode(bytes(blob)).decode("ascii")
    return rtnval


class FixtureHandler(SshServerHandler):
    """
        Allows the user USERNAME with the authorized keys, PASSWORD or the keyboard-interactive answers, and
        answers exec requests in Python:

        - ``echo TEXT``: TEXT and a newline on stdout, status 0
        - ``exit N``: status N
        - ``cat``: stdin copied to stdout until EOF
        - ``count-stdin``: the number of stdin bytes on stdout
        - ``big N`` / ``bigboth N``: N bytes on stdout (and N different bytes on stderr)
        - ``stderr TEXT``: TEXT on stderr, status 1
        - ``whoami``: the authenticated user
        - ``fail``: raises, so the server reports status 255
        - ``wait-for-release``: blocks until the test sets ``settings.release`` or the channel closes
        - ``sleep SECONDS``: waits, then status 0 (ends early if the channel closes)
        - ``forbidden``: refused
        - ``env NAME``: the accepted value of NAME (or nothing)
        - ``size``: the PTY size as "WIDTH HEIGHT" (or "no-pty")
        - ``exit-signal NAME``: ends as killed by signal NAME, with a core dump, a message and a language tag
        - ``wait-signal``: waits for a "signal" request (allowed by ``settings.allow_signals``), then ends as
          killed by it
        - ``status-first N``: sends exit status 0 first, then N bytes of output 0.3 s later (the exit status can
          overtake the output with a real server, MYT-153); the status is repeated when the command ends
        - ``rekey-big N``: half of N bytes, then a key re-exchange started by the server, then the rest
        - ``rekey-count-stdin``: reads 64 KiB of stdin, starts a key re-exchange, reads the rest; prints the count

        A shell (``settings.allow_shell``) reads lines (ended by LF or CR, as a terminal sends them) and answers
        the same commands, writing "$ " as its prompt; ``exit N`` ends it.
    """

    def __init__(self, settings: HandlerSettings):
        super().__init__()
        self.settings = settings
        self._kbd_round = 0
        # The signals each channel received, by id(channel): (event, [names]).
        self._signals = {}
        self._signals_lock = threading.Lock()
        return

    def get_banner(self):
        return self.settings.banner

    def get_allowed_auths(self, username):
        rtnval = list(self.settings.allowed_auths) if username == USERNAME else []
        return rtnval

    def check_auth_publickey(self, username, key):
        self.settings.record("publickey", key.get_name())
        result = SshAuthResult.DENIED
        if username == USERNAME:
            result = self.settings.authorized_keys.check(key, self.connection.remote_ip, connection=self.connection)
        return result

    def check_auth_password(self, username, password):
        self.settings.record("password", None)
        result = SshAuthResult.DENIED
        if username == USERNAME and secrets_equal(PASSWORD, password):
            result = SshAuthResult.SUCCESS
            if self.settings.password_change is True:
                result = SshAuthResult.PASSWORD_CHANGE_REQUIRED
        return result

    def check_auth_password_change(self, username, old_password, new_password):
        self.settings.record("password-change", None)
        result = SshAuthResult.DENIED
        if self.settings.password_change is True and username == USERNAME and secrets_equal(PASSWORD, old_password) \
                and secrets_equal(NEW_PASSWORD, new_password):
            result = SshAuthResult.SUCCESS
        return result

    def start_auth_keyboard_interactive(self, username, submethods):
        self.settings.record("keyboard-interactive", submethods)
        self._kbd_round = 0
        rtnval = SshKeyboardInteractiveQuery("Fixture login", "Answer the questions.", list(self.settings.kbd_prompts))
        return rtnval

    def check_auth_keyboard_interactive(self, username, responses):
        self._kbd_round += 1
        result = SshAuthResult.DENIED
        answers = self.settings.kbd_answers
        if username == USERNAME and len(answers) > 0 and len(responses) == len(answers) and \
                all(secrets_equal(answer, response) for answer, response in zip(answers, responses)):
            result = SshAuthResult.SUCCESS
        elif username == USERNAME and len(responses) == 0:
            result = SshAuthResult.SUCCESS
        if result == SshAuthResult.SUCCESS and self._kbd_round < self.settings.kbd_rounds:
            # A further round without prompts, as some PAM stacks send.
            result = SshKeyboardInteractiveQuery("", "One more step.", [])
        return result

    def check_channel_open(self, kind, channel):
        self.settings.record("channel-open", kind)
        return self.settings.allow_sessions

    def check_channel_exec_request(self, channel, command):
        self.settings.record("exec", command)
        return command != b"forbidden"

    # S2 decisions -------------------------------------------------------------------------------------------------

    def check_channel_pty_request(self, channel, pty):
        # A copy: the server keeps the accepted request as channel.pty and updates its size on window-change.
        self.settings.record("pty", dataclasses.replace(pty, modes=dict(pty.modes)))
        return self.settings.allow_pty

    def check_channel_window_change_request(self, channel, width, height, pixel_width, pixel_height):
        self.settings.record("window-change", (width, height, pixel_width, pixel_height))
        return self.settings.allow_pty

    def check_channel_env_request(self, channel, name, value):
        self.settings.record("env", name)
        return name in self.settings.allow_env

    def check_channel_shell_request(self, channel):
        self.settings.record("shell", None)
        return self.settings.allow_shell

    def check_channel_signal_request(self, channel, signal_name):
        self.settings.record("signal", signal_name)
        if self.settings.allow_signals is not True:
            return False
        event, names = self._signal_slot(channel)
        names.append(signal_name)
        event.set()
        return True

    def check_channel_break_request(self, channel, break_length):
        self.settings.record("break", break_length)
        return self.settings.allow_break

    def check_channel_direct_tcpip_request(self, channel, destination, originator):
        self.settings.record("direct-tcpip", (destination, originator))
        allowed = self.settings.allow_direct
        return allowed == "any" or tuple(destination) in [tuple(item) for item in allowed]

    def check_port_forward_request(self, address, port):
        self.settings.record("tcpip-forward", (address, port))
        return self.settings.allow_forward

    # S3 decisions -------------------------------------------------------------------------------------------------

    def check_channel_subsystem_request(self, channel, name):
        self.settings.record("subsystem", name)
        return name in self.settings.allow_subsystems

    def create_sftp_handler(self, channel):
        rtnval = self.settings.make_sftp_handler(channel, lambda: super(FixtureHandler, self).create_sftp_handler(
            channel))
        return rtnval

    def get_port_forward_bind_address(self, address):
        policy = self.settings.forward_bind_policy
        rtnval = policy(address) if policy is not None else super().get_port_forward_bind_address(address)
        return rtnval

    def _signal_slot(self, channel):
        with self._signals_lock:
            slot = self._signals.get(id(channel))
            if slot is None:
                slot = (threading.Event(), [])
                self._signals[id(channel)] = slot
        return slot

    def _wait_for_signal(self, channel):
        event, names = self._signal_slot(channel)
        while not event.wait(0.05):
            if channel.closed is True:
                return 0
        rtnval = SshExitSignal(names[0], core_dumped=True, message="killed by {}".format(names[0]), language="en")
        return rtnval

    def run_shell_request(self, channel):
        status = 0
        channel.stdout.write(b"$ ")
        line = bytearray()
        while True:
            chunk = channel.stdin.read(1)
            if len(chunk) == 0:
                break
            if chunk not in (b"\n", b"\r"):
                line.extend(chunk)
                continue
            command = bytes(line).strip()
            line = bytearray()
            if len(command) == 0:
                continue
            verb, _, argument = command.partition(b" ")
            if verb == b"exit":
                status = int(argument or b"0")
                break
            result = self._answer(channel, command)
            if isinstance(result, SshExitSignal):
                status = result
                break
            channel.stdout.write(b"$ ")
        return status

    def run_exec_request(self, channel, command):
        rtnval = self._answer(channel, command)
        return rtnval

    def _answer(self, channel, command):
        verb, _, argument = command.partition(b" ")
        status = 0
        if verb == b"env":
            channel.stdout.write(channel.environment.get(argument.decode("ascii"), "").encode("utf-8") + b"\n")
        elif verb == b"size":
            pty = channel.pty
            text = "no-pty" if pty is None else "{} {} {} {}".format(pty.width, pty.height, pty.pixel_width,
                                                                    pty.pixel_height)
            channel.stdout.write(text.encode("ascii") + b"\n")
        elif verb == b"exit-signal":
            status = SshExitSignal(argument.decode("ascii"), core_dumped=True, message="fixture signal",
                                   language="en")
        elif verb == b"wait-signal":
            status = self._wait_for_signal(channel)
        elif verb == b"echo":
            channel.stdout.write(argument + b"\n")
        elif verb == b"exit":
            status = int(argument)
        elif verb == b"cat":
            while True:
                chunk = channel.stdin.read(65536)
                if len(chunk) == 0:
                    break
                channel.stdout.write(chunk)
        elif verb == b"count-stdin":
            data = channel.stdin.read()
            channel.stdout.write(str(len(data)).encode("ascii") + b"\n")
        elif verb == b"big":
            channel.stdout.write(pattern_bytes(int(argument)))
        elif verb == b"status-first":
            channel.send_exit_status(0)
            time.sleep(0.3)
            channel.stdout.write(pattern_bytes(int(argument)))
        elif verb == b"rekey-big":
            data = pattern_bytes(int(argument))
            half = len(data) // 2
            channel.stdout.write(data[:half])
            self.settings.record("server-rekey", None)
            self.connection.rekey()
            channel.stdout.write(data[half:])
        elif verb == b"rekey-count-stdin":
            first = channel.stdin.read(65536)
            self.settings.record("server-rekey", None)
            self.connection.rekey()
            rest = channel.stdin.read()
            channel.stdout.write(str(len(first) + len(rest)).encode("ascii") + b"\n")
        elif verb == b"bigboth":
            size = int(argument)
            channel.stdout.write(pattern_bytes(size))
            channel.stderr.write(pattern_bytes(size, seed=7))
        elif verb == b"stderr":
            channel.stderr.write(argument + b"\n")
            status = 1
        elif verb == b"whoami":
            channel.stdout.write(channel.username.encode("utf-8") + b"\n")
        elif verb == b"fail":
            raise RuntimeError("the fixture handler fails on purpose")
        elif verb == b"sleep":
            deadline = time.monotonic() + float(argument)
            while time.monotonic() < deadline and channel.closed is False:
                self.settings.release.wait(0.05)
        elif verb == b"wait-for-release":
            while not self.settings.release.wait(0.05):
                if channel.closed is True:
                    break
        else:
            channel.stderr.write(b"unknown command\n")
            status = 127
        return status


class FixtureProcessHandler(SshProcessHandler):
    """
        The built-in process handler with the fixture's authentication (the authorized keys and PASSWORD for
        USERNAME); every program decision is the process handler's own.
    """

    def __init__(self, settings: HandlerSettings, **options):
        super().__init__(**options)
        self.settings = settings
        return

    def get_allowed_auths(self, username):
        rtnval = list(self.settings.allowed_auths) if username == USERNAME else []
        return rtnval

    def check_auth_publickey(self, username, key):
        result = SshAuthResult.DENIED
        if username == USERNAME:
            result = self.settings.authorized_keys.check(key, self.connection.remote_ip, connection=self.connection)
        return result

    def check_auth_password(self, username, password):
        result = SshAuthResult.DENIED
        if username == USERNAME and secrets_equal(PASSWORD, password):
            result = SshAuthResult.SUCCESS
        return result

    def check_channel_direct_tcpip_request(self, channel, destination, originator):
        allowed = self.settings.allow_direct
        return allowed == "any" or tuple(destination) in [tuple(item) for item in allowed]

    def check_channel_subsystem_request(self, channel, name):
        self.settings.record("subsystem", name)
        return name in self.settings.allow_subsystems

    def create_sftp_handler(self, channel):
        rtnval = self.settings.make_sftp_handler(
            channel, lambda: super(FixtureProcessHandler, self).create_sftp_handler(channel))
        return rtnval

    def run_exec_request(self, channel, command):
        # The result (exit status or SshExitSignal) is recorded as "program-result", for tests that cannot see
        # the client's side of it reliably.
        rtnval = super().run_exec_request(channel, command)
        self.settings.record("program-result", rtnval)
        return rtnval

    def run_shell_request(self, channel):
        rtnval = super().run_shell_request(channel)
        self.settings.record("program-result", rtnval)
        return rtnval


def pattern_bytes(size: int, seed: int = 0) -> bytes:
    """
        Deterministic, non-repeating-looking test data.
    """
    block = bytes((index * 31 + seed) % 251 for index in range(4096))
    repeats = size // len(block) + 1
    rtnval = (block * repeats)[:size]
    return rtnval


def frame_cleartext(payload: bytes) -> bytes:
    """
        Frames a payload as an unencrypted binary packet (RFC 4253 section 6), for raw peers before NEWKEYS.
    """
    block_size = 8
    padding_length = block_size - ((5 + len(payload)) % block_size)
    if padding_length < 4:
        padding_length += block_size
    packet_length = 1 + len(payload) + padding_length
    rtnval = struct.pack(">IB", packet_length, padding_length) + bytes(payload) + b"\x00" * padding_length
    return rtnval


class SshServerTestCase(unittest.TestCase):
    """
        Base class of the server tests: every test runs bounded in a worker thread, the servers and clients it
        opens are closed at its end, and it fails if any thread it started is still running.
    """

    TEST_TIMEOUT = DEFAULT_TEST_TIMEOUT

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        for name in dir(cls):
            member = getattr(cls, name)
            if name.startswith("test") and callable(member) and not getattr(member, "ccai_bounded", False):
                wrapped = _bounded(member)
                wrapped.ccai_bounded = True
                setattr(cls, name, wrapped)
        return

    def setUp(self):
        self._threads_before = set(threading.enumerate())
        self._closers = []
        self.addCleanup(self.close_tracked)
        self.settings = HandlerSettings()
        self.settings.authorize(cached_key("ssh-ed25519/user"))
        return

    # ------------------------------------------------------------------------------------------------------------
    # Resources (the same contract as OpenSshTestCase, which _bounded relies on)

    def track(self, closer: Callable[[], object]):
        self._closers.append(closer)
        return

    def close_tracked(self):
        closers = self._closers
        self._closers = []
        for closer in reversed(closers):
            try:
                closer()
            except Exception:
                # The resource may already be closed; the test's own result is what matters.
                pass
        return

    def assert_no_threads_left(self, exclude: Sequence[threading.Thread] = ()):
        def leftovers():
            return [thread for thread in threading.enumerate()
                    if thread not in self._threads_before and thread not in exclude and thread.is_alive()
                    # The process-wide ScopeMonitor timer is not the test's (see is_scope_monitor_timer); tests
                    # that run commands through SshAgent/SshSession start it.
                    and not is_scope_monitor_timer(thread)]

        wait_until(lambda: len(leftovers()) == 0, THREAD_EXIT_GRACE)
        remaining = leftovers()
        if len(remaining) > 0:
            names = ", ".join(sorted(thread.name for thread in remaining))
            raise AssertionError("LEAK: threads still running {} seconds after the test closed its resources: "
                                 "{}".format(THREAD_EXIT_GRACE, names))
        return

    def private_dir(self) -> str:
        path = make_private_dir("ccai-s1-")
        self.track(lambda: shutil.rmtree(path, ignore_errors=True))
        return path

    # ------------------------------------------------------------------------------------------------------------
    # Server

    def start_server(self, host_keys: Optional[Sequence] = None, config: Optional[SshServerConfig] = None,
                     aspects: Optional[SshServerAspects] = None, handler_factory=None) -> SshServer:
        """
            Starts an SshServer on 127.0.0.1 with the fixture handler; closed at the end of the test.
        """
        if host_keys is None:
            host_keys = [cached_key("ssh-ed25519")]
        if handler_factory is None:
            settings = self.settings

            def handler_factory():
                return FixtureHandler(settings)

        options = {}
        if config is not None:
            options["config"] = config
        if aspects is not None:
            options["aspects"] = aspects
        server = SshServer(handler_factory, host_keys, **options)
        server.start()
        self.track(self._close_server_checked(server))
        return server

    def start_process_server(self, config: Optional[SshServerConfig] = None, aspects: Optional[SshServerAspects] = None,
                             **options) -> SshServer:
        """
            Starts an SshServer with the built-in process handler (and the fixture's authentication).  Programs run
            in a private working directory with HOME pointing at it, PATH from this process and LANG=C, unless
            ``options`` say otherwise.
        """
        workdir = self.private_dir()
        handler_options = {"cwd": workdir, "kill_grace": 1.0,
                           "base_environment": {"PATH": os.environ.get("PATH", os.defpath), "HOME": workdir,
                                                "LANG": "C"}}
        if os.name != "nt":
            handler_options["shell"] = "/bin/sh"
            handler_options["login_shell"] = False
        else:
            for name in ("SYSTEMROOT", "COMSPEC", "PATHEXT", "TEMP", "TMP", "WINDIR"):
                if name in os.environ:
                    handler_options["base_environment"][name] = os.environ[name]
        handler_options.update(options)
        settings = self.settings

        def handler_factory():
            return FixtureProcessHandler(settings, **handler_options)

        rtnval = self.start_server(config=config, aspects=aspects, handler_factory=handler_factory)
        return rtnval

    def new_agent(self, server: SshServer, credential=None, **kwargs):
        """
            An SshAgent for the server that logs in with PASSWORD (or ``credential``) and verifies the host key
            against a known_hosts file; $HOME points at a private directory so ~/.ssh is never read.
        """
        from unittest import mock
        from ccai.credentials.sshcredential import SshCredential
        from ccai.aspects.aspectscmd import AspectsCmd
        from ccai.protocols.ssh.sshagent import SshAgent

        home = self.private_dir()
        patcher = mock.patch.dict(os.environ, {"HOME": home})
        patcher.start()
        self.track(patcher.stop)
        known_hosts = os.path.join(home, "known_hosts")
        name = format_known_hosts_name(LOOPBACK, server.port)
        with open(known_hosts, "w", encoding="ascii") as known_hosts_file:
            for key in server.host_keys:
                known_hosts_file.write("{} {} {}\n".format(name, key.get_name(), _b64(key.as_bytes())))
        if credential is None:
            credential = SshCredential(identifier="s2-test", categories=["ssh"], username=USERNAME, password=PASSWORD)
        options = {"port": server.port, "verify_host_keys": True, "known_hosts_path": known_hosts,
                   "aspects": AspectsCmd(connection_timeout=20, inactivity_timeout=30, inactivity_interval=0.05,
                                         completion_timeout=60, completion_interval=1, monitor_delay=60)}
        options.update(kwargs)
        rtnval = SshAgent(LOOPBACK, credential, **options)
        return rtnval

    def _close_server_checked(self, server: SshServer):
        def close():
            remaining = server.close()
            self.assertEqual(remaining, [], "the server left threads running after close()")
            return
        return close

    # ------------------------------------------------------------------------------------------------------------
    # Our client

    def new_client(self, server: SshServer, *, known: bool = True, policy=None) -> SshClient:
        """
            A new SshClient that trusts the server's host keys (RejectPolicy plus the keys) unless ``known`` is
            False; closed at the end of the test.
        """
        client = SshClient()
        if known is True:
            client.set_missing_host_key_policy(RejectPolicy() if policy is None else policy)
            name = format_known_hosts_name(LOOPBACK, server.port)
            for key in server.host_keys:
                client.add_host_key(name, key.as_bytes())
        else:
            client.set_missing_host_key_policy(AutoAddPolicy() if policy is None else policy)
        self.track(client.close)
        return client

    def connect_client(self, server: SshServer, client: Optional[SshClient] = None, **kwargs) -> SshClient:
        """
            Connects our client as USERNAME with the authorized Ed25519 user key, unless other credentials are
            passed.
        """
        if client is None:
            client = self.new_client(server)
        options = {"port": server.port, "username": USERNAME, "look_for_keys": False, "allow_agent": False,
                   "timeout": 10, "auth_timeout": 20, "channel_timeout": 20}
        if "password" not in kwargs and "pkey" not in kwargs:
            options["pkey"] = cached_key("ssh-ed25519/user")
        options.update(kwargs)
        client.connect(LOOPBACK, **options)
        return client

    def execute(self, client: SshClient, command: str, **kwargs):
        from ccai.protocols.ssh.sshhelpers import ssh_execute_command
        options = {"inactivity_timeout": 30, "inactivity_interval": 0.01, "chunk_size": 65536}
        options.update(kwargs)
        rtnval = ssh_execute_command(client, command, **options)
        return rtnval

    def connect_transport(self, server: SshServer, **attributes) -> "RawPeer":
        """
            A client-role transport after the key exchange, with every later message collected in a queue, for
            protocol level tests.  ``attributes`` are set on the transport before it connects.
        """
        peer = RawPeer(server.port, **attributes)
        self.track(peer.close)
        peer.connect()
        return peer

    def authenticated_peer(self, server: SshServer) -> "RawPeer":
        """
            A RawPeer that authenticated with the Ed25519 user key; later messages are collected in its queue.
        """
        peer = self.connect_transport(server)
        agent = SshAuthAgent(peer.transport)
        agent.timeout = 20
        peer.transport.register_handler(agent.dispatch_message)
        agent.authenticate_publickey(USERNAME, cached_key("ssh-ed25519/user"))
        peer.transport.register_handler(peer.received.put)
        return peer


class RawPeer:
    """
        Our client-role transport used as a protocol level peer: after the key exchange, messages can be sent as
        raw payloads and every message from the server is collected in ``received``.
    """

    def __init__(self, port: int, **attributes):
        self.port = port
        self.sock = socket.create_connection((LOOPBACK, port), timeout=10)
        self.sock.settimeout(None)
        self.transport = SshTransport(self.sock)
        self.transport.hostname = LOOPBACK
        self.transport.host_key_verifier = lambda hostname, key_type, blob: True
        for name, value in attributes.items():
            setattr(self.transport, name, value)
        self.received = queue.Queue()
        self.transport.register_handler(self.received.put)
        return

    def connect(self, timeout: float = 20):
        self.transport.connect()
        completed = self.transport.kex_complete.wait(timeout)
        if self.transport.kex_error is not None:
            raise self.transport.kex_error
        if completed is not True:
            raise TimeoutError("The key exchange did not complete.")
        return

    def send_payload(self, payload: bytes):
        """
            Sends a raw message (message number first).
        """
        self.transport.send_packet(SshPacket(payload=bytes(payload)))
        return

    def request_userauth_service(self):
        pkt = SshPacket(sshconstants.SSH_MSG_SERVICE_REQUEST)
        pkt.add_string("ssh-userauth")
        self.transport.send_packet(pkt)
        reply = self.next_message()
        assert reply.payload[0] == sshconstants.SSH_MSG_SERVICE_ACCEPT, reply.payload[0]
        return

    def next_message(self, timeout: float = 10, skip: Sequence[int] = (sshconstants.SSH_MSG_USERAUTH_BANNER,)):
        """
            :returns: The next collected message that is not of a type in ``skip``.
            :raises: queue.Empty if none arrives in time.
        """
        deadline = time.monotonic() + timeout
        while True:
            remaining = max(0.0, deadline - time.monotonic())
            packet = self.received.get(timeout=remaining)
            if packet.payload[0] not in skip:
                packet._position = 1
                return packet

    def wait_closed(self, timeout: float = 10) -> bool:
        rtnval = wait_until(lambda: self.transport.is_active() is False, timeout)
        return rtnval

    def close_reason(self) -> str:
        """
            :returns: The text of the error that ended the transport (the server's DISCONNECT reason), or "".
        """
        rtnval = str(self.transport.close_error) if self.transport.close_error is not None else ""
        return rtnval

    def close(self):
        self.transport.close()
        return

    # Connection protocol helpers (RFC 4254) ---------------------------------------------------------------------

    def open_channel(self, kind: str = "session", extra: bytes = b"", sender_channel: int = 0,
                     window: int = 1 << 20, max_packet: int = 32768) -> SshPacket:
        """
            Sends SSH_MSG_CHANNEL_OPEN and returns the server's answer (confirmation or failure), positioned after
            the message number.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string(kind)
        pkt.add_uint32(sender_channel)
        pkt.add_uint32(window)
        pkt.add_uint32(max_packet)
        pkt.add_bytes(bytes(extra))
        self.transport.send_packet(pkt)
        rtnval = self.next_message(skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,))
        return rtnval

    def open_session(self, **kwargs) -> int:
        """
            :returns: The server's channel number of a new session channel.
        """
        reply = self.open_channel(**kwargs)
        assert reply.payload[0] == sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, reply.payload[0]
        reply.get_uint32()
        rtnval = reply.get_uint32()
        return rtnval

    def channel_request(self, channel_id: int, request: str, fields: bytes = b"", want_reply: bool = True,
                        skip: Sequence[int] = (sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,)) -> Optional[int]:
        """
            Sends a channel request.

            :returns: The message number of the answer (SSH_MSG_CHANNEL_SUCCESS / FAILURE) when ``want_reply``.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
        pkt.add_uint32(channel_id)
        pkt.add_string(request)
        pkt.add_boolean(want_reply)
        pkt.add_bytes(bytes(fields))
        self.transport.send_packet(pkt)
        rtnval = None
        if want_reply is True:
            rtnval = self.next_message(skip=skip).payload[0]
        return rtnval

    def global_request(self, name: str, fields: bytes = b"", want_reply: bool = True) -> Optional[SshPacket]:
        """
            :returns: The answer (SSH_MSG_REQUEST_SUCCESS / FAILURE) positioned after its message number.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_GLOBAL_REQUEST)
        pkt.add_string(name)
        pkt.add_boolean(want_reply)
        pkt.add_bytes(bytes(fields))
        self.transport.send_packet(pkt)
        rtnval = None
        if want_reply is True:
            rtnval = self.next_message(skip=(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,))
        return rtnval

    def send_channel_data(self, channel_id: int, data: bytes):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_DATA)
        pkt.add_uint32(channel_id)
        pkt.add_string(data)
        self.transport.send_packet(pkt)
        return

    def send_channel_eof(self, channel_id: int):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_EOF)
        pkt.add_uint32(channel_id)
        self.transport.send_packet(pkt)
        return


def fields(*values) -> bytes:
    """
        Encodes request fields: ``str`` / ``bytes`` as SSH strings, ``bool`` as booleans, ``int`` as uint32.
    """
    pkt = SshPacket()
    for value in values:
        if isinstance(value, bool):
            pkt.add_boolean(value)
        elif isinstance(value, int):
            pkt.add_uint32(value)
        else:
            pkt.add_string(value)
    rtnval = bytes(pkt.payload)
    return rtnval


def pty_fields(term: str = "xterm", width: int = 80, height: int = 24, pixel_width: int = 0, pixel_height: int = 0,
               modes: bytes = b"\x00") -> bytes:
    """
        The fields of a "pty-req" request.
    """
    rtnval = fields(term, width, height, pixel_width, pixel_height, modes)
    return rtnval


def tcpip_fields(host: str, port: int, originator: str = LOOPBACK, originator_port: int = 50000) -> bytes:
    """
        The type specific fields of a "direct-tcpip" SSH_MSG_CHANNEL_OPEN.
    """
    rtnval = fields(host, port, originator, originator_port)
    return rtnval


def free_port() -> int:
    """
        :returns: A TCP port on 127.0.0.1 that was free a moment ago.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((LOOPBACK, 0))
        rtnval = probe.getsockname()[1]
    finally:
        probe.close()
    return rtnval


def port_is_closed(port: int) -> bool:
    """
        :returns: True if nothing accepts connections on 127.0.0.1:``port``.
    """
    try:
        probe = socket.create_connection((LOOPBACK, port), timeout=2)
    except OSError:
        return True
    try:
        # A connect to a closed port in the ephemeral range can, rarely, get that same port as its source and
        # connect to itself (TCP simultaneous open), which is not a listener.
        self_connected = probe.getsockname() == probe.getpeername()
    except OSError:
        self_connected = False
    probe.close()
    rtnval = self_connected
    return rtnval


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


def channel_read_until(channel, marker: bytes, timeout: float = 20) -> bytes:
    """
        Reads a channel until ``marker`` appears.

        :raises: TimeoutError if it does not appear in time, EOFError if the channel ends first.
    """
    data = bytearray()
    deadline = time.monotonic() + timeout
    while marker not in data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("{!r} did not appear within {} seconds; got {!r}".format(marker, timeout,
                                                                                      bytes(data[-500:])))
        chunk = channel.recv(65536, timeout=min(remaining, 1.0))
        if len(chunk) == 0 and (channel.closed is True or channel.eof_received is True):
            raise EOFError("The channel ended before {!r} appeared; got {!r}".format(marker, bytes(data[-500:])))
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


def channel_read_all(channel, timeout: float = 30) -> bytes:
    """
        Reads a channel's data until its end.
    """
    data = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("The channel did not end within {} seconds ({} bytes read).".format(timeout,
                                                                                                   len(data)))
        chunk = channel.recv(65536, timeout=min(remaining, 1.0))
        if len(chunk) > 0:
            data.extend(chunk)
        elif (channel.eof_received is True or channel.closed is True) and not channel.recv_ready():
            break
    rtnval = bytes(data)
    return rtnval


class RawSocketPeer:
    """
        A plain TCP peer for tests of what happens before the key exchange.
    """

    def __init__(self, port: int):
        self.sock = socket.create_connection((LOOPBACK, port), timeout=10)
        self.sock.settimeout(10)
        return

    def read_line(self) -> bytes:
        line = bytearray()
        while not line.endswith(b"\n"):
            chunk = self.sock.recv(1)
            if len(chunk) == 0:
                break
            line.extend(chunk)
        rtnval = bytes(line)
        return rtnval

    def read_until_closed(self, limit: int = 1 << 20) -> bytes:
        """
            :returns: Everything the server sends until it closes the connection.
        """
        data = bytearray()
        while len(data) < limit:
            try:
                chunk = self.sock.recv(65536)
            except (ConnectionResetError, socket.timeout):
                break
            if len(chunk) == 0:
                break
            data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def read_packet_cleartext(self) -> bytes:
        """
            :returns: The payload of the next unencrypted packet from the server.
        """
        header = self._read_exact(5)
        packet_length, padding_length = struct.unpack(">IB", header)
        body = self._read_exact(packet_length - 1)
        rtnval = body[:len(body) - padding_length]
        return rtnval

    def _read_exact(self, size: int) -> bytes:
        data = bytearray()
        while len(data) < size:
            chunk = self.sock.recv(size - len(data))
            if len(chunk) == 0:
                raise ConnectionError("closed")
            data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def send(self, data: bytes):
        self.sock.sendall(data)
        return

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass
        return


def kexinit_payload(kex: Sequence[str], host_keys: Sequence[str] = ("ssh-ed25519",),
                    ciphers: Sequence[str] = ("aes128-ctr",), macs: Sequence[str] = ("hmac-sha2-256",),
                    first_kex_packet_follows: bool = False) -> bytes:
    """
        A client SSH_MSG_KEXINIT payload for raw peers.
    """
    pkt = SshPacket(sshconstants.SSH_MSG_KEXINIT)
    pkt.add_bytes(os.urandom(16))
    pkt.add_name_list(list(kex))
    pkt.add_name_list(list(host_keys))
    pkt.add_name_list(list(ciphers))
    pkt.add_name_list(list(ciphers))
    pkt.add_name_list(list(macs))
    pkt.add_name_list(list(macs))
    pkt.add_name_list(["none"])
    pkt.add_name_list(["none"])
    pkt.add_name_list([])
    pkt.add_name_list([])
    pkt.add_boolean(first_kex_packet_follows)
    pkt.add_uint32(0)
    rtnval = pkt.to_bytes()
    return rtnval


# ----------------------------------------------------------------------------------------------------------------
# OpenSSH client

def find_ssh() -> Optional[str]:
    """
        :returns: The OpenSSH ``ssh`` client, or ``None``.
    """
    rtnval = shutil.which("ssh")
    return rtnval


def ssh_query(ssh_path: str, what: str) -> List[str]:
    """
        :returns: The algorithms ``ssh -Q what`` lists.
    """
    completed = subprocess.run([ssh_path, "-Q", what], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, timeout=20, check=False)
    rtnval = completed.stdout.decode("ascii", errors="replace").split()
    return rtnval


def ssh_version(ssh_path: str) -> tuple:
    """
        :returns: The OpenSSH version as a tuple of ints, for example (10, 2); (0,) if unknown.
    """
    import re
    completed = subprocess.run([ssh_path, "-V"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=20, check=False)
    match = re.search(r"OpenSSH_(\d+)\.(\d+)", completed.stdout.decode("ascii", errors="replace"))
    rtnval = (int(match.group(1)), int(match.group(2))) if match else (0,)
    return rtnval


# The SSH_ASKPASS answering script: argv[1] is the JSON file of (prompt fragment, answer) pairs, argv[2] the prompt.
ASKPASS_SCRIPT = """
import json
import sys

with open(sys.argv[1], encoding="utf-8") as answers_file:
    answers = json.load(answers_file)
prompt = sys.argv[2] if len(sys.argv) > 2 else ""
for fragment, answer in answers:
    if fragment in prompt:
        sys.stdout.write(answer + "\\n")
        sys.exit(0)
sys.exit(1)
"""


class OpenSshClientRunner:
    """
        Runs the OpenSSH ``ssh`` client against a test server as a bounded subprocess: an empty config file
        (never ~/.ssh/config), generated keys, a known_hosts file in a private directory and BatchMode for key
        logins.
    """

    def __init__(self, ssh_path: str, workdir: str):
        self.ssh_path = ssh_path
        self.workdir = workdir
        self.config_path = os.path.join(workdir, "ssh_config")
        with open(self.config_path, "w", encoding="ascii"):
            pass
        self.known_hosts_path = os.path.join(workdir, "known_hosts")
        return

    def write_known_hosts(self, server: SshServer):
        name = format_known_hosts_name(LOOPBACK, server.port)
        with open(self.known_hosts_path, "w", encoding="ascii") as known_hosts:
            for key in server.host_keys:
                known_hosts.write("{} {} {}\n".format(name, key.get_name(), _b64(key.as_bytes())))
        return

    def run(self, server: SshServer, command: str, *, identity: Optional[str] = None, options: Sequence[str] = (),
            input_data: Optional[bytes] = None, env: Optional[Dict[str, str]] = None, batch: bool = True,
            log_level: str = "ERROR", timeout: float = 45) -> subprocess.CompletedProcess:
        """
            Runs ``ssh``.  Options given here come after the fixture's, and ssh keeps the first value of an
            option, so ``options`` must not repeat one of the fixture's (pass ``log_level`` or ``batch``).

            :returns: The completed process (returncode, stdout, stderr as bytes).
        """
        arguments = [self.ssh_path, "-F", self.config_path, "-p", str(server.port),
                     "-o", "UserKnownHostsFile={}".format(self.known_hosts_path),
                     "-o", "GlobalKnownHostsFile={}".format(os.devnull),
                     "-o", "StrictHostKeyChecking=yes", "-o", "LogLevel={}".format(log_level),
                     "-o", "ConnectTimeout=10",
                     "-o", "BatchMode={}".format("yes" if batch else "no"), "-o", "IdentitiesOnly=yes",
                     "-o", "IdentityAgent=none", "-o", "ControlMaster=no", "-T"]
        if identity is not None:
            arguments.extend(["-i", identity])
        else:
            arguments.extend(["-o", "PubkeyAuthentication=no"])
        arguments.extend(options)
        arguments.extend(["{}@{}".format(USERNAME, LOOPBACK), command])

        run_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.workdir}
        if os.name == "nt":
            # Without SYSTEMROOT a Windows program cannot use the network.
            for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
                if name in os.environ:
                    run_env[name] = os.environ[name]
        if env is not None:
            run_env.update(env)

        rtnval = subprocess.run(arguments, input=input_data if input_data is not None else b"",
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=run_env, timeout=timeout,
                                check=False, start_new_session=(os.name != "nt"))
        return rtnval

    def write_askpass(self, answers: Dict[str, str]) -> str:
        """
            Writes an SSH_ASKPASS program that answers each prompt containing a key of ``answers`` with its value
            (the first key that matches, in order) and fails for any other prompt.  The answering is done by a
            Python script run with this interpreter; on POSIX a ``#!/bin/sh`` wrapper starts it, on Windows a
            ``.cmd`` wrapper (Win32-OpenSSH runs SSH_ASKPASS as a program and cannot run a shell script).

            :returns: The path of the program to put in SSH_ASKPASS.
        """
        import json
        import sys
        answers_path = os.path.join(self.workdir, "askpass-answers.json")
        with open(answers_path, "w", encoding="utf-8") as answers_file:
            json.dump(list(answers.items()), answers_file)
        script_path = os.path.join(self.workdir, "askpass.py")
        with open(script_path, "w", encoding="utf-8") as script:
            script.write(ASKPASS_SCRIPT)
        if os.name == "nt":
            wrapper_path = os.path.join(self.workdir, "askpass.cmd")
            with open(wrapper_path, "w", encoding="ascii", newline="\r\n") as wrapper:
                wrapper.write('@"{}" -B -I "{}" "{}" %*\n'.format(sys.executable, script_path, answers_path))
        else:
            wrapper_path = os.path.join(self.workdir, "askpass.sh")
            with open(wrapper_path, "w", encoding="utf-8") as wrapper:
                wrapper.write('#!/bin/sh\nexec "{}" -B -I "{}" "{}" "$@"\n'.format(sys.executable, script_path,
                                                                             answers_path))
            os.chmod(wrapper_path, 0o700)
        return wrapper_path

    def askpass_env(self, script_path: str) -> Dict[str, str]:
        rtnval = {"SSH_ASKPASS": script_path, "SSH_ASKPASS_REQUIRE": "force", "DISPLAY": ":0"}
        return rtnval
