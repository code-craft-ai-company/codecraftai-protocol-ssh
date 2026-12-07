"""
    W12 S4 concurrent stress and leak checks of the embeddable server.

    - many concurrent clients (ours, and OpenSSH's ``ssh`` and ``sftp`` as separate processes) authenticating,
      running commands, using SFTP and direct-tcpip forwards (``ssh -W``) against one server
    - abrupt disconnects in the middle of the key exchange, of the authentication and of transfers, both as a
      FIN without SSH_MSG_DISCONNECT and as a TCP reset
    - the connection limit refuses, then recovers
    - server.close() with busy clients leaves no thread behind

    After every scenario no thread, socket or file descriptor may be left: descriptors are counted in /proc/self/fd
    (Linux) or /dev/fd (macOS); Windows has no descriptor table to count, so there only threads and the server's
    own bookkeeping are checked.

    The sizes fit the 2-3 vCPU gate runners; CCAI_SSH_STRESS_SCALE multiplies them for a heavy local run.
"""

import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import unittest

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.server import SshServerAspects, SshServerConfig

from ccai_tests.protocols.ssh.opensshfixture import LoopbackEchoServer, find_openssh_tool, run_tool, wait_until
from ccai_tests.protocols.ssh.server.s4support import (
    fd_count_reason,
    is_process_wide_thread,
    open_fd_count,
    stress_scale,
)
from ccai_tests.protocols.ssh.server.serverfixture import (
    LOOPBACK,
    PASSWORD,
    USERNAME,
    OpenSshClientRunner,
    RawSocketPeer,
    SshServerTestCase,
    find_ssh,
    frame_cleartext,
    kexinit_payload,
    pattern_bytes,
)
from ccai_tests.protocols.ssh.server.test_server_negative import CLIENT_VERSION, _disconnects_in

# OpenSSH's clients, the independent implementation in the concurrent runs.
SSH_PATH = find_ssh()
SFTP_PATH = shutil.which("sftp")
SSH_KEYGEN_PATH = find_openssh_tool("ssh-keygen", None)
OPENSSH_SKIP_REASON = None
if SSH_PATH is None or SFTP_PATH is None or SSH_KEYGEN_PATH is None:
    OPENSSH_SKIP_REASON = "OpenSSH's 'ssh', 'sftp' and 'ssh-keygen' are needed for the OpenSSH clients."

SCALE = stress_scale()
# Seconds the server gets to notice a vanished client and release everything it held.
SETTLE_TIMEOUT = 30.0
# Errors a client sees when the server or the network drops it: on Windows WinError 10053/10054 are
# ConnectionAbortedError / ConnectionResetError, both ConnectionError.
DISCONNECT_ERRORS = (ConnectionError, EOFError, OSError, TimeoutError)


def describe_stuck(server, baseline_threads) -> str:
    """
        What the server still holds and where its threads are, for a failure message: each remaining connection
        and the stack of every thread that was not running at the baseline.
    """
    lines = []
    for connection in list(server.connections):
        transport = getattr(connection, "transport", None)
        lines.append("connection {!r}: transport alive={} active={}".format(
            connection, transport.is_alive() if transport is not None else None,
            getattr(transport, "active", None)))
    frames = sys._current_frames()
    for thread in threading.enumerate():
        if thread in baseline_threads or thread is threading.current_thread():
            continue
        frame = frames.get(thread.ident)
        stack = "".join(traceback.format_stack(frame)[-6:]) if frame is not None else "  (no frame)\n"
        lines.append("thread {}:\n{}".format(thread.name, stack))
    rtnval = "\n".join(lines)
    return rtnval


def slots_for(workers: int) -> int:
    """
        The connection limit for ``workers`` clients that reconnect in a loop: the server frees a slot when it has
        processed the client's DISCONNECT, which can be after the same worker's next connection arrived, so each
        worker may hold two slots for a moment (the limit refusing them was seen in the heavy run).
    """
    rtnval = 2 * workers + 2
    return rtnval


def stress_config(workers: int, **options) -> SshServerConfig:
    """
        The server configuration for ``workers`` clients that all connect at once: the connection limit of
        :func:`slots_for` and a listen backlog that holds the whole burst.  With the default backlog (16) a burst
        larger than it overflows the accept queue on Linux (TcpExtListenOverflows), and the clients that do not fit
        wait out SYN-ACK retransmissions (1, 3, 7, 15 seconds), which the heavy run saw as timeouts.
    """
    settings = {"max_connections": slots_for(workers), "listen_backlog": max(16, 2 * workers)}
    settings.update(options)
    rtnval = SshServerConfig(**settings)
    return rtnval


def abort_socket(sock: socket.socket, reset: bool, *, shared: bool = False):
    """
        Ends a TCP connection abruptly, without SSH_MSG_DISCONNECT: a reset (SO_LINGER 0) or a plain FIN.

        :param shared: True when other threads (a client's reader, a writer) may be blocked on the socket.  Closing
                       a descriptor other threads are blocked on does not release the socket at once (seen on the
                       macOS gate: nothing reached the server, which then waited in recv() for ever), so a shared
                       socket is shut down first, which acts at once and wakes them; a reset then follows the FIN.
                       A socket only the caller uses gets a pure reset.
    """
    try:
        if reset is True:
            # struct linger is two ints on POSIX, two unsigned shorts on Windows.
            linger = struct.pack("HH", 1, 0) if os.name == "nt" else struct.pack("ii", 1, 0)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger)
            sock.shutdown(socket.SHUT_RDWR if shared else socket.SHUT_RD)
        else:
            sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        # The other side may have closed first.
        pass
    try:
        sock.close()
    except OSError:
        pass
    return


class StressTestCase(SshServerTestCase):

    TEST_TIMEOUT = 240.0 * SCALE

    def setUp(self):
        super().setUp()
        self.root = self.private_dir()
        self.local_root = self.private_dir()
        self.settings.allow_subsystems = ("sftp",)
        self.settings.sftp_root = self.root
        self.echo = LoopbackEchoServer()
        self.track(self.echo.close)
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        self.errors = []
        self.errors_lock = threading.Lock()
        return

    # ------------------------------------------------------------------------------------------------------------
    # Accounting

    def snapshot(self) -> dict:
        """
            The process's resources now: its threads (without the process-wide ScopeMonitor timer) and, where
            they can be counted, its open file descriptors.
        """
        threads = set(thread for thread in threading.enumerate()
                      if thread.is_alive() and not is_process_wide_thread(thread))
        fds = open_fd_count() if fd_count_reason() is None else None
        rtnval = {"threads": threads, "fds": fds}
        return rtnval

    def assert_back_to(self, baseline: dict, server, what: str):
        """
            Waits for the server to have released every connection and for the threads and descriptors to return
            to ``baseline``, then fails naming what was left.
        """
        if not wait_until(lambda: len(server.connections) == 0, SETTLE_TIMEOUT):
            self.fail("{}: the server still holds {} connections:\n{}".format(
                what, len(server.connections), describe_stuck(server, baseline["threads"])))

        def extra_threads():
            return [thread for thread in threading.enumerate()
                    if thread.is_alive() and thread not in baseline["threads"] and not is_process_wide_thread(thread)
                    and thread is not threading.current_thread()]

        wait_until(lambda: len(extra_threads()) == 0, SETTLE_TIMEOUT)
        leftovers = extra_threads()
        self.assertEqual(leftovers, [], "{}: LEAK: threads left: {}".format(
            what, sorted(thread.name for thread in leftovers)))

        if baseline["fds"] is not None:
            wait_until(lambda: open_fd_count() <= baseline["fds"], SETTLE_TIMEOUT)
            self.assertLessEqual(open_fd_count(), baseline["fds"], "{}: LEAK: file descriptors left".format(what))
        return

    def assert_no_errors(self):
        self.assertEqual(len(self.errors), 0, "worker errors:\n" + "\n".join(self.errors))
        return

    def record_error(self, label: str, error: BaseException):
        # The innermost frames say where the worker was (connecting, reading the version, ...).
        frames = traceback.extract_tb(error.__traceback__)[-3:]
        where = " <- ".join("{}:{} {}".format(os.path.basename(frame.filename), frame.lineno, frame.name)
                            for frame in reversed(frames))
        with self.errors_lock:
            self.errors.append("{}: {!r} at {}".format(label, error, where))
        return

    def run_workers(self, count: int, target, name: str, timeout: float):
        """
            Runs ``target(index)`` on ``count`` named threads at once and waits for them; an exception in a worker
            is recorded in ``self.errors``.
        """
        start = threading.Barrier(count, timeout=60)

        def body(index):
            try:
                start.wait()
                target(index)
            except BaseException as worker_err:
                self.record_error("{} {}".format(name, index), worker_err)
            return

        threads = [threading.Thread(target=body, args=(index,), name="ccai-s4-{}-{}".format(name, index), daemon=True)
                   for index in range(count)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + timeout
        for thread in threads:
            thread.join(max(0.1, deadline - time.monotonic()))
        hung = [thread.name for thread in threads if thread.is_alive()]
        self.assertEqual(hung, [], "workers still running after {} seconds".format(timeout))
        return

    def warm_up(self, server):
        """
            One full client session, so that lazily created process-wide resources exist before the baseline.
        """
        client = self.connect_client(server)
        self.assertEqual(self.execute(client, "echo warm"), (0, "warm\n", ""))
        sftp = client.open_sftp()
        sftp.stat("/")
        sftp.close()
        client.close()
        if OPENSSH_SKIP_REASON is None:
            self.openssh_session(server, 0, rounds=1, warm_up=True)
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, SETTLE_TIMEOUT))
        return

    # ------------------------------------------------------------------------------------------------------------
    # Client sessions

    def own_session(self, server, index: int, rounds: int):
        local_dir = os.path.join(self.local_root, "client-{}".format(index))
        os.makedirs(local_dir, exist_ok=True)
        try:
            for round_number in range(rounds):
                credentials = {"password": PASSWORD} if (index + round_number) % 2 == 0 else {}
                client = self.connect_client(server, **credentials)
                try:
                    marker = "own-{}-{}".format(index, round_number)
                    self.assertEqual(self.execute(client, "echo " + marker), (0, marker + "\n", ""))

                    payload = pattern_bytes(64 * 1024 + index, seed=index)
                    local_path = os.path.join(local_dir, "up.bin")
                    back_path = os.path.join(local_dir, "down.bin")
                    with open(local_path, "wb") as local_file:
                        local_file.write(payload)
                    sftp = client.open_sftp()
                    try:
                        sftp.put(local_path, "/{}.bin".format(marker))
                        sftp.get("/{}.bin".format(marker), back_path)
                    finally:
                        sftp.close()
                    with open(back_path, "rb") as back_file:
                        self.assertEqual(back_file.read(), payload)

                    channel = client.connection.open_channel("direct-tcpip", (LOOPBACK, self.echo.port),
                                                             (LOOPBACK, 40000 + index), timeout=30)
                    try:
                        channel.send(marker.encode("ascii"))
                        echoed = bytearray()
                        deadline = time.monotonic() + 30
                        while len(echoed) < len(marker) and time.monotonic() < deadline:
                            echoed.extend(channel.recv(64, timeout=1.0))
                        self.assertEqual(bytes(echoed), marker.encode("ascii"))
                    finally:
                        channel.close()
                finally:
                    client.close()
        finally:
            for name in ("up.bin", "down.bin"):
                path = os.path.join(local_dir, name)
                if os.path.exists(path):
                    os.remove(path)
            os.rmdir(local_dir)
        return

    def openssh_user_key(self) -> str:
        """
            An Ed25519 user key generated with ssh-keygen and authorized, made once per test (before the baseline,
            by warm_up).
        """
        if getattr(self, "_openssh_key", None) is None:
            path = os.path.join(self.private_dir(), "id_ed25519")
            run_tool([SSH_KEYGEN_PATH, "-q", "-t", "ed25519", "-N", "", "-C", "s4-test", "-f", path], timeout=60)
            self.settings.authorized_keys.load(path + ".pub")
            self._openssh_key = path
        return self._openssh_key

    def openssh_session(self, server, index: int, rounds: int, warm_up: bool = False):
        """
            One worker of OpenSSH clients, each a separate process and connection: ``ssh`` running a command (with
            the user key or, every other round, the password through SSH_ASKPASS), ``sftp -b`` putting and getting
            a file, and ``ssh -W`` relaying through a direct-tcpip channel to the echo service.
        """
        identity = self.openssh_user_key()
        workdir = os.path.join(self.local_root, "openssh-{}{}".format(index, "-warm" if warm_up else ""))
        os.makedirs(workdir, exist_ok=True)
        runner = OpenSshClientRunner(SSH_PATH, workdir)
        runner.write_known_hosts(server)
        askpass_env = runner.askpass_env(runner.write_askpass({"password": PASSWORD}))
        try:
            for round_number in range(rounds):
                marker = "os-{}-{}{}".format(index, round_number, "-warm" if warm_up else "")
                if (index + round_number) % 2 == 0:
                    completed = runner.run(server, "echo " + marker, identity=identity, timeout=60)
                else:
                    completed = runner.run(server, "echo " + marker, batch=False, env=askpass_env, timeout=60,
                                           options=["-o", "PreferredAuthentications=password",
                                                    "-o", "NumberOfPasswordPrompts=1"])
                self.assertEqual((completed.returncode, completed.stdout), (0, marker.encode("ascii") + b"\n"),
                                 completed.stderr[-600:])

                payload = pattern_bytes(32 * 1024, seed=1000 + index)
                with open(os.path.join(workdir, "up.bin"), "wb") as local_file:
                    local_file.write(payload)
                batch_path = os.path.join(workdir, "batch")
                with open(batch_path, "w", encoding="utf-8") as batch_file:
                    batch_file.write("put up.bin /{0}.bin\nget /{0}.bin down.bin\n".format(marker))
                completed = subprocess.run(
                    [SFTP_PATH, "-F", runner.config_path, "-P", str(server.port),
                     "-o", "UserKnownHostsFile={}".format(runner.known_hosts_path),
                     "-o", "GlobalKnownHostsFile={}".format(os.devnull), "-o", "StrictHostKeyChecking=yes",
                     "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
                     "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-i", identity, "-b", batch_path,
                     "{}@{}".format(USERNAME, LOOPBACK)],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=workdir,
                    env=dict(runner_environment(workdir)), timeout=60, check=False,
                    start_new_session=(os.name != "nt"))
                self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
                with open(os.path.join(workdir, "down.bin"), "rb") as back_file:
                    self.assertEqual(back_file.read(), payload)
                if warm_up:
                    os.remove(os.path.join(self.root, "{}.bin".format(marker)))

                completed = runner.run(server, "", identity=identity, input_data=marker.encode("ascii"),
                                       options=["-W", "{}:{}".format(LOOPBACK, self.echo.port)], timeout=60)
                self.assertEqual((completed.returncode, completed.stdout), (0, marker.encode("ascii")),
                                 completed.stderr[-600:])
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
        return


def runner_environment(workdir: str) -> dict:
    """
        The environment of an OpenSSH client process: PATH, HOME pointing at its private directory, and on
        Windows what a program needs to start and use the network.
    """
    rtnval = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": workdir}
    if os.name == "nt":
        for name in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP"):
            if name in os.environ:
                rtnval[name] = os.environ[name]
    return rtnval


# ----------------------------------------------------------------------------------------------------------------


class TestConcurrentClients(StressTestCase):

    def test_concurrent_clients_authenticate_execute_transfer_and_forward(self):
        own_workers = 4 * SCALE
        openssh_workers = 2 * SCALE if OPENSSH_SKIP_REASON is None else 0
        rounds = 2 * SCALE
        workers = own_workers + openssh_workers
        server = self.start_server(config=stress_config(workers))
        self.warm_up(server)
        files_before = len(os.listdir(self.root))
        baseline = self.snapshot()

        def work(index):
            if index < own_workers:
                self.own_session(server, index, rounds)
            else:
                self.openssh_session(server, index, rounds)
            return

        self.run_workers(workers, work, "client", timeout=180.0 * SCALE)
        self.assert_no_errors()
        self.assert_back_to(baseline, server, "after {} concurrent clients".format(workers))
        self.assertEqual(len(os.listdir(self.root)) - files_before, workers * rounds)
        return

    @unittest.skipIf(OPENSSH_SKIP_REASON is not None, OPENSSH_SKIP_REASON or "")
    def test_openssh_clients_alone(self):
        workers = 3 * SCALE
        server = self.start_server(config=stress_config(workers))
        self.warm_up(server)
        baseline = self.snapshot()
        self.run_workers(workers, lambda index: self.openssh_session(server, index, SCALE), "openssh",
                         timeout=120.0 * SCALE)
        self.assert_no_errors()
        self.assert_back_to(baseline, server, "after {} OpenSSH clients".format(workers))
        self.assertEqual(len(os.listdir(self.root)), workers * SCALE)
        return


class TestAbruptDisconnects(StressTestCase):

    def mid_kex(self, server, reset: bool, stage: int):
        peer = RawSocketPeer(server.port)
        try:
            peer.read_line()
            if stage >= 1:
                peer.send(CLIENT_VERSION)
            if stage >= 2:
                data = frame_cleartext(kexinit_payload(["curve25519-sha256"]))
                # Half a KEXINIT.
                peer.send(data[:len(data) // 2])
            if stage >= 3:
                peer.send(data[len(data) // 2:])
                peer.read_packet_cleartext()
        finally:
            abort_socket(peer.sock, reset)
        return

    def mid_auth(self, server, reset: bool):
        from ccai_tests.protocols.ssh.server.serverfixture import RawPeer
        peer = RawPeer(server.port)
        try:
            peer.connect(timeout=30)
            peer.request_userauth_service()
            pkt_fields = [USERNAME, "ssh-connection", "keyboard-interactive", "", ""]
            from ccai.protocols.ssh.sshpacket import SshPacket
            request = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
            for value in pkt_fields:
                request.add_string(value)
            peer.transport.send_packet(request)
            peer.next_message(timeout=30)
        finally:
            abort_socket(peer.transport.sock, reset, shared=True)
            peer.close()
        return

    def mid_exec_transfer(self, server, reset: bool):
        client = self.connect_client(server)
        try:
            channel = client.connection.open_channel("session", timeout=30)
            channel.request_exec("big 8000000", timeout=30)
            received = 0
            deadline = time.monotonic() + 30
            while received < 100000 and time.monotonic() < deadline:
                received += len(channel.recv(65536, timeout=1.0))
            self.assertGreaterEqual(received, 100000)
            abort_socket(client.transport.sock, reset, shared=True)
        finally:
            client.close()
        return

    def mid_sftp_upload(self, server, reset: bool, index: int):
        client = self.connect_client(server)
        remote_name = "upload-{}.bin".format(index)
        try:
            sftp = client.open_sftp()
            handle = sftp.open("/" + remote_name, 0x02 | 0x08 | 0x10)
            chunk = pattern_bytes(32 * 1024, seed=index)
            sftp.write(handle, 0, chunk)
            # Wait on the state itself: the server wrote the first chunk.
            self.assertTrue(wait_until(lambda: os.path.getsize(os.path.join(self.root, remote_name)) > 0, 30))
            stop = threading.Event()

            def keep_writing():
                offset = len(chunk)
                try:
                    while not stop.is_set():
                        sftp.write(handle, offset, chunk)
                        offset += len(chunk)
                except BaseException:
                    # The connection is being torn down under the writer: expected.
                    pass
                return

            writer = threading.Thread(target=keep_writing, name="ccai-s4-sftp-writer-{}".format(index), daemon=True)
            writer.start()
            time.sleep(0.05)
            abort_socket(client.transport.sock, reset, shared=True)
            stop.set()
            writer.join(30)
            self.assertFalse(writer.is_alive(), "the SFTP writer hung after its connection was aborted")
        finally:
            client.close()
        return

    def test_abrupt_disconnects_in_every_phase(self):
        server = self.start_server(config=SshServerConfig(max_connections=16),
                                   aspects=SshServerAspects(auth_timeout=60))
        self.warm_up(server)
        baseline = self.snapshot()

        rounds = 2 * SCALE
        for round_number in range(rounds):
            for reset in (False, True):
                label = "round {} {}".format(round_number, "reset" if reset else "FIN")
                for stage in range(4):
                    with self.subTest(phase="key exchange stage {}".format(stage), case=label):
                        self.mid_kex(server, reset, stage)
                with self.subTest(phase="authentication", case=label):
                    self.mid_auth(server, reset)
                with self.subTest(phase="exec output", case=label):
                    self.mid_exec_transfer(server, reset)
                with self.subTest(phase="sftp upload", case=label):
                    self.mid_sftp_upload(server, reset, round_number * 2 + int(reset))
        self.assert_back_to(baseline, server, "after abrupt disconnects")
        # The server still serves.
        client = self.connect_client(server)
        self.assertEqual(self.execute(client, "echo alive"), (0, "alive\n", ""))
        client.close()
        return

    def test_concurrent_abrupt_disconnects(self):
        workers = 6 * SCALE
        server = self.start_server(config=stress_config(workers),
                                   aspects=SshServerAspects(auth_timeout=60))
        self.warm_up(server)
        baseline = self.snapshot()

        def work(index):
            reset = index % 2 == 0
            kind = index % 3
            if kind == 0:
                self.mid_kex(server, reset, index % 4)
            elif kind == 1:
                self.mid_auth(server, reset)
            else:
                self.mid_exec_transfer(server, reset)
            return

        for _ in range(2):
            self.run_workers(workers, work, "abort", timeout=120.0 * SCALE)
        self.assert_no_errors()
        self.assert_back_to(baseline, server, "after concurrent abrupt disconnects")
        return


class TestLimitsAndShutdown(StressTestCase):

    def refused(self, server) -> bool:
        """
            True if a new connection is refused with SSH_DISCONNECT_TOO_MANY_CONNECTIONS.
        """
        peer = RawSocketPeer(server.port)
        try:
            peer.read_line()
            data = peer.read_until_closed()
        except DISCONNECT_ERRORS:
            data = b""
        finally:
            peer.close()
        disconnects = _disconnects_in(data)
        rtnval = len(disconnects) > 0 and disconnects[-1][0] == sshconstants.SSH_DISCONNECT_TOO_MANY_CONNECTIONS
        return rtnval

    def test_connection_limit_refuses_and_recovers(self):
        limit = 3
        server = self.start_server(config=SshServerConfig(max_connections=limit))
        self.warm_up(server)
        baseline = self.snapshot()

        for cycle in range(3 * SCALE):
            with self.subTest(cycle=cycle):
                clients = [self.connect_client(server) for _ in range(limit)]
                self.assertTrue(wait_until(lambda: len(server.connections) == limit, 10))
                outcomes = []
                outcomes_lock = threading.Lock()

                def attempt(index):
                    result = self.refused(server)
                    with outcomes_lock:
                        outcomes.append(result)
                    return

                self.run_workers(2 * limit, attempt, "refused", timeout=60)
                self.assertEqual(outcomes, [True] * (2 * limit))
                # The clients that got in still work.
                for client in clients:
                    self.assertEqual(self.execute(client, "echo in"), (0, "in\n", ""))
                for client in clients:
                    client.close()
                self.assertTrue(wait_until(lambda: len(server.connections) == 0, SETTLE_TIMEOUT))
                # And the slots are free again.
                client = self.connect_client(server)
                self.assertEqual(self.execute(client, "echo again"), (0, "again\n", ""))
                client.close()
        self.assert_no_errors()
        self.assert_back_to(baseline, server, "after the connection limit cycles")
        return

    def test_server_close_with_busy_clients_returns_no_stragglers(self):
        before_server = self.snapshot()
        workers = 4 * SCALE
        server = self.start_server(config=SshServerConfig(max_connections=workers + 1))
        clients = []
        for index in range(workers):
            client = self.connect_client(server)
            clients.append(client)
            busy = client.connection.open_channel("session", timeout=30)
            busy.request_exec("cat", timeout=30)
            busy.send(b"pending input")
            sftp = client.open_sftp()
            sftp.open("/busy-{}.bin".format(index), 0x02 | 0x08)
            forward = client.connection.open_channel("direct-tcpip", (LOOPBACK, self.echo.port),
                                                     (LOOPBACK, 42000 + index), timeout=30)
            forward.send(b"held open")
        self.assertTrue(wait_until(lambda: len(server.connections) == workers, 10))

        started = time.monotonic()
        remaining = server.close()
        elapsed = time.monotonic() - started
        self.assertEqual(remaining, [], "server.close() returned threads still running")
        self.assertLess(elapsed, 30.0)
        for client in clients:
            self.assertTrue(wait_until(lambda: client.transport.is_active() is False, 15),
                            "a client did not see the server close")
            client.close()
        self.echo.close()

        def extra_threads():
            return [thread for thread in threading.enumerate()
                    if thread.is_alive() and thread not in before_server["threads"]
                    and not is_process_wide_thread(thread) and thread is not threading.current_thread()]

        wait_until(lambda: len(extra_threads()) == 0, SETTLE_TIMEOUT)
        self.assertEqual(extra_threads(), [])
        if before_server["fds"] is not None:
            # The listener, every connection and the echo server (opened in setUp, before the snapshot, and closed
            # above) are gone: at most the descriptors of before the server started remain.
            wait_until(lambda: open_fd_count() <= before_server["fds"], SETTLE_TIMEOUT)
            self.assertLessEqual(open_fd_count(), before_server["fds"])
        return


if __name__ == "__main__":
    unittest.main()
