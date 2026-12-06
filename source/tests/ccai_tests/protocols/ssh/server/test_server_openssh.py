"""
    W12 S1/S2 matrix (b): the OpenSSH ``ssh`` client against our SshServer.  Every key exchange method and host
    key algorithm both sides support, publickey logins with each user key type, exec (status, stdout, stderr,
    stdin, large output, re-keying), keepalives, and password and keyboard-interactive logins through SSH_ASKPASS.
    S2: interactive shells with ``-tt`` and the built-in process handler, window changes (ssh under a local
    pseudo-terminal), ^C and exit signals, SetEnv, local forwards (``-L``, ``-N``), remote forwards (``-R``,
    including ``-R 0`` with an allocated port) and ``-J`` through our server as the jump host.

    ``ssh`` runs as a bounded subprocess with an empty config file, generated keys and a known_hosts file in a
    private temporary directory; it never reads ~/.ssh.
"""

import os
import select
import signal
import struct
import subprocess
import time
import unittest

from ccai_tests.protocols.ssh.opensshfixture import LoopbackEchoServer, wait_until

from ccai_tests.protocols.ssh.opensshfixture import find_openssh_tool, run_tool
from ccai_tests.protocols.ssh.server.serverfixture import (
    HOST_KEY_ALGORITHMS,
    HOST_KEY_LABELS,
    KBD_ANSWERS,
    LOOPBACK,
    NEW_PASSWORD,
    PASSWORD,
    SERVER_KEX_ALGORITHMS,
    USERNAME,
    OpenSshClientRunner,
    SshServerTestCase,
    _b64,
    cached_key,
    find_ssh,
    free_port,
    pattern_bytes,
    port_is_closed,
    recv_exactly,
    ssh_query,
)
from ccai.protocols.ssh.sshhostkeys import format_known_hosts_name

SSH_PATH = find_ssh()
SSH_KEYGEN_PATH = find_openssh_tool("ssh-keygen", None)

SKIP_REASON = None
if os.name == "nt":
    SKIP_REASON = "The OpenSSH client tests use POSIX process groups and an SSH_ASKPASS shell script."
elif SSH_PATH is None:
    SKIP_REASON = "The OpenSSH 'ssh' client is not installed."
elif SSH_KEYGEN_PATH is None:
    SKIP_REASON = "OpenSSH 'ssh-keygen' is not installed."


@unittest.skipIf(SKIP_REASON is not None, SKIP_REASON or "")
class OpenSshClientTestCase(SshServerTestCase):

    TEST_TIMEOUT = 180.0

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.ssh_kex = set(ssh_query(SSH_PATH, "kex"))
        cls.ssh_host_key_algorithms = set(ssh_query(SSH_PATH, "HostKeyAlgorithms"))
        return

    def setUp(self):
        super().setUp()
        self.workdir = self.private_dir()
        self.runner = OpenSshClientRunner(SSH_PATH, self.workdir)
        self.user_key = self.generate_user_key("ed25519")
        return

    def generate_user_key(self, key_type: str, bits: str = None) -> str:
        """
            Generates a user key with ssh-keygen and authorizes its public key.

            :returns: The private key path.
        """
        path = os.path.join(self.workdir, "id_{}{}_{}".format(key_type, bits or "", len(os.listdir(self.workdir))))
        arguments = [SSH_KEYGEN_PATH, "-q", "-t", key_type, "-N", "", "-C", "s1-test", "-f", path]
        if bits is not None:
            arguments.extend(["-b", bits])
        run_tool(arguments, timeout=60)
        self.settings.authorized_keys.load(path + ".pub")
        return path

    def run_ssh(self, server, command: str, **kwargs):
        self.runner.write_known_hosts(server)
        kwargs.setdefault("identity", self.user_key)
        rtnval = self.runner.run(server, command, **kwargs)
        return rtnval

    def assert_ran(self, completed, status: int, stdout: bytes, stderr: bytes = b""):
        details = "ssh status {} stderr {!r}".format(completed.returncode, completed.stderr[-600:])
        self.assertEqual(completed.returncode, status, details)
        self.assertEqual(completed.stdout, stdout, details)
        if stderr is not None:
            self.assertEqual(completed.stderr, stderr, details)
        return


class TestOpenSshKexMatrix(OpenSshClientTestCase):

    def _check_matrix(self, host_key_label: str):
        server = self.start_server(host_keys=[cached_key(host_key_label)])
        algorithms = [name for name in HOST_KEY_ALGORITHMS[host_key_label] if name in self.ssh_host_key_algorithms]
        kex_methods = [name for name in SERVER_KEX_ALGORITHMS if name in self.ssh_kex]
        self.assertTrue(len(algorithms) > 0 and len(kex_methods) > 0)
        for host_key_algorithm in algorithms:
            for kex in kex_methods:
                with self.subTest(kex=kex, host_key_algorithm=host_key_algorithm):
                    completed = self.run_ssh(server, "echo {}".format(kex), options=[
                        "-o", "KexAlgorithms={}".format(kex), "-o", "HostKeyAlgorithms={}".format(host_key_algorithm)])
                    self.assert_ran(completed, 0, kex.encode("ascii") + b"\n")
        return

    def test_ed25519_host_key(self):
        self._check_matrix("ssh-ed25519")
        return

    def test_ecdsa_nistp256_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp256")
        return

    def test_ecdsa_nistp384_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp384")
        return

    def test_ecdsa_nistp521_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp521")
        return

    def test_rsa_host_key(self):
        self._check_matrix("ssh-rsa")
        return

    def test_default_negotiation_with_every_host_key(self):
        server = self.start_server(host_keys=[cached_key(label) for label in HOST_KEY_LABELS])
        completed = self.run_ssh(server, "echo default")
        self.assert_ran(completed, 0, b"default\n")
        connection_count = len(self.settings.calls_named("exec"))
        self.assertEqual(connection_count, 1)
        return

    def test_ciphers_and_macs(self):
        server = self.start_server()
        for cipher in ("aes128-ctr", "aes192-ctr", "aes256-ctr"):
            for mac in ("hmac-sha2-256", "hmac-sha2-512"):
                with self.subTest(cipher=cipher, mac=mac):
                    completed = self.run_ssh(server, "echo ok", options=["-o", "Ciphers={}".format(cipher),
                                                                         "-o", "MACs={}".format(mac)])
                    self.assert_ran(completed, 0, b"ok\n")
        return

    def test_unknown_host_key_is_refused_by_the_client(self):
        server = self.start_server()
        self.runner.write_known_hosts(server)
        with open(self.runner.known_hosts_path, "w", encoding="ascii"):
            pass
        completed = self.runner.run(server, "echo no", identity=self.user_key)
        self.assertEqual(completed.returncode, 255)
        self.assertEqual(completed.stdout, b"")
        return


class TestOpenSshAuthentication(OpenSshClientTestCase):

    def test_publickey_with_each_user_key_type(self):
        server = self.start_server()
        for key_type, bits in (("ed25519", None), ("ecdsa", "256"), ("ecdsa", "384"), ("ecdsa", "521"),
                               ("rsa", "3072")):
            with self.subTest(key_type=key_type, bits=bits):
                identity = self.generate_user_key(key_type, bits)
                completed = self.run_ssh(server, "whoami", identity=identity)
                self.assert_ran(completed, 0, USERNAME.encode("ascii") + b"\n")
        return

    def test_publickey_failure(self):
        server = self.start_server()
        stranger = os.path.join(self.workdir, "id_stranger")
        run_tool([SSH_KEYGEN_PATH, "-q", "-t", "ed25519", "-N", "", "-f", stranger], timeout=60)
        completed = self.run_ssh(server, "whoami", identity=stranger)
        self.assertEqual(completed.returncode, 255)
        self.assertIn(b"Permission denied", completed.stderr)
        return

    def test_password_through_askpass(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"password": PASSWORD})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=password",
                                          "-o", "NumberOfPasswordPrompts=1"])
        self.assert_ran(completed, 0, USERNAME.encode("ascii") + b"\n", stderr=None)
        return

    def test_wrong_password_through_askpass(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"password": "wrong-" + PASSWORD})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=password",
                                          "-o", "NumberOfPasswordPrompts=2"])
        self.assertEqual(completed.returncode, 255)
        self.assertIn(b"Permission denied", completed.stderr)
        return

    def test_password_change_through_askpass(self):
        self.settings.password_change = True
        server = self.start_server()
        # OpenSSH asks for the password, then after SSH_MSG_USERAUTH_PASSWD_CHANGEREQ for the old one again
        # and the new one twice.
        askpass = self.runner.write_askpass({"old password": PASSWORD, "new password": NEW_PASSWORD,
                                             "password": PASSWORD})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=password",
                                          "-o", "NumberOfPasswordPrompts=1"])
        self.assert_ran(completed, 0, USERNAME.encode("ascii") + b"\n", stderr=None)
        self.assertEqual(len(self.settings.calls_named("password-change")), 1)
        return

    def test_keyboard_interactive_through_askpass(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"Password": KBD_ANSWERS[0], "Verification code": KBD_ANSWERS[1]})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=keyboard-interactive",
                                          "-o", "KbdInteractiveAuthentication=yes"])
        self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
        self.assertEqual(completed.stdout, USERNAME.encode("ascii") + b"\n")
        return

    def test_keyboard_interactive_failure(self):
        server = self.start_server()
        askpass = self.runner.write_askpass({"Password": "nope", "Verification code": "0"})
        completed = self.run_ssh(server, "whoami", identity=None, batch=False,
                                 env=self.runner.askpass_env(askpass),
                                 options=["-o", "PreferredAuthentications=keyboard-interactive",
                                          "-o", "NumberOfPasswordPrompts=1"])
        self.assertEqual(completed.returncode, 255)
        self.assertEqual(completed.stdout, b"")
        return

    def test_banner_is_shown(self):
        self.settings.banner = "S1 test banner\r\n"
        server = self.start_server()
        completed = self.run_ssh(server, "exit 0", log_level="INFO")
        self.assertEqual(completed.returncode, 0)
        self.assertIn(b"S1 test banner", completed.stderr)
        return


class TestOpenSshExec(OpenSshClientTestCase):

    def test_exit_statuses_and_streams(self):
        server = self.start_server()
        self.assert_ran(self.run_ssh(server, "exit 42"), 42, b"")
        self.assert_ran(self.run_ssh(server, "stderr to-stderr"), 1, b"", b"to-stderr\n")
        self.assert_ran(self.run_ssh(server, "echo hello"), 0, b"hello\n")
        return

    def test_handler_failure_is_status_255_from_the_server(self):
        server = self.start_server()
        completed = self.run_ssh(server, "fail")
        self.assertEqual(completed.returncode, 255)
        return

    def test_large_output(self):
        server = self.start_server()
        size = 8 * 1024 * 1024
        completed = self.run_ssh(server, "big {}".format(size))
        self.assertEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, pattern_bytes(size))
        return

    def test_stdin(self):
        server = self.start_server()
        data = pattern_bytes(3 * 1024 * 1024, seed=3)
        completed = self.run_ssh(server, "cat", input_data=data)
        self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
        self.assertEqual(completed.stdout, data)
        return

    def test_rekeying_initiated_by_openssh(self):
        server = self.start_server()
        size = 2 * 1024 * 1024
        completed = self.run_ssh(server, "big {}".format(size), options=["-o", "RekeyLimit=64K"])
        self.assertEqual(completed.returncode, 0, completed.stderr[-600:])
        self.assertEqual(completed.stdout, pattern_bytes(size))
        return

    def test_rekeying_with_upload(self):
        server = self.start_server()
        data = pattern_bytes(1024 * 1024, seed=5)
        completed = self.run_ssh(server, "count-stdin", input_data=data, options=["-o", "RekeyLimit=32K"])
        self.assert_ran(completed, 0, "{}\n".format(len(data)).encode("ascii"))
        return

    def test_keepalive_is_answered(self):
        server = self.start_server()
        completed = self.run_ssh(server, "sleep 3", options=["-o", "ServerAliveInterval=1",
                                                            "-o", "ServerAliveCountMax=1"])
        self.assert_ran(completed, 0, b"")
        return

    def test_refused_command(self):
        server = self.start_server()
        completed = self.run_ssh(server, "forbidden")
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, b"")
        return

    def test_pty_request_is_refused(self):
        server = self.start_server()
        # S1 serves exec only.  OpenSSH treats a refused PTY as fatal when one is forced with -tt.
        completed = self.run_ssh(server, "echo nopty", options=["-tt"], log_level="INFO")
        self.assertIn(b"PTY allocation request failed", completed.stderr)
        self.assertEqual(completed.returncode, 255)
        return


class OpenSshS2TestCase(OpenSshClientTestCase):
    """
        Helpers for long-running ssh processes (forwards) and ssh under a local pseudo-terminal.
    """

    def ssh_arguments(self, server, options=(), log_level: str = "ERROR", tty: str = "-T"):
        """
            The fixture's ssh command line without the destination and command.
        """
        self.runner.write_known_hosts(server)
        rtnval = [SSH_PATH, "-F", self.runner.config_path, "-p", str(server.port),
                  "-o", "UserKnownHostsFile={}".format(self.runner.known_hosts_path),
                  "-o", "GlobalKnownHostsFile={}".format(os.devnull), "-o", "StrictHostKeyChecking=yes",
                  "-o", "LogLevel={}".format(log_level), "-o", "ConnectTimeout=10", "-o", "BatchMode=yes",
                  "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ControlMaster=no",
                  "-i", self.user_key, tty]
        rtnval.extend(options)
        return rtnval

    def ssh_env(self):
        rtnval = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": self.workdir, "TERM": "xterm"}
        return rtnval

    def start_ssh(self, arguments) -> subprocess.Popen:
        """
            Starts ssh in the background with its stderr in a file; it is ended at the end of the test.
        """
        stderr_path = os.path.join(self.workdir, "ssh-stderr-{}".format(len(os.listdir(self.workdir))))
        stderr_file = open(stderr_path, "wb")
        self.track(stderr_file.close)
        process = subprocess.Popen(arguments, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=stderr_file, env=self.ssh_env(), start_new_session=True)
        process.stderr_path = stderr_path
        self.track(lambda: self.stop_process(process))
        return process

    @staticmethod
    def stop_process(process: subprocess.Popen):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(10)
        return

    @staticmethod
    def read_stderr(process) -> str:
        with open(process.stderr_path, "rb") as stderr_file:
            rtnval = stderr_file.read().decode("utf-8", errors="replace")
        return rtnval

    def wait_listening(self, port: int, process: subprocess.Popen, timeout: float = 20):
        listening = wait_until(lambda: not port_is_closed(port) or process.poll() is not None, timeout)
        self.assertTrue(listening and process.poll() is None,
                        "ssh did not listen on {}: {}".format(port, self.read_stderr(process)[-600:]))
        return

    @staticmethod
    def echo_through(port: int, payload: bytes) -> bytes:
        with socket_connection(port) as forwarded:
            forwarded.sendall(payload)
            rtnval = recv_exactly(forwarded, len(payload))
        return rtnval

    def wait_connection_threads_end(self, server, timeout: float = 15):
        ended = wait_until(lambda: all(len(connection.threads()) == 0 for connection in server.connections) and
                           len(server.connections) == 0, timeout)
        self.assertTrue(ended, [connection.threads() for connection in server.connections])
        return


def socket_connection(port: int):
    import socket
    rtnval = socket.create_connection((LOOPBACK, port), timeout=20)
    return rtnval


class LocalPty:
    """
        A local pseudo-terminal for running ssh as if a user typed into it.
    """

    def __init__(self, rows: int, columns: int):
        import pty
        self.master, self.slave = pty.openpty()
        self.resize(rows, columns)
        return

    def resize(self, rows: int, columns: int):
        import fcntl
        import termios
        fcntl.ioctl(self.slave if self.slave is not None else self.master, termios.TIOCSWINSZ,
                    struct.pack("HHHH", rows, columns, 0, 0))
        return

    def spawn(self, arguments, env) -> subprocess.Popen:
        process = subprocess.Popen(arguments, stdin=self.slave, stdout=self.slave, stderr=self.slave, env=env,
                                   start_new_session=True)
        os.close(self.slave)
        self.slave = None
        return process

    def read_until(self, marker: bytes, timeout: float = 20) -> bytes:
        data = bytearray()
        deadline = time.monotonic() + timeout
        while marker not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("{!r} not seen; got {!r}".format(marker, bytes(data[-400:])))
            ready, _, _ = select.select([self.master], [], [], min(remaining, 1.0))
            if ready:
                try:
                    chunk = os.read(self.master, 65536)
                except OSError:
                    chunk = b""
                if len(chunk) == 0:
                    raise EOFError("ssh ended before {!r}; got {!r}".format(marker, bytes(data[-400:])))
                data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def write(self, data: bytes):
        os.write(self.master, data)
        return

    def drain_until_exit(self, process: subprocess.Popen, timeout: float = 20) -> int:
        """
            Reads (and discards) the terminal's output until ``process`` exits, so it never blocks writing to it.

            :returns: The exit code.
        """
        deadline = time.monotonic() + timeout
        while process.poll() is None and time.monotonic() < deadline:
            ready, _, _ = select.select([self.master], [], [], 0.2)
            if ready:
                try:
                    os.read(self.master, 65536)
                except OSError:
                    # The terminal hung up (ssh closed it); wait for the exit.
                    break
        rtnval = process.wait(max(1.0, deadline - time.monotonic()))
        return rtnval

    def close(self):
        for fd in (self.master, self.slave):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        self.master = None
        self.slave = None
        return


class TestOpenSshInteractive(OpenSshS2TestCase):
    """
        The built-in process handler (real processes) driven by ssh.
    """

    def test_tty_shell_over_a_pipe(self):
        server = self.start_process_server()
        completed = self.run_ssh(server, "", options=["-tt"], input_data=b"stty size; echo MARK$((6*7)); exit 5\n")
        self.assertEqual(completed.returncode, 5, completed.stderr[-600:])
        self.assertIn(b"MARK42", completed.stdout)
        # Without a local terminal ssh asks for a 0x0 terminal.
        self.assertIn(b"0 0\r\n", completed.stdout)
        return

    def test_shell_without_a_tty(self):
        server = self.start_process_server()
        completed = self.run_ssh(server, "", input_data=b"echo no-tty; [ -t 0 ] || echo really; exit 2\n")
        self.assert_ran(completed, 2, b"no-tty\nreally\n", stderr=None)
        return

    def test_exec_with_tty_terminal_size_and_window_change(self):
        server = self.start_process_server()
        local = LocalPty(40, 100)
        self.track(local.close)
        arguments = self.ssh_arguments(server, tty="-tt") + ["{}@{}".format(USERNAME, LOOPBACK),
                                                             "stty size; echo READY$((1+1)); read line; stty size; "
                                                             "echo END$((2+2)); read line; exit 7"]
        process = local.spawn(arguments, self.ssh_env())
        self.track(lambda: self.stop_process(process))
        self.assertIn(b"40 100", local.read_until(b"READY2"))

        local.resize(30, 90)
        process.send_signal(signal.SIGWINCH)

        ptys = []

        def resized():
            channels = [channel for connection in server.connections if connection.connection_layer is not None
                        for channel in list(connection.connection_layer.channels.values())]
            ptys[:] = [channel.pty for channel in channels if channel.pty is not None]
            return any((pty.height, pty.width) == (30, 90) for pty in ptys)

        self.assertTrue(wait_until(resized, 10), "no window-change reached the server")
        # ssh sent the local terminal's modes (RFC 4254 section 8), for example ECHO (53) on.
        self.assertEqual(ptys[0].modes.get(53), 1)
        self.assertGreater(len(ptys[0].modes), 10)
        local.write(b"\r")
        # The command waits for one more line after END4, so ssh is still running while it is read.
        self.assertIn(b"30 90", local.read_until(b"END4"))
        local.write(b"\r")
        self.assertEqual(local.drain_until_exit(process), 7)
        return

    def test_ctrl_c_through_the_tty_ends_the_command_with_exit_signal(self):
        server = self.start_process_server()
        local = LocalPty(24, 80)
        self.track(local.close)
        arguments = self.ssh_arguments(server, tty="-tt") + [
            "{}@{}".format(USERNAME, LOOPBACK), "echo SLEEPING$((1+1)); exec sleep 60"]
        process = local.spawn(arguments, self.ssh_env())
        self.track(lambda: self.stop_process(process))
        local.read_until(b"SLEEPING2")
        started = time.monotonic()
        # ^C is plain channel data: the server's terminal turns it into SIGINT (no signal request is sent).
        local.write(b"\x03")
        # ssh reports a signal death as status 255; the server sent exit-signal INT (what ssh prints of it is not
        # checked: the pseudo-terminal's last output can be lost when ssh exits).
        self.assertEqual(local.drain_until_exit(process), 255)
        self.assertLess(time.monotonic() - started, 20)
        self.assertTrue(wait_until(lambda: len(self.settings.calls_named("program-result")) == 1, 10))
        self.assertEqual(self.settings.calls_named("program-result")[0].signal_name, "INT")
        return

    def test_exit_signal_is_received(self):
        server = self.start_process_server()
        completed = self.run_ssh(server, "kill -TERM $$", options=["-v"], log_level="DEBUG")
        self.assertEqual(completed.returncode, 255)
        self.assertIn(b"rtype exit-signal", completed.stderr)
        return

    def test_set_env_is_allow_listed(self):
        server = self.start_process_server(environment_allowlist=("CCAI_TEST_*",))
        completed = self.run_ssh(server, 'printf "%s|%s" "$CCAI_TEST_VALUE" "${CCAI_OTHER-unset}"',
                                 options=["-o", "SetEnv=CCAI_TEST_VALUE=from-ssh CCAI_OTHER=refused"])
        self.assert_ran(completed, 0, b"from-ssh|unset")
        return

    def test_pty_and_shell_through_the_python_handler(self):
        self.settings.allow_pty = True
        self.settings.allow_shell = True
        server = self.start_server()
        completed = self.run_ssh(server, "", options=["-tt"], input_data=b"size\nexit 9\n", env={"TERM": "xterm"})
        self.assertEqual(completed.returncode, 9, completed.stderr[-600:])
        self.assertIn(b"0 0 0 0", completed.stdout)
        pty = self.settings.calls_named("pty")[0]
        # Without a local terminal ssh sends no terminal modes (see the window-change test for them).
        self.assertEqual((pty.term, pty.modes), ("xterm", {}))
        return


class TestOpenSshForwarding(OpenSshS2TestCase):

    def setUp(self):
        super().setUp()
        self.echo = LoopbackEchoServer()
        self.track(self.echo.close)
        return

    def test_local_forward_with_forward_only_session(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        local_port = free_port()
        process = self.start_ssh(self.ssh_arguments(server, ["-N", "-o", "ExitOnForwardFailure=yes", "-L",
                                                             "{}:{}:{}".format(local_port, LOOPBACK,
                                                                               self.echo.port)])
                                 + ["{}@{}".format(USERNAME, LOOPBACK)])
        self.wait_listening(local_port, process)
        for index in range(3):
            payload = pattern_bytes(512 * 1024, seed=index)
            self.assertEqual(self.echo_through(local_port, payload), payload)
        # -N opens no session.
        self.assertEqual(self.settings.calls_named("channel-open"), [])
        self.stop_process(process)
        self.wait_connection_threads_end(server)
        return

    def test_local_forward_to_an_unapproved_destination(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        local_port = free_port()
        process = self.start_ssh(self.ssh_arguments(server, ["-N", "-L", "{}:{}:{}".format(local_port, LOOPBACK,
                                                                                         free_port())],
                                                    log_level="INFO")
                                 + ["{}@{}".format(USERNAME, LOOPBACK)])
        self.wait_listening(local_port, process)
        with socket_connection(local_port) as forwarded:
            self.assertEqual(forwarded.recv(10), b"")
        self.assertTrue(wait_until(lambda: "administratively prohibited" in self.read_stderr(process), 10),
                        self.read_stderr(process))
        return

    def test_remote_forward_with_an_allocated_port(self):
        self.settings.allow_forward = True
        server = self.start_server()
        process = self.start_ssh(self.ssh_arguments(server, ["-N", "-o", "ExitOnForwardFailure=yes", "-R",
                                                             "0:{}:{}".format(LOOPBACK, self.echo.port)],
                                                    log_level="INFO")
                                 + ["{}@{}".format(USERNAME, LOOPBACK)])
        self.assertTrue(wait_until(lambda: len(server.connections) > 0 and
                                   len(server.connections[0].port_forwards()) == 1, 20), self.read_stderr(process))
        _, port = server.connections[0].port_forwards()[0]
        self.assertTrue(wait_until(lambda: "Allocated port {}".format(port) in self.read_stderr(process), 10))
        payload = pattern_bytes(3 * 1024 * 1024, seed=21)
        self.assertEqual(self.echo_through(port, payload), payload)
        # ssh sent "localhost", the default bind address; the default policy listens on loopback.
        self.assertEqual(self.settings.calls_named("tcpip-forward"), [("localhost", 0)])
        self.stop_process(process)
        self.wait_connection_threads_end(server)
        self.assertTrue(port_is_closed(port))
        return

    def test_remote_forward_with_an_explicit_port(self):
        self.settings.allow_forward = True
        server = self.start_server()
        port = free_port()
        process = self.start_ssh(self.ssh_arguments(server, ["-N", "-o", "ExitOnForwardFailure=yes", "-R",
                                                             "{}:{}:{}:{}".format(LOOPBACK, port, LOOPBACK,
                                                                                  self.echo.port)])
                                 + ["{}@{}".format(USERNAME, LOOPBACK)])
        self.wait_listening(port, process)
        self.assertEqual(self.echo_through(port, b"remote forward"), b"remote forward")
        self.stop_process(process)
        self.assertTrue(wait_until(lambda: port_is_closed(port), 10))
        return

    def test_remote_forward_refused_without_approval(self):
        server = self.start_server()
        completed = self.run_ssh(server, "echo unreachable", options=["-o", "ExitOnForwardFailure=yes", "-R",
                                                                       "0:{}:{}".format(LOOPBACK, self.echo.port)])
        self.assertEqual(completed.returncode, 255)
        self.assertIn(b"remote port forwarding failed", completed.stderr)
        return

    def test_jump_host(self):
        target = self.start_server()
        self.settings.allow_direct = [(LOOPBACK, target.port)]
        jump = self.start_server()
        # -J runs a second ssh for the jump that reads only the config file, so everything goes there.
        known_hosts = os.path.join(self.workdir, "known_hosts_jump")
        with open(known_hosts, "w", encoding="ascii") as known_hosts_file:
            for server in (jump, target):
                for key in server.host_keys:
                    known_hosts_file.write("{} {} {}\n".format(format_known_hosts_name(LOOPBACK, server.port),
                                                               key.get_name(), _b64(key.as_bytes())))
        config_path = os.path.join(self.workdir, "ssh_config_jump")
        with open(config_path, "w", encoding="ascii") as config_file:
            config_file.write("\n".join([
                "Host {}".format(LOOPBACK), "  User {}".format(USERNAME), "  IdentityFile {}".format(self.user_key),
                "  IdentitiesOnly yes", "  IdentityAgent none", "  BatchMode yes", "  StrictHostKeyChecking yes",
                "  UserKnownHostsFile {}".format(known_hosts), "  GlobalKnownHostsFile {}".format(os.devnull),
                "  LogLevel ERROR", "  ControlMaster no", ""]))
        completed = subprocess.run([SSH_PATH, "-F", config_path, "-J", "{}@{}:{}".format(USERNAME, LOOPBACK, jump.port),
                                    "-p", str(target.port), LOOPBACK, "echo through-the-jump"],
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   env=self.ssh_env(), timeout=60, check=False, start_new_session=True)
        self.assert_ran(completed, 0, b"through-the-jump\n", stderr=None)
        self.assertEqual(self.settings.calls_named("direct-tcpip")[0][0], (LOOPBACK, target.port))
        return


if __name__ == "__main__":
    unittest.main()
