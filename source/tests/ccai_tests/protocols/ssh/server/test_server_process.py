"""
    W12 S2 matrix (a): our client against our SshServer with the built-in process handler (SshProcessHandler):
    exec with real processes (status, streams, stdin, large output), PTYs and shells through the raw channel API
    (request_pty / invoke_shell / resize_pty), signals and exit signals, the environment allow-list, programs ended
    when their channel or connection closes, and the interactive SshSession.

    The handler runs programs as the user running the tests.  PTY and shell tests need POSIX; on Windows only exec
    without a PTY is served (and tested).
"""

import os
import re
import signal
import subprocess
import sys
import time
import unittest

from unittest import mock

from ccai.protocols.ssh.server import PTY_SUPPORTED

from ccai_tests.protocols.ssh.opensshfixture import pid_is_alive, wait_until
from ccai_tests.protocols.ssh.server.serverfixture import (
    SshServerTestCase,
    channel_read_all,
    channel_read_until,
    pattern_bytes,
)

POSIX_SKIP = "The process handler serves PTYs, shells and POSIX signals on POSIX only (Windows: exec without a PTY)."


def read_until_pattern(channel, pattern: bytes, timeout: float = 20):
    """
        Reads a channel until ``pattern`` matches.

        :returns: The match.
    """
    data = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        match = re.search(pattern, bytes(data))
        if match is not None:
            return match
        if time.monotonic() > deadline:
            raise TimeoutError("{!r} did not match within {} seconds; got {!r}".format(pattern, timeout,
                                                                                     bytes(data[-500:])))
        data.extend(channel.recv(65536, timeout=1.0))


def check_ctrl_c_interrupts_the_foreground_program(testcase: "ProcessTestCase"):
    """
        Runs 'sleep 30' in an interactive PTY shell, types ^C, and checks the shell answers the next line well within
        the 30 seconds.
    """
    server = testcase.start_process_server()
    client = testcase.connect_client(server)
    channel = client.invoke_shell(term="xterm", width=80, height=24)
    testcase.track(channel.close)
    # The foreground job prints the marker itself: the shell makes a job the terminal's foreground process group
    # before it runs, so a ^C typed after the marker reaches the job.  (An 'echo' run by the shell itself would
    # print before 'sleep' is the foreground job, and a ^C in that gap is taken by the shell; seen on macOS.)
    channel.send("sh -c 'echo SLEEPING$((1+1)); exec sleep 30'\n")
    channel_read_until(channel, b"SLEEPING2")
    started = time.monotonic()
    # The terminal turns ^C into SIGINT for the foreground job and echoes it as "^C".
    channel.send(b"\x03")
    channel_read_until(channel, b"^C", timeout=20)
    # The shell then reads the next line.  A line typed while the shell is still handling the interrupt may be
    # discarded, so it is sent again until the shell answers; an answer within the deadline proves 'sleep 30' was
    # interrupted.
    answered = False
    while not answered and time.monotonic() - started < 20:
        channel.send("echo AFTER$((3+3))\n")
        try:
            channel_read_until(channel, b"AFTER6", timeout=2)
            answered = True
        except TimeoutError:
            answered = False
    testcase.assertTrue(answered, "the shell did not answer after ^C")
    testcase.assertLess(time.monotonic() - started, 20)
    channel.send("exit\n")
    testcase.wait_exit(channel)
    return


class ProcessTestCase(SshServerTestCase):

    TEST_TIMEOUT = 90.0

    def wait_exit(self, channel, timeout: float = 20):
        if wait_until(channel.exit_status_ready, timeout) is False:
            raise TimeoutError("No exit status within {} seconds.".format(timeout))
        return


class TestProcessHandlerExec(ProcessTestCase):

    def test_exit_status_and_streams(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        if os.name == "nt":
            status, stdout, _ = self.execute(client, "echo hello")
            self.assertEqual((status, stdout.strip()), (0, "hello"))
            self.assertEqual(self.execute(client, "exit 3")[0], 3)
        else:
            self.assertEqual(self.execute(client, "echo hello; echo oops >&2; exit 3"), (3, "hello\n", "oops\n"))
            self.assertEqual(self.execute(client, "exit 0"), (0, "", ""))
            self.assertEqual(self.execute(client, "no-such-command-ccai-s2")[0], 127)
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_stdin_round_trip_and_eof(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("cat; echo done")
        data = pattern_bytes(3 * 1024 * 1024, seed=4)
        channel.send(data)
        channel.shutdown_write()
        output = channel_read_all(channel, timeout=60)
        self.wait_exit(channel)
        self.assertEqual(output, data + b"done\n")
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_large_output_beyond_the_window(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        status, stdout, _ = self.execute(client, "head -c 6000000 /dev/zero | tr '\\0' x")
        self.assertEqual((status, len(stdout)), (0, 6000000))
        self.assertEqual(set(stdout), {"x"})
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_environment_is_minimal_and_allow_listed(self):
        with mock.patch.dict(os.environ, {"CCAI_SERVER_ONLY": "server-secret"}):
            server = self.start_process_server(environment_allowlist=("CCAI_ALLOWED_*", "LC_ALL"))
        client = self.connect_client(server)
        channel = client.connection.open_channel("session", timeout=20)
        self.track(channel.close)
        channel.update_environment({"CCAI_ALLOWED_ONE": "1", "LC_ALL": "C", "CCAI_REFUSED": "no",
                                    "PATH": "/nowhere"})
        channel.request_exec('printf "%s|%s|%s|%s|%s|%s" "$CCAI_ALLOWED_ONE" "$LC_ALL" "${CCAI_REFUSED-unset}" '
                             '"${CCAI_SERVER_ONLY-unset}" "$HOME" "$SSH_CONNECTION"; [ "$PATH" != /nowhere ]')
        output = channel_read_all(channel).decode("utf-8")
        self.wait_exit(channel)
        values = output.split("|")
        self.assertEqual(values[:4], ["1", "C", "unset", "unset"])
        self.assertTrue(os.path.isdir(values[4]))
        connection = values[5].split()
        self.assertEqual((connection[0], connection[2], connection[3]), ("127.0.0.1", "127.0.0.1",
                                                                         str(server.port)))
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_signal_request_ends_the_program_and_exit_signal_is_reported(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        for signal_name in ("TERM", "INT", "KILL", "HUP", "USR1"):
            with self.subTest(signal=signal_name):
                _, channel, _ = client.exec_command("echo ready; exec sleep 30")
                channel_read_until(channel, b"ready")
                channel.send_signal(signal_name)
                self.wait_exit(channel)
                self.assertEqual(channel.exit_signal, signal_name)
                self.assertEqual(channel.recv_exit_status(), -1)
                self.assertFalse(channel.exit_signal_core_dumped)
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_program_killed_by_a_signal_reports_exit_signal(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        command = "ulimit -c 0; kill -SEGV $$"
        _, channel, _ = client.exec_command(command)
        channel_read_all(channel)
        self.wait_exit(channel)
        # Whether a core is dumped depends on the system (a core_pattern pipe such as systemd-coredump ignores
        # 'ulimit -c 0'), so the flag is compared with the same program run here.  Python 3.12 on macOS has no
        # os.waitid, so the handler cannot tell and reports False there.
        expected_core = False
        if hasattr(os, "waitid"):
            local = subprocess.Popen(["/bin/sh", "-c", command])
            _, wait_status = os.waitpid(local.pid, 0)
            local.returncode = -signal.SIGSEGV
            expected_core = os.WCOREDUMP(wait_status)
        self.assertEqual((channel.exit_signal, channel.exit_signal_core_dumped), ("SEGV", expected_core))
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_closing_the_channel_ends_the_program(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("echo $$; exec sleep 60")
        pid = int(channel_read_until(channel, b"\n").strip())
        channel.close()
        self.assertTrue(wait_until(lambda: not pid_is_alive(pid), 10), "the program outlived its channel")
        return

    @unittest.skipIf(os.name == "nt", POSIX_SKIP)
    def test_program_that_ignores_hangup_is_killed(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("trap '' HUP; echo $$; while :; do sleep 1; done")
        pid = int(channel_read_until(channel, b"\n").strip())
        client.close()
        self.assertTrue(wait_until(lambda: not pid_is_alive(pid), 10), "the program outlived its connection")
        return

    def test_exec_can_be_disabled(self):
        server = self.start_process_server(allow_exec=False)
        client = self.connect_client(server)
        with self.assertRaises(ConnectionError):
            client.connection.open_channel("session", timeout=20).request_exec("echo no")
        return


@unittest.skipIf(not PTY_SUPPORTED, POSIX_SKIP)
class TestProcessHandlerPty(ProcessTestCase):

    def test_exec_with_a_pty_has_a_terminal(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        status, stdout, _ = self.execute(client, "[ -t 0 ] && echo stdin-is-a-tty; echo $TERM; stty size",
                                         pty_params={"term": "xterm", "width": 100, "height": 40})
        self.assertEqual((status, stdout), (0, "stdin-is-a-tty\r\nxterm\r\n40 100\r\n"))
        return

    def test_interactive_shell_with_resize(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        channel = client.invoke_shell(term="xterm", width=120, height=50)
        self.track(channel.close)
        channel.send("stty size; echo MARK$((6*7))\n")
        self.assertIn(b"50 120", channel_read_until(channel, b"MARK42"))
        channel.resize_pty(90, 30)
        channel.send("stty size; echo MARK$((6*8))\n")
        self.assertIn(b"30 90", channel_read_until(channel, b"MARK48"))
        channel.send("exit 3\n")
        self.wait_exit(channel)
        self.assertEqual(channel.recv_exit_status(), 3)
        return

    def test_window_change_signals_the_foreground_program(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        channel = client.invoke_shell(term="xterm", width=80, height=24)
        self.track(channel.close)
        channel.send("trap 'echo WINCH-$(stty size | tr \" \" x)' WINCH; echo READY$((1+1))\n")
        channel_read_until(channel, b"READY2")
        channel.resize_pty(132, 43)
        channel.send("sleep 1; echo DONE$((2+2))\n")
        output = channel_read_until(channel, b"DONE4")
        self.assertIn(b"WINCH-43x132", output)
        return

    def test_terminal_modes_are_applied(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        channel = client.connection.open_channel("session", timeout=20)
        self.track(channel.close)
        # ECHO off and VINTR = ^B.
        channel.request_pty(term="vt100", width=80, height=24, modes={53: 0, 1: 2})
        channel.request_exec("stty -a")
        output = channel_read_all(channel).decode("ascii", errors="replace")
        self.wait_exit(channel)
        self.assertIn("-echo ", output.replace("\r\n", " ") + " ")
        self.assertIn("intr = ^B", output)
        return

    def test_ctrl_c_interrupts_the_foreground_program(self):
        check_ctrl_c_interrupts_the_foreground_program(self)
        return

    def test_signal_request_with_a_pty_and_exit_signal(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        channel = client.connection.open_channel("session", timeout=20)
        self.track(channel.close)
        channel.request_pty(term="xterm")
        channel.request_exec("echo ready; exec sleep 30")
        channel_read_until(channel, b"ready")
        channel.send_signal("TERM")
        self.wait_exit(channel)
        self.assertEqual((channel.exit_signal, channel.recv_exit_status()), ("TERM", -1))
        return

    def test_closing_a_pty_session_ends_the_shell(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        channel = client.invoke_shell(term="xterm")
        self.track(channel.close)
        # The typed line is echoed too; only the shell's answer has digits between the markers.
        channel.send("echo PID=$$=END\n")
        pid = int(read_until_pattern(channel, rb"PID=(\d+)=END").group(1))
        channel.close()
        self.assertTrue(wait_until(lambda: not pid_is_alive(pid), 10), "the shell outlived its channel")
        return

    def test_background_process_holding_the_terminal_does_not_keep_the_session(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        status, stdout, _ = self.execute(client, "sleep 30 & echo started", pty_params={"term": "xterm"},
                                         inactivity_timeout=20)
        self.assertEqual((status, stdout), (0, "started\r\n"))
        return

    @unittest.skipIf(sys.platform == "darwin", "P1 pty/shell: SshSession's interactive start-up is out of step with "
                                               "macOS bash (w12-paramiko-plan.md P1)")
    def test_interactive_session_through_the_agent(self):
        shell = "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"
        server = self.start_process_server(shell=shell, login_shell=True)
        agent = self.new_agent(server)
        with agent.open_session(interactive=True) as session:
            status, stdout, _ = session.run_cmd("echo MARK$((6*7))")
        self.assertEqual(status, 0)
        self.assertIn("MARK42", stdout)
        return


if __name__ == "__main__":
    unittest.main()


@unittest.skipIf(os.name == "nt", POSIX_SKIP)
class TestProcessHandlerResetsSignals(ProcessTestCase):
    """
        The server process ignores SIGINT, as it does when nohup or a service manager starts it that way.  An
        ignored signal survives exec, so the handler resets the signals of every session it starts; otherwise ^C
        and "signal" requests would do nothing.  setUp runs on the main thread, where
        signal handlers can be set; the test methods run in a worker thread.
    """

    def setUp(self):
        previous = signal.signal(signal.SIGINT, signal.SIG_IGN)
        self.addCleanup(signal.signal, signal.SIGINT, previous)
        super().setUp()
        return

    def test_signal_request_reaches_a_program_without_a_pty(self):
        server = self.start_process_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("echo ready; exec sleep 30")
        channel_read_until(channel, b"ready")
        channel.send_signal("INT")
        self.wait_exit(channel)
        self.assertEqual((channel.exit_signal, channel.recv_exit_status()), ("INT", -1))
        return

    @unittest.skipIf(not PTY_SUPPORTED, POSIX_SKIP)
    def test_ctrl_c_reaches_the_foreground_program_of_a_pty_shell(self):
        check_ctrl_c_interrupts_the_foreground_program(self)
        return
