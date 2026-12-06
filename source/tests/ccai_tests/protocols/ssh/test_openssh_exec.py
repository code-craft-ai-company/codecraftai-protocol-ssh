"""
    W12 P0: commands against a real OpenSSH server (see ``opensshfixture.py``): exit codes and signals, stdout and
    stderr completeness and separation, large output (window and flow control), the command's environment, stdin,
    PTYs and interactive shells.

    Each test is written against the current client.  A test of something the client lacks is an expected failure
    whose docstring names the P1 item that closes it (w12-paramiko-plan.md).
"""
import sys
import time
import unittest

from ccai_tests.protocols.ssh.opensshfixture import ACCEPTED_ENV_PREFIX, OpenSshTestCase, bounded_by, wait_until

# A POSIX shell loop that writes numbered lines to stdout and stderr in turn.
INTERLEAVED_COMMAND = 'i=0; while [ $i -lt 2000 ]; do echo out$i; echo err$i >&2; i=$((i+1)); done'


def numbered_lines(count: int, prefix: str = "", start: int = 0) -> str:
    """
        The text 'seq -f %.0f' or INTERLEAVED_COMMAND prints: one numbered line per number.
    """
    rtnval = "".join("{}{}\n".format(prefix, number) for number in range(start, start + count))
    return rtnval


class TestOpenSshExec(OpenSshTestCase):
    """
        Exec requests on one connection: status, signal, output streams and the environment.
    """

    def setUp(self):
        super().setUp()
        self.client = self.connect()
        return

    def test_exit_codes_are_reported(self):
        for code in (0, 1, 2, 7, 127, 255):
            status, stdout, stderr = self.execute(self.client, "exit {}".format(code))
            self.assertEqual((status, stdout, stderr), (code, "", ""), "exit {}".format(code))
        return

    def test_failing_command_reports_status_and_stderr(self):
        status, stdout, stderr = self.execute(self.client, "ls /nonexistent-ccai-test-path")

        self.assertNotEqual(status, 0)
        self.assertEqual(stdout, "")
        self.assertIn("nonexistent-ccai-test-path", stderr)
        return

    def test_exit_signal_is_reported(self):
        _, channel, _ = self.client.exec_command("kill -TERM $$")

        output = self.read_channel(channel)
        self.wait_for_exit(channel)

        self.assertEqual(output, b"")
        self.assertEqual(channel.exit_signal, "TERM")
        self.assertEqual(channel.recv_exit_status(), -1)
        return

    def test_stdout_and_stderr_are_complete_and_separate(self):
        status, stdout, stderr = self.execute(self.client, INTERLEAVED_COMMAND)

        self.assertEqual(status, 0)
        self.assertEqual(stdout, numbered_lines(2000, "out"))
        self.assertEqual(stderr, numbered_lines(2000, "err"))
        return

    @bounded_by(120)
    def test_large_stdout_is_complete(self):
        # About 6.9 MB: many times the 1 MiB window the client grants, so it only arrives if the client keeps
        # giving the window back as it reads.
        status, stdout, stderr = self.execute(self.client, "seq -f %.0f 1 1000000", inactivity_timeout=60)

        self.assertEqual(status, 0)
        self.assertEqual(stderr, "")
        self.assertEqual(len(stdout), len(numbered_lines(1000000, start=1)))
        self.assertEqual(stdout, numbered_lines(1000000, start=1))
        return

    @bounded_by(120)
    def test_large_stdout_and_stderr_together_are_complete(self):
        # Both streams share one channel window (RFC 4254 section 5.2).
        status, stdout, stderr = self.execute(self.client, "seq 1 400000 >&2 & seq 1 400000; wait",
                                              inactivity_timeout=60)

        self.assertEqual(status, 0)
        self.assertEqual(stdout, numbered_lines(400000, start=1))
        self.assertEqual(stderr, numbered_lines(400000, start=1))
        return

    @bounded_by(120)
    def test_slow_reader_is_flow_controlled(self):
        _, channel, _ = self.client.exec_command("seq -f %.0f 1 1000000")

        # Nothing is read for a while: the server must stop at the window the client granted.
        wait_until(lambda: channel.local_window <= 0, 5)
        time.sleep(1)
        self.assertGreaterEqual(channel.local_window, 0, "the server overran the channel window")

        output = self.read_channel(channel, timeout=60)
        self.wait_for_exit(channel)

        self.assertEqual(output.decode("ascii"), numbered_lines(1000000, start=1))
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    def test_command_environment(self):
        status, stdout, _ = self.execute(self.client, 'printf "%s|%s|%s" "$USER" "$HOME" "$SSH_CONNECTION"')

        self.assertEqual(status, 0)
        user, home, connection = stdout.split("|")
        self.assertEqual(user, self.server.username)
        if self.server.home is not None:
            self.assertEqual(home, self.server.home)
        fields = connection.split()
        self.assertEqual(fields[0], "127.0.0.1")
        self.assertEqual(fields[2:], ["127.0.0.1", str(self.server.port)])
        return

    @unittest.expectedFailure
    def test_environment_variables_are_sent(self):
        """
            P1 other: exec_command(environment=...) is accepted but no "env" request is sent (sshd accepts
            CCAI_TEST_* here with AcceptEnv).
        """
        name = ACCEPTED_ENV_PREFIX + "VALUE"
        _, channel, _ = self.client.exec_command('printf %s "${}"'.format(name), environment={name: "from-client"})

        output = self.read_channel(channel)
        self.wait_for_exit(channel)

        self.assertEqual(output, b"from-client")
        return

    def test_many_sessions_one_after_another_on_one_connection(self):
        # More than sshd's default MaxSessions (10): each closed channel must really be released on both sides.
        for index in range(25):
            status, stdout, _ = self.execute(self.client, "echo {}".format(index))
            self.assertEqual((status, stdout), (0, "{}\n".format(index)))
        return

    def test_concurrent_sessions_on_one_connection(self):
        channels = []
        for index in range(5):
            _, channel, _ = self.client.exec_command("sleep 1; echo {}".format(index))
            channels.append(channel)

        for index, channel in enumerate(channels):
            self.assertEqual(self.read_channel(channel), "{}\n".format(index).encode("ascii"))
            self.wait_for_exit(channel)
            self.assertEqual(channel.recv_exit_status(), 0)
        return


class TestOpenSshChannelRequests(OpenSshTestCase):
    """
        W12 S2 matrix (d): the channel APIs S2 added to the client (set_environment_variable, update_environment,
        send_signal) against sshd.
    """

    def setUp(self):
        super().setUp()
        self.client = self.connect()
        return

    def test_environment_variables_through_the_channel(self):
        name = ACCEPTED_ENV_PREFIX + "VALUE"
        other = ACCEPTED_ENV_PREFIX + "OTHER"
        channel = self.client.connection.open_channel("session", timeout=20)
        channel.set_environment_variable(name, "from-client")
        channel.update_environment({other: "second", "CCAI_NOT_ACCEPTED": "dropped"})
        channel.request_exec('printf "%s|%s|%s" "${}" "${}" "${{CCAI_NOT_ACCEPTED-unset}}"'.format(name, other))

        output = self.read_channel(channel)
        self.wait_for_exit(channel)

        # sshd ignores variables outside AcceptEnv (the requests want no reply).
        self.assertEqual(output, b"from-client|second|unset")
        return

    def test_signal_request(self):
        _, channel, _ = self.client.exec_command("echo started; exec sleep 30")
        self.assertEqual(channel.recv(64, timeout=20), b"started\n")
        started = time.monotonic()
        channel.send_signal("TERM")

        self.wait_for_exit(channel)

        self.assertEqual(channel.exit_signal, "TERM")
        self.assertLess(time.monotonic() - started, 20)
        return


class TestOpenSshStdin(OpenSshTestCase):
    """
        Data sent to a command's standard input.
    """

    def setUp(self):
        super().setUp()
        self.client = self.connect()
        return

    def test_stdin_through_the_execute_helper(self):
        status, stdout, stderr = self.execute(self.client, "cat", input="line one\nline two\n")

        self.assertEqual((status, stdout, stderr), (0, "line one\nline two\n", ""))
        return

    @bounded_by(120)
    def test_large_stdin_is_flow_controlled(self):
        # 4 MiB: more than the 2 MiB window sshd grants, so it only arrives if the client honours the window.
        data = b"0123456789abcdef" * (256 * 1024)

        status, stdout, _ = self.execute(self.client, "wc -c", input=data, inactivity_timeout=60)

        self.assertEqual(status, 0)
        self.assertEqual(stdout.strip(), str(len(data)))
        return

    def test_stdin_on_an_exec_channel(self):
        _, channel, _ = self.client.exec_command("cat")

        channel.send(b"through the channel\n")
        channel.shutdown_write()

        self.assertEqual(self.read_channel(channel), b"through the channel\n")
        self.wait_for_exit(channel)
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    @unittest.expectedFailure
    def test_stdin_from_exec_command(self):
        """
            P1 stdin: exec_command() returns ``None`` for stdin (and for stderr) instead of paramiko's file
            objects, so the paramiko way of writing to a command does not work.
        """
        stdin, stdout, stderr = self.client.exec_command("cat")

        stdin.write("written to stdin\n")
        stdin.channel.shutdown_write()

        self.assertEqual(stdout.read(), b"written to stdin\n")
        self.assertEqual(stderr.read(), b"")
        return

    @unittest.expectedFailure
    def test_agent_run_cmd_with_stdin(self):
        """
            P1 stdin: SshAgent.run_cmd() has no 'stdin' parameter (interop 1.7.0 run_cmd(stdin=)).
        """
        agent = self.new_agent()

        status, stdout, _ = agent.run_cmd("cat", stdin="secret\n")

        self.assertEqual((status, stdout), (0, "secret\n"))
        return


class TestOpenSshPtyAndShell(OpenSshTestCase):
    """
        Pseudo-terminals and interactive shells.
    """

    def setUp(self):
        super().setUp()
        self.client = self.connect()
        return

    def read_until(self, channel, marker: bytes, timeout: float = 20) -> bytes:
        """
            Reads a shell channel until ``marker`` appears.

            :raises: TimeoutError if it does not appear in time.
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
                raise EOFError("The shell ended before {!r} appeared; got {!r}".format(marker, bytes(data[-500:])))
            data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def test_exec_with_a_pty_has_a_terminal(self):
        status, stdout, _ = self.execute(self.client, "[ -t 0 ] && echo stdin-is-a-tty; echo $TERM; stty size",
                                         pty_params={"term": "xterm", "width": 100, "height": 40})

        self.assertEqual(status, 0)
        # The terminal turns each newline into CR LF.
        self.assertEqual(stdout, "stdin-is-a-tty\r\nxterm\r\n40 100\r\n")
        return

    def test_exec_without_a_pty_has_no_terminal(self):
        status, stdout, _ = self.execute(self.client, "[ -t 0 ] || echo no-tty")

        self.assertEqual((status, stdout), (0, "no-tty\n"))
        return

    def test_interactive_shell(self):
        channel = self.client.invoke_shell(term="xterm", width=120, height=50)
        self.track(channel.close)

        # The command is echoed as typed; only the shell's answer contains the evaluated marker.
        channel.send("stty size; echo MARK$((6*7))\n")
        output = self.read_until(channel, b"MARK42")
        self.assertIn(b"50 120", output)

        channel.resize_pty(90, 30)
        channel.send("stty size; echo MARK$((6*8))\n")
        output = self.read_until(channel, b"MARK48")
        self.assertIn(b"30 90", output)

        channel.send("exit 3\n")
        self.wait_for_exit(channel, timeout=20)
        self.assertEqual(channel.recv_exit_status(), 3)
        return

    # P1 pty/shell: SshSession's interactive start-up stops at the first prompt it sees and does not resynchronise
    # with the shell.  With macOS bash a second prompt follows, so every reply after it is read one prompt early
    # (seen on the macos-latest runner: the 'echo $?' read received the command's output too).  P1 replaces the
    # start-up with a marker handshake; the test then runs on macOS too.
    @unittest.skipIf(sys.platform == "darwin", "P1 pty/shell: interactive start-up is out of step with macOS bash")
    def test_interactive_session_through_the_agent(self):
        agent = self.new_agent()

        with agent.open_session(interactive=True) as session:
            status, stdout, _ = session.run_cmd("echo MARK$((6*7))")

        self.assertEqual(status, 0)
        self.assertIn("MARK42", stdout)
        return

    @unittest.expectedFailure
    def test_paramiko_style_shell_channel(self):
        """
            P1 pty/shell: interop drives interactive sessions as transport.open_session(timeout=...),
            channel.get_pty(), channel.invoke_shell() and channel.sendall(); the client offers invoke_shell() and
            request_pty() / request_shell() instead, and no Transport.open_session().
        """
        channel = self.client.get_transport().open_session(timeout=20)
        self.track(channel.close)
        channel.get_pty()
        channel.invoke_shell()
        channel.sendall("echo MARK$((6*7))\n")

        self.assertIn(b"MARK42", self.read_until(channel, b"MARK42"))
        return


if __name__ == '__main__':
    unittest.main()
