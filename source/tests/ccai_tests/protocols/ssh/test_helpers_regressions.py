import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from ccai.errors.exceptions import ProtocolError, UnExpectedSessionClosureError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh import sshhelpers
from ccai.protocols.ssh.sshconnection import SshConnection
from ccai.protocols.ssh.sshconst import INTERACTIVE_PROMPT_BYTES
from ccai.protocols.ssh.sshhelpers import (
    primitive_list_directory,
    primitive_parse_directory_listing,
    redecode_output,
    ssh_execute_command,
    ssh_execute_command_in_channel
)
from ccai.protocols.ssh.sshpacket import SshPacket

from ccai_tests.protocols.ssh.fakepeertransport import FakePeerTransport, PEER_CHANNEL_BASE

# What bash 5.1 and later writes around each command line on a terminal (bracketed paste mode on / off).
PASTE_ON = b"\x1b[?2004h"
PASTE_OFF = b"\x1b[?2004l"


class ScriptedShellTransport(FakePeerTransport):
    """
        A :class:`FakePeerTransport` that also plays an interactive shell: when the client writes a command
        line to a channel, the scripted reply for that line is delivered to the channel.
    """

    def __init__(self):
        super().__init__()
        # command line (without the newline) -> the bytes the shell answers with
        self.shell_replies = {}
        self.commands = []
        return

    def send_packet(self, pkt: SshPacket):
        super().send_packet(pkt)

        if pkt.message_id == sshconstants.SSH_MSG_CHANNEL_DATA:
            pkt._position = 0
            recipient = pkt.get_uint32()
            command = pkt.get_string().decode().rstrip("\n")
            self.commands.append(command)
            reply = self.shell_replies.get(command)
            if reply is not None:
                self.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, recipient - PEER_CHANNEL_BASE, reply)
        return


def exit_status_body(status: int) -> bytes:
    pkt = SshPacket()
    pkt.add_string("exit-status")
    pkt.add_boolean(False)
    pkt.add_uint32(status)
    return bytes(pkt.payload)


class TestExecuteCommandRegressions(unittest.TestCase):

    def setUp(self):
        self.transport = FakePeerTransport()
        self.connection = SshConnection(self.transport)
        self.transport.connection = self.connection

        self.ssh_client = MagicMock()
        self.ssh_client.connection = self.connection
        self.ssh_client.get_transport.return_value = self.transport
        self.timers = []
        return

    def tearDown(self):
        for timer in self.timers:
            timer.cancel()
            timer.join(timeout=5)
        return

    def later(self, delay: float, function, *args):
        timer = threading.Timer(delay, function, args=args)
        timer.daemon = True
        self.timers.append(timer)
        timer.start()
        return

    def test_output_that_arrives_after_the_exit_status_is_not_dropped(self):
        # MYT-153: the exit status may overtake the last of the output; only EOF / close ends the output.
        def finish_command(local_id: int):
            self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, local_id, b"second half\n")
            self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_EOF, local_id)
            self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, local_id)
            return

        def play_command(local_id: int, request_type: str):
            if request_type == "exec":
                self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, local_id, b"first half\n")
                self.transport.dispatch_raw(sshconstants.SSH_MSG_CHANNEL_REQUEST, local_id, exit_status_body(0))
                # The rest of the output is still on its way when the status is already known.
                self.later(0.4, finish_command, local_id)
            return

        self.transport.request_handler = play_command

        status, stdout, stderr = ssh_execute_command(self.ssh_client, "some-command", inactivity_timeout=5,
                                                     inactivity_interval=0.05)

        self.assertEqual(status, 0)
        self.assertEqual(stdout, "first half\nsecond half\n")
        self.assertEqual(stderr, "")
        return

    def test_output_that_is_not_valid_utf8_does_not_raise(self):
        # MYT-345 (interop) mirrored: 'surrogateescape' keeps the undecodable bytes.
        raw_output = b"caf\xe9 \xff\xfe ok\n"

        def play_command(local_id: int, request_type: str):
            if request_type == "exec":
                self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, local_id, raw_output)
                self.transport.dispatch_raw(sshconstants.SSH_MSG_CHANNEL_REQUEST, local_id, exit_status_body(0))
                self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_EOF, local_id)
                self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_CLOSE, local_id)
            return

        self.transport.request_handler = play_command

        status, stdout, _ = ssh_execute_command(self.ssh_client, "some-command", inactivity_timeout=5,
                                                inactivity_interval=0.05)

        self.assertEqual(status, 0)
        self.assertEqual(stdout.encode("utf-8", "surrogateescape"), raw_output)
        self.assertEqual(redecode_output(stdout, "replace"), "caf� �� ok\n")
        self.assertEqual(redecode_output(stdout, "surrogateescape"), stdout)
        with self.assertRaises(UnicodeDecodeError):
            redecode_output(stdout, "strict")
        return


class TestInteractiveCommandRegressions(unittest.TestCase):

    def setUp(self):
        self.transport = ScriptedShellTransport()
        self.connection = SshConnection(self.transport)
        self.transport.connection = self.connection
        self.channel = self.connection.open_channel("session")
        self.timers = []
        return

    def tearDown(self):
        for timer in self.timers:
            timer.cancel()
            timer.join(timeout=5)
        return

    def later(self, delay: float, function, *args):
        timer = threading.Timer(delay, function, args=args)
        timer.daemon = True
        self.timers.append(timer)
        timer.start()
        return

    def deliver(self, data: bytes):
        self.transport.dispatch_to_channel(sshconstants.SSH_MSG_CHANNEL_DATA, self.channel.local_id, data)
        return

    def test_command_that_is_silent_for_several_read_timeouts_is_not_cut_off(self):
        # MYT-062: two empty reads in total used to end the command.
        self.later(0.1, self.deliver, b"slow\r\n")
        self.later(1.0, self.deliver, b"done\r\n" + INTERACTIVE_PROMPT_BYTES)

        status, stdout, _ = ssh_execute_command_in_channel(self.channel, "slow", read_timeout=0.2,
                                                           inactivity_timeout=10, status_check=True)

        self.assertEqual(status, 0)
        self.assertEqual(stdout, "done")
        return

    def test_prompt_split_across_packets_ends_the_command(self):
        # MYT-062: the prompt is looked for at the end of everything received, not in the last chunk.
        prompt = INTERACTIVE_PROMPT_BYTES
        self.deliver(b"ls\r\nfile1\r\n" + prompt[:4])
        self.later(0.3, self.deliver, prompt[4:])

        start = time.monotonic()
        status, stdout, _ = ssh_execute_command_in_channel(self.channel, "ls", read_timeout=2,
                                                           inactivity_timeout=10, status_check=True)
        elapsed = time.monotonic() - start

        self.assertEqual(stdout, "file1")
        self.assertLess(elapsed, 2, "the command should end as soon as the rest of the prompt arrives")
        return

    def test_command_without_output_for_the_inactivity_timeout_raises(self):
        self.deliver(b"hang\r\n")

        start = time.monotonic()
        with self.assertRaisesRegex(TimeoutError, "no output for"):
            ssh_execute_command_in_channel(self.channel, "hang", read_timeout=0.1, inactivity_timeout=0.5,
                                           status_check=True)
        elapsed = time.monotonic() - start

        self.assertGreaterEqual(elapsed, 0.5)
        self.assertLess(elapsed, 5)
        return

    def test_channel_closed_by_the_shell_raises_instead_of_waiting(self):
        # The shell echoes the command, then goes away while the client is waiting for the prompt.
        self.deliver(b"exit\r\nlogout\r\n")
        self.later(0.3, self.transport.dispatch_to_channel, sshconstants.SSH_MSG_CHANNEL_CLOSE,
                   self.channel.local_id)

        start = time.monotonic()
        with self.assertRaises(UnExpectedSessionClosureError):
            ssh_execute_command_in_channel(self.channel, "exit", read_timeout=0.2, inactivity_timeout=30,
                                           status_check=True)
        elapsed = time.monotonic() - start

        self.assertLess(elapsed, 5)
        return

    def test_exit_status_and_output_on_a_terminal_with_bracketed_paste(self):
        # MYT-063: what a default vt100 pty with bash 5.1 or later sends.
        prompt = PASTE_ON + INTERACTIVE_PROMPT_BYTES
        self.transport.shell_replies = {
            "ls": b"ls\r\n" + PASTE_OFF + b"\rfile1\r\nfile2\r\n" + prompt,
            "echo $?": b"echo $?\r\n" + PASTE_OFF + b"\r0\r\n" + prompt,
        }

        status, stdout, _ = ssh_execute_command_in_channel(self.channel, "ls", read_timeout=0.5,
                                                           inactivity_timeout=5)

        self.assertEqual(self.transport.commands, ["ls", "echo $?"])
        self.assertEqual(status, 0)
        self.assertEqual(stdout.splitlines(), ["file1", "file2"])
        self.assertNotIn("\x1b", stdout)
        return

    def test_failing_command_reports_its_own_status(self):
        prompt = PASTE_ON + INTERACTIVE_PROMPT_BYTES
        self.transport.shell_replies = {
            "false": b"false\r\n" + PASTE_OFF + b"\r" + prompt,
            "echo $?": b"echo $?\r\n" + PASTE_OFF + b"\r\x1b[0m3\r\n" + prompt,
        }

        status, stdout, _ = ssh_execute_command_in_channel(self.channel, "false", read_timeout=0.5,
                                                           inactivity_timeout=5)

        self.assertEqual(status, 3)
        self.assertEqual(stdout, "")
        return

    def test_unparsable_exit_status_raises_instead_of_reporting_status_one(self):
        # MYT-063: an invented status 1 cannot be told apart from the command failing.
        self.transport.shell_replies = {
            "ls": b"ls\r\nfile1\r\n" + INTERACTIVE_PROMPT_BYTES,
            "echo $?": b"echo $?\r\nnot a number\r\n" + INTERACTIVE_PROMPT_BYTES,
        }

        with self.assertRaisesRegex(ProtocolError, "exit status"):
            ssh_execute_command_in_channel(self.channel, "ls", read_timeout=0.5, inactivity_timeout=5)
        return

    def test_failure_to_read_the_exit_status_is_not_turned_into_status_one(self):
        # The command answers, the status query never does.
        self.transport.shell_replies = {
            "ls": b"ls\r\nfile1\r\n" + INTERACTIVE_PROMPT_BYTES,
        }

        with self.assertRaises(TimeoutError):
            ssh_execute_command_in_channel(self.channel, "ls", read_timeout=0.1, inactivity_timeout=0.5)
        return


class TestPrimitiveListingRegressions(unittest.TestCase):

    def test_permission_denied_directory_lists_as_empty(self):
        # MYT-382: callers iterate the result.
        failure = (2, "", "ls: cannot open directory '/root': Permission denied\n")
        with patch.object(sshhelpers, "ssh_execute_command", return_value=failure):
            entries = primitive_list_directory(MagicMock(), "/root")

        self.assertEqual(entries, {})
        return

    def test_other_listing_failures_still_raise(self):
        failure = (2, "", "ls: cannot access '/nope': No such file or directory\n")
        with patch.object(sshhelpers, "ssh_execute_command", return_value=failure):
            with self.assertRaises(Exception):
                primitive_list_directory(MagicMock(), "/nope")
        return

    def test_sockets_fifos_and_unknown_entry_types_are_listed(self):
        # MYT-383: one socket in a directory used to fail the whole listing.
        content = (
            "total 0\n"
            "drwxr-xr-x 2 user group 4096 Jul 4 00:37 dir1\n"
            "-rw-r--r-- 1 user group  123 Jul 4 00:37 file1\n"
            "lrwxrwxrwx 1 user group   10 Jul 4 00:37 link1 -> /tmp/target\n"
            "srwxr-xr-x 1 user group    0 Jul 4 00:37 agent.sock\n"
            "prw-r--r-- 1 user group    0 Jul 4 00:37 queue.fifo\n"
            "crw-rw-rw- 1 root root     0 Jul 4 00:37 null\n"
            "brw-rw---- 1 root disk     0 Jul 4 00:37 sda\n"
            "?rw-r--r-- 1 user group    0 Jul 4 00:37 strange\n"
        )

        entries = primitive_parse_directory_listing("/tmp", content)

        types = {name: entry["type"] for name, entry in entries.items()}
        self.assertEqual(types, {
            "dir1": "dir",
            "file1": "file",
            "link1": "link",
            "agent.sock": "socket",
            "queue.fifo": "fifo",
            "null": "char",
            "sda": "block",
            "strange": "unknown",
        })
        self.assertEqual(entries["link1"]["link_target"], "/tmp/target")
        return


if __name__ == '__main__':
    unittest.main()
