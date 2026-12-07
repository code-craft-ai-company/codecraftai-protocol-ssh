import os
import re
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from ccai.errors.exceptions import ConfigurationError, UnExpectedSessionClosureError
from ccai.aspects.aspectscmd import AspectsCmd

from ccai.protocols.ssh.sshagent import SshAgent
from ccai.protocols.ssh.sshclient import AutoAddPolicy, RejectPolicy
from ccai.protocols.ssh.sshconst import INTERACTIVE_PROMPT_BYTES, SshJumpParams
from ccai.protocols.ssh.sshsession import SshSession

# A loopback address: SshBase resolves its host when it is constructed, and this resolves without a lookup.
LOOPBACK = "127.0.0.1"


def make_credential():
    """
        The attributes of an SshCredential that SshBase reads for a password login.
    """
    credential = SimpleNamespace(username="user", password="password")
    return credential


class TestHostKeyVerificationSettings(unittest.TestCase):
    """
        MYT-059: SshAgent / SshSession configure a host key policy on every client they create.  As in the
        interop SshAgent, unknown host keys are rejected unless the caller opts out.
    """

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.known_hosts_path = os.path.join(self.temp_dir.name, "known_hosts")
        with open(self.known_hosts_path, "w") as known_hosts_file:
            known_hosts_file.write("")
        return

    def test_host_keys_are_verified_by_default(self):
        agent = SshAgent(LOOPBACK, make_credential())
        mock_client = MagicMock()

        agent._apply_host_key_policy(mock_client)

        self.assertTrue(agent.verify_host_keys)
        self.assertIsNone(agent.known_hosts_path)
        mock_client.load_system_host_keys.assert_called_once_with()
        mock_client.load_host_keys.assert_not_called()
        policy = mock_client.set_missing_host_key_policy.call_args[0][0]
        self.assertIsInstance(policy, RejectPolicy)
        return

    def test_known_hosts_path_is_loaded_in_addition(self):
        agent = SshAgent(LOOPBACK, make_credential(), known_hosts_path=self.known_hosts_path)
        mock_client = MagicMock()

        agent._apply_host_key_policy(mock_client)

        self.assertEqual(agent.known_hosts_path, self.known_hosts_path)
        mock_client.load_system_host_keys.assert_called_once_with()
        mock_client.load_host_keys.assert_called_once_with(self.known_hosts_path)
        policy = mock_client.set_missing_host_key_policy.call_args[0][0]
        self.assertIsInstance(policy, RejectPolicy)
        return

    def test_opt_out_accepts_unknown_host_keys(self):
        agent = SshAgent(LOOPBACK, make_credential(), verify_host_keys=False)
        mock_client = MagicMock()

        agent._apply_host_key_policy(mock_client)

        self.assertFalse(agent.verify_host_keys)
        mock_client.load_system_host_keys.assert_not_called()
        policy = mock_client.set_missing_host_key_policy.call_args[0][0]
        self.assertIsInstance(policy, AutoAddPolicy)
        return

    def test_missing_known_hosts_path_is_a_configuration_error(self):
        missing_path = os.path.join(self.temp_dir.name, "no-such-file")

        with self.assertRaises(ConfigurationError):
            SshAgent(LOOPBACK, make_credential(), known_hosts_path=missing_path)
        return

    def test_created_client_gets_the_policy_before_it_connects(self):
        agent = SshAgent("localhost", make_credential(), port=2222)

        with patch('ccai.protocols.ssh.sshbase.SshClient') as mock_client_class:
            client = agent._create_client()

        mock_client = mock_client_class.return_value
        self.assertIs(client, mock_client)

        call_names = [call[0] for call in mock_client.method_calls]
        self.assertIn("set_missing_host_key_policy", call_names)
        self.assertLess(call_names.index("set_missing_host_key_policy"), call_names.index("connect"))

        connect_args, connect_kwargs = mock_client.connect.call_args
        self.assertEqual(connect_args, (agent.ipaddr,))
        self.assertEqual(connect_kwargs["port"], 2222)
        self.assertEqual(connect_kwargs["username"], "user")
        self.assertEqual(connect_kwargs["password"], "password")
        # known_hosts records host names; the client connects to the resolved address.
        self.assertEqual(connect_kwargs["host_key_aliases"], ["localhost"])
        return

    def test_agent_session_inherits_the_host_key_settings(self):
        agent = SshAgent(LOOPBACK, make_credential(), verify_host_keys=False,
                         known_hosts_path=self.known_hosts_path)

        session = agent.open_session()

        self.assertFalse(session.verify_host_keys)
        self.assertEqual(session.known_hosts_path, self.known_hosts_path)
        return

    def test_session_of_a_session_inherits_the_host_key_settings(self):
        session = SshSession(LOOPBACK, make_credential(), verify_host_keys=False,
                             known_hosts_path=self.known_hosts_path)

        derived = session.open_session()
        based = session.open_session(basis_session=session)

        self.assertFalse(derived.verify_host_keys)
        self.assertEqual(derived.known_hosts_path, self.known_hosts_path)
        self.assertFalse(based.verify_host_keys)
        self.assertEqual(based.known_hosts_path, self.known_hosts_path)
        return

    def test_session_verifies_host_keys_by_default(self):
        session = SshSession(LOOPBACK, make_credential())
        self.assertTrue(session.verify_host_keys)
        return


class TestLegacyAlgorithmSetting(unittest.TestCase):
    """
        MYT-221 / D38: the legacy SHA-1 based SSH algorithms are off by default; SshAgent / SshSession take an
        explicit allow_legacy_algorithms=True opt-in and pass it to every client they create.
    """

    def _connect_kwargs(self, agent) -> dict:
        with patch('ccai.protocols.ssh.sshbase.SshClient') as mock_client_class:
            agent._create_client()
        _, connect_kwargs = mock_client_class.return_value.connect.call_args
        return connect_kwargs

    def test_legacy_algorithms_are_off_by_default(self):
        agent = SshAgent(LOOPBACK, make_credential())

        self.assertFalse(agent.allow_legacy_algorithms)
        self.assertFalse(SshSession(LOOPBACK, make_credential()).allow_legacy_algorithms)
        self.assertIs(self._connect_kwargs(agent)["allow_legacy_algorithms"], False)
        return

    def test_opt_in_reaches_the_client_and_derived_sessions(self):
        agent = SshAgent(LOOPBACK, make_credential(), allow_legacy_algorithms=True)

        self.assertTrue(agent.allow_legacy_algorithms)
        self.assertIs(self._connect_kwargs(agent)["allow_legacy_algorithms"], True)

        session = agent.open_session()
        self.assertTrue(session.allow_legacy_algorithms)
        self.assertTrue(session.open_session().allow_legacy_algorithms)
        self.assertTrue(session.open_session(basis_session=session).allow_legacy_algorithms)
        self.assertIs(self._connect_kwargs(session)["allow_legacy_algorithms"], True)
        return


class TestJumpHostIsHonoured(unittest.TestCase):
    """
        MYT-381: a configured jump host was ignored and the connection went straight to the target.  Until W12 P1
        that was prevented by refusing every jump with ConfigurationError; P1 implements jump hosts (closing the P0
        expected failure test_openssh_forwarding.test_agent_with_a_jump_host), so a jump is now honoured: the
        connection never goes straight to the target.
    """

    def test_proxy_command_jump_runs_the_connection_over_the_command(self):
        agent = SshAgent(LOOPBACK, make_credential(), jump="ssh -W %h:%p bastion")

        with patch('ccai.protocols.ssh.sshbase.SshClient') as mock_client_class, \
                patch('ccai.protocols.ssh.sshbase.SshProxyCommand') as mock_proxy_class:
            agent._create_client()

        mock_proxy_class.assert_called_once()
        self.assertEqual(mock_proxy_class.call_args[0][0], "ssh -W %h:%p bastion")
        _, connect_kwargs = mock_client_class.return_value.connect.call_args
        self.assertIs(connect_kwargs["sock"], mock_proxy_class.return_value)
        return

    def test_jump_params_connect_through_the_jump_host_with_the_same_policy(self):
        jump = SshJumpParams(host="127.0.0.1", credential=make_credential(), port=2222)
        session = SshSession(LOOPBACK, make_credential(), jump=jump, port=2200)

        with patch('ccai.protocols.ssh.sshbase.SshClient') as mock_client_class, \
                patch('ccai.protocols.ssh.sshbase.SshJumpedClient') as mock_jumped_class:
            session._create_client()

        jump_client = mock_client_class.return_value
        policy = jump_client.set_missing_host_key_policy.call_args[0][0]
        self.assertIsInstance(policy, RejectPolicy, "the jump host's key is verified like the target's")
        _, jump_kwargs = jump_client.connect.call_args
        self.assertEqual(jump_kwargs["port"], 2222)

        jump_client.get_transport.return_value.open_channel.assert_called_once()
        open_args, _ = jump_client.get_transport.return_value.open_channel.call_args
        self.assertEqual(open_args[:2], ("direct-tcpip", (LOOPBACK, 2200)))

        mock_jumped_class.assert_called_once_with(jump_client)
        target = mock_jumped_class.return_value
        target_policy = target.set_missing_host_key_policy.call_args[0][0]
        self.assertIsInstance(target_policy, RejectPolicy)
        _, target_kwargs = target.connect.call_args
        self.assertIs(target_kwargs["sock"], jump_client.get_transport.return_value.open_channel.return_value)
        return

    def test_failed_channel_open_closes_the_jump_client(self):
        jump = SshJumpParams(host="127.0.0.1", credential=make_credential())
        agent = SshAgent(LOOPBACK, make_credential(), jump=jump,
                         aspects=AspectsCmd(connection_timeout=1, allowed_connection_exceptions=()))

        with patch('ccai.protocols.ssh.sshbase.SshClient') as mock_client_class:
            jump_client = mock_client_class.return_value
            jump_client.get_transport.return_value.open_channel.side_effect = ConnectionError("refused")
            with self.assertRaises(ConnectionError):
                agent._create_client()

        jump_client.close.assert_called()
        return

    def test_an_unusable_jump_is_a_configuration_error(self):
        with self.assertRaisesRegex(ConfigurationError, "jump"):
            SshAgent(LOOPBACK, make_credential(), jump=42)
        with self.assertRaisesRegex(ConfigurationError, "ProxyCommand"):
            SshAgent(LOOPBACK, make_credential(), jump="   ")
        with self.assertRaisesRegex(ConfigurationError, "jump host"):
            SshSession(LOOPBACK, make_credential(), jump=SshJumpParams(host="bastion", credential=None))
        return

    def test_no_jump_host_is_accepted(self):
        agent = SshAgent(LOOPBACK, make_credential(), jump=None)
        self.assertIsNone(agent.jump)
        return


class TestOutputDecodeErrors(unittest.TestCase):
    """
        The 'decode_errors' aspect of interop 1.6.0 (its MYT-345) applied to this package's command output.
    """

    def setUp(self):
        self.agent = SshAgent(LOOPBACK, make_credential())
        self.raw_output = b"bad \xff byte\n"
        self.decoded = self.raw_output.decode("utf-8", "surrogateescape")
        return

    def test_aspects_select_the_error_handler(self):
        aspects = SimpleNamespace(decode_errors="replace")

        stdout, stderr = self.agent._apply_decode_errors(self.decoded, self.decoded, aspects)

        self.assertEqual(stdout, "bad � byte\n")
        self.assertEqual(stderr, "bad � byte\n")
        return

    def test_aspects_without_the_setting_keep_the_lossless_default(self):
        # An interop release older than 1.6.0 has no 'decode_errors' on its aspects.
        aspects = SimpleNamespace()

        stdout, _ = self.agent._apply_decode_errors(self.decoded, self.decoded, aspects)

        self.assertEqual(stdout.encode("utf-8", "surrogateescape"), self.raw_output)
        return


class ScriptedShellChannel:
    """
        Stands in for the interactive :class:`SshChannel` during session initialization.  Each ``recv`` returns
        the next scripted item: bytes of shell output, ``b""`` for a read timeout, ``CLOSED`` for the shell
        closing the channel, or a callable that is given the lines sent so far and returns the shell's output
        (W12 P1: the shell's answer to the start-up handshake carries its token).
    """

    CLOSED = object()

    def __init__(self, reads: list):
        self.reads = list(reads)
        self.closed = False
        self.eof_received = False
        self.sent = []
        self.recv_calls = 0
        return

    def request_pty(self, **kwargs):
        return

    def request_shell(self):
        return

    def send(self, data, **kwargs):
        self.sent.append(data)
        return len(data)

    def recv(self, size, timeout=None):
        self.recv_calls += 1
        data = b""
        if len(self.reads) > 0:
            item = self.reads.pop(0)
            if item is ScriptedShellChannel.CLOSED:
                self.closed = True
            elif callable(item):
                data = item(self.sent)
            else:
                data = item
        return data

    def close(self):
        self.closed = True
        return


def ready_answer(sent: list) -> bytes:
    """
        What a shell prints for the start-up handshake line (W12 P1): the evaluated marker, then the new prompt.
    """
    token = re.search(r'CCAI_READY_""([0-9a-f]+)', sent[-1]).group(1)
    rtnval = b"CCAI_READY_" + token.encode("ascii") + b"\r\n" + INTERACTIVE_PROMPT_BYTES
    return rtnval


class TestInteractiveSessionInitialization(unittest.TestCase):
    """
        MYT-572: the tty echo of 'export PS1=PROMPT%:%:%' is not the prompt.  W12 P1: the session is ready only once
        the prompt follows the marker the shell evaluates; an earlier prompt or a quiet period proves nothing.
    """

    ECHO = b"export PS1=" + INTERACTIVE_PROMPT_BYTES + b"\r\n"

    def enter_session(self, channel: ScriptedShellChannel) -> SshSession:
        session = SshSession(LOOPBACK, make_credential(), interactive=True, verify_host_keys=False)
        mock_client = MagicMock()
        mock_client.connection.open_channel.return_value = channel
        session._create_client = MagicMock(return_value=mock_client)
        self.mock_client = mock_client
        session.__enter__()
        return session

    def test_prompt_detection_ignores_the_echo_of_the_ps1_command(self):
        prompt = INTERACTIVE_PROMPT_BYTES

        self.assertFalse(SshSession._contains_interactive_prompt(self.ECHO))
        self.assertFalse(SshSession._contains_interactive_prompt(b"Last login: today\r\n$ " + self.ECHO))
        self.assertTrue(SshSession._contains_interactive_prompt(self.ECHO + prompt))
        self.assertTrue(SshSession._contains_interactive_prompt(prompt))
        self.assertTrue(SshSession._contains_interactive_prompt(b"\x1b[?2004h" + prompt))
        self.assertFalse(SshSession._contains_interactive_prompt(b""))
        return

    def test_initialization_waits_for_the_real_prompt_after_the_echo(self):
        channel = ScriptedShellChannel([
            b"Last login: today\r\n$ " + self.ECHO,
            b"",  # a read timeout while the shell is still starting
            ready_answer,
        ])

        session = self.enter_session(channel)

        self.assertEqual(channel.recv_calls, 3, "the echo and a read timeout must not end the initialization")
        self.assertIs(session._ssh_runner, channel)
        self.assertEqual(len(channel.sent), 1)
        return

    def test_a_prompt_before_the_marker_does_not_end_the_initialization(self):
        # W12 P1 (macOS bash): the login shell's own prompt, quiet periods and the echo of the handshake line (which
        # holds the prompt text and the unevaluated marker) all come before the shell is ready.
        def handshake_echo(sent: list) -> bytes:
            return sent[-1].replace("\n", "\r\n").encode("ascii")

        channel = ScriptedShellChannel([
            b"",
            b"bash-3.2$ ",
            b"",
            INTERACTIVE_PROMPT_BYTES,
            handshake_echo,
            b"\x1b]7;file://host/Users/tester\x07",
            ready_answer,
            b"\x1b[?2004h",
        ])

        session = self.enter_session(channel)

        self.assertEqual(channel.recv_calls, 7)
        self.assertIs(session._ssh_runner, channel)
        self.assertIn("unset PROMPT_COMMAND", channel.sent[0])
        return

    def test_a_marker_without_the_prompt_after_it_times_out(self):
        channel = ScriptedShellChannel([ready_answer] + [b""] * 1000)
        channel.reads[0] = lambda sent: ready_answer(sent)[:-len(INTERACTIVE_PROMPT_BYTES)]

        session = SshSession(LOOPBACK, make_credential(), interactive=True, verify_host_keys=False,
                             aspects=AspectsCmd(inactivity_timeout=0.2))
        session._read_timeout = 0.01
        mock_client = MagicMock()
        mock_client.connection.open_channel.return_value = channel
        session._create_client = MagicMock(return_value=mock_client)

        with self.assertRaisesRegex(RuntimeError, "prompt not received"):
            session.__enter__()
        self.assertTrue(channel.closed)
        return

    def test_shell_that_closes_during_initialization_fails_the_session(self):
        channel = ScriptedShellChannel([self.ECHO, ScriptedShellChannel.CLOSED])

        with self.assertRaises(RuntimeError) as raised:
            self.enter_session(channel)

        self.assertIsInstance(raised.exception.__cause__, UnExpectedSessionClosureError)
        self.assertTrue(channel.closed)
        self.mock_client.close.assert_called()
        return


if __name__ == '__main__':
    unittest.main()
