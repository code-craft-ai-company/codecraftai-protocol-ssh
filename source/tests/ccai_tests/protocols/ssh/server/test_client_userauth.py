"""
    W12 P1c (D66): our client's password and keyboard-interactive authentication, checked at the byte level.

    The server records every SSH_MSG_USERAUTH_REQUEST and SSH_MSG_USERAUTH_INFO_RESPONSE it receives (the payload
    as it came off the wire, after decryption).  Our client's messages are checked field by field against
    RFC 4252 section 8 (password) and RFC 4256 sections 3.1 and 3.4 (keyboard-interactive), and against the
    messages OpenSSH's ``ssh`` sends to the same server for the same login.

    Then the client side of keyboard-interactive (D65): a caller-supplied handler, the password fallback for a
    server that does not allow "password" but allows keyboard-interactive (paramiko's ``auth_password`` fallback,
    stricter: only a single prompt that does not echo is answered), and that no answer ever comes from anywhere
    else (never a console prompt; D2).
"""

import os
import struct
import unittest

from unittest import mock

from ccai.errors.exceptions import SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshauth import SshAuthError, SshPasswordKeyboardInteractiveHandler
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server.sshserverauth import SshServerAuthenticator

from ccai_tests.protocols.ssh.opensshfixture import find_openssh_tool
from ccai_tests.protocols.ssh.server.serverfixture import (
    KBD_ANSWERS,
    KBD_PROMPTS,
    PASSWORD,
    USERNAME,
    OpenSshClientRunner,
    SshServerTestCase,
    find_ssh,
)

SSH_PATH = find_ssh()
SSH_KEYGEN_PATH = find_openssh_tool("ssh-keygen", None)

SERVICE = "ssh-connection"
RECORDED_MESSAGES = (sshconstants.SSH_MSG_USERAUTH_REQUEST, sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE)


def ssh_string(value) -> bytes:
    """
        An RFC 4251 section 5 'string'.
    """
    data = value.encode("utf-8") if isinstance(value, str) else bytes(value)
    rtnval = struct.pack(">I", len(data)) + data
    return rtnval


def parse_userauth_request(payload: bytes) -> dict:
    """
        Splits an SSH_MSG_USERAUTH_REQUEST into its fields (RFC 4252 sections 5, 7 and 8, RFC 4256 section 3.1).

        :returns: A dict with 'user', 'service', 'method' and the method's own fields; 'rest' is what is left over.
    """
    packet = SshPacket(payload=payload)
    message_id = packet.get_byte()
    assert message_id == sshconstants.SSH_MSG_USERAUTH_REQUEST, message_id
    fields = {"user": packet.get_string(), "service": packet.get_string(), "method": packet.get_string()}
    if fields["method"] == b"password":
        fields["change"] = packet.get_byte()
        fields["password"] = packet.get_string()
        if fields["change"] != 0:
            fields["new_password"] = packet.get_string()
    elif fields["method"] == b"keyboard-interactive":
        fields["language"] = packet.get_string()
        fields["submethods"] = packet.get_string()
    fields["rest"] = bytes(packet.remaining)
    return fields


def parse_info_response(payload: bytes) -> list:
    """
        :returns: The responses of an SSH_MSG_USERAUTH_INFO_RESPONSE (RFC 4256 section 3.4).
        :raises: AssertionError if anything follows them.
    """
    packet = SshPacket(payload=payload)
    message_id = packet.get_byte()
    assert message_id == sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE, message_id
    count = packet.get_uint32()
    rtnval = [packet.get_string() for _ in range(count)]
    assert len(packet.remaining) == 0, "bytes after the responses"
    return rtnval


class UserauthRecorder:
    """
        Records the authentication messages every server connection receives, by wrapping
        SshServerAuthenticator.dispatch_message for the duration of a test.  The recorded payloads hold the test
        password; they stay in memory and the assertions compare them without printing them.
    """

    def __init__(self, test: unittest.TestCase):
        self.messages = []
        original = SshServerAuthenticator.dispatch_message
        recorder = self

        def recording_dispatch(authenticator, packet):
            if len(packet.payload) > 0 and packet.payload[0] in RECORDED_MESSAGES:
                recorder.messages.append(bytes(packet.payload))
            return original(authenticator, packet)

        patcher = mock.patch.object(SshServerAuthenticator, "dispatch_message", recording_dispatch)
        patcher.start()
        test.track(patcher.stop)
        return

    def requests(self, method: bytes = None) -> list:
        rtnval = []
        for payload in self.messages:
            if payload[0] == sshconstants.SSH_MSG_USERAUTH_REQUEST:
                fields = parse_userauth_request(payload)
                if method is None or fields["method"] == method:
                    rtnval.append(fields)
        return rtnval

    def raw_requests(self, method: bytes) -> list:
        rtnval = [payload for payload in self.messages if payload[0] == sshconstants.SSH_MSG_USERAUTH_REQUEST
                  and parse_userauth_request(payload)["method"] == method]
        return rtnval

    def info_responses(self) -> list:
        rtnval = [payload for payload in self.messages if payload[0] == sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE]
        return rtnval

    def clear(self):
        self.messages.clear()
        return


def expected_password_request(password: str) -> bytes:
    """
        RFC 4252 section 8: byte SSH_MSG_USERAUTH_REQUEST, string user, string service, string "password",
        boolean FALSE, string password.
    """
    rtnval = bytes([sshconstants.SSH_MSG_USERAUTH_REQUEST]) + ssh_string(USERNAME) + ssh_string(SERVICE) + \
        ssh_string("password") + b"\x00" + ssh_string(password)
    return rtnval


def expected_keyboard_interactive_request() -> bytes:
    """
        RFC 4256 section 3.1: ... string "keyboard-interactive", string language tag (empty), string submethods.
    """
    rtnval = bytes([sshconstants.SSH_MSG_USERAUTH_REQUEST]) + ssh_string(USERNAME) + ssh_string(SERVICE) + \
        ssh_string("keyboard-interactive") + ssh_string("") + ssh_string("")
    return rtnval


def expected_info_response(answers) -> bytes:
    """
        RFC 4256 section 3.4: byte SSH_MSG_USERAUTH_INFO_RESPONSE, int num-responses, string response[i].
    """
    rtnval = bytes([sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE]) + struct.pack(">I", len(answers)) + \
        b"".join(ssh_string(answer) for answer in answers)
    return rtnval


class KbdAnswers:
    """
        A keyboard-interactive handler that answers with fixed responses and remembers what it was asked.
    """

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []
        return

    def __call__(self, title, instructions, prompts):
        self.calls.append((title, instructions, list(prompts)))
        rtnval = list(self.answers) if len(prompts) > 0 else []
        return rtnval


class TestOurUserauthMessages(SshServerTestCase):
    """
        Our client's messages as the server received them, against the RFCs.
    """

    def setUp(self):
        super().setUp()
        self.recorder = UserauthRecorder(self)
        return

    def test_password_request_is_rfc4252_section_8(self):
        server = self.start_server()
        self.connect_client(server, password=PASSWORD)

        self.assertEqual([fields["method"] for fields in self.recorder.requests()], [b"password"])
        self.assertTrue(self.recorder.raw_requests(b"password")[0] == expected_password_request(PASSWORD),
                        "the password request differs from RFC 4252 section 8")
        return

    def test_keyboard_interactive_request_and_response_are_rfc4256(self):
        server = self.start_server()
        handler = KbdAnswers(KBD_ANSWERS)
        self.connect_client(server, pkey=None, keyboard_interactive_handler=handler)

        self.assertEqual(self.recorder.raw_requests(b"keyboard-interactive"),
                         [expected_keyboard_interactive_request()])
        responses = self.recorder.info_responses()
        self.assertEqual(len(responses), 1)
        self.assertTrue(responses[0] == expected_info_response(KBD_ANSWERS),
                        "the INFO_RESPONSE differs from RFC 4256 section 3.4")
        # The handler saw what the server sent (RFC 4256 section 3.2).
        self.assertEqual(handler.calls, [("Fixture login", "Answer the questions.", list(KBD_PROMPTS))])
        return

    def test_password_fallback_messages(self):
        self.settings.allowed_auths = ["keyboard-interactive"]
        self.settings.kbd_prompts = [("Password: ", False)]
        self.settings.kbd_answers = (PASSWORD,)
        server = self.start_server()
        self.connect_client(server, password=PASSWORD)

        # The password request goes out first (the client does not know the methods yet); its failure lists
        # only keyboard-interactive, so the password answers the one password prompt.
        self.assertEqual([fields["method"] for fields in self.recorder.requests()],
                         [b"password", b"keyboard-interactive"])
        self.assertEqual(self.recorder.raw_requests(b"keyboard-interactive"),
                         [expected_keyboard_interactive_request()])
        self.assertTrue(self.recorder.info_responses() == [expected_info_response([PASSWORD])],
                        "the fallback INFO_RESPONSE differs from RFC 4256 section 3.4")
        return


@unittest.skipIf(SSH_PATH is None, "The OpenSSH 'ssh' client is not installed.")
class TestUserauthMessagesMatchOpenSsh(SshServerTestCase):
    """
        The same logins made by OpenSSH's ``ssh`` (answers through SSH_ASKPASS) and by our client against one
        server: the recorded messages of each method must be equal byte for byte.
    """

    TEST_TIMEOUT = 120.0

    def setUp(self):
        super().setUp()
        self.recorder = UserauthRecorder(self)
        self.workdir = self.private_dir()
        self.runner = OpenSshClientRunner(SSH_PATH, self.workdir)
        return

    def run_openssh(self, server, answers: dict, method: str):
        self.runner.write_known_hosts(server)
        askpass = self.runner.write_askpass(answers)
        completed = self.runner.run(server, "whoami", identity=None, batch=False,
                                    env=self.runner.askpass_env(askpass),
                                    options=["-o", "PreferredAuthentications={}".format(method),
                                             "-o", "KbdInteractiveAuthentication=yes",
                                             "-o", "NumberOfPasswordPrompts=1"])
        details = "ssh status {} stderr {!r}".format(completed.returncode, completed.stderr[-600:])
        if os.name == "nt" and b"ssh_askpass" in completed.stderr:
            self.skipTest("This Win32-OpenSSH cannot run the SSH_ASKPASS program: {}".format(details))
        self.assertEqual((completed.returncode, completed.stdout), (0, USERNAME.encode("ascii") + b"\n"), details)
        return

    def assert_fields_equal(self, ours: dict, openssh: dict):
        """
            Field by field, so a difference names the field; secrets are compared without being printed.
        """
        self.assertEqual(sorted(ours), sorted(openssh))
        for name in ours:
            if name in ("password", "new_password"):
                self.assertTrue(ours[name] == openssh[name], "the '{}' fields differ".format(name))
            else:
                self.assertEqual(ours[name], openssh[name], "field '{}'".format(name))
        return

    def test_password_request_matches_openssh(self):
        server = self.start_server()
        self.run_openssh(server, {"password": PASSWORD}, "password")
        openssh = self.recorder.raw_requests(b"password")
        self.recorder.clear()

        self.connect_client(server, password=PASSWORD)
        ours = self.recorder.raw_requests(b"password")

        self.assertEqual((len(openssh), len(ours)), (1, 1))
        self.assert_fields_equal(parse_userauth_request(ours[0]), parse_userauth_request(openssh[0]))
        self.assertTrue(ours[0] == openssh[0], "the password requests differ")
        return

    def test_keyboard_interactive_matches_openssh(self):
        server = self.start_server()
        self.run_openssh(server, {"Password": KBD_ANSWERS[0], "Verification code": KBD_ANSWERS[1]},
                         "keyboard-interactive")
        openssh_requests = self.recorder.raw_requests(b"keyboard-interactive")
        openssh_responses = self.recorder.info_responses()
        self.recorder.clear()

        self.connect_client(server, pkey=None, keyboard_interactive_handler=KbdAnswers(KBD_ANSWERS))
        our_requests = self.recorder.raw_requests(b"keyboard-interactive")
        our_responses = self.recorder.info_responses()

        self.assertEqual((len(openssh_requests), len(our_requests)), (1, 1))
        self.assert_fields_equal(parse_userauth_request(our_requests[0]),
                                 parse_userauth_request(openssh_requests[0]))
        self.assertEqual(our_requests, openssh_requests)
        self.assertEqual((len(openssh_responses), len(our_responses)), (1, 1))
        self.assertTrue(parse_info_response(our_responses[0]) == parse_info_response(openssh_responses[0]),
                        "the responses differ")
        self.assertTrue(our_responses == openssh_responses, "the INFO_RESPONSE messages differ")
        return

    def test_single_prompt_password_matches_openssh(self):
        # A server that serves the password through keyboard-interactive only (OpenSSH with
        # 'PasswordAuthentication no' and PAM): OpenSSH answers the prompt with the password it asks for, our
        # client with the password it was given.
        self.settings.allowed_auths = ["keyboard-interactive"]
        self.settings.kbd_prompts = [("Password: ", False)]
        self.settings.kbd_answers = (PASSWORD,)
        server = self.start_server()
        self.run_openssh(server, {"Password": PASSWORD}, "keyboard-interactive")
        openssh_responses = self.recorder.info_responses()
        self.recorder.clear()

        self.connect_client(server, password=PASSWORD)
        our_responses = self.recorder.info_responses()

        self.assertEqual((len(openssh_responses), len(our_responses)), (1, 1))
        self.assertTrue(our_responses == openssh_responses, "the INFO_RESPONSE messages differ")
        return


class TestKeyboardInteractiveClient(SshServerTestCase):

    def test_caller_handler_logs_in(self):
        server = self.start_server()
        handler = KbdAnswers(KBD_ANSWERS)
        client = self.connect_client(server, pkey=None, keyboard_interactive_handler=handler)

        self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
        self.assertEqual(len(handler.calls), 1)
        self.assertEqual(self.settings.calls_named("password"), [])
        return

    def test_caller_handler_with_a_further_empty_round(self):
        self.settings.kbd_rounds = 2
        server = self.start_server()
        handler = KbdAnswers(KBD_ANSWERS)
        self.connect_client(server, pkey=None, keyboard_interactive_handler=handler)

        self.assertEqual([len(prompts) for _, _, prompts in handler.calls], [2, 0])
        return

    def test_wrong_answers_are_refused(self):
        server = self.start_server()
        with self.assertRaises(SshAuthError) as raised:
            self.connect_client(server, pkey=None, keyboard_interactive_handler=KbdAnswers(["nope", "0"]))

        message = str(raised.exception)
        self.assertIn("keyboard-interactive: ", message)
        self.assertNotIn("nope", message)
        self.assertEqual(raised.exception.allowed_types, ["publickey", "password", "keyboard-interactive"])
        return

    def test_wrong_number_of_answers_is_refused(self):
        server = self.start_server()
        with self.assertRaises(SshAuthError) as raised:
            self.connect_client(server, pkey=None, keyboard_interactive_handler=KbdAnswers([KBD_ANSWERS[0]]))
        self.assertIn("returned 1 responses for 2 prompts", str(raised.exception))
        return

    def test_answer_of_a_wrong_type_is_a_semantic_error(self):
        server = self.start_server()
        client = self.new_client(server)
        with self.assertRaises(SemanticError) as raised:
            self.connect_client(server, client, pkey=None, keyboard_interactive_handler=KbdAnswers([4242, 4242]))
        self.assertIn("'int' response", str(raised.exception))
        # Not downgraded to an authentication failure, and the connection is closed.
        self.assertNotIsInstance(raised.exception, SshAuthError)
        self.assertFalse(client.get_transport().is_active())
        return

    def test_invalid_arguments_are_semantic_errors_before_connecting(self):
        server = self.start_server()
        with self.assertRaises(SemanticError):
            self.connect_client(server, pkey=None, keyboard_interactive_handler="not callable")
        with self.assertRaises(SemanticError):
            self.connect_client(server, password=PASSWORD, password_fallback="yes")
        self.assertEqual(server.connections, [])
        return

    def test_password_fallback_for_a_keyboard_interactive_only_server(self):
        self.settings.allowed_auths = ["keyboard-interactive"]
        self.settings.kbd_prompts = [("Password: ", False)]
        self.settings.kbd_answers = (PASSWORD,)
        server = self.start_server()
        client = self.connect_client(server, password=PASSWORD)

        self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
        self.assertEqual(len(self.settings.calls_named("keyboard-interactive")), 1)
        return

    def test_password_fallback_answers_only_a_single_hidden_prompt(self):
        self.settings.allowed_auths = ["keyboard-interactive"]
        for prompts in ([("Password: ", False), ("Verification code: ", True)], [("Password: ", True)]):
            with self.subTest(prompts=prompts):
                self.settings.kbd_prompts = prompts
                self.settings.kbd_answers = (PASSWORD,)
                server = self.start_server()
                with self.assertRaises(SshAuthError) as raised:
                    self.connect_client(server, password=PASSWORD)
                message = str(raised.exception)
                self.assertIn("keyboard-interactive (password fallback): ", message)
                self.assertNotIn(PASSWORD, message)
        return

    def test_password_fallback_can_be_turned_off(self):
        self.settings.allowed_auths = ["keyboard-interactive"]
        self.settings.kbd_prompts = [("Password: ", False)]
        self.settings.kbd_answers = (PASSWORD,)
        server = self.start_server()
        with self.assertRaises(SshAuthError) as raised:
            self.connect_client(server, password=PASSWORD, password_fallback=False)

        self.assertEqual(self.settings.calls_named("keyboard-interactive"), [])
        self.assertEqual(raised.exception.allowed_types, ["keyboard-interactive"])
        return

    def test_no_fallback_when_the_server_allows_password(self):
        # As paramiko: a wrong password for a server that allows "password" is not retried as an answer.
        server = self.start_server()
        with self.assertRaises(SshAuthError):
            self.connect_client(server, password="wrong-" + PASSWORD)

        self.assertEqual(len(self.settings.calls_named("password")), 1)
        self.assertEqual(self.settings.calls_named("keyboard-interactive"), [])
        return

    def test_caller_handler_wins_over_the_fallback(self):
        self.settings.allowed_auths = ["keyboard-interactive"]
        server = self.start_server()
        handler = KbdAnswers(KBD_ANSWERS)
        self.connect_client(server, password=PASSWORD, keyboard_interactive_handler=handler)

        self.assertEqual(len(handler.calls), 1)
        return

    def test_password_is_not_requested_once_the_server_listed_other_methods(self):
        # A key the server refuses lists the methods first; "password" is not one, so no password request costs
        # one of the server's attempts, and the fallback answers the prompt.
        from ccai_tests.protocols.ssh.server.serverfixture import cached_key
        self.settings.allowed_auths = ["publickey", "keyboard-interactive"]
        self.settings.kbd_prompts = [("Password: ", False)]
        self.settings.kbd_answers = (PASSWORD,)
        server = self.start_server()
        self.connect_client(server, pkey=cached_key("ssh-ed25519"), password=PASSWORD)

        self.assertEqual(self.settings.calls_named("password"), [])
        self.assertEqual(len(self.settings.calls_named("keyboard-interactive")), 1)
        return

    def test_answers_never_come_from_the_console(self):
        self.settings.allowed_auths = ["keyboard-interactive"]
        server = self.start_server()

        def no_console(*args, **kwargs):
            raise AssertionError("the client prompted on the console")

        with mock.patch("builtins.input", no_console), mock.patch("getpass.getpass", no_console):
            with self.assertRaises(SshAuthError) as raised:
                self.connect_client(server, pkey=None)

        self.assertEqual(self.settings.calls_named("keyboard-interactive"), [])
        self.assertIn("none: ", str(raised.exception))
        self.assertEqual(raised.exception.allowed_types, ["keyboard-interactive"])
        return


class TestPasswordKeyboardInteractiveHandler(unittest.TestCase):

    def test_answers(self):
        handler = SshPasswordKeyboardInteractiveHandler(PASSWORD)
        self.assertEqual(handler("", "", []), [])
        self.assertEqual(handler("t", "i", [("Password: ", False)]), [PASSWORD])
        return

    def test_refusals_name_no_secret(self):
        handler = SshPasswordKeyboardInteractiveHandler(PASSWORD)
        for prompts in ([("Password: ", True)], [("Password: ", False), ("Code: ", False)]):
            with self.subTest(prompts=prompts):
                with self.assertRaises(SshAuthError) as raised:
                    handler("t", "i", prompts)
                self.assertNotIn(PASSWORD, str(raised.exception))
        return

    def test_repr_hides_the_password(self):
        handler = SshPasswordKeyboardInteractiveHandler(PASSWORD)
        self.assertNotIn(PASSWORD, repr(handler))
        self.assertNotIn(PASSWORD, str(handler))
        return

    def test_auth_error_attributes(self):
        error = SshAuthError("refused", allowed_types=("publickey",), partial_success=True)
        self.assertEqual((error.allowed_types, error.partial_success), (["publickey"], True))
        self.assertEqual((SshAuthError().allowed_types, SshAuthError().partial_success), ([], False))
        return


if __name__ == "__main__":
    unittest.main()
