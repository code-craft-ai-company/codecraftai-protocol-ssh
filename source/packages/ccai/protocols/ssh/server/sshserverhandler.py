"""
    .. module:: sshserverhandler
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The application's side of the embeddable SSH server: the decisions it makes and the requests it
                   serves.  Every decision is "denied" until the application overrides it.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import dataclasses
import enum
import hmac

from typing import List, Optional, Sequence, Tuple, Union

# The user authentication methods the server implements (RFC 4252 sections 7 and 8, RFC 4256).  "none" is always
# refused: it only tells the client which methods it may use.
AUTH_METHOD_PUBLICKEY = "publickey"
AUTH_METHOD_PASSWORD = "password"
AUTH_METHOD_KEYBOARD_INTERACTIVE = "keyboard-interactive"
SUPPORTED_AUTH_METHODS = (AUTH_METHOD_PUBLICKEY, AUTH_METHOD_PASSWORD, AUTH_METHOD_KEYBOARD_INTERACTIVE)


class SshAuthResult(enum.IntEnum):
    """
        The answer of an authentication callback.
    """
    #: The credential is refused.
    DENIED = 0
    #: The credential is accepted and the user is authenticated.
    SUCCESS = 1
    #: The credential is accepted, but the user must also pass another method (RFC 4252 section 5.1).
    PARTIAL_SUCCESS = 2
    #: Password method only: the password is right but expired; the client is asked for a new one with
    #: SSH_MSG_USERAUTH_PASSWD_CHANGEREQ (RFC 4252 section 8).
    PASSWORD_CHANGE_REQUIRED = 3


@dataclasses.dataclass
class SshKeyboardInteractiveQuery:
    """
        One round of keyboard-interactive questions (RFC 4256 section 3.2): sent to the client as
        SSH_MSG_USERAUTH_INFO_REQUEST.

        :param name: The title of the round, may be empty.
        :param instruction: Instructions for the user, may be empty.
        :param prompts: The ``(prompt, echo)`` pairs; ``echo`` is False for secrets.  May be empty.
    """
    name: str = ""
    instruction: str = ""
    prompts: List[Tuple[str, bool]] = dataclasses.field(default_factory=list)


def secrets_equal(expected: Union[str, bytes], offered: Union[str, bytes]) -> bool:
    """
        Compares a secret the server holds with one a client offered in constant time, so the time taken does not
        tell an attacker how much of a guess was right.  Handlers use it for passwords and keyboard-interactive
        answers.

        :param expected: The secret the server holds.
        :param offered: The value the client sent.

        :returns: True if they are equal; False if either is missing (``None``).
    """
    rtnval = False
    if expected is not None and offered is not None:
        if isinstance(expected, str):
            expected = expected.encode("utf-8")
        if isinstance(offered, str):
            offered = offered.encode("utf-8")
        rtnval = hmac.compare_digest(bytes(expected), bytes(offered))
    return rtnval


class SshServerHandler:
    """
        The base class of the application's handler: one instance serves one client connection (the server's
        ``handler_factory`` makes it).  It decides who may log in and what they may do, and serves the requests it
        allows.  Every method answers "denied" until it is overridden (D2: secure default).

        The ``check_*`` methods are called on the connection's transport thread and must return quickly; work that
        takes time (a command) belongs in :meth:`run_exec_request`, which runs on its own thread.

        Secrets (passwords, keyboard-interactive answers) are passed to the handler only; the server never logs
        them.  Compare them with :func:`secrets_equal`.

        ``connection`` is the :class:`SshServerConnection` the handler serves; it is set before the first call.
    """

    def __init__(self):
        self.connection = None
        return

    # ----------------------------------------------------------------------------------------------------------
    # Authentication

    def get_banner(self) -> Optional[str]:
        """
            :returns: The text sent to the client as SSH_MSG_USERAUTH_BANNER before its first authentication
                      answer, or ``None`` (the default) for no banner.
        """
        return None

    def get_allowed_auths(self, username: str) -> Sequence[str]:
        """
            The authentication methods the user may try, from "publickey", "password" and
            "keyboard-interactive", in the order offered to the client.

            :param username: The user name from the request.

            :returns: The method names; none by default, so nobody can log in.
        """
        rtnval = ()
        return rtnval

    def check_auth_publickey(self, username: str, key) -> SshAuthResult:
        """
            Decides whether ``key`` may authenticate ``username``.  It is called for the client's query (to send
            SSH_MSG_USERAUTH_PK_OK) and again for the signed request; the server has already verified the
            signature over the session identifier before it accepts the request.  :class:`SshAuthorizedKeys` does
            the usual authorized_keys check.

            :param username: The user name.
            :param key: The public key (an sshkeys key object without a private key).

            :returns: An :class:`SshAuthResult`; DENIED by default.
        """
        rtnval = SshAuthResult.DENIED
        return rtnval

    def check_auth_password(self, username: str, password: str) -> SshAuthResult:
        """
            Checks a password.  Compare it with :func:`secrets_equal`.

            :param username: The user name.
            :param password: The password the client sent.

            :returns: An :class:`SshAuthResult`; DENIED by default.  PASSWORD_CHANGE_REQUIRED asks the client for
                      a new password (see :meth:`check_auth_password_change`).
        """
        rtnval = SshAuthResult.DENIED
        return rtnval

    def get_password_change_prompt(self, username: str) -> str:
        """
            :param username: The user name.

            :returns: The prompt sent with SSH_MSG_USERAUTH_PASSWD_CHANGEREQ.
        """
        rtnval = "Your password has expired; choose a new one."
        return rtnval

    def check_auth_password_change(self, username: str, old_password: str, new_password: str) -> SshAuthResult:
        """
            Handles a password change request (RFC 4252 section 8).  Password changes are refused unless the
            handler supports them.

            :param username: The user name.
            :param old_password: The current password the client sent.
            :param new_password: The new password.

            :returns: An :class:`SshAuthResult`; DENIED by default.  PASSWORD_CHANGE_REQUIRED asks again (for
                      example when the new password is too weak).
        """
        rtnval = SshAuthResult.DENIED
        return rtnval

    def start_auth_keyboard_interactive(self, username: str,
                                        submethods: str) -> Union[SshKeyboardInteractiveQuery, SshAuthResult]:
        """
            Starts keyboard-interactive authentication (RFC 4256 section 3.1).

            :param username: The user name.
            :param submethods: The client's submethods hint, usually empty.

            :returns: The first :class:`SshKeyboardInteractiveQuery` to send, or an :class:`SshAuthResult` to
                      answer at once; DENIED by default.
        """
        rtnval = SshAuthResult.DENIED
        return rtnval

    def check_auth_keyboard_interactive(self, username: str,
                                        responses: List[str]) -> Union[SshKeyboardInteractiveQuery, SshAuthResult]:
        """
            Checks the client's answers to the last query (RFC 4256 section 3.4).  Compare secrets with
            :func:`secrets_equal`.

            :param username: The user name.
            :param responses: One answer per prompt of the last query.

            :returns: Another :class:`SshKeyboardInteractiveQuery`, or an :class:`SshAuthResult`; DENIED by
                      default.
        """
        rtnval = SshAuthResult.DENIED
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Connection

    def check_channel_open(self, kind: str, channel) -> bool:
        """
            Decides whether the client may open a channel.  The server only asks about "session" channels; every
            other type is refused with SSH_OPEN_ADMINISTRATIVELY_PROHIBITED.

            :param kind: The channel type.
            :param channel: The :class:`SshServerChannel` that would be opened.

            :returns: True to open it; False by default.
        """
        return False

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        """
            Decides whether the client may run ``command`` on a session channel (RFC 4254 section 6.5).  When it
            returns True the server confirms the request and then calls :meth:`run_exec_request` on a new thread.

            :param channel: The :class:`SshServerChannel`.
            :param command: The command, as the bytes the client sent.

            :returns: True to accept; False by default.
        """
        return False

    def run_exec_request(self, channel, command: bytes) -> Optional[int]:
        """
            Serves an accepted exec request, on its own thread: read the client's input from ``channel.stdin``,
            write to ``channel.stdout`` and ``channel.stderr``, and return the exit status.  The server then sends
            EOF, the "exit-status" and closes the channel.  An exception ends the command with status 255.

            :param channel: The :class:`SshServerChannel`.
            :param command: The command, as the bytes the client sent.

            :returns: The exit status (0 to 255); ``None`` means 0.
        """
        err_msg = "{} accepted an exec request but does not implement run_exec_request().".format(
            type(self).__name__)
        raise NotImplementedError(err_msg)
