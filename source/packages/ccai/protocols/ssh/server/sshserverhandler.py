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
import ipaddress

from typing import List, Optional, Sequence, Tuple, Union

from ccai.protocols.ssh.server.sshserversession import SshExitSignal, SshPtyRequest
from ccai.protocols.ssh.server.sshsftphandler import SshSftpHandler
from ccai.protocols.ssh.server.sshsftpserver import SFTP_SUBSYSTEM_NAME, serve_sftp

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
        takes time (a command, a shell) belongs in :meth:`run_exec_request` / :meth:`run_shell_request`, which run
        on their own thread.  :class:`SshProcessHandler` is an opt-in implementation of the session methods that
        runs real processes.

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
            Decides whether the client may open a "session" channel.  "direct-tcpip" channels are decided by
            :meth:`check_channel_direct_tcpip_request`; every other type (x11, auth-agent@openssh.com,
            forwarded-tcpip from a client, unknown types) is refused with SSH_OPEN_ADMINISTRATIVELY_PROHIBITED.

            :param kind: The channel type.
            :param channel: The :class:`SshServerChannel` that would be opened.

            :returns: True to open it; False by default.
        """
        return False

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        """
            Decides whether the client may run ``command`` on a session channel (RFC 4254 section 6.5).  Legacy
            ``scp -O`` arrives this way ("scp -t" / "scp -f"), so :class:`SshProcessHandler` serves it.  When it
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

            :returns: The exit status (0 to 255); ``None`` means 0.  An :class:`SshExitSignal` reports that a
                      signal ended the command ("exit-signal") instead.
        """
        err_msg = "{} accepted an exec request but does not implement run_exec_request().".format(
            type(self).__name__)
        raise NotImplementedError(err_msg)

    # ----------------------------------------------------------------------------------------------------------
    # Subsystems (RFC 4254 section 6.5) and SFTP

    def check_channel_subsystem_request(self, channel, name: str) -> bool:
        """
            Decides whether the client may start the subsystem ``name`` (for example "sftp") on a session channel.
            When it returns True the server confirms the request and then calls :meth:`run_subsystem_request` on a
            new thread.  The name is printable ASCII of at most 64 bytes; other names are refused before this is
            called.

            :param channel: The :class:`SshServerChannel`.
            :param name: The subsystem name.

            :returns: True to accept; False by default.
        """
        return False

    def run_subsystem_request(self, channel, name: str) -> Optional[Union[int, SshExitSignal]]:
        """
            Serves an accepted subsystem request, on its own thread, like :meth:`run_exec_request`.  The default
            serves "sftp" with the filesystem :meth:`create_sftp_handler` returns (an SFTP version 3 server,
            bounded by the server configuration's ``sftp_*`` limits) and knows no other subsystem.

            :param channel: The :class:`SshServerChannel`.
            :param name: The subsystem name.

            :returns: The exit status, ``None`` (0) or an :class:`SshExitSignal`.
        """
        if name != SFTP_SUBSYSTEM_NAME:
            err_msg = "{} accepted the subsystem {!r} but does not implement run_subsystem_request() for it.".format(
                type(self).__name__, name)
            raise NotImplementedError(err_msg)

        rtnval = serve_sftp(channel, self.create_sftp_handler(channel))
        return rtnval

    def create_sftp_handler(self, channel) -> SshSftpHandler:
        """
            Makes the filesystem of a new SFTP session; every SFTP operation goes through it.  The default
            :class:`SshSftpHandler` denies every operation (SSH_FX_PERMISSION_DENIED).  Return an
            :class:`SshConfinedSftpHandler` (opt-in) to serve one directory, or your own handler for a virtual
            filesystem.  Called once per session.

            :param channel: The :class:`SshServerChannel` of the session (``channel.username`` is the user).

            :returns: The session's :class:`SshSftpHandler`.
        """
        rtnval = SshSftpHandler()
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Interactive sessions (RFC 4254 sections 6.2 to 6.10, RFC 4335)

    def check_channel_shell_request(self, channel) -> bool:
        """
            Decides whether the client may start a shell on a session channel (RFC 4254 section 6.5).  When it
            returns True the server confirms the request and then calls :meth:`run_shell_request` on a new
            thread.

            :param channel: The :class:`SshServerChannel`; ``channel.pty`` is the accepted pseudo-terminal or
                            ``None``, ``channel.environment`` the accepted variables.

            :returns: True to accept; False by default.
        """
        return False

    def run_shell_request(self, channel) -> Optional[Union[int, SshExitSignal]]:
        """
            Serves an accepted shell request, on its own thread, like :meth:`run_exec_request`.

            :param channel: The :class:`SshServerChannel`.

            :returns: The exit status, ``None`` (0) or an :class:`SshExitSignal`.
        """
        err_msg = "{} accepted a shell request but does not implement run_shell_request().".format(
            type(self).__name__)
        raise NotImplementedError(err_msg)

    def check_channel_pty_request(self, channel, pty: SshPtyRequest) -> bool:
        """
            Decides whether the client may have a pseudo-terminal on a session channel (RFC 4254 section 6.2).
            The server has already checked the request's bounds; once accepted it is ``channel.pty``.  Only one
            per channel, before the program starts.  Refused for keys with the authorized_keys restriction
            "no-pty" or "restrict" before this is called.

            :param channel: The :class:`SshServerChannel`.
            :param pty: The terminal type, size and modes.

            :returns: True to accept; False by default.
        """
        return False

    def check_channel_window_change_request(self, channel, width: int, height: int, pixel_width: int,
                                            pixel_height: int) -> bool:
        """
            Tells the handler that the client's terminal changed size (RFC 4254 section 6.7).  Only asked for
            channels with an accepted pseudo-terminal; when it returns True the server updates ``channel.pty``.

            :param channel: The :class:`SshServerChannel`.
            :param width: Columns.
            :param height: Rows.
            :param pixel_width: Width in pixels.
            :param pixel_height: Height in pixels.

            :returns: True when the new size was applied; False by default.
        """
        return False

    def check_channel_env_request(self, channel, name: str, value: str) -> bool:
        """
            Decides whether to accept one environment variable for the session's program (RFC 4254 section 6.4),
            before it starts.  Accepted variables are collected in ``channel.environment``.  The name is a
            portable variable name and both parts are bounded before this is called; at most
            ``SshServerConfig.max_environment_variables`` are accepted per channel.

            :param channel: The :class:`SshServerChannel`.
            :param name: The variable name.
            :param value: The value.

            :returns: True to accept; False by default.
        """
        return False

    def check_channel_signal_request(self, channel, signal_name: str) -> bool:
        """
            Delivers a signal the client sent to the session's running program (RFC 4254 section 6.9).

            :param channel: The :class:`SshServerChannel`.
            :param signal_name: The signal name without "SIG" (one of SSH_SIGNAL_NAMES) or "name@domain".

            :returns: True if the signal was delivered; False by default.
        """
        return False

    def check_channel_break_request(self, channel, break_length: int) -> bool:
        """
            Delivers a BREAK the client sent (RFC 4335), for serial-console style sessions.

            :param channel: The :class:`SshServerChannel`.
            :param break_length: The break length in milliseconds (clamped to 3000).

            :returns: True if the break was performed; False by default.
        """
        return False

    # ----------------------------------------------------------------------------------------------------------
    # Port forwarding (RFC 4254 section 7)

    def check_channel_direct_tcpip_request(self, channel, destination: Tuple[str, int],
                                           originator: Tuple[str, int]) -> bool:
        """
            Decides whether the client may connect through the server to ``destination`` (a local forward,
            ``ssh -L``, or a jump host, ``ssh -J``).  When it returns True the server connects to the destination
            itself (bounded by ``SshServerAspects.connect_timeout``) and relays the data with flow control.
            Refused for keys with the authorized_keys restriction "no-port-forwarding" or "restrict" before this
            is called.

            :param channel: The "direct-tcpip" :class:`SshServerChannel` that would be opened.
            :param destination: The ``(host, port)`` to connect to, as the client sent them.
            :param originator: The ``(address, port)`` of the connection the client forwards.

            :returns: True to allow; False by default.
        """
        return False

    def check_port_forward_request(self, address: str, port: int) -> bool:
        """
            Decides whether the client may have the server listen on ``address``:``port`` and forward the
            connections it accepts back to the client (a remote forward, ``ssh -R``; RFC 4254 section 7.1).
            Port 0 asks the server to choose.  If this returns True the address is mapped by
            :meth:`get_port_forward_bind_address`, which keeps the listener on the loopback interface unless the
            handler overrides it.

            :param address: The address to bind as the client sent it ("" and "localhost" included).
            :param port: The port, 0 to 65535.

            :returns: True to allow; False by default.
        """
        return False

    def get_port_forward_bind_address(self, address: str) -> Optional[str]:
        """
            Chooses the address a remote forward the handler allowed actually listens on.  The default keeps
            every listener on the loopback interface (D2, like sshd's "GatewayPorts no"): the wildcard addresses
            ("", "0.0.0.0", "::", "*") and "localhost" listen on 127.0.0.1, an explicit loopback address on
            itself, and any other address is refused.  Override it to listen elsewhere.

            :param address: The address the client asked for.

            :returns: The address to bind, or ``None`` to refuse the forward.
        """
        rtnval = default_port_forward_bind_address(address)
        return rtnval


# The addresses that mean "every interface" in a tcpip-forward request (RFC 4254 section 7.1, plus OpenSSH's "*"),
# and the loopback name; the default policy keeps all of them on the loopback interface.
WILDCARD_FORWARD_ADDRESSES = ("", "0.0.0.0", "::", "*", "localhost")
LOOPBACK_FORWARD_ADDRESS = "127.0.0.1"


def default_port_forward_bind_address(address: str) -> Optional[str]:
    """
        The default bind policy of remote forwards: loopback only (see
        :meth:`SshServerHandler.get_port_forward_bind_address`).

        :param address: The address the client asked for.

        :returns: The loopback address to bind, or ``None`` for any other address.
    """
    rtnval = None
    # Host names are case-insensitive ("LOCALHOST" is "localhost").
    if address.lower() in WILDCARD_FORWARD_ADDRESSES:
        rtnval = LOOPBACK_FORWARD_ADDRESS
    else:
        try:
            if ipaddress.ip_address(address).is_loopback:
                rtnval = address
        except ValueError:
            # A host name, or not an address at all: never bound by default.
            rtnval = None
    return rtnval
