"""
    .. module:: sshserverconfig
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The limits and the timeout aspects of the embeddable SSH server.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import os
import socket

from typing import Mapping, Optional, Sequence

from ccai.aspects.aspects import Aspects
from ccai.bases.freezable import Freezable
from ccai.errors.exceptions import SemanticError

from ccai.protocols.ssh.sshconnection import MAX_CHANNEL_WINDOW_SIZE
from ccai.protocols.ssh.server.sshsftpserver import (
    DEFAULT_SFTP_MAX_HANDLES,
    DEFAULT_SFTP_MAX_PACKET_LENGTH,
    DEFAULT_SFTP_MAX_READ_LENGTH,
    MAX_SFTP_PACKET_LENGTH,
    MIN_SFTP_PACKET_LENGTH,
    SFTP_REPLY_HEADROOM,
    SshSftpLimits,
)
from ccai.protocols.ssh.sshtransport import ALGORITHM_CATEGORIES, MAX_PACKET_LENGTH

# The defaults follow OpenSSH's sshd where it has an equivalent: MaxStartups (unauthenticated connections) 10,
# MaxSessions 10, MaxAuthTries 6, LoginGraceTime 120 seconds, and a 32 KiB channel packet with a 2 MiB window.
DEFAULT_MAX_CONNECTIONS = 10
DEFAULT_MAX_CHANNELS_PER_CONNECTION = 10
DEFAULT_MAX_PACKET_SIZE = 32 * 1024
DEFAULT_WINDOW_SIZE = 2 * 1024 * 1024
DEFAULT_MAX_AUTH_ATTEMPTS = 6
# The platform's listen() maximum, as sshd uses; the kernel caps it further (D63: a burst of 48 connects overflowed 16).
DEFAULT_LISTEN_BACKLOG = min(socket.SOMAXCONN, 65535)
# sshd ignores environment variables beyond 128 per session; remote forwards have no sshd limit, but each one is a
# listening socket and a thread, so they are bounded like channels.
DEFAULT_MAX_ENVIRONMENT_VARIABLES = 128
DEFAULT_MAX_REMOTE_FORWARDS = 10

# The largest channel packet the server may advertise: a channel data message with its header and the largest
# padding must still fit in a transport packet the transport accepts.
MAX_CHANNEL_PACKET_SIZE = MAX_PACKET_LENGTH - 1024
# The smallest channel packet: RFC 4253 section 6.1 requires 32768 byte packets to be handled, but a smaller
# packet is a legal choice; below 1 KiB the per-packet overhead dominates.
MIN_CHANNEL_PACKET_SIZE = 1024

DEFAULT_AUTH_TIMEOUT = 120.0
DEFAULT_SEND_TIMEOUT = 300.0
DEFAULT_SHUTDOWN_TIMEOUT = 10.0
DEFAULT_CONNECT_TIMEOUT = 10.0
DEFAULT_CHANNEL_OPEN_TIMEOUT = 30.0
# The client-alive probe (sshd's ClientAliveInterval / ClientAliveCountMax) is off by default, as in sshd; when an
# interval is set, the connection is dropped after this many unanswered probes (sshd's default count).
DEFAULT_CLIENT_ALIVE_COUNT_MAX = 3

# The algorithm categories of 'disabled_algorithms': the transport's four plus 'pubkeys', the signature algorithms
# accepted for public key user authentication (paramiko's name for it).
DISABLED_ALGORITHM_CATEGORIES = tuple(ALGORITHM_CATEGORIES.keys()) + ("pubkeys",)


def _check_int_range(name: str, value, minimum: int, maximum: int):
    """
        :raises: SemanticError if ``value`` is not an integer in [minimum, maximum].
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        err_msg = "SSH server setting '{}' must be an integer from {} to {}, not {!r}.".format(
            name, minimum, maximum, value)
        raise SemanticError(err_msg)
    return


def _check_seconds(name: str, value):
    """
        :raises: SemanticError if ``value`` is not a positive number of seconds.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        err_msg = "SSH server aspect '{}' must be a positive number of seconds, not {!r}.".format(name, value)
        raise SemanticError(err_msg)
    return


class SshServerConfig(Freezable):
    """
        The limits and algorithm policy of an :class:`SshServer`.  The object is frozen once built, so a running
        server's limits cannot change under it.
    """

    def __init__(self, *, max_connections: int = DEFAULT_MAX_CONNECTIONS,
                 max_channels_per_connection: int = DEFAULT_MAX_CHANNELS_PER_CONNECTION,
                 max_packet_size: int = DEFAULT_MAX_PACKET_SIZE,
                 window_size: int = DEFAULT_WINDOW_SIZE,
                 max_auth_attempts: int = DEFAULT_MAX_AUTH_ATTEMPTS,
                 listen_backlog: int = DEFAULT_LISTEN_BACKLOG,
                 max_environment_variables: int = DEFAULT_MAX_ENVIRONMENT_VARIABLES,
                 max_remote_forwards: int = DEFAULT_MAX_REMOTE_FORWARDS,
                 sftp_max_handles: int = DEFAULT_SFTP_MAX_HANDLES,
                 sftp_max_packet_length: int = DEFAULT_SFTP_MAX_PACKET_LENGTH,
                 sftp_max_read_length: int = DEFAULT_SFTP_MAX_READ_LENGTH,
                 allow_legacy_algorithms: bool = False,
                 disabled_algorithms: Optional[Mapping[str, Sequence[str]]] = None,
                 tcp_keepalive: bool = True):
        """
            :param max_connections: The most connections served at once; a client beyond the limit is sent
                                    SSH_MSG_DISCONNECT (TOO_MANY_CONNECTIONS) and dropped.
            :param max_channels_per_connection: The most channels one connection may have open; further opens are
                                                refused with SSH_OPEN_RESOURCE_SHORTAGE.
            :param max_packet_size: The largest channel data packet the server accepts (advertised in
                                    SSH_MSG_CHANNEL_OPEN_CONFIRMATION); it also bounds the packets it sends.
            :param window_size: The receive window the server grants each channel (RFC 4254 section 5.2).
            :param max_auth_attempts: The authentication failures allowed per connection before it is dropped.
            :param listen_backlog: The listen() backlog of the listening socket.
            :param max_environment_variables: The most "env" requests accepted per session channel; later ones
                                              are refused without asking the handler.
            :param max_remote_forwards: The most remote forwards ("tcpip-forward") one connection may have at
                                        once; further requests are refused.
            :param sftp_max_handles: The most files and directories one SFTP session may have open; further
                                     opens are answered with SSH_FX_FAILURE.
            :param sftp_max_packet_length: The largest SFTP message accepted or sent (OpenSSH's 256 KiB by default;
                                           at least the 34000 bytes draft-ietf-secsh-filexfer-02 requires).  A
                                           longer request ends the SFTP session.
            :param sftp_max_read_length: The most bytes one SFTP READ returns (a longer READ is answered short, as
                                         OpenSSH does); at most ``sftp_max_packet_length`` - 1024.
            :param allow_legacy_algorithms: ``True`` to offer the legacy SHA-1 algorithms (diffie-hellman-
                                            group14-sha1, "ssh-rsa" host key and user key signatures, hmac-sha1)
                                            after every SHA-2 algorithm, for old clients.  Off by default (D2).
            :param disabled_algorithms: Algorithm names that must not be used, by category: 'kex', 'keys' (host
                                        key algorithms), 'ciphers', 'macs' and 'pubkeys' (user key signatures).
            :param tcp_keepalive: ``True`` (the default, as sshd's TCPKeepAlive) sets SO_KEEPALIVE on every
                                  accepted connection, so the operating system eventually detects a client that
                                  vanished (a half-open connection) and its slot is freed.  ``False`` opts out.

            :raises: SemanticError for a value out of range or an unknown category.
        """
        super().__init__()

        _check_int_range("max_connections", max_connections, 1, 100000)
        _check_int_range("max_channels_per_connection", max_channels_per_connection, 1, 100000)
        _check_int_range("max_packet_size", max_packet_size, MIN_CHANNEL_PACKET_SIZE, MAX_CHANNEL_PACKET_SIZE)
        _check_int_range("window_size", window_size, max_packet_size, MAX_CHANNEL_WINDOW_SIZE)
        _check_int_range("max_auth_attempts", max_auth_attempts, 1, 1000)
        _check_int_range("listen_backlog", listen_backlog, 1, 65535)
        _check_int_range("max_environment_variables", max_environment_variables, 0, 10000)
        _check_int_range("max_remote_forwards", max_remote_forwards, 0, 10000)
        _check_int_range("sftp_max_handles", sftp_max_handles, 1, 100000)
        _check_int_range("sftp_max_packet_length", sftp_max_packet_length, MIN_SFTP_PACKET_LENGTH,
                         MAX_SFTP_PACKET_LENGTH)
        _check_int_range("sftp_max_read_length", sftp_max_read_length, 1024,
                         sftp_max_packet_length - SFTP_REPLY_HEADROOM)

        if not isinstance(allow_legacy_algorithms, bool):
            raise SemanticError("SSH server setting 'allow_legacy_algorithms' must be True or False.")
        if not isinstance(tcp_keepalive, bool):
            raise SemanticError("SSH server setting 'tcp_keepalive' must be True or False.")

        disabled = {}
        if disabled_algorithms is not None:
            for category, names in disabled_algorithms.items():
                if category not in DISABLED_ALGORITHM_CATEGORIES:
                    err_msg_lines = [
                        "SSH server 'disabled_algorithms' has an unknown category '{}'.".format(category),
                        "CATEGORIES: {}".format(", ".join(DISABLED_ALGORITHM_CATEGORIES)),
                    ]
                    raise SemanticError(os.linesep.join(err_msg_lines))
                disabled[category] = tuple(names)

        self.max_connections = max_connections
        self.max_channels_per_connection = max_channels_per_connection
        self.max_packet_size = max_packet_size
        self.window_size = window_size
        self.max_auth_attempts = max_auth_attempts
        self.listen_backlog = listen_backlog
        self.max_environment_variables = max_environment_variables
        self.max_remote_forwards = max_remote_forwards
        self.sftp_max_handles = sftp_max_handles
        self.sftp_max_packet_length = sftp_max_packet_length
        self.sftp_max_read_length = sftp_max_read_length
        self.sftp_limits = SshSftpLimits(max_handles=sftp_max_handles, max_packet_length=sftp_max_packet_length,
                                         max_read_length=sftp_max_read_length)
        self.allow_legacy_algorithms = allow_legacy_algorithms
        self.disabled_algorithms = disabled
        self.tcp_keepalive = tcp_keepalive

        self.freeze()
        return

    def __repr__(self) -> str:
        rtnval = ("SshServerConfig(max_connections={}, max_channels_per_connection={}, max_packet_size={}, "
                  "window_size={}, max_auth_attempts={}, max_environment_variables={}, max_remote_forwards={}, "
                  "sftp_max_handles={}, sftp_max_packet_length={}, sftp_max_read_length={}, "
                  "allow_legacy_algorithms={}, tcp_keepalive={})").format(
            self.max_connections, self.max_channels_per_connection, self.max_packet_size, self.window_size,
            self.max_auth_attempts, self.max_environment_variables, self.max_remote_forwards, self.sftp_max_handles,
            self.sftp_max_packet_length, self.sftp_max_read_length, self.allow_legacy_algorithms, self.tcp_keepalive)
        return rtnval


class SshServerAspects(Aspects):
    """
        The timeout aspects of an :class:`SshServer` (D31): how long a client may take to authenticate, how long
        a write waits for a peer that does not open its channel window, how long shutdown waits for a
        connection's threads, how long a forwarded connection may take to connect, how long the client may take
        to accept a channel the server opens, and the optional client-alive probe.  The application chooses them;
        the server never retries on its own.
    """

    def __init__(self, *, auth_timeout: float = DEFAULT_AUTH_TIMEOUT, send_timeout: float = DEFAULT_SEND_TIMEOUT,
                 shutdown_timeout: float = DEFAULT_SHUTDOWN_TIMEOUT, connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
                 channel_open_timeout: float = DEFAULT_CHANNEL_OPEN_TIMEOUT,
                 client_alive_interval: Optional[float] = None,
                 client_alive_count_max: int = DEFAULT_CLIENT_ALIVE_COUNT_MAX, logger_name: Optional[str] = None):
        """
            :param auth_timeout: Seconds from accepting a connection until the client must have authenticated
                                 (sshd's LoginGraceTime); the connection is dropped afterwards.
            :param send_timeout: Seconds a write to a channel waits each time the client's window is exhausted
                                 before it raises TimeoutError.
            :param shutdown_timeout: Seconds closing a connection waits for each of its threads (the transport
                                     reader and the handler's exec workers) to end.
            :param connect_timeout: Seconds the server waits for the TCP connection of a "direct-tcpip" channel
                                    (a local forward or jump) before it refuses the channel with
                                    SSH_OPEN_CONNECT_FAILED.
            :param channel_open_timeout: Seconds the server waits for the client to confirm a "forwarded-tcpip"
                                         channel (a remote forward) before it drops the forwarded connection.
            :param client_alive_interval: sshd's ClientAliveInterval: after this many seconds without a message
                                          from an authenticated client, the server sends it a
                                          keepalive@openssh.com global request that asks for a reply.  ``None``
                                          (the default, as in sshd) turns the probe off.
            :param client_alive_count_max: sshd's ClientAliveCountMax: the connection is dropped once this many
                                           probes in a row went unanswered (any message from the client counts as
                                           an answer).
            :param logger_name: Optional logger name.

            :raises: SemanticError for a timeout that is not a positive number or a count out of range.
        """
        _check_seconds("auth_timeout", auth_timeout)
        _check_seconds("send_timeout", send_timeout)
        _check_seconds("shutdown_timeout", shutdown_timeout)
        _check_seconds("connect_timeout", connect_timeout)
        _check_seconds("channel_open_timeout", channel_open_timeout)
        if client_alive_interval is not None:
            _check_seconds("client_alive_interval", client_alive_interval)
        _check_int_range("client_alive_count_max", client_alive_count_max, 1, 1000)

        self.auth_timeout = auth_timeout
        self.send_timeout = send_timeout
        self.shutdown_timeout = shutdown_timeout
        self.connect_timeout = connect_timeout
        self.channel_open_timeout = channel_open_timeout
        self.client_alive_interval = client_alive_interval
        self.client_alive_count_max = client_alive_count_max

        super().__init__(connection_timeout=auth_timeout, completion_timeout=shutdown_timeout, max_attempts=1,
                         logger_name=logger_name)
        self.freeze()
        return


DEFAULT_SSH_SERVER_CONFIG = SshServerConfig()
DEFAULT_SSH_SERVER_ASPECTS = SshServerAspects()
