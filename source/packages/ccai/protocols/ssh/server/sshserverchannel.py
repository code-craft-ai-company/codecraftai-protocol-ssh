"""
    .. module:: sshserverchannel
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The server side of the SSH connection protocol (RFC 4254): session channels and their requests,
                   port forwarding channels, their streams, flow control and global requests.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import logging
import re
import socket
import threading

from typing import Callable, List, Optional, Tuple, Union

from ccai.errors.exceptions import ConfigurationError, ProtocolError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshconnection import SshChannel, SshConnection
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server.sshserverforwarding import (
    MAX_FORWARD_HOST_LENGTH,
    SshChannelRelay,
    SshRemoteForward,
    close_socket_quietly,
    connect_failure_reason,
)
from ccai.protocols.ssh.server.sshsftpserver import DEFAULT_SFTP_LIMITS, SshSftpLimits
from ccai.protocols.ssh.server.sshserversession import (
    SshExitSignal,
    parse_break_request,
    parse_env_request,
    parse_pty_request,
    parse_signal_request,
    parse_window_change,
)

logger = logging.getLogger(__name__)

CHANNEL_TYPE_SESSION = "session"
CHANNEL_TYPE_DIRECT_TCPIP = "direct-tcpip"
CHANNEL_TYPE_FORWARDED_TCPIP = "forwarded-tcpip"

# The exit status reported when the handler's run_exec_request() / run_shell_request() raised.
EXEC_FAILURE_STATUS = 255

# The channel requests that start the program of a session (RFC 4254 section 6.5); only one per channel.
PROGRAM_REQUESTS = ("shell", "exec", "subsystem")

# Global requests the server answers (RFC 4254 section 4).  OpenSSH clients send keepalive@openssh.com to check
# that the server is alive; any answer will do, and like sshd this server answers SSH_MSG_REQUEST_FAILURE.
GLOBAL_REQUEST_KEEPALIVE = "keepalive@openssh.com"
GLOBAL_REQUEST_NO_MORE_SESSIONS = "no-more-sessions@openssh.com"
GLOBAL_REQUEST_TCPIP_FORWARD = "tcpip-forward"
GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD = "cancel-tcpip-forward"

# A subsystem name (RFC 4254 section 6.5): printable ASCII, bounded before the handler sees it.
MAX_SUBSYSTEM_NAME_LENGTH = 64
_SUBSYSTEM_NAME_PATTERN = re.compile(rb"\A[\x21-\x7e]{1,64}\Z")

# The authorized_keys restrictions the server enforces itself (sshd(8) AUTHORIZED_KEYS FILE FORMAT): "restrict"
# implies all of them.
RESTRICTION_RESTRICT = "restrict"
RESTRICTION_NO_PTY = "no-pty"
RESTRICTION_NO_PORT_FORWARDING = "no-port-forwarding"

# The connection messages that address one of our channels by its number in their first field.
CHANNEL_MESSAGES = (
    sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST,
    sshconstants.SSH_MSG_CHANNEL_DATA,
    sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA,
    sshconstants.SSH_MSG_CHANNEL_EOF,
    sshconstants.SSH_MSG_CHANNEL_CLOSE,
    sshconstants.SSH_MSG_CHANNEL_SUCCESS,
    sshconstants.SSH_MSG_CHANNEL_FAILURE,
)


class SshChannelInput:
    """
        The client's input to a session (its stdin), as a minimal binary file object.
    """

    def __init__(self, channel: "SshServerChannel"):
        self._channel = channel
        return

    def read(self, size: int = -1) -> bytes:
        """
            Reads input.

            :param size: The most bytes to return; negative reads until the client sends EOF or closes.

            :returns: The bytes read; ``b""`` at the end of the input.
        """
        if size is None or size < 0:
            chunks = bytearray()
            while True:
                chunk = self._channel.recv(65536)
                if len(chunk) == 0:
                    break
                chunks.extend(chunk)
            rtnval = bytes(chunks)
        elif size == 0:
            rtnval = b""
        else:
            rtnval = self._channel.recv(size)
        return rtnval

    def readline(self) -> bytes:
        """
            :returns: The next line including its b"\\n", or what is left at the end of the input.
        """
        line = bytearray()
        while True:
            chunk = self._channel.recv(1)
            if len(chunk) == 0:
                break
            line.extend(chunk)
            if chunk == b"\n":
                break
        rtnval = bytes(line)
        return rtnval

    def __iter__(self):
        while True:
            line = self.readline()
            if len(line) == 0:
                break
            yield line


class SshChannelOutput:
    """
        A session's stdout or stderr toward the client, as a minimal binary file object.  ``write`` blocks while
        the client's window is exhausted (RFC 4254 section 5.2), up to the server's send timeout.
    """

    def __init__(self, channel: "SshServerChannel", stderr: bool = False):
        self._channel = channel
        self._stderr = stderr
        return

    def write(self, data: Union[bytes, str]) -> int:
        """
            :param data: The data; ``str`` is encoded as UTF-8.

            :returns: The number of bytes written.
            :raises: ConnectionError if the channel is closed, TimeoutError if the client does not read.
        """
        if self._stderr is True:
            rtnval = self._channel.send_stderr(data)
        else:
            rtnval = self._channel.send(data)
        return rtnval

    def flush(self):
        # Every write is on the wire when it returns.
        return


class SshServerChannel(SshChannel):
    """
        A channel of the server: a session or "direct-tcpip" channel the client opened, or a "forwarded-tcpip"
        channel the server opened for a remote forward.  The application's handler reads a session's input from
        ``stdin`` (or :meth:`recv`), writes to ``stdout`` / ``stderr`` (or :meth:`send` / :meth:`send_stderr`) and
        returns the exit status from :meth:`SshServerHandler.run_exec_request` or ``run_shell_request``.

        ``pty`` is the accepted :class:`SshPtyRequest` (or ``None``) and ``environment`` the accepted "env"
        variables.  ``destination`` and ``originator`` are the addresses of a forwarding channel.
    """

    def __init__(self, connection: "SshServerConnectionLayer", local_id: int, kind: str, remote_id: Optional[int],
                 remote_window: Optional[int], remote_max_packet_size: Optional[int], *, window_size: int,
                 max_packet_size: int, send_timeout: float):
        super().__init__(connection, local_id)
        self.name = "ccai-ssh-server-channel-{}".format(local_id)
        self.kind = kind
        self.remote_id = remote_id
        self.remote_window = remote_window
        self.remote_max_packet_size = remote_max_packet_size
        self.window_size = window_size
        self.local_window = window_size
        self.max_packet_size = max_packet_size
        self.send_timeout = send_timeout
        # The program request (exec, shell or subsystem) accepted on this channel, or None.
        self.program_request = None
        self.command = None
        # The subsystem name of an accepted subsystem request, for example "sftp".
        self.subsystem = None
        # Session requests accepted before the program starts.
        self.pty = None
        self.environment = {}
        self.env_requests = 0
        # The (host, port) pairs of a forwarding channel.
        self.destination = None
        self.originator = None
        # True for a channel the server opened ("forwarded-tcpip") until the client answers the open.
        self.server_opened = False
        # Set when the channel closes for any reason (our close, the client's, the connection's end), for
        # threads that must wait for it without polling.
        self.closed_event = threading.Event()
        self._finished = False

        self.stdin = SshChannelInput(self)
        self.stdout = SshChannelOutput(self)
        self.stderr = SshChannelOutput(self, stderr=True)
        return

    @property
    def username(self) -> Optional[str]:
        """
            :returns: The authenticated user of the connection.
        """
        rtnval = self.connection.server_connection.username
        return rtnval

    @property
    def finished(self) -> bool:
        """
            :returns: True once the channel's program has ended (:meth:`finish` was called).
        """
        return self._finished

    def send_stderr(self, data: Union[bytes, str], *, timeout: Optional[float] = None) -> int:
        """
            Sends data as stderr (SSH_MSG_CHANNEL_EXTENDED_DATA, SSH_EXTENDED_DATA_STDERR), with the same flow
            control as :meth:`send`.

            :returns: The number of bytes sent.
            :raises: ConnectionError, TimeoutError
        """
        rtnval = self._send_data(data, timeout, sshconstants.SSH_EXTENDED_DATA_STDERR)
        return rtnval

    def _send_channel_request(self, request_type: str, data: SshPacket):
        """
            Sends a request that wants no reply, unless our SSH_MSG_CHANNEL_CLOSE is already out.
        """
        with self._window_condition:
            remote_id = None
            if self._close_sent is False:
                remote_id = self.remote_id

        if remote_id is not None:
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
            pkt.add_uint32(remote_id)
            pkt.add_string(request_type)
            pkt.add_boolean(False)
            pkt.add_bytes(data.payload)
            self.connection.transport.send_packet(pkt)
        return

    def send_exit_status(self, status: int):
        """
            Reports the program's exit status (RFC 4254 section 6.10).

            :param status: The status, 0 to 255 (other values are reported modulo 2^32).
        """
        data = SshPacket()
        data.add_uint32(status & 0xFFFFFFFF)
        self._send_channel_request("exit-status", data)
        return

    def send_exit_signal(self, exit_signal: SshExitSignal):
        """
            Reports that a signal ended the program (RFC 4254 section 6.10): the signal name, whether a core was
            dumped, a message and its language tag.

            :param exit_signal: How the program ended.
        """
        data = SshPacket()
        data.add_string(exit_signal.signal_name)
        data.add_boolean(bool(exit_signal.core_dumped))
        data.add_string(exit_signal.message or "")
        data.add_string(exit_signal.language or "")
        self._send_channel_request("exit-signal", data)
        return

    def finish(self, result: Union[int, SshExitSignal]):
        """
            Ends the program of the channel: EOF, the exit status (or exit signal), then SSH_MSG_CHANNEL_CLOSE
            (OpenSSH's order).  Nothing is sent once the channel or the connection is gone.  Called once by the
            server when ``run_exec_request`` / ``run_shell_request`` returns.

            :param result: The exit status, or an :class:`SshExitSignal`.
        """
        if self._finished is True:
            return
        self._finished = True

        try:
            if self.closed is False:
                self.shutdown_write()
                if isinstance(result, SshExitSignal):
                    self.send_exit_signal(result)
                else:
                    self.send_exit_status(result)
            self.close()
        except OSError as send_err:
            # The client closed the channel or the connection (its socket may already be closed) while the
            # program ended; nothing is left to tell it.  ConnectionError is an OSError.
            logger.debug("Could not report the end of channel %s: %s", self.local_id, send_err)
            self._close_quietly()
        return

    def close(self):
        """
            Closes the channel (SSH_MSG_CHANNEL_CLOSE once, RFC 4254 section 5.3) and wakes every thread reading
            it, so a handler or relay blocked in :meth:`recv` sees the end of the input.
        """
        try:
            super().close()
        finally:
            self._signal_end_of_stream()
            self.closed_event.set()
        return

    def handle_close(self):
        try:
            super().handle_close()
        finally:
            self.closed_event.set()
        return

    def handle_transport_closed(self):
        super().handle_transport_closed()
        self.closed_event.set()
        return

    def handle_open_failure(self, reason_code: int, description: str):
        super().handle_open_failure(reason_code, description)
        self.closed_event.set()
        return

    def _close_quietly(self):
        """
            Marks the channel closed after the connection failed under it, without sending anything more.
        """
        try:
            self.close()
        except OSError:
            # The connection is gone; the channel is closed on our side all the same.
            pass
        return

    def handle_data(self, data: bytes):
        """
            Handles SSH_MSG_CHANNEL_DATA, refusing data larger than the advertised packet size or the window.
            Data after the client's EOF is a protocol violation (RFC 4254 section 5.3) that OpenSSH tolerates:
            like sshd, the server discards it and gives the window back.

            Data that arrives after the server closed the channel was in flight when the client got our
            SSH_MSG_CHANNEL_CLOSE (RFC 4254 section 5.3); no window is given back after the close, so it is
            discarded without the window check, as sshd does for a closing channel.

            :raises: ProtocolError for an oversized packet or a window overrun, which ends the connection.
        """
        with self._window_condition:
            closing = self.closed
        if closing is True:
            logger.debug("Discarding %d bytes the SSH client sent on channel %s after the server closed it.",
                         len(data), self.local_id)
            return

        self._check_received_length(len(data))
        if self.eof_received is True:
            logger.debug("Discarding %d bytes the SSH client sent on channel %s after its EOF.", len(data),
                         self.local_id)
            self._charge_local_window(len(data))
            if len(data) > 0:
                self._consume_local_window(len(data))
        else:
            super().handle_data(data)
        return

    def handle_extended_data(self, data_type_code: int, data: bytes):
        """
            Handles SSH_MSG_CHANNEL_EXTENDED_DATA.  The client's side of a channel has no extended data, so it
            is discarded and its window given back at once.  Like data, extended data that arrives after the
            server closed the channel was in flight and is discarded without the window check.

            :raises: ProtocolError for an oversized packet or a window overrun.
        """
        with self._window_condition:
            closing = self.closed
        if closing is True:
            logger.debug("Discarding %d bytes of extended data the SSH client sent on channel %s after the server "
                         "closed it.", len(data), self.local_id)
            return

        self._check_received_length(len(data))
        self._charge_local_window(len(data))
        if len(data) > 0:
            self._consume_local_window(len(data))
        return

    def _check_received_length(self, data_length: int):
        """
            :raises: ProtocolError if the client sent more than one packet may carry or than its window allows.
        """
        if data_length > self.max_packet_size:
            raise ProtocolError("The SSH client sent {} bytes in one packet on channel {}; the maximum is {}.".format(
                data_length, self.local_id, self.max_packet_size))
        with self._window_condition:
            local_window = self.local_window
        if data_length > local_window:
            raise ProtocolError("The SSH client overran the window of channel {} ({} bytes sent, {} allowed).".format(
                self.local_id, data_length, local_window))
        return

    def handle_request(self, request_type: str, want_reply: bool, packet: SshPacket):
        """
            Channel requests are dispatched by :class:`SshServerConnectionLayer`.
        """
        self.connection.handle_channel_request(self, request_type, want_reply, packet)
        return

    def send_request_reply(self, succeeded: bool):
        """
            Answers a want-reply request with SSH_MSG_CHANNEL_SUCCESS or SSH_MSG_CHANNEL_FAILURE, unless our
            SSH_MSG_CHANNEL_CLOSE is already out.
        """
        reply_id = sshconstants.SSH_MSG_CHANNEL_SUCCESS if succeeded else sshconstants.SSH_MSG_CHANNEL_FAILURE
        with self._window_condition:
            remote_id = None
            if self._close_sent is False:
                remote_id = self.remote_id

        if remote_id is not None:
            reply = SshPacket(reply_id)
            reply.add_uint32(remote_id)
            self.connection.transport.send_packet(reply)
        return

    def __repr__(self) -> str:
        rtnval = "SshServerChannel(local_id={}, remote_id={}, kind={!r})".format(self.local_id, self.remote_id,
                                                                               self.kind)
        return rtnval


class SshServerConnectionLayer(SshConnection):
    """
        The connection protocol of one authenticated client: the channels it opens and the server opens for it,
        its channel and global requests, its remote forwards, and the threads that run the handler's programs and
        relay forwarded connections.  Messages are handled on the transport thread.
    """

    def __init__(self, server_connection, transport, handler, *, max_channels: int, window_size: int,
                 max_packet_size: int, send_timeout: float, max_environment_variables: int = 128,
                 max_remote_forwards: int = 10, connect_timeout: float = 10.0, channel_open_timeout: float = 30.0,
                 sftp_limits: SshSftpLimits = DEFAULT_SFTP_LIMITS):
        super().__init__(transport)
        self.server_connection = server_connection
        self.handler = handler
        self.max_channels = max_channels
        self.window_size = window_size
        self.max_packet_size = max_packet_size
        self.send_timeout = send_timeout
        self.max_environment_variables = max_environment_variables
        self.max_remote_forwards = max_remote_forwards
        self.connect_timeout = connect_timeout
        self.channel_open_timeout = channel_open_timeout
        # The bounds of the SFTP sessions of this connection (read by serve_sftp()).
        self.sftp_limits = sftp_limits
        self.no_more_sessions = False
        # The listeners of the client's remote forwards; guarded by 'lock'.
        self.remote_forwards = []
        self._transport_closed = False
        # The threads of this connection (program workers, connectors, relays, forward listeners); joined when
        # the connection closes.
        self.workers = []
        self._workers_lock = threading.Lock()
        # Client-alive probes sent (want_reply) and not yet answered; only answers to these are accepted.
        self._outstanding_probes = 0
        self._probe_lock = threading.Lock()
        return

    def send_client_alive_probe(self):
        """
            Sends a keepalive@openssh.com global request that asks for a reply (sshd's client-alive probe).  The
            client's answer, SSH_MSG_REQUEST_SUCCESS or SSH_MSG_REQUEST_FAILURE, is consumed by dispatch_message.

            :raises: ConnectionError or OSError if the transport cannot send it.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_GLOBAL_REQUEST)
        pkt.add_string(GLOBAL_REQUEST_KEEPALIVE)
        pkt.add_boolean(True)
        with self._probe_lock:
            self._outstanding_probes += 1
        self.transport.send_packet(pkt)
        return

    def _take_probe_answer(self) -> bool:
        """
            :returns: True if a client-alive probe was waiting for an answer (and is now answered).
        """
        with self._probe_lock:
            rtnval = self._outstanding_probes > 0
            if rtnval is True:
                self._outstanding_probes -= 1
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Dispatch

    def dispatch_message(self, packet: SshPacket):
        """
            Handles a message after authentication.

            :param packet: The message, as read from the wire.

            :raises: ProtocolError for a malformed message or one that refers to a channel that does not exist,
                     which ends the connection (as sshd does).
        """
        msg_id = packet.payload[0]
        packet._position = 1

        if msg_id == sshconstants.SSH_MSG_CHANNEL_OPEN:
            self._handle_channel_open(packet)
        elif msg_id == sshconstants.SSH_MSG_GLOBAL_REQUEST:
            self._handle_global_request(packet)
        elif msg_id == sshconstants.SSH_MSG_CHANNEL_REQUEST:
            self._handle_channel_request_message(packet)
        elif msg_id in CHANNEL_MESSAGES:
            self._check_channel_message(msg_id, packet)
            packet._position = 0
            super().dispatch_message(packet)
        elif msg_id in (sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE):
            self._check_open_answer(msg_id, packet)
            packet._position = 0
            super().dispatch_message(packet)
        elif sshconstants.SSH_MSG_USERAUTH_RANGE_FIRST <= msg_id <= sshconstants.SSH_MSG_USERAUTH_RANGE_LAST:
            # RFC 4252 section 5.1: authentication requests after success are silently ignored.
            logger.debug("Ignoring authentication message %s after authentication.", msg_id)
        elif msg_id == sshconstants.SSH_MSG_UNIMPLEMENTED:
            logger.debug("The SSH client answered a message with SSH_MSG_UNIMPLEMENTED.")
        elif msg_id in (sshconstants.SSH_MSG_REQUEST_SUCCESS, sshconstants.SSH_MSG_REQUEST_FAILURE) and \
                self._take_probe_answer() is True:
            # The answer to a client-alive probe; that the client answered is all that matters.
            logger.debug("The SSH client answered a client-alive probe.")
        else:
            # RFC 4253 section 11.4 (this includes a global request answer nobody asked for).
            self.transport.send_unimplemented(packet)
        return

    def _check_channel_message(self, msg_id: int, packet: SshPacket):
        """
            Checks that a channel message is complete and addresses an existing, open channel.

            :raises: ProtocolError if not.
        """
        recipient = packet.get_uint32()
        if msg_id == sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST:
            packet.get_uint32()
        elif msg_id == sshconstants.SSH_MSG_CHANNEL_DATA:
            packet.get_string()
        elif msg_id == sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA:
            packet.get_uint32()
            packet.get_string()
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH client's channel message {} has trailing bytes.".format(msg_id))

        with self.lock:
            channel = self.channels.get(recipient)
        if channel is None or channel.remote_id is None:
            raise ProtocolError("The SSH client sent message {} for channel {}, which does not exist.".format(
                msg_id, recipient))
        return

    def _check_open_answer(self, msg_id: int, packet: SshPacket):
        """
            Checks that SSH_MSG_CHANNEL_OPEN_CONFIRMATION / FAILURE is complete and answers a channel the server
            opened and the client has not answered yet.

            :raises: ProtocolError if not.
        """
        recipient = packet.get_uint32()
        if msg_id == sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
            packet.get_uint32()
            packet.get_uint32()
            packet.get_uint32()
        else:
            packet.get_uint32()
            packet.get_string()
            packet.get_string()
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH client's answer {} to a channel open has trailing bytes.".format(msg_id))

        with self.lock:
            channel = self.channels.get(recipient)
        if channel is None or channel.server_opened is not True or channel.remote_id is not None:
            raise ProtocolError("The SSH client answered a channel open that the server never sent.")
        return

    # ----------------------------------------------------------------------------------------------------------
    # Restrictions

    def is_restricted(self, restriction: str) -> bool:
        """
            :returns: True if the authorized_keys line the user logged in with carries ``restriction`` (or
                      "restrict", which implies every restriction).
        """
        restrictions = self.server_connection.restrictions
        rtnval = restriction in restrictions or RESTRICTION_RESTRICT in restrictions
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Channel open (RFC 4254 sections 5.1 and 7.2)

    def _handle_channel_open(self, packet: SshPacket):
        kind = packet.get_string().decode("ascii", errors="replace")
        sender_channel = packet.get_uint32()
        initial_window = packet.get_uint32()
        max_packet = packet.get_uint32()

        if kind == CHANNEL_TYPE_DIRECT_TCPIP:
            self._handle_direct_tcpip_open(packet, sender_channel, initial_window, max_packet)
            return

        failure = None
        if kind != CHANNEL_TYPE_SESSION:
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Channel type not allowed")
        elif len(packet.remaining) != 0:
            raise ProtocolError("The SSH client's session SSH_MSG_CHANNEL_OPEN has trailing bytes.")
        elif self.no_more_sessions is True:
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "No more sessions")
        elif max_packet < 1:
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Invalid maximum packet size")

        channel = None
        if failure is None:
            channel, failure = self._allocate_channel(kind, sender_channel, initial_window, max_packet)

        if channel is not None and self.handler.check_channel_open(kind, channel) is not True:
            self._forget_channel(channel)
            channel = None
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Channel refused")

        if failure is not None:
            self._send_open_failure(kind, sender_channel, failure)
            return

        self._send_open_confirmation(channel)
        return

    def _allocate_channel(self, kind: str, remote_id: Optional[int], remote_window: Optional[int],
                          remote_max_packet: Optional[int]) -> Tuple[Optional[SshServerChannel], Optional[tuple]]:
        """
            Reserves a channel number within the channel limit.

            :returns: ``(channel, None)``, or ``(None, failure)`` with the RESOURCE_SHORTAGE failure.
        """
        channel = None
        failure = None
        with self.lock:
            if len(self.channels) >= self.max_channels:
                failure = (sshconstants.SSH_OPEN_RESOURCE_SHORTAGE, "Too many channels")
            else:
                local_id = self._allocate_channel_id_locked()
                channel = SshServerChannel(self, local_id, kind, remote_id, remote_window, remote_max_packet,
                                           window_size=self.window_size, max_packet_size=self.max_packet_size,
                                           send_timeout=self.send_timeout)
                channel.active = remote_id is not None
                self.channels[local_id] = channel
        rtnval = (channel, failure)
        return rtnval

    def _forget_channel(self, channel: SshServerChannel):
        with self.lock:
            if self.channels.get(channel.local_id) is channel:
                del self.channels[channel.local_id]
        return

    def _send_open_failure(self, kind: str, sender_channel: int, failure: tuple):
        reason_code, description = failure
        logger.info("Refusing a '%s' channel: %s", kind, description)
        reply = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        reply.add_uint32(sender_channel)
        reply.add_uint32(reason_code)
        reply.add_string(description)
        reply.add_string("") # language tag
        self.transport.send_packet(reply)
        return

    def _send_open_confirmation(self, channel: SshServerChannel):
        reply = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        reply.add_uint32(channel.remote_id)
        reply.add_uint32(channel.local_id)
        reply.add_uint32(channel.window_size)
        reply.add_uint32(channel.max_packet_size)
        self.transport.send_packet(reply)
        return

    def _allocate_channel_id_locked(self) -> int:
        """
            :returns: The lowest channel number not in use.  The caller holds ``lock``.
        """
        local_id = 0
        while local_id in self.channels:
            local_id += 1
        return local_id

    def _handle_direct_tcpip_open(self, packet: SshPacket, sender_channel: int, initial_window: int,
                                  max_packet: int):
        """
            A "direct-tcpip" channel (RFC 4254 section 7.2): the handler decides, then a connector thread connects
            to the destination and answers the open; the channel then relays the connection.
        """
        host_bytes = packet.get_string()
        port = packet.get_uint32()
        originator_bytes = packet.get_string()
        originator_port = packet.get_uint32()
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH client's direct-tcpip SSH_MSG_CHANNEL_OPEN has trailing bytes.")

        host = _decode_host(host_bytes)
        originator = _decode_host(originator_bytes)

        failure = None
        if host is None or len(host) == 0 or originator is None:
            failure = (sshconstants.SSH_OPEN_CONNECT_FAILED, "Invalid destination")
        elif port < 1 or port > 0xFFFF or originator_port > 0xFFFF:
            failure = (sshconstants.SSH_OPEN_CONNECT_FAILED, "Invalid port")
        elif self.is_restricted(RESTRICTION_NO_PORT_FORWARDING):
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Port forwarding not permitted")
        elif max_packet < 1:
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Invalid maximum packet size")

        channel = None
        if failure is None:
            channel, failure = self._allocate_channel(CHANNEL_TYPE_DIRECT_TCPIP, sender_channel, initial_window,
                                                      max_packet)

        if channel is not None:
            channel.destination = (host, port)
            channel.originator = (originator, originator_port)
            # The client cannot address the channel until it is confirmed.
            channel.active = False
            allowed = self.handler.check_channel_direct_tcpip_request(channel, (host, port),
                                                                      (originator, originator_port))
            if allowed is not True:
                self._forget_channel(channel)
                channel = None
                failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Destination not permitted")

        if failure is not None:
            self._send_open_failure(CHANNEL_TYPE_DIRECT_TCPIP, sender_channel, failure)
            return

        self.start_thread(self._connect_direct_tcpip, "ccai-ssh-server-direct-{}".format(channel.local_id),
                          args=(channel,))
        return

    def _connect_direct_tcpip(self, channel: SshServerChannel):
        """
            The connector thread of a "direct-tcpip" channel: connects, answers the open, then relays (this thread
            copies the socket to the channel, a second one the channel to the socket).
        """
        host, port = channel.destination
        try:
            sock = socket.create_connection((host, port), timeout=self.connect_timeout)
        except OSError as connect_err:
            self._forget_channel(channel)
            failure = connect_failure_reason(connect_err)
            logger.info("Forward to %s port %s failed: %s", host, port, connect_err)
            if channel.closed is False:
                try:
                    self._send_open_failure(CHANNEL_TYPE_DIRECT_TCPIP, channel.remote_id, failure)
                except OSError as send_err:
                    logger.debug("Could not refuse channel %s: %s", channel.local_id, send_err)
            return

        sock.settimeout(None)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            # Only affects latency.
            pass

        with channel._window_condition:
            gone = channel.closed is True
            if gone is False:
                channel.active = True
        if gone is True or self._transport_closed is True:
            # The connection ended while connecting.
            close_socket_quietly(sock)
            return

        try:
            self._send_open_confirmation(channel)
        except OSError as send_err:
            logger.debug("Could not confirm channel %s: %s", channel.local_id, send_err)
            close_socket_quietly(sock)
            channel._close_quietly()
            return

        self._run_relay(channel, sock)
        return

    def _run_relay(self, channel: SshServerChannel, sock: socket.socket):
        """
            Relays a forwarded connection: a second thread copies the channel to the socket while this one copies
            the socket to the channel.
        """
        relay = SshChannelRelay(channel, sock)
        try:
            self.start_thread(relay.channel_to_socket, "ccai-ssh-server-relay-{}".format(channel.local_id))
        except RuntimeError as start_err:
            # Threads cannot be started (interpreter shutdown, resource limit): drop the forward.
            logger.warning("Could not relay channel %s: %s", channel.local_id, start_err)
            relay.abort()
            close_socket_quietly(sock)
            return
        relay.socket_to_channel()
        return

    # ----------------------------------------------------------------------------------------------------------
    # Channel requests (RFC 4254 sections 5.4 and 6, RFC 4335)

    def _handle_channel_request_message(self, packet: SshPacket):
        recipient = packet.get_uint32()
        request_type = packet.get_string().decode("ascii", errors="replace")
        want_reply = packet.get_boolean()

        with self.lock:
            channel = self.channels.get(recipient)
        if channel is None or channel.remote_id is None:
            raise ProtocolError("The SSH client sent a channel request for channel {}, which does not exist.".format(
                recipient))

        channel.handle_request(request_type, want_reply, packet)
        return

    def handle_channel_request(self, channel: SshServerChannel, request_type: str, want_reply: bool,
                               packet: SshPacket):
        """
            Serves a channel request through the handler.  Session channels accept "exec", "shell", "subsystem",
            "pty-req", "window-change", "env", "signal" and "break"; every other request (x11-req,
            auth-agent-req@openssh.com, unknown ones) and every request on a forwarding channel is refused.

            :raises: ProtocolError for a malformed request.
        """
        is_session = channel.kind == CHANNEL_TYPE_SESSION
        succeeded = False
        start_program = False

        if request_type == "exec":
            command = packet.get_string()
            self._check_request_end(packet, request_type)
            if is_session and self._program_may_start(channel):
                if self.handler.check_channel_exec_request(channel, command) is True:
                    channel.program_request = request_type
                    channel.command = command
                    succeeded = True
                    start_program = True

        elif request_type == "shell":
            self._check_request_end(packet, request_type)
            if is_session and self._program_may_start(channel):
                if self.handler.check_channel_shell_request(channel) is True:
                    channel.program_request = request_type
                    succeeded = True
                    start_program = True

        elif request_type == "subsystem":
            name_bytes = packet.get_string()
            self._check_request_end(packet, request_type)
            if _SUBSYSTEM_NAME_PATTERN.match(name_bytes) is None:
                logger.info("Refusing a subsystem request on channel %s: the name is not 1 to %s printable ASCII "
                            "characters.", channel.local_id, MAX_SUBSYSTEM_NAME_LENGTH)
            elif is_session and self._program_may_start(channel):
                name = name_bytes.decode("ascii")
                if self.handler.check_channel_subsystem_request(channel, name) is True:
                    channel.program_request = request_type
                    channel.subsystem = name
                    succeeded = True
                    start_program = True

        elif request_type == "pty-req":
            pty = parse_pty_request(packet)
            if pty is None:
                logger.info("Refusing a pty-req on channel %s: a field is out of bounds.", channel.local_id)
            elif is_session and channel.pty is None and self._program_may_start(channel):
                if self.is_restricted(RESTRICTION_NO_PTY):
                    logger.info("Refusing a pty-req on channel %s: the key is restricted (no-pty).",
                                channel.local_id)
                elif self.handler.check_channel_pty_request(channel, pty) is True:
                    channel.pty = pty
                    succeeded = True

        elif request_type == "window-change":
            size = parse_window_change(packet)
            if is_session and size is not None and channel.pty is not None and channel.closed is False:
                if self.handler.check_channel_window_change_request(channel, *size) is True:
                    channel.pty.width, channel.pty.height, channel.pty.pixel_width, channel.pty.pixel_height = size
                    succeeded = True

        elif request_type == "env":
            variable = parse_env_request(packet)
            if is_session and variable is not None and self._program_may_start(channel):
                channel.env_requests += 1
                if channel.env_requests > self.max_environment_variables:
                    logger.info("Refusing an env request on channel %s: more than %s.", channel.local_id,
                                self.max_environment_variables)
                elif self.handler.check_channel_env_request(channel, variable[0], variable[1]) is True:
                    channel.environment[variable[0]] = variable[1]
                    succeeded = True

        elif request_type == "signal":
            signal_name = parse_signal_request(packet)
            if is_session and signal_name is not None and channel.program_request is not None and \
                    channel.finished is False and channel.closed is False:
                succeeded = self.handler.check_channel_signal_request(channel, signal_name) is True

        elif request_type == "break":
            break_length = parse_break_request(packet)
            if is_session and channel.closed is False:
                succeeded = self.handler.check_channel_break_request(channel, break_length) is True

        else:
            logger.debug("Refusing channel request '%s' on channel %s.", request_type, channel.local_id)

        if succeeded is False:
            logger.debug("Channel request '%s' on channel %s was refused.", request_type, channel.local_id)

        if want_reply is True:
            # The reply goes out before the program's first output: the worker starts after it.
            channel.send_request_reply(succeeded)

        if start_program is True:
            self.start_thread(self._run_program, "ccai-ssh-server-{}-{}".format(channel.program_request,
                                                                                channel.local_id),
                              args=(channel,))
        return

    @staticmethod
    def _check_request_end(packet: SshPacket, request_type: str):
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH client's {} request has trailing bytes.".format(request_type))
        return

    @staticmethod
    def _program_may_start(channel: SshServerChannel) -> bool:
        """
            :returns: True while no program was started on the channel and it is open: the time for the setup
                      requests (pty-req, env) and the one program request.
        """
        rtnval = channel.program_request is None and channel.closed is False
        return rtnval

    def _run_program(self, channel: SshServerChannel):
        """
            The worker thread of an exec, shell or subsystem request: runs the handler, then reports the exit
            status (or signal) and closes the channel.  SemanticError and ConfigurationError are not caught; the channel is
            still closed.
        """
        result = EXEC_FAILURE_STATUS
        try:
            if channel.program_request == "shell":
                outcome = self.handler.run_shell_request(channel)
            elif channel.program_request == "subsystem":
                outcome = self.handler.run_subsystem_request(channel, channel.subsystem)
            else:
                outcome = self.handler.run_exec_request(channel, channel.command)
            if outcome is None:
                result = 0
            elif isinstance(outcome, SshExitSignal):
                result = outcome
            else:
                result = int(outcome)
        except (SemanticError, ConfigurationError):
            # A programming or configuration error of the application is not the client's business: it is not
            # downgraded to an exit status.  The channel is still closed (status 255) and the error propagates to
            # the thread's excepthook.
            raise
        except Exception as exec_err:
            # The handler's failure ends this program only; the connection and the other channels go on.
            logger.error("The SSH server handler failed to run a %s request on channel %s: %s",
                         channel.program_request, channel.local_id, exec_err)
        finally:
            channel.finish(result)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Global requests (RFC 4254 sections 4 and 7.1)

    def _handle_global_request(self, packet: SshPacket):
        request_name = packet.get_string().decode("ascii", errors="replace")
        want_reply = packet.get_boolean()

        succeeded = False
        reply_data = None
        if request_name == GLOBAL_REQUEST_NO_MORE_SESSIONS:
            # OpenSSH extension: the client opens no further sessions; any later attempt is refused.
            self.no_more_sessions = True
            succeeded = True
        elif request_name == GLOBAL_REQUEST_KEEPALIVE:
            succeeded = False
        elif request_name == GLOBAL_REQUEST_TCPIP_FORWARD:
            succeeded, reply_data = self._handle_tcpip_forward(packet)
        elif request_name == GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD:
            succeeded = self._handle_cancel_tcpip_forward(packet)
        else:
            logger.debug("Refusing global request '%s'.", request_name)

        if want_reply is True:
            reply_id = sshconstants.SSH_MSG_REQUEST_SUCCESS if succeeded else sshconstants.SSH_MSG_REQUEST_FAILURE
            reply = SshPacket(reply_id)
            if succeeded is True and reply_data is not None:
                reply.add_bytes(reply_data.payload)
            self.transport.send_packet(reply)
        return

    def _handle_tcpip_forward(self, packet: SshPacket) -> Tuple[bool, Optional[SshPacket]]:
        """
            A remote forward request (RFC 4254 section 7.1): the handler decides, its bind policy chooses the
            address (loopback by default), and the server listens.  Port 0 is answered with the port chosen.

            :returns: ``(succeeded, reply data)``.
        """
        address_bytes = packet.get_string()
        port = packet.get_uint32()
        self._check_request_end(packet, GLOBAL_REQUEST_TCPIP_FORWARD)

        address = _decode_host(address_bytes)
        with self.lock:
            forward_count = len(self.remote_forwards)

        refusal = None
        bind_address = None
        if address is None:
            refusal = "invalid address"
        elif port > 0xFFFF:
            refusal = "invalid port"
        elif self.is_restricted(RESTRICTION_NO_PORT_FORWARDING):
            refusal = "the key is restricted (no-port-forwarding)"
        elif forward_count >= self.max_remote_forwards:
            refusal = "more than {} forwards".format(self.max_remote_forwards)
        elif self.handler.check_port_forward_request(address, port) is not True:
            refusal = "the handler refused it"
        else:
            bind_address = self.handler.get_port_forward_bind_address(address)
            if bind_address is None:
                refusal = "the bind policy does not allow the address"

        forward = None
        if refusal is None:
            try:
                forward = SshRemoteForward(address, port, bind_address, self._forward_accepted,
                                           name_suffix="-{}".format(self.server_connection.remote_ip))
            except OSError as bind_err:
                refusal = "cannot listen on {} port {}: {}".format(bind_address, port, bind_err)

        if refusal is not None:
            logger.info("Refusing a remote forward of %r port %s: %s", address, port, refusal)
            return (False, None)

        with self.lock:
            closed = self._transport_closed
            if closed is False:
                self.remote_forwards.append(forward)
        if closed is True:
            forward.close()
            return (False, None)

        self._register_worker(forward.thread)
        forward.start()
        logger.info("Remote forward listening on %s port %s (requested %r port %s).", bind_address, forward.port,
                    address, port)

        reply_data = None
        if port == 0:
            reply_data = SshPacket()
            reply_data.add_uint32(forward.port)
        return (True, reply_data)

    def _handle_cancel_tcpip_forward(self, packet: SshPacket) -> bool:
        """
            Cancels a remote forward: its listener is closed when this returns; connections already forwarded go
            on.

            :returns: True if the forward existed.
        """
        address_bytes = packet.get_string()
        port = packet.get_uint32()
        self._check_request_end(packet, GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD)

        address = _decode_host(address_bytes)
        forward = None
        with self.lock:
            for candidate in self.remote_forwards:
                if address is not None and candidate.matches(address, port):
                    forward = candidate
                    self.remote_forwards.remove(candidate)
                    break

        if forward is None:
            logger.info("Refusing to cancel the remote forward %r port %s: there is none.", address, port)
            return False

        forward.close()
        logger.info("Remote forward on %s port %s cancelled.", forward.bind_address, forward.port)
        return True

    def _forward_accepted(self, forward: SshRemoteForward, sock: socket.socket, peer_address: tuple):
        """
            Called on a forward's accept thread: opens a "forwarded-tcpip" channel to the client for the
            connection, on a thread of its own.
        """
        channel = None
        if self._transport_closed is False:
            channel, failure = self._allocate_channel(CHANNEL_TYPE_FORWARDED_TCPIP, None, None, None)
            if failure is not None:
                logger.info("Dropping a connection to the remote forward on port %s: %s", forward.port, failure[1])

        if channel is None:
            close_socket_quietly(sock)
            return

        channel.server_opened = True
        channel.destination = (forward.requested_address, forward.port)
        channel.originator = (peer_address[0], peer_address[1])
        try:
            self.start_thread(self._open_forwarded_tcpip, "ccai-ssh-server-forwarded-{}".format(channel.local_id),
                              args=(channel, sock))
        except RuntimeError as start_err:
            logger.warning("Could not forward a connection: %s", start_err)
            self._forget_channel(channel)
            close_socket_quietly(sock)
        return

    def _open_forwarded_tcpip(self, channel: SshServerChannel, sock: socket.socket):
        """
            Opens the "forwarded-tcpip" channel of an accepted connection (RFC 4254 section 7.2) and relays it.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string(CHANNEL_TYPE_FORWARDED_TCPIP)
        pkt.add_uint32(channel.local_id)
        pkt.add_uint32(channel.window_size)
        pkt.add_uint32(channel.max_packet_size)
        pkt.add_string(channel.destination[0])
        pkt.add_uint32(channel.destination[1])
        pkt.add_string(channel.originator[0])
        pkt.add_uint32(channel.originator[1])

        try:
            self.transport.send_packet(pkt)
            channel.wait_for_open(self.channel_open_timeout, kind=CHANNEL_TYPE_FORWARDED_TCPIP)
        except OSError as open_err:
            # Refused by the client, timed out (TimeoutError), or the connection ended (ConnectionError).
            logger.info("The SSH client did not accept a forwarded connection on channel %s: %s",
                        channel.local_id, str(open_err).splitlines()[0])
            close_socket_quietly(sock)
            return

        channel.server_opened = False
        self._run_relay(channel, sock)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Threads and shutdown

    def start_thread(self, target: Callable, name: str, args: tuple = ()) -> threading.Thread:
        """
            Starts a thread that belongs to this connection; it is joined when the connection closes.

            :raises: RuntimeError if the thread cannot be started.
        """
        thread = threading.Thread(target=target, args=args, name=name, daemon=True)
        self._register_worker(thread)
        thread.start()
        return thread

    def _register_worker(self, thread: threading.Thread):
        with self._workers_lock:
            self.workers = [worker for worker in self.workers if worker.ident is None or worker.is_alive()]
            self.workers.append(thread)
        return

    def handle_transport_closed(self):
        """
            The transport's close handler: ends every channel (waking the threads that read them) and closes every
            remote forward's listener.
        """
        with self.lock:
            self._transport_closed = True
            forwards = list(self.remote_forwards)
            self.remote_forwards = []
        super().handle_transport_closed()
        for forward in forwards:
            forward.close()
        return

    def port_forwards(self) -> List[Tuple[str, int]]:
        """
            :returns: The client's remote forwards as ``(bind address, port)`` pairs.
        """
        with self.lock:
            rtnval = [(forward.bind_address, forward.port) for forward in self.remote_forwards]
        return rtnval

    def join_workers(self, timeout: float) -> list:
        """
            Waits for the connection's threads to end.

            :param timeout: Seconds to wait for each thread.

            :returns: The threads still running afterwards.
        """
        with self._workers_lock:
            workers = list(self.workers)

        for worker in workers:
            if worker is not threading.current_thread() and worker.ident is not None:
                worker.join(timeout)

        rtnval = [worker for worker in workers if worker.ident is not None and worker.is_alive()]
        return rtnval


def _decode_host(data: bytes) -> Optional[str]:
    """
        :returns: A host or address field as text, or ``None`` when it is longer than MAX_FORWARD_HOST_LENGTH,
                  not UTF-8 or holds a NUL.
    """
    rtnval = None
    if len(data) <= MAX_FORWARD_HOST_LENGTH:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = None
        if text is not None and "\x00" not in text:
            rtnval = text
    return rtnval


__all__ = [
    "SshChannelInput",
    "SshChannelOutput",
    "SshServerChannel",
    "SshServerConnectionLayer",
]
