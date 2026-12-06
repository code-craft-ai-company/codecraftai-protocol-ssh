"""
    .. module:: sshserverchannel
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The server side of the SSH connection protocol (RFC 4254): session channels, their streams, flow
                   control and global requests.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import logging
import threading

from typing import Optional, Union

from ccai.errors.exceptions import ConfigurationError, ProtocolError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshconnection import SshChannel, SshConnection
from ccai.protocols.ssh.sshpacket import SshPacket

logger = logging.getLogger(__name__)

CHANNEL_TYPE_SESSION = "session"

# The exit status reported when the handler's run_exec_request() raised.
EXEC_FAILURE_STATUS = 255

# The channel requests that start the program of a session (RFC 4254 section 6.5); only one per channel.
PROGRAM_REQUESTS = ("shell", "exec", "subsystem")

# Global requests the server answers (RFC 4254 section 4).  OpenSSH clients send keepalive@openssh.com to check
# that the server is alive; any answer will do, and like sshd this server answers SSH_MSG_REQUEST_FAILURE.
GLOBAL_REQUEST_KEEPALIVE = "keepalive@openssh.com"
GLOBAL_REQUEST_NO_MORE_SESSIONS = "no-more-sessions@openssh.com"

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
        A channel the client opened on the server.  The application's handler reads the client's input from
        ``stdin`` (or :meth:`recv`), writes to ``stdout`` / ``stderr`` (or :meth:`send` / :meth:`send_stderr`) and
        returns the exit status from :meth:`SshServerHandler.run_exec_request`.
    """

    def __init__(self, connection: "SshServerConnectionLayer", local_id: int, kind: str, remote_id: int,
                 remote_window: int, remote_max_packet_size: int, *, window_size: int, max_packet_size: int,
                 send_timeout: float):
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
        # The program request (exec) accepted on this channel, or None.
        self.program_request = None
        self.command = None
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

    def send_stderr(self, data: Union[bytes, str], *, timeout: Optional[float] = None) -> int:
        """
            Sends data as stderr (SSH_MSG_CHANNEL_EXTENDED_DATA, SSH_EXTENDED_DATA_STDERR), with the same flow
            control as :meth:`send`.

            :returns: The number of bytes sent.
            :raises: ConnectionError, TimeoutError
        """
        rtnval = self._send_data(data, timeout, sshconstants.SSH_EXTENDED_DATA_STDERR)
        return rtnval

    def send_exit_status(self, status: int):
        """
            Reports the program's exit status (RFC 4254 section 6.10).

            :param status: The status, 0 to 255 (other values are reported modulo 2^32).
        """
        with self._window_condition:
            remote_id = None
            if self._close_sent is False:
                remote_id = self.remote_id

        if remote_id is not None:
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
            pkt.add_uint32(remote_id)
            pkt.add_string("exit-status")
            pkt.add_boolean(False)
            pkt.add_uint32(status & 0xFFFFFFFF)
            self.connection.transport.send_packet(pkt)
        return

    def finish(self, status: int):
        """
            Ends the program of the channel: EOF, the exit status, then SSH_MSG_CHANNEL_CLOSE (OpenSSH's order).
            Nothing is sent once the channel or the connection is gone.  Called once by the server when
            ``run_exec_request`` returns.

            :param status: The exit status.
        """
        if self._finished is True:
            return
        self._finished = True

        try:
            if self.closed is False:
                self.shutdown_write()
                self.send_exit_status(status)
            self.close()
        except OSError as send_err:
            # The client closed the channel or the connection (its socket may already be closed) while the
            # program ended; nothing is left to tell it.  ConnectionError is an OSError.
            logger.debug("Could not report the end of channel %s: %s", self.local_id, send_err)
            self._close_quietly()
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

            :raises: ProtocolError for an oversized packet or a window overrun, which ends the connection.
        """
        self._check_received_length(len(data))
        super().handle_data(data)
        return

    def handle_extended_data(self, data_type_code: int, data: bytes):
        """
            Handles SSH_MSG_CHANNEL_EXTENDED_DATA.  A session's input has no extended data, so it is discarded
            and its window given back at once.

            :raises: ProtocolError for an oversized packet or a window overrun.
        """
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
        The connection protocol of one authenticated client: the channels it opens, its channel and global
        requests, and the threads that run the handler's exec requests.  Runs on the transport thread.
    """

    def __init__(self, server_connection, transport, handler, *, max_channels: int, window_size: int,
                 max_packet_size: int, send_timeout: float):
        super().__init__(transport)
        self.server_connection = server_connection
        self.handler = handler
        self.max_channels = max_channels
        self.window_size = window_size
        self.max_packet_size = max_packet_size
        self.send_timeout = send_timeout
        self.no_more_sessions = False
        # The threads running run_exec_request(); joined when the connection closes.
        self.workers = []
        self._workers_lock = threading.Lock()
        return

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
            # The server opens no channels, so there is nothing to confirm or refuse.
            raise ProtocolError("The SSH client answered a channel open that the server never sent.")
        elif sshconstants.SSH_MSG_USERAUTH_RANGE_FIRST <= msg_id <= sshconstants.SSH_MSG_USERAUTH_RANGE_LAST:
            # RFC 4252 section 5.1: authentication requests after success are silently ignored.
            logger.debug("Ignoring authentication message %s after authentication.", msg_id)
        elif msg_id == sshconstants.SSH_MSG_UNIMPLEMENTED:
            logger.debug("The SSH client answered a message with SSH_MSG_UNIMPLEMENTED.")
        else:
            # RFC 4253 section 11.4.
            self.transport.send_unimplemented(packet)
        return

    def _check_channel_message(self, msg_id: int, packet: SshPacket):
        """
            Checks that a channel message is complete and addresses an existing channel.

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
            known = recipient in self.channels
        if known is not True:
            raise ProtocolError("The SSH client sent message {} for channel {}, which does not exist.".format(
                msg_id, recipient))
        return

    # ----------------------------------------------------------------------------------------------------------
    # Channel open (RFC 4254 section 5.1)

    def _handle_channel_open(self, packet: SshPacket):
        kind = packet.get_string().decode("ascii", errors="replace")
        sender_channel = packet.get_uint32()
        initial_window = packet.get_uint32()
        max_packet = packet.get_uint32()
        # Type specific data may follow (for example the addresses of direct-tcpip); a session has none.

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
            with self.lock:
                if len(self.channels) >= self.max_channels:
                    failure = (sshconstants.SSH_OPEN_RESOURCE_SHORTAGE, "Too many channels")
                else:
                    local_id = self._allocate_channel_id_locked()
                    channel = SshServerChannel(self, local_id, kind, sender_channel, initial_window, max_packet,
                                               window_size=self.window_size, max_packet_size=self.max_packet_size,
                                               send_timeout=self.send_timeout)
                    channel.active = True
                    self.channels[local_id] = channel

        if channel is not None and self.handler.check_channel_open(kind, channel) is not True:
            with self.lock:
                self.channels.pop(channel.local_id, None)
            channel = None
            failure = (sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED, "Channel refused")

        if failure is not None:
            reason_code, description = failure
            logger.info("Refusing a '%s' channel: %s", kind, description)
            reply = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
            reply.add_uint32(sender_channel)
            reply.add_uint32(reason_code)
            reply.add_string(description)
            reply.add_string("") # language tag
            self.transport.send_packet(reply)
            return

        reply = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        reply.add_uint32(sender_channel)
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

    # ----------------------------------------------------------------------------------------------------------
    # Channel requests (RFC 4254 sections 5.4 and 6)

    def _handle_channel_request_message(self, packet: SshPacket):
        recipient = packet.get_uint32()
        request_type = packet.get_string().decode("ascii", errors="replace")
        want_reply = packet.get_boolean()

        channel = self._find_channel(recipient)
        if channel is None:
            raise ProtocolError("The SSH client sent a channel request for channel {}, which does not exist.".format(
                recipient))

        channel.handle_request(request_type, want_reply, packet)
        return

    def handle_channel_request(self, channel: SshServerChannel, request_type: str, want_reply: bool,
                               packet: SshPacket):
        """
            Serves a channel request.  S1 serves "exec" through the handler; every other request is refused.

            :raises: ProtocolError for a malformed request.
        """
        succeeded = False
        start_exec = False

        if request_type == "exec":
            command = packet.get_string()
            if len(packet.remaining) != 0:
                raise ProtocolError("The SSH client's exec request has trailing bytes.")

            if channel.program_request is None and channel.closed is False:
                if self.handler.check_channel_exec_request(channel, command) is True:
                    channel.program_request = request_type
                    channel.command = command
                    succeeded = True
                    start_exec = True
        else:
            logger.debug("Refusing channel request '%s' on channel %s.", request_type, channel.local_id)

        if want_reply is True:
            # The reply goes out before the program's first output: the worker starts after it.
            channel.send_request_reply(succeeded)

        if start_exec is True:
            self._start_worker(channel, channel.command)
        return

    def _start_worker(self, channel: SshServerChannel, command: bytes):
        worker = threading.Thread(target=self._run_exec, args=(channel, command),
                                  name="ccai-ssh-server-exec-{}".format(channel.local_id), daemon=True)
        with self._workers_lock:
            self.workers = [thread for thread in self.workers if thread.is_alive()]
            self.workers.append(worker)
        worker.start()
        return

    def _run_exec(self, channel: SshServerChannel, command: bytes):
        """
            The worker thread of an exec request: runs the handler, then reports the exit status and closes the
            channel.  SemanticError and ConfigurationError are not caught; the channel is still closed.
        """
        status = EXEC_FAILURE_STATUS
        try:
            result = self.handler.run_exec_request(channel, command)
            status = 0 if result is None else int(result)
        except (SemanticError, ConfigurationError):
            # A programming or configuration error of the application is not the client's business: it is not
            # downgraded to an exit status.  The channel is still closed (status 255) and the error propagates to
            # the thread's excepthook.
            raise
        except Exception as exec_err:
            # The handler's failure ends this command only; the connection and the other channels go on.
            logger.error("The SSH server handler failed to run an exec request on channel %s: %s",
                         channel.local_id, exec_err)
        finally:
            channel.finish(status)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Global requests (RFC 4254 section 4)

    def _handle_global_request(self, packet: SshPacket):
        request_name = packet.get_string().decode("ascii", errors="replace")
        want_reply = packet.get_boolean()

        succeeded = False
        if request_name == GLOBAL_REQUEST_NO_MORE_SESSIONS:
            # OpenSSH extension: the client opens no further sessions; any later attempt is refused.
            self.no_more_sessions = True
            succeeded = True
        elif request_name == GLOBAL_REQUEST_KEEPALIVE:
            succeeded = False
        else:
            logger.debug("Refusing global request '%s'.", request_name)

        if want_reply is True:
            reply_id = sshconstants.SSH_MSG_REQUEST_SUCCESS if succeeded else sshconstants.SSH_MSG_REQUEST_FAILURE
            self.transport.send_packet(SshPacket(reply_id))
        return

    # ----------------------------------------------------------------------------------------------------------
    # Shutdown

    def join_workers(self, timeout: float) -> list:
        """
            Waits for the exec workers to end.

            :param timeout: Seconds to wait for each worker.

            :returns: The workers still running afterwards.
        """
        with self._workers_lock:
            workers = list(self.workers)

        for worker in workers:
            if worker is not threading.current_thread():
                worker.join(timeout)

        rtnval = [worker for worker in workers if worker.is_alive()]
        return rtnval


__all__ = [
    "SshChannelInput",
    "SshChannelOutput",
    "SshServerChannel",
    "SshServerConnectionLayer",
]
