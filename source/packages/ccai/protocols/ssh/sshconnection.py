"""
SSH Connection Layer
"""
import os
import socket
import threading
import logging
import time

from collections import deque
from queue import Empty, Queue
from typing import Optional, Union

from ccai.errors.exceptions import ProtocolError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshconst import DEFAULT_SSH_TIMEOUT
from ccai.protocols.ssh.sshpacket import SshPacket

logger = logging.getLogger(__name__)

# RFC 4254 section 5.2: implementations must handle channel windows of up to 2^32 - 1 bytes and a window
# must never be increased above that value.
MAX_CHANNEL_WINDOW_SIZE = 0xFFFFFFFF

# How often, in seconds, a sender that is blocked on an exhausted remote window, or an opener that is waiting for
# the peer to confirm a channel, wakes up to check that the transport underneath the channel is still alive.
# The message it is waiting for, or a channel close, wakes it immediately.
WINDOW_WAIT_POLL_INTERVAL = 1.0

# Channel types whose SSH_MSG_CHANNEL_OPEN carries the connect-to and originator addresses (RFC 4254 section 7).
TCPIP_CHANNEL_KINDS = ("direct-tcpip", "forwarded-tcpip")

# The share of the initial receive window a peer may send beyond the window before the connection is ended with
# SSH_DISCONNECT_PROTOCOL_ERROR.  OpenSSH allows the same 10% grace ("peer ignored channel window") for peers that
# are only slightly confused; the data within the grace is kept.
WINDOW_OVERRUN_GRACE_DIVISOR = 10
# How often recv_exit_status() checks for the exit status while it waits (paramiko blocks the same way).
EXIT_STATUS_POLL_INTERVAL = 0.01

# The most "forwarded-tcpip" channels of remote forwards (request_port_forward) that wait to be taken with accept();
# a server that opens more while none are taken is refused with SSH_OPEN_RESOURCE_SHORTAGE.
MAX_PENDING_FORWARDED_CHANNELS = 16

# The global requests of remote port forwarding (RFC 4254 section 7.1).
GLOBAL_REQUEST_TCPIP_FORWARD = "tcpip-forward"
GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD = "cancel-tcpip-forward"

# The chunk size the file-like reads of a channel (read(), readline()) take from the channel at a time.
FILE_READ_CHUNK_SIZE = 32768

# Expert hints added to the error when the peer refuses a channel request with SSH_MSG_CHANNEL_FAILURE.
CHANNEL_REQUEST_FAILURE_HINTS = {
    "pty-req": "The server may not allow pseudo-terminals for this user (sshd_config 'PermitTTY', or 'no-pty' in "
               "authorized_keys).",
    "shell": "The server may not allow interactive shells for this user (for example 'ForceCommand' or a "
             "restricted shell).",
    "exec": "The server may restrict the commands this user can run (for example 'ForceCommand' in sshd_config or "
            "'command=' in authorized_keys).",
    "subsystem": "The server may not have this subsystem configured (for example 'Subsystem sftp ...' in "
                 "sshd_config).",
}

class SshChannelOpenError(ConnectionError):
    """
        The peer refused to open a channel (SSH_MSG_CHANNEL_OPEN_FAILURE, RFC 4254 section 5.1), as paramiko's
        ``ChannelException``: ``code`` is the reason code (for example SSH_OPEN_ADMINISTRATIVELY_PROHIBITED = 1,
        SSH_OPEN_CONNECT_FAILED = 2) and ``text`` the peer's description.  It is a ConnectionError, which is what a
        refusal raised before.

        :param message: The error message.
        :param code: The reason code.
        :param text: The peer's description of the failure.
    """

    def __init__(self, message: str, code: int, text: str):
        super().__init__(message)
        self.code = code
        self.text = text
        return


class _ChannelReadyEvent:
    """
        The descriptor behind :meth:`SshChannel.fileno`: the read end of a socket pair that is readable while the
        channel has data for :meth:`SshChannel.recv` or its stream has ended, so a channel can be passed to
        ``select.select`` with sockets (paramiko's channels allow it).  A socket pair works with select on POSIX and
        on Windows.  The state is decided under one lock from the channel's own state, so data that arrives while a
        reader drains the event can never leave it cleared.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._reader, self._writer = socket.socketpair()
        self._reader.setblocking(False)
        self._is_set = False
        self._closed = False
        return

    def fileno(self) -> int:
        rtnval = self._reader.fileno()
        return rtnval

    def update(self, ready: bool):
        """
            Makes the read end readable when ``ready`` is True, and drains it otherwise.

            :param ready: Whether the channel has something for recv() now.  The caller computes it inside
                          :meth:`locked` when the decision must be atomic with the channel's state.
        """
        if self._closed is True:
            return
        if ready is True and self._is_set is False:
            self._writer.send(b"\x01")
            self._is_set = True
        elif ready is False and self._is_set is True:
            try:
                self._reader.recv(64)
            except BlockingIOError:
                # Nothing to drain: the byte was already taken.
                pass
            self._is_set = False
        return

    @property
    def lock(self) -> threading.Lock:
        return self._lock

    def close(self):
        with self._lock:
            if self._closed is False:
                self._closed = True
                self._reader.close()
                self._writer.close()
        return


class SshChannel(threading.Thread):
    """
    Represents a logical channel within the SSH connection.
    Implements a file-like interface/socket-like interface.
    """
    def __init__(self, connection, local_id: int):
        super().__init__()
        self.name = "ccai-ssh-channel-{}".format(local_id)
        self.connection = connection
        self.local_id = local_id
        self.remote_id = None
        # The channel type and, for a "direct-tcpip" / "forwarded-tcpip" channel, the connect-to and originator
        # addresses (RFC 4254 section 7).  getpeername() of a channel used as a socket returns 'dest_addr'.
        self.kind = None
        self.dest_addr = None
        self.src_addr = None
        # The paramiko-style channel timeout (settimeout()): the default wait of recv(), recv_stderr(), read() and
        # sendall().  When it expires those raise socket.timeout, as paramiko's do.  'None' waits without limit.
        self._channel_timeout = None
        # paramiko's set_combine_stderr(): when True, stderr is delivered by recv() together with the data.
        self.combine_stderr = False
        # The bytes the peer sent beyond the window, counted against WINDOW_OVERRUN_GRACE_DIVISOR.
        self._local_window_exceeded = 0
        # The bytes readline() took from the channel beyond the end of the line; read() / readline() return them
        # first.  Guarded by '_file_lock'.
        self._file_buffer = bytearray()
        self._file_lock = threading.Lock()
        self.max_packet_size = 32768
        # The maximum packet size the peer will accept, from SSH_MSG_CHANNEL_OPEN_CONFIRMATION.
        # RFC 4254 section 5.1: data sent to the peer must not exceed this size.
        self.remote_max_packet_size = None
        # The initial receive window advertised to the peer in SSH_MSG_CHANNEL_OPEN (RFC 4254 section 5.2).
        self.window_size = 1024 * 1024
        # The number of bytes the peer may still send before it must wait for an SSH_MSG_CHANNEL_WINDOW_ADJUST
        # from us.  It only goes negative if the peer overruns the window, which is logged.
        self.local_window = self.window_size
        # The number of bytes the peer is still willing to receive: the initial window from
        # SSH_MSG_CHANNEL_OPEN_CONFIRMATION plus every SSH_MSG_CHANNEL_WINDOW_ADJUST, minus the data sent since.
        # 'None' until the peer has announced a window, in which case sends are not window limited.
        self.remote_window = None
        # The default number of seconds 'send' waits for the peer to open an exhausted window before it
        # raises a TimeoutError.  'None' waits for as long as the channel and the transport stay open.
        self.send_timeout = DEFAULT_SSH_TIMEOUT
        self.active = False
        self.closed = False
        # Received data chunks for recv(), and stderr chunks (SSH_MSG_CHANNEL_EXTENDED_DATA of type
        # SSH_EXTENDED_DATA_STDERR) for recv_stderr().  An empty chunk is the end-of-stream marker that wakes a
        # blocked reader when the peer sends EOF or the channel closes.
        self.in_buffer = Queue()
        self.in_stderr_buffer = Queue()
        # The bytes of a received chunk that did not fit in the caller's 'size'; the next read returns them first.
        # Only touched while holding the stream's reader lock, which also keeps concurrent readers in order.
        self._in_pending = bytearray()
        self._in_stderr_pending = bytearray()
        self._recv_lock = threading.Lock()
        self._recv_stderr_lock = threading.Lock()
        # True once the peer sent SSH_MSG_CHANNEL_EOF: it sends no more data, but may still receive (RFC 4254
        # section 5.3).  True once we sent SSH_MSG_CHANNEL_EOF with shutdown_write(): we send no more data.
        self.eof_received = False
        self.eof_sent = False
        # Our want-reply channel requests that are waiting for SSH_MSG_CHANNEL_SUCCESS / FAILURE, oldest first.
        # The peer answers requests in order (RFC 4254 section 5.4); '_request_lock' keeps the queue in the order
        # the requests are put on the wire.
        self._pending_requests = deque()
        self._request_lock = threading.Lock()
        # The command's exit status from the peer's "exit-status" request, or -1 once the peer reported that the
        # command was killed by a signal ("exit-signal", RFC 4254 section 6.10).
        self.exit_status = None
        # The details of an "exit-signal" request: the signal name without the "SIG" prefix, whether a core was
        # dumped, and the peer's error message.
        self.exit_signal = None
        self.exit_signal_core_dumped = None
        self.exit_signal_message = None
        # RFC 4254 section 5.3: each side sends SSH_MSG_CHANNEL_CLOSE exactly once, whichever side closes first.
        self._close_sent = False
        self._close_received = False
        # The (reason code, description) from SSH_MSG_CHANNEL_OPEN_FAILURE, if the peer refused the channel.
        self._open_failure = None
        # The number of received bytes the application has consumed since the last WINDOW_ADJUST we sent.
        self._local_window_consumed = 0
        # Guards the window accounting and the 'closed' flag, and wakes senders that are blocked on an
        # exhausted remote window when a WINDOW_ADJUST arrives or the channel closes.
        self._window_condition = threading.Condition(threading.Lock())
        # The descriptor of fileno(), created on first use.
        self._ready_event = None
        self._ready_event_lock = threading.Lock()
        return

    def fileno(self) -> int:
        """
            A descriptor that is readable while :meth:`recv` or :meth:`recv_stderr` has something to return without
            waiting (data, or the end of the stream), so the channel can be passed to ``select.select``, as
            paramiko's ``Channel.fileno`` (which is also set by either stream).
            It is created on the first call and released by :meth:`close`.

            :returns: The descriptor (a socket, so select accepts it on Windows too).
        """
        with self._ready_event_lock:
            event = self._ready_event
            if event is None:
                event = _ChannelReadyEvent()
                self._ready_event = event
        self._update_ready_event()
        rtnval = event.fileno()
        return rtnval

    def _update_ready_event(self):
        """
            Brings the fileno() descriptor in line with what recv() has: called after data or the end of the stream
            arrives and after recv() took data.  The readiness is read under the event's lock, so it is never
            decided from a state older than the last change.
        """
        event = self._ready_event
        if event is not None:
            with event.lock:
                ready = self.recv_ready() or self.recv_stderr_ready() or self.eof_received is True or \
                    self.closed is True
                event.update(ready)
        return

    def open(self):
        # Already opened by Connection?
        self.active = True

    def send(self, data: Union[bytes, str], *, timeout: Optional[float] = None) -> int:
        """
            Sends data to the peer on this channel, honoring the RFC 4254 section 5.2 flow control.

            The data is split into SSH_MSG_CHANNEL_DATA packets that are no larger than the smaller of the local
            and the peer's maximum packet size, and never larger than what remains of the peer's window.  When the
            peer's window is exhausted the call blocks until the peer sends SSH_MSG_CHANNEL_WINDOW_ADJUST, the
            channel closes, or the timeout expires.

            :param data: The data to send.  A ``str`` is encoded as UTF-8 so the window accounting is in bytes.
            :param timeout: The maximum number of seconds to wait each time the peer's window is exhausted.  When
                            ``None`` the channel's ``send_timeout`` is used.

            :returns: The number of bytes sent, which is always the full length of the data.
            :raises: ConnectionError, TimeoutError
        """
        sent_length = self._send_data(data, timeout, None)
        return sent_length

    def _send_data(self, data: Union[bytes, str], timeout: Optional[float], data_type_code: Optional[int]) -> int:
        """
            The body of :meth:`send`, shared with the server channel's stderr: sends ``data`` as
            SSH_MSG_CHANNEL_DATA, or as SSH_MSG_CHANNEL_EXTENDED_DATA of ``data_type_code`` when one is given.
            Extended data consumes the same window (RFC 4254 section 5.2).

            :param data: The data to send.
            :param timeout: The maximum number of seconds to wait each time the peer's window is exhausted.
            :param data_type_code: ``None`` for ordinary data, otherwise the extended data type.

            :returns: The number of bytes sent.
            :raises: ConnectionError, TimeoutError
        """
        if not self.active or self.closed:
            raise ConnectionError("Channel closed")

        if self.eof_sent is True:
            err_msg_lines = [
                "Cannot send on SSH channel local_id={} remote_id={} after shutdown_write().".format(
                    self.local_id, self.remote_id),
                "shutdown_write() sent SSH_MSG_CHANNEL_EOF, after which no more data may be sent (RFC 4254 "
                "section 5.3).",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise ConnectionError(err_msg)

        if isinstance(data, str):
            data = data.encode('utf-8')

        wait_timeout = timeout
        if wait_timeout is None:
            wait_timeout = self.send_timeout

        # Split into chunks no larger than the smaller of the local and the peer's
        # maximum packet size (RFC 4254 section 5.1).
        chunk_size = self.max_packet_size
        if self.remote_max_packet_size is not None and self.remote_max_packet_size < chunk_size:
            chunk_size = self.remote_max_packet_size

        total_length = len(data)
        sent_length = 0
        while sent_length < total_length:
            wanted_length = total_length - sent_length
            if wanted_length > chunk_size:
                wanted_length = chunk_size

            # Reserve the window for this packet under the lock, but put the packet on the wire outside of the
            # lock so the transport thread can always deliver a WINDOW_ADJUST or data while we are writing.
            packet_length = self._reserve_remote_window(wanted_length, wait_timeout, sent_length, total_length)

            chunk = data[sent_length:sent_length + packet_length]
            if data_type_code is None:
                pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_DATA)
                pkt.add_uint32(self.remote_id)
            else:
                pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA)
                pkt.add_uint32(self.remote_id)
                pkt.add_uint32(data_type_code)
            pkt.add_string(chunk)
            self.connection.transport.send_packet(pkt)

            sent_length += packet_length

        return sent_length

    def _reserve_remote_window(self, wanted_length: int, timeout: Optional[float], sent_length: int,
                               total_length: int) -> int:
        """
            Waits until the peer's window has room and then takes up to ``wanted_length`` bytes out of it.

            :param wanted_length: The number of bytes the caller would like to send in the next packet.
            :param timeout: The maximum number of seconds to wait for an exhausted window, ``None`` to wait for as
                            long as the channel and the transport stay open.
            :param sent_length: The number of bytes of the current send that are already on the wire (for errors).
            :param total_length: The total number of bytes in the current send (for errors).

            :returns: The number of bytes reserved, between 1 and ``wanted_length``.
            :raises: ConnectionError, TimeoutError
        """
        reserved_length = wanted_length

        with self._window_condition:
            wait_start = time.monotonic()

            while True:
                if self.closed is True:
                    err_msg = self._format_window_wait_error(
                        "The SSH channel closed while sending data.", timeout, wait_start, sent_length, total_length)
                    raise ConnectionError(err_msg)

                if self.remote_window is None:
                    # The peer has not announced a window (the channel was activated without an
                    # SSH_MSG_CHANNEL_OPEN_CONFIRMATION), so there is no window to enforce.
                    return reserved_length

                if self.remote_window > 0:
                    break

                transport_active = self.connection.transport.active
                if transport_active is False:
                    err_msg = self._format_window_wait_error(
                        "The SSH transport closed while waiting for the peer to open its channel window.",
                        timeout, wait_start, sent_length, total_length)
                    raise ConnectionError(err_msg)

                wait_time = WINDOW_WAIT_POLL_INTERVAL
                if timeout is not None:
                    waited = time.monotonic() - wait_start
                    remaining = timeout - waited
                    if remaining <= 0:
                        err_msg = self._format_window_wait_error(
                            "Timed out waiting for the SSH peer to open its channel window "
                            "(SSH_MSG_CHANNEL_WINDOW_ADJUST).", timeout, wait_start, sent_length, total_length)
                        raise TimeoutError(err_msg)
                    if remaining < wait_time:
                        wait_time = remaining

                self._window_condition.wait(timeout=wait_time)

            if self.remote_window < reserved_length:
                reserved_length = self.remote_window
            self.remote_window -= reserved_length

        return reserved_length

    def _format_window_wait_error(self, headline: str, timeout: Optional[float], wait_start: float,
                                  sent_length: int, total_length: int) -> str:
        """
            Builds the error message for a send that could not complete because of the channel's flow control.

            :param headline: The first line of the message, describing what went wrong.
            :param timeout: The timeout that was in effect for the wait.
            :param wait_start: The ``time.monotonic()`` value when the wait started.
            :param sent_length: The number of bytes of the send that are already on the wire.
            :param total_length: The total number of bytes in the send.

            :returns: The multi-line error message.
        """
        waited = time.monotonic() - wait_start

        err_msg_lines = [
            headline,
            "CHANNEL: local_id={} remote_id={}".format(self.local_id, self.remote_id),
            "PROGRESS: sent {} of {} bytes".format(sent_length, total_length),
            "REMOTE WINDOW: {} bytes (peer max packet size={})".format(self.remote_window,
                                                                      self.remote_max_packet_size),
            "TIMEOUT: {} seconds (waited {:.3f} seconds)".format(timeout, waited),
            "",
            "RFC 4254 section 5.2: once the peer's window is exhausted no more data may be sent until the peer",
            "sends SSH_MSG_CHANNEL_WINDOW_ADJUST.  The remote side is not consuming the data sent to it; check that",
            "the remote process is reading its input, or pass a larger 'timeout' / set the channel's 'send_timeout'.",
        ]

        err_msg = os.linesep.join(err_msg_lines)
        return err_msg

    def recv(self, size: int = 1024, timeout: Optional[float] = None) -> bytes:
        """
            Reads up to ``size`` bytes of data from the channel.  The bytes of a received packet that do not fit are
            kept and returned first by the next call, so callers can read exact amounts (for example SFTP framing).

            :param size: The maximum number of bytes to return.
            :param timeout: The maximum number of seconds to wait for data, ``None`` to wait until data arrives or
                            the stream ends.

            :returns: Between 1 and ``size`` bytes, or ``b""`` if the timeout expired or the stream ended (the peer
                      sent EOF or the channel closed; check ``eof_received`` / ``closed`` to tell them apart).
            :raises: SemanticError if ``size`` is less than 1; socket.timeout when no ``timeout`` is passed and the
                     channel timeout set with :meth:`settimeout` expires (paramiko's behaviour).
        """
        data = self._read_with_channel_timeout(self.in_buffer, self._in_pending, self._recv_lock, size, timeout)
        self._update_ready_event()
        return data

    def recv_stderr(self, size: int = 1024, timeout: Optional[float] = None) -> bytes:
        """
            Reads up to ``size`` bytes of the peer's stderr (SSH_MSG_CHANNEL_EXTENDED_DATA of type
            SSH_EXTENDED_DATA_STDERR).  Stderr shares the channel window with ordinary data (RFC 4254 section 5.2),
            so as in paramiko a caller that lets stderr pile up unread eventually stalls the peer.

            :param size: The maximum number of bytes to return.
            :param timeout: The maximum number of seconds to wait for data, ``None`` to wait until data arrives or
                            the stream ends.

            :returns: Between 1 and ``size`` bytes, or ``b""`` if the timeout expired or the stream ended.
            :raises: SemanticError if ``size`` is less than 1; socket.timeout when no ``timeout`` is passed and the
                     channel timeout set with :meth:`settimeout` expires.
        """
        data = self._read_with_channel_timeout(self.in_stderr_buffer, self._in_stderr_pending,
                                               self._recv_stderr_lock, size, timeout)
        self._update_ready_event()
        return data

    def _read_with_channel_timeout(self, stream_buffer: Queue, pending: bytearray, reader_lock: threading.Lock,
                                   size: int, timeout: Optional[float]) -> bytes:
        """
            Reads from one receive stream.  An explicit ``timeout`` keeps the meaning recv() always had (``b""``
            when it expires); without one the channel timeout of :meth:`settimeout` applies, and its expiry raises
            socket.timeout as in paramiko, so a caller can tell a stall from the end of the stream.

            :returns: Between 1 and ``size`` bytes, or ``b""`` at the end of the stream (or when an explicit
                      ``timeout`` expired).
            :raises: SemanticError, socket.timeout
        """
        channel_timeout = self._channel_timeout
        if timeout is not None or channel_timeout is None:
            data = self._read_stream(stream_buffer, pending, reader_lock, size, timeout)
        else:
            data = self._read_stream(stream_buffer, pending, reader_lock, size, channel_timeout)
            if len(data) == 0 and self.closed is not True and self.eof_received is not True:
                err_msg = "No data arrived on SSH channel local_id={} within the channel timeout of {} " \
                          "seconds.".format(self.local_id, channel_timeout)
                raise socket.timeout(err_msg)
        return data

    def _read_stream(self, stream_buffer: Queue, pending: bytearray, reader_lock: threading.Lock, size: int,
                     timeout: Optional[float]) -> bytes:
        """
            Reads up to ``size`` bytes from one of the channel's receive streams and gives the consumed bytes back
            to the peer's window.

            :param stream_buffer: The queue of received chunks.
            :param pending: The leftover bytes of the last chunk taken from the queue.
            :param reader_lock: The lock that serializes readers of this stream.
            :param size: The maximum number of bytes to return.
            :param timeout: The maximum number of seconds to wait, ``None`` to wait for data or the end of stream.

            :returns: Between 1 and ``size`` bytes, or ``b""`` on timeout or at the end of the stream.
            :raises: SemanticError if ``size`` is less than 1.
        """
        if size < 1:
            err_msg = "The 'size' passed to recv() / recv_stderr() must be at least 1, not {}.".format(size)
            raise SemanticError(err_msg)

        wait_start = time.monotonic()
        if timeout is None:
            acquired = reader_lock.acquire()
        else:
            acquired = reader_lock.acquire(timeout=timeout)

        data = b""
        if acquired is True:
            try:
                remaining = None
                if timeout is not None:
                    remaining = timeout - (time.monotonic() - wait_start)
                    if remaining < 0:
                        remaining = 0

                data = self._read_stream_locked(stream_buffer, pending, size, remaining)
            finally:
                reader_lock.release()

        data_length = len(data)
        if data_length > 0:
            # The application has consumed this data, so the peer may be given room to send more.
            self._consume_local_window(data_length)

        return data

    def _read_stream_locked(self, stream_buffer: Queue, pending: bytearray, size: int,
                            timeout: Optional[float]) -> bytes:
        """
            The body of :meth:`_read_stream`, called while holding the stream's reader lock.

            :returns: Between 1 and ``size`` bytes, or ``b""`` on timeout or at the end of the stream.
        """
        if len(pending) == 0:
            receive_finished = self.closed is True or self.eof_received is True
            if receive_finished is True and stream_buffer.empty():
                return b""

            try:
                chunk = stream_buffer.get(timeout=timeout)
            except Empty:
                return b""

            if len(chunk) == 0:
                # The end-of-stream marker queued by handle_eof() / handle_close().
                return b""

            pending.extend(chunk)

        data = bytes(pending[:size])
        del pending[:size]
        return data

    def _signal_end_of_stream(self):
        """
            Wakes readers that are blocked on either receive stream so they see the end of the stream.
        """
        self.in_buffer.put(b"")
        self.in_stderr_buffer.put(b"")
        self._update_ready_event()
        return

    def close(self):
        """
            Closes the channel.  SSH_MSG_CHANNEL_CLOSE is sent to the peer exactly once (RFC 4254 section 5.3): not
            at all if it was already sent in reply to the peer's close, and deferred until the peer confirms the
            channel if the channel was abandoned before its SSH_MSG_CHANNEL_OPEN_CONFIRMATION arrived.
        """
        with self._window_condition:
            self.closed = True
            # Wake any sender that is blocked on an exhausted remote window so it can fail fast.
            self._window_condition.notify_all()
            remote_id = self._claim_close_locked()

        # The fileno() descriptor belongs to this channel; the application is done with it once it closes it.
        with self._ready_event_lock:
            event, self._ready_event = self._ready_event, None
        if event is not None:
            event.close()

        if remote_id is not None:
            self._send_close(remote_id)
        return

    def _claim_close_locked(self) -> Optional[int]:
        """
            Decides, while holding the channel lock, whether this caller is the one that sends our
            SSH_MSG_CHANNEL_CLOSE.  It is sent only once, and only once the peer's channel number is known.

            :returns: The peer's channel number if the caller must send the close, otherwise None.
        """
        remote_id = None
        if self._close_sent is False and self.remote_id is not None:
            self._close_sent = True
            remote_id = self.remote_id
        return remote_id

    def _send_close(self, remote_id: int):
        """
            Sends SSH_MSG_CHANNEL_CLOSE to the peer.

            :param remote_id: The peer's channel number.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_CLOSE)
        pkt.add_uint32(remote_id)
        self.connection.transport.send_packet(pkt)
        return

    def request_shell(self, *, timeout: Optional[float] = None):
        """
            Asks the peer to start a shell on this channel (RFC 4254 section 6.5) and waits for its answer.

            :param timeout: The maximum number of seconds to wait for the answer, ``None`` for the connection's
                            ``channel_timeout``.

            :raises: ConnectionError if the peer refuses (the channel is then closed, as in paramiko),
                     TimeoutError if it does not answer in time.
        """
        self._send_request("shell", want_reply=True, timeout=timeout)
        return

    def request_exec(self, command: Union[str, bytes], *, timeout: Optional[float] = None):
        """
            Asks the peer to run a command on this channel (RFC 4254 section 6.5) and waits for its answer: the
            command is sent as an SSH ``string``, a uint32 length followed by the bytes.

            :param command: The command line.  A ``str`` is encoded as UTF-8, ``bytes`` are sent as they are.
            :param timeout: The maximum number of seconds to wait for the answer, ``None`` for the connection's
                            ``channel_timeout``.

            :raises: ConnectionError if the peer refuses (the channel is then closed, as in paramiko),
                     TimeoutError if it does not answer in time.
        """
        data = SshPacket()
        data.add_string(command)

        self._send_request("exec", want_reply=True, data=data.payload, timeout=timeout)
        return

    def request_subsystem(self, subsystem: Union[str, bytes], *, timeout: Optional[float] = None):
        """
            Asks the peer to start a subsystem, for example ``sftp``, on this channel (RFC 4254 section 6.5) and waits
            for its answer: the subsystem name is sent as an SSH ``string``, a uint32 length followed by the bytes.

            :param subsystem: The subsystem name.  A ``str`` is encoded as UTF-8, ``bytes`` are sent as they are.
            :param timeout: The maximum number of seconds to wait for the answer, ``None`` for the connection's
                            ``channel_timeout``.

            :raises: ConnectionError if the peer refuses (the channel is then closed, as in paramiko),
                     TimeoutError if it does not answer in time.
        """
        data = SshPacket()
        data.add_string(subsystem)

        self._send_request("subsystem", want_reply=True, data=data.payload, timeout=timeout)
        return

    def request_pty(self, term: str = 'vt100', width: int = 80, height: int = 24, 
                    pixel_width: int = 0, pixel_height: int = 0, modes: dict = None, *,
                    timeout: Optional[float] = None):
        """
            Asks the peer for a pseudo-terminal on this channel (RFC 4254 section 6.2) and waits for its answer.

            :param timeout: The maximum number of seconds to wait for the answer, ``None`` for the connection's
                            ``channel_timeout``.

            :raises: ConnectionError if the peer refuses (the channel is then closed, as in paramiko),
                     TimeoutError if it does not answer in time.
        """
        if modes is None:
            modes = {}
            
        data = SshPacket()
        data.add_string(term)
        data.add_uint32(width)
        data.add_uint32(height)
        data.add_uint32(pixel_width)
        data.add_uint32(pixel_height)
        data.add_string(self._encode_terminal_modes(modes))
        
        self._send_request("pty-req", want_reply=True, data=data.payload, timeout=timeout)
        return

    def resize_pty(self, width: int = 80, height: int = 24, pixel_width: int = 0, pixel_height: int = 0, *,
                   width_pixels: Optional[int] = None, height_pixels: Optional[int] = None):
        """
            Tells the peer the terminal's new size with a "window-change" request (RFC 4254 section 6.7).  No answer
            is defined.  The defaults and the ``width_pixels`` / ``height_pixels`` names are those of
            ``paramiko.Channel.resize_pty``.

            :param width: The width in characters.
            :param height: The height in rows.
            :param pixel_width: The width in pixels (0 when unknown).
            :param pixel_height: The height in pixels (0 when unknown).
            :param width_pixels: paramiko's name for ``pixel_width``; takes precedence when given.
            :param height_pixels: paramiko's name for ``pixel_height``; takes precedence when given.
        """
        if width_pixels is not None:
            pixel_width = width_pixels
        if height_pixels is not None:
            pixel_height = height_pixels

        data = SshPacket()
        data.add_uint32(width)
        data.add_uint32(height)
        data.add_uint32(pixel_width)
        data.add_uint32(pixel_height)
        
        self._send_request("window-change", want_reply=False, data=data.payload)

    def set_environment_variable(self, name: str, value: Union[str, bytes]):
        """
            Asks the peer to set an environment variable for the program this channel will start (RFC 4254 section
            6.4).  Send it before the exec, shell or subsystem request.  Like paramiko's method of the same name it
            does not wait for an answer: servers accept only the variables they are configured for (sshd's
            ``AcceptEnv``) and silently ignore the others.

            :param name: The variable name.
            :param value: The value; ``str`` is encoded as UTF-8.
        """
        data = SshPacket()
        data.add_string(name)
        data.add_string(value)

        self._send_request("env", want_reply=False, data=data.payload)
        return

    def update_environment(self, environment: dict):
        """
            Sends :meth:`set_environment_variable` for each item of ``environment``.

            :param environment: The variable names and values.
        """
        for name, value in environment.items():
            self.set_environment_variable(name, value)
        return

    def send_signal(self, signal_name: str):
        """
            Asks the peer to deliver a signal to the channel's running program (RFC 4254 section 6.9).  It does not
            wait for an answer (the RFC defines none); the result shows in the program's exit status or
            ``exit_signal``.

            :param signal_name: The signal name without the "SIG" prefix, for example ``"TERM"`` or ``"INT"``.
        """
        data = SshPacket()
        data.add_string(signal_name)

        self._send_request("signal", want_reply=False, data=data.payload)
        return

    def _encode_terminal_modes(self, modes: dict) -> bytes:
        """
        Encode terminal modes dictionary into bytes.
        """
        pkt = SshPacket()
        for opcode, argument in modes.items():
            pkt.add_byte(opcode)
            pkt.add_uint32(argument)
        pkt.add_byte(sshconstants.TTY_OP_END)
        return pkt.payload

    def _send_request(self, request_type: str, want_reply: bool, data: Optional[Union[bytes, bytearray]] = None,
                      *, timeout: Optional[float] = None):
        """
            Sends SSH_MSG_CHANNEL_REQUEST (RFC 4254 section 5.4).  When ``want_reply`` is set it waits for the
            peer's SSH_MSG_CHANNEL_SUCCESS / FAILURE; the peer answers requests in the order they were sent.

            :param request_type: The request type, for example ``exec``.
            :param want_reply: Whether the peer should answer with SSH_MSG_CHANNEL_SUCCESS / FAILURE.
            :param data: The type-specific data, already encoded in SSH wire format (strings carry their uint32
                         length prefix).  It is appended to the message as is.
            :param timeout: The maximum number of seconds to wait for the answer, ``None`` for the connection's
                            ``channel_timeout``.

            :raises: SemanticError if ``data`` is not already encoded bytes, ConnectionError if the peer refuses the
                     request (the channel is then closed, as in paramiko) or the channel or transport closes,
                     TimeoutError if the peer does not answer in time.
        """
        if data is not None and not isinstance(data, (bytes, bytearray)):
            err_msg_lines = [
                "The type-specific data of a '{}' channel request must be SSH-encoded bytes, not {}.".format(
                    request_type, type(data).__name__),
                "Encode it with SshPacket (for example add_string) so strings carry their uint32 length prefix.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SemanticError(err_msg)

        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_REQUEST)
        pkt.add_uint32(self.remote_id)
        pkt.add_string(request_type)
        pkt.add_boolean(want_reply)
        if data is not None:
            pkt.add_bytes(data)

        if want_reply is False:
            self.connection.transport.send_packet(pkt)
            return

        wait_timeout = timeout
        if wait_timeout is None:
            wait_timeout = self.connection.channel_timeout

        # Queue the request before it goes on the wire: the transport thread may deliver the answer before this
        # thread starts waiting for it.
        pending_request = {"request_type": request_type, "succeeded": None, "abandoned": False}
        with self._request_lock:
            with self._window_condition:
                self._pending_requests.append(pending_request)
            try:
                self.connection.transport.send_packet(pkt)
            except Exception:
                # Nothing was sent, so no answer will come; keep the queue aligned with the peer's answers.
                with self._window_condition:
                    self._pending_requests.remove(pending_request)
                raise

        self._wait_for_request_reply(pending_request, wait_timeout)
        return

    def _wait_for_request_reply(self, pending_request: dict, timeout: Optional[float]):
        """
            Waits for the peer's SSH_MSG_CHANNEL_SUCCESS / FAILURE to a request queued by :meth:`_send_request`.

            :param pending_request: The queued request.
            :param timeout: The maximum number of seconds to wait, ``None`` for as long as the channel is open.

            :raises: ConnectionError if the peer refuses the request (the channel is then closed, as in paramiko)
                     or the channel or transport closes, TimeoutError if the peer does not answer in time.
        """
        request_type = pending_request["request_type"]

        with self._window_condition:
            wait_start = time.monotonic()

            while pending_request["succeeded"] is None:
                if self.closed is True:
                    err_msg = self._format_request_error(
                        "The SSH channel closed before the peer answered the '{}' request.".format(request_type),
                        request_type, timeout, wait_start)
                    raise ConnectionError(err_msg)

                transport_active = self.connection.transport.active
                if transport_active is False:
                    err_msg = self._format_request_error(
                        "The SSH transport closed before the peer answered the '{}' request.".format(request_type),
                        request_type, timeout, wait_start)
                    raise ConnectionError(err_msg)

                wait_time = WINDOW_WAIT_POLL_INTERVAL
                if timeout is not None:
                    waited = time.monotonic() - wait_start
                    remaining = timeout - waited
                    if remaining <= 0:
                        # The request stays queued so a late answer is still matched to it and not to the next one.
                        pending_request["abandoned"] = True
                        err_msg = self._format_request_error(
                            "Timed out waiting for the SSH peer to answer the '{}' request "
                            "(SSH_MSG_CHANNEL_SUCCESS / SSH_MSG_CHANNEL_FAILURE).".format(request_type),
                            request_type, timeout, wait_start)
                        raise TimeoutError(err_msg)
                    if remaining < wait_time:
                        wait_time = remaining

                self._window_condition.wait(timeout=wait_time)

            succeeded = pending_request["succeeded"]
            refused_msg = None
            if succeeded is False:
                refused_msg = self._format_request_error(
                    "The SSH peer refused the '{}' request (SSH_MSG_CHANNEL_FAILURE); the channel has been "
                    "closed.".format(request_type), request_type, timeout, wait_start)

        if refused_msg is not None:
            # paramiko closes the channel when one of these requests fails; the channel cannot be used as intended.
            self.close()
            raise ConnectionError(refused_msg)

        return

    def _format_request_error(self, headline: str, request_type: str, timeout: Optional[float],
                              wait_start: float) -> str:
        """
            Builds the error message for a channel request that did not succeed.

            :param headline: The first line of the message, describing what went wrong.
            :param request_type: The request type.
            :param timeout: The timeout that was in effect for the wait.
            :param wait_start: The ``time.monotonic()`` value when the wait started.

            :returns: The multi-line error message.
        """
        waited = time.monotonic() - wait_start

        err_msg_lines = [
            headline,
            "CHANNEL: local_id={} remote_id={}".format(self.local_id, self.remote_id),
            "REQUEST: {}".format(request_type),
            "TIMEOUT: {} seconds (waited {:.3f} seconds)".format(timeout, waited),
        ]
        hint = CHANNEL_REQUEST_FAILURE_HINTS.get(request_type)
        if hint is not None:
            err_msg_lines.append("")
            err_msg_lines.append(hint)

        err_msg = os.linesep.join(err_msg_lines)
        return err_msg

    def handle_request_reply(self, succeeded: bool):
        """
            Handles SSH_MSG_CHANNEL_SUCCESS / SSH_MSG_CHANNEL_FAILURE: the answer to our oldest want-reply request
            (RFC 4254 section 5.4 answers requests in order).

            :param succeeded: True for SSH_MSG_CHANNEL_SUCCESS, False for SSH_MSG_CHANNEL_FAILURE.
        """
        pending_request = None
        with self._window_condition:
            if len(self._pending_requests) > 0:
                pending_request = self._pending_requests.popleft()
                pending_request["succeeded"] = succeeded
                self._window_condition.notify_all()

        if pending_request is None:
            reply_name = "SSH_MSG_CHANNEL_FAILURE"
            if succeeded is True:
                reply_name = "SSH_MSG_CHANNEL_SUCCESS"
            logger.warning("Ignoring an %s on channel local_id=%s: no request is waiting for an answer.",
                           reply_name, self.local_id)
        elif pending_request["abandoned"] is True and succeeded is False:
            logger.warning("The SSH peer refused the '%s' request on channel local_id=%s after the caller stopped "
                           "waiting for the answer.", pending_request["request_type"], self.local_id)
        return

    def handle_request(self, request_type: str, want_reply: bool, packet: SshPacket):
        """
            Handles an SSH_MSG_CHANNEL_REQUEST from the peer (RFC 4254 section 5.4).  The command's "exit-status"
            and "exit-signal" (section 6.10) are recorded.  Any other request is not supported by this client and,
            if the peer wants a reply (for example OpenSSH's ``keepalive@openssh.com``), is answered with
            SSH_MSG_CHANNEL_FAILURE as the RFC requires.

            :param request_type: The request type.
            :param want_reply: Whether the peer expects SSH_MSG_CHANNEL_SUCCESS / FAILURE.
            :param packet: The message, positioned at the type-specific data.
        """
        handled = False

        if request_type == "exit-status":
            exit_status = packet.get_uint32()
            with self._window_condition:
                self.exit_status = exit_status
            handled = True

        elif request_type == "exit-signal":
            signal_name = packet.get_string().decode('utf-8', errors='replace')
            core_dumped = packet.get_boolean()
            error_message = packet.get_string().decode('utf-8', errors='replace')
            logger.warning("The command on channel local_id=%s was killed by signal %s (core dumped=%s): %s",
                           self.local_id, signal_name, core_dumped, error_message)
            with self._window_condition:
                self.exit_signal = signal_name
                self.exit_signal_core_dumped = core_dumped
                self.exit_signal_message = error_message
                # No exit status is returned for a signalled command; -1 is the value recv_exit_status() uses
                # for a missing status (as in paramiko).
                self.exit_status = -1
            handled = True

        else:
            logger.debug("Unsupported channel request '%s' (want_reply=%s) on channel local_id=%s.",
                         request_type, want_reply, self.local_id)

        if want_reply is True:
            reply_id = sshconstants.SSH_MSG_CHANNEL_SUCCESS
            if handled is False:
                reply_id = sshconstants.SSH_MSG_CHANNEL_FAILURE

            with self._window_condition:
                # Nothing more may be sent on the channel once our SSH_MSG_CHANNEL_CLOSE is out.
                remote_id = None
                if self._close_sent is False:
                    remote_id = self.remote_id

            if remote_id is not None:
                reply = SshPacket(reply_id)
                reply.add_uint32(remote_id)
                self.connection.transport.send_packet(reply)

        return

    def handle_open_confirmation(self, remote_id: int, window_size: int, max_packet_size: int):
        """
            Handles SSH_MSG_CHANNEL_OPEN_CONFIRMATION: records the peer's channel number, its maximum packet size
            and the initial window it is willing to receive (RFC 4254 sections 5.1 and 5.2), then opens the channel.

            :param remote_id: The peer's channel number.
            :param window_size: The peer's initial window size in bytes.
            :param max_packet_size: The largest data packet the peer will accept.
        """
        close_remote_id = None

        with self._window_condition:
            self.remote_id = remote_id
            self.remote_max_packet_size = max_packet_size
            self.remote_window = window_size

            if self.closed is True:
                # The channel was abandoned (its open timed out, or it was closed) before the peer confirmed it.
                # The peer now has an open channel, so close it rather than leaving it orphaned.
                close_remote_id = self._claim_close_locked()
            else:
                self.active = True

            self._window_condition.notify_all()

        if close_remote_id is not None:
            logger.warning("Closing channel local_id=%s remote_id=%s because the peer confirmed it after it was "
                           "abandoned.", self.local_id, remote_id)
            self._send_close(close_remote_id)
        return

    def handle_open_failure(self, reason_code: int, description: str):
        """
            Handles SSH_MSG_CHANNEL_OPEN_FAILURE: records why the peer refused the channel and wakes the opener.

            :param reason_code: The RFC 4254 section 5.1 reason code.
            :param description: The peer's description of the failure.
        """
        with self._window_condition:
            self._open_failure = (reason_code, description)
            self.closed = True
            self._window_condition.notify_all()

        self._signal_end_of_stream()
        return

    def wait_for_open(self, timeout: Optional[float], kind: str = "session"):
        """
            Waits for the peer to confirm the channel with SSH_MSG_CHANNEL_OPEN_CONFIRMATION.

            :param timeout: The maximum number of seconds to wait, ``None`` to wait for as long as the transport is
                            open.
            :param kind: The channel type that was requested (for errors).

            :raises: ConnectionError if the peer refuses the channel or the channel or transport closes,
                     TimeoutError if the peer does not answer in time.  A channel that times out is abandoned: it is
                     closed as soon as the peer confirms it.
        """
        with self._window_condition:
            wait_start = time.monotonic()

            while self.active is not True:
                if self._open_failure is not None:
                    reason_code, description = self._open_failure
                    reason_name = sshconstants.SSH_OPEN_FAILURE_REASON_NAMES.get(reason_code, "UNKNOWN")
                    err_msg = self._format_open_wait_error(
                        "The SSH peer refused to open a '{}' channel.".format(kind), kind, timeout, wait_start,
                        ["REASON: {} ({})".format(reason_name, reason_code),
                         "DESCRIPTION: {}".format(description)])
                    raise SshChannelOpenError(err_msg, reason_code, description)

                if self.closed is True:
                    err_msg = self._format_open_wait_error(
                        "The SSH channel closed before the peer confirmed it.", kind, timeout, wait_start, [])
                    raise ConnectionError(err_msg)

                transport_active = self.connection.transport.active
                if transport_active is False:
                    err_msg = self._format_open_wait_error(
                        "The SSH transport closed while waiting for the peer to confirm the channel.",
                        kind, timeout, wait_start, [])
                    raise ConnectionError(err_msg)

                wait_time = WINDOW_WAIT_POLL_INTERVAL
                if timeout is not None:
                    waited = time.monotonic() - wait_start
                    remaining = timeout - waited
                    if remaining <= 0:
                        # Abandon the channel so a late confirmation is answered with SSH_MSG_CHANNEL_CLOSE.
                        self.closed = True
                        err_msg = self._format_open_wait_error(
                            "Timed out waiting for the SSH peer to confirm the channel "
                            "(SSH_MSG_CHANNEL_OPEN_CONFIRMATION).", kind, timeout, wait_start, [])
                        raise TimeoutError(err_msg)
                    if remaining < wait_time:
                        wait_time = remaining

                self._window_condition.wait(timeout=wait_time)

        return

    def _format_open_wait_error(self, headline: str, kind: str, timeout: Optional[float], wait_start: float,
                                detail_lines: list) -> str:
        """
            Builds the error message for a channel that could not be opened.

            :param headline: The first line of the message, describing what went wrong.
            :param kind: The channel type that was requested.
            :param timeout: The timeout that was in effect for the wait.
            :param wait_start: The ``time.monotonic()`` value when the wait started.
            :param detail_lines: Additional lines describing the failure.

            :returns: The multi-line error message.
        """
        waited = time.monotonic() - wait_start

        err_msg_lines = [
            headline,
            "CHANNEL: kind={} local_id={}".format(kind, self.local_id),
        ]
        err_msg_lines.extend(detail_lines)
        err_msg_lines.append("TIMEOUT: {} seconds (waited {:.3f} seconds)".format(timeout, waited))

        err_msg = os.linesep.join(err_msg_lines)
        return err_msg

    def handle_window_adjust(self, bytes_to_add: int):
        """
            Handles SSH_MSG_CHANNEL_WINDOW_ADJUST: adds ``bytes_to_add`` to the peer's window and wakes any sender
            that is blocked on an exhausted window.  RFC 4254 section 5.2 says the window must never be increased
            above 2^32 - 1 bytes; a peer that tries is logged and the window is clamped to that maximum.

            :param bytes_to_add: The number of bytes the peer added to its window.
        """
        with self._window_condition:
            if self.remote_window is None:
                logger.warning("Ignoring SSH_MSG_CHANNEL_WINDOW_ADJUST of %d bytes for channel local_id=%s "
                               "because the peer has not confirmed the channel open yet.",
                               bytes_to_add, self.local_id)
            else:
                new_window = self.remote_window + bytes_to_add
                if new_window > MAX_CHANNEL_WINDOW_SIZE:
                    logger.warning("SSH peer adjusted the window of channel local_id=%s remote_id=%s by %d bytes "
                                   "to %d, above the RFC 4254 maximum of %d bytes; clamping it to the maximum.",
                                   self.local_id, self.remote_id, bytes_to_add, new_window,
                                   MAX_CHANNEL_WINDOW_SIZE)
                    new_window = MAX_CHANNEL_WINDOW_SIZE

                self.remote_window = new_window
                self._window_condition.notify_all()

        return

    def handle_data(self, data: bytes):
        """
            Handles SSH_MSG_CHANNEL_DATA: charges the data to the window we granted the peer and queues it for
            :meth:`recv`.  The window is given back to the peer as :meth:`recv` consumes the data.

            :param data: The data the peer sent.
        """
        data_length = len(data)
        self._charge_local_window(data_length)

        # An empty packet carries nothing, and queueing it would look like the end-of-stream marker.
        if data_length > 0:
            if self.eof_received is True:
                logger.warning("SSH peer sent %d bytes on channel local_id=%s after SSH_MSG_CHANNEL_EOF "
                               "(RFC 4254 section 5.3); keeping them.", data_length, self.local_id)
            self.in_buffer.put(data)
            self._update_ready_event()
        return

    def handle_extended_data(self, data_type_code: int, data: bytes):
        """
            Handles SSH_MSG_CHANNEL_EXTENDED_DATA.  Stderr (SSH_EXTENDED_DATA_STDERR) is queued for
            :meth:`recv_stderr` and, like ordinary data, given back to the peer's window as it is read (RFC 4254
            section 5.2: extended data consumes the same window).  Other types are not defined by the RFC and are
            discarded; they are counted as consumed at once so they cannot close the window.

            :param data_type_code: The extended data type.
            :param data: The data the peer sent.
        """
        data_length = len(data)
        self._charge_local_window(data_length)

        if data_length > 0:
            if data_type_code == sshconstants.SSH_EXTENDED_DATA_STDERR and self.combine_stderr is True:
                self.in_buffer.put(data)
                self._update_ready_event()
            elif data_type_code == sshconstants.SSH_EXTENDED_DATA_STDERR:
                self.in_stderr_buffer.put(data)
                self._update_ready_event()
            else:
                logger.debug("Discarding %d bytes of extended data of unsupported type %d on channel local_id=%s.",
                             data_length, data_type_code, self.local_id)
                self._consume_local_window(data_length)
        return

    def handle_eof(self):
        """
            Handles SSH_MSG_CHANNEL_EOF: the peer sends no more data (RFC 4254 section 5.3).  Once the data already
            received has been read, :meth:`recv` and :meth:`recv_stderr` return ``b""``.  The channel stays open and
            data can still be sent to the peer (half-close).
        """
        with self._window_condition:
            self.eof_received = True

        self._signal_end_of_stream()
        return

    def handle_close(self):
        """
            Handles SSH_MSG_CHANNEL_CLOSE from the peer.  RFC 4254 section 5.3 requires us to send back
            SSH_MSG_CHANNEL_CLOSE unless we already have, so it is answered here; a later :meth:`close` does not
            send it again.  Data that was already received stays readable with :meth:`recv`.
        """
        with self._window_condition:
            self._close_received = True
            self.closed = True
            # Wake any sender that is blocked on an exhausted remote window so it can fail fast.
            self._window_condition.notify_all()
            remote_id = self._claim_close_locked()

        self._signal_end_of_stream()

        if remote_id is not None:
            self._send_close(remote_id)
        return

    def handle_transport_closed(self):
        """
            Handles the loss of the transport underneath the channel: nothing more can arrive or be sent, so the
            channel is marked closed and every thread that waits on it is woken.  Readers blocked in :meth:`recv` /
            :meth:`recv_stderr` see the end of the stream after the data that was already received, and senders
            and requesters see the closed channel.  No SSH_MSG_CHANNEL_CLOSE is sent: there is no peer left.
        """
        with self._window_condition:
            self.closed = True
            self._window_condition.notify_all()

        self._signal_end_of_stream()
        return

    def _charge_local_window(self, data_length: int):
        """
            Takes received data out of the window we granted the peer.  Data beyond the window is a protocol
            violation (RFC 4254 section 5.2).  Like OpenSSH, a peer that overruns the window by up to a tenth of the
            initial window in total is tolerated (the data is kept, so no output is lost, and the overrun logged);
            beyond that the connection is ended with SSH_DISCONNECT_PROTOCOL_ERROR, so a server that ignores the
            window cannot make the client buffer without limit (W12 P1, D63).

            :param data_length: The number of bytes received.

            :raises: ProtocolError when the peer's total overrun exceeds the grace.
        """
        with self._window_condition:
            overrun = data_length - max(self.local_window, 0)
            if overrun > 0:
                self._local_window_exceeded += overrun
            exceeded = self._local_window_exceeded
            self.local_window -= data_length
            local_window = self.local_window

        if overrun > 0:
            grace = self.window_size // WINDOW_OVERRUN_GRACE_DIVISOR
            if exceeded > grace:
                err_msg_lines = [
                    "The SSH peer ignored the receive window of channel local_id={} remote_id={}.".format(
                        self.local_id, self.remote_id),
                    "OVERRUN: {} bytes beyond the window in total (grace {} bytes)".format(exceeded, grace),
                    "",
                    "RFC 4254 section 5.2 forbids sending more data than the window allows; the connection is ended",
                    "with SSH_DISCONNECT_PROTOCOL_ERROR, as OpenSSH ends it.",
                ]
                raise ProtocolError(os.linesep.join(err_msg_lines))
            logger.warning("SSH peer overran the receive window of channel local_id=%s remote_id=%s by %d bytes.",
                           self.local_id, self.remote_id, -local_window)
        return

    def _consume_local_window(self, data_length: int):
        """
            Records that the application consumed received data and, once at least half of the initial window
            has been consumed, gives it back to the peer with SSH_MSG_CHANNEL_WINDOW_ADJUST (RFC 4254 section 5.2).

            :param data_length: The number of bytes consumed.
        """
        adjust_length = 0
        remote_id = None

        with self._window_condition:
            self._local_window_consumed += data_length

            adjust_threshold = self.window_size // 2
            if self.closed is False and self.remote_id is not None and self._local_window_consumed > 0:
                if self._local_window_consumed >= adjust_threshold:
                    adjust_length = self._local_window_consumed
                    # Never grow the window above the RFC 4254 maximum.
                    window_headroom = MAX_CHANNEL_WINDOW_SIZE - self.local_window
                    if adjust_length > window_headroom:
                        adjust_length = window_headroom

                    self._local_window_consumed -= adjust_length
                    self.local_window += adjust_length
                    remote_id = self.remote_id

        if adjust_length > 0:
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST)
            pkt.add_uint32(remote_id)
            pkt.add_uint32(adjust_length)
            self.connection.transport.send_packet(pkt)
        return

    def recv_ready(self) -> bool:
        """
            Returns True if :meth:`recv` has something to return without waiting: data, or the end of the stream.

            :returns: True if a call to :meth:`recv` will not block.
        """
        ready = len(self._in_pending) > 0 or self.in_buffer.empty() is False
        return ready

    def recv_stderr_ready(self) -> bool:
        """
            Returns True if :meth:`recv_stderr` has something to return without waiting: data, or the end of the
            stream.

            :returns: True if a call to :meth:`recv_stderr` will not block.
        """
        ready = len(self._in_stderr_pending) > 0 or self.in_stderr_buffer.empty() is False
        return ready

    def exit_status_ready(self) -> bool:
        """
            Returns True once the peer has reported the command's exit status or signal, or the channel has closed.
            Like ``paramiko.Channel.exit_status_ready`` a closed channel is ready, because the RFC only recommends
            that the peer reports an exit status, and a peer that closes without one would otherwise leave callers
            waiting for a status that never comes.

            :returns: True if :meth:`recv_exit_status` has its final value.
        """
        ready = self.exit_status is not None or self.closed is True
        return ready

    def recv_exit_status(self) -> int:
        """
            Waits for the command's exit status, as ``paramiko.Channel.recv_exit_status``: it returns once the peer
            reported an exit status or signal, or the channel or the connection closed.

            :returns: The exit status; -1 for a command ended by a signal or a channel that closed without one.
        """
        while self.exit_status_ready() is False:
            if self.connection.transport.active is not True:
                break
            time.sleep(EXIT_STATUS_POLL_INTERVAL)
        rtnval = self.exit_status if self.exit_status is not None else -1
        return rtnval

    def send_ready(self) -> bool:
        """
            Returns True if :meth:`send` can put at least one byte on the wire without waiting for the peer to open
            its window.  Like ``paramiko.Channel.send_ready`` a channel that is not open reports ready, because
            :meth:`send` then fails immediately instead of blocking.

            :returns: False only while the channel is open and the peer's window is exhausted.
        """
        ready = True
        with self._window_condition:
            if self.active is True and self.closed is False and self.remote_window is not None:
                if self.remote_window <= 0:
                    ready = False
        return ready

    def shutdown_write(self):
        """
            Sends SSH_MSG_CHANNEL_EOF: tells the peer that no more data will be sent (RFC 4254 section 5.3).
            Receiving is not affected.  EOF is sent once and never after our SSH_MSG_CHANNEL_CLOSE; :meth:`send`
            fails afterwards.
        """
        remote_id = None
        with self._window_condition:
            if self.eof_sent is False and self._close_sent is False and self.remote_id is not None:
                self.eof_sent = True
                remote_id = self.remote_id

        if remote_id is not None:
            pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_EOF)
            pkt.add_uint32(remote_id)
            self.connection.transport.send_packet(pkt)
        return

    # ----------------------------------------------------------------------------------------------------------
    # The paramiko.Channel shaped API (W12 P1): the names and defaults interop code written for paramiko uses.

    @property
    def channel(self) -> "SshChannel":
        """
            The channel itself.  :meth:`SshClient.exec_command` returns the channel as its stdout, and paramiko's
            stdout file has a ``channel`` attribute, so ``stdout.channel.recv_exit_status()`` works with both.
        """
        return self

    def get_id(self) -> int:
        """
            :returns: The local channel number, as ``paramiko.Channel.get_id``.
        """
        rtnval = self.local_id
        return rtnval

    def get_pty(self, term: str = "vt100", width: int = 80, height: int = 24, width_pixels: int = 0,
                height_pixels: int = 0, *, timeout: Optional[float] = None):
        """
            Asks the peer for a pseudo-terminal, with the signature of ``paramiko.Channel.get_pty``.

            :param term: The terminal type, the TERM value.
            :param width: The width in characters.
            :param height: The height in rows.
            :param width_pixels: The width in pixels (0 when unknown).
            :param height_pixels: The height in pixels (0 when unknown).
            :param timeout: The seconds to wait for the answer, ``None`` for the connection's ``channel_timeout``.

            :raises: ConnectionError if the peer refuses, TimeoutError if it does not answer in time.
        """
        self.request_pty(term=term, width=width, height=height, pixel_width=width_pixels,
                         pixel_height=height_pixels, timeout=timeout)
        return

    def invoke_shell(self, *, timeout: Optional[float] = None):
        """
            Starts the user's shell on this channel (``paramiko.Channel.invoke_shell``); usually after
            :meth:`get_pty`.

            :raises: ConnectionError if the peer refuses, TimeoutError if it does not answer in time.
        """
        self.request_shell(timeout=timeout)
        return

    def exec_command(self, command: Union[str, bytes], *, timeout: Optional[float] = None):
        """
            Runs a command on this channel (``paramiko.Channel.exec_command``).

            :raises: ConnectionError if the peer refuses, TimeoutError if it does not answer in time.
        """
        self.request_exec(command, timeout=timeout)
        return

    def invoke_subsystem(self, subsystem: Union[str, bytes], *, timeout: Optional[float] = None):
        """
            Starts a subsystem, for example ``sftp``, on this channel (``paramiko.Channel.invoke_subsystem``).

            :raises: ConnectionError if the peer refuses, TimeoutError if it does not answer in time.
        """
        self.request_subsystem(subsystem, timeout=timeout)
        return

    def set_combine_stderr(self, combine: bool) -> bool:
        """
            Delivers stderr through :meth:`recv` together with the data from now on (``True``), as
            ``paramiko.Channel.set_combine_stderr``.  Stderr that already arrived stays with :meth:`recv_stderr`.

            :param combine: True to combine stderr with the data.

            :returns: The previous setting.
        """
        rtnval = self.combine_stderr
        self.combine_stderr = combine is True
        return rtnval

    def settimeout(self, timeout: Optional[float]):
        """
            Sets the channel timeout of ``paramiko.Channel.settimeout``: the default wait of :meth:`recv`,
            :meth:`recv_stderr`, :meth:`read` and :meth:`sendall`.  When it expires those raise socket.timeout.
            A ``timeout`` passed to :meth:`recv` itself keeps its own meaning (``b""`` when it expires).

            :param timeout: The seconds to wait, 0 for not at all, ``None`` for without limit.

            :raises: SemanticError for a negative timeout.
        """
        if timeout is not None and timeout < 0:
            raise SemanticError("The channel timeout must not be negative, not {}.".format(timeout))
        self._channel_timeout = timeout
        return

    def gettimeout(self) -> Optional[float]:
        """
            :returns: The channel timeout set with :meth:`settimeout`.
        """
        rtnval = self._channel_timeout
        return rtnval

    def setblocking(self, blocking: bool):
        """
            ``paramiko.Channel.setblocking``: ``False`` is ``settimeout(0)``, ``True`` is ``settimeout(None)``.
        """
        self.settimeout(None if blocking else 0.0)
        return

    def sendall(self, data: Union[bytes, str], *, timeout: Optional[float] = None):
        """
            Sends all of ``data`` (``paramiko.Channel.sendall``); :meth:`send` always sends everything, honouring
            the peer's window.

            :param data: The data; a ``str`` is encoded as UTF-8.
            :param timeout: The seconds to wait each time the peer's window is exhausted; ``None`` for the channel
                            timeout of :meth:`settimeout`, or the channel's ``send_timeout`` when none is set.

            :raises: ConnectionError, TimeoutError
        """
        if timeout is None:
            timeout = self._channel_timeout
        self.send(data, timeout=timeout)
        return

    def read(self, size: int = -1) -> bytes:
        """
            Reads the channel's data like paramiko's stdout file (``stdout.read()``): up to ``size`` bytes, or
            everything until the end of the stream when ``size`` is negative.

            :param size: The most bytes to return; negative for all of them.

            :returns: The data; ``b""`` at the end of the stream.
            :raises: socket.timeout when the channel timeout of :meth:`settimeout` expires.
        """
        with self._file_lock:
            data = bytearray(self._file_buffer)
            self._file_buffer.clear()
            while size < 0 or len(data) < size:
                wanted = FILE_READ_CHUNK_SIZE
                if size >= 0:
                    wanted = size - len(data)
                chunk = self.recv(wanted)
                if len(chunk) == 0:
                    break
                data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def readline(self) -> str:
        """
            Reads one line of the channel's data like paramiko's text-mode stdout file: decoded as UTF-8 (invalid
            bytes replaced) and with its line ending kept.

            :returns: The line; ``""`` at the end of the stream.
            :raises: socket.timeout when the channel timeout of :meth:`settimeout` expires.
        """
        with self._file_lock:
            while b"\n" not in self._file_buffer:
                chunk = self.recv(FILE_READ_CHUNK_SIZE)
                if len(chunk) == 0:
                    break
                self._file_buffer.extend(chunk)

            end = self._file_buffer.find(b"\n")
            if end < 0:
                end = len(self._file_buffer)
            else:
                end += 1
            line = bytes(self._file_buffer[:end])
            del self._file_buffer[:end]
        rtnval = line.decode("utf-8", errors="replace")
        return rtnval

    def readlines(self) -> list:
        """
            :returns: The remaining lines of the channel's data (see :meth:`readline`).
        """
        rtnval = []
        while True:
            line = self.readline()
            if line == "":
                break
            rtnval.append(line)
        return rtnval


class SshChannelStdinFile:
    """
        The stdin of :meth:`SshClient.exec_command`, shaped like paramiko's ``ChannelStdinFile``: ``write()`` sends
        to the command, ``close()`` sends EOF (``shutdown_write``), ``channel`` is the channel.  What is written is
        never logged or shown in a ``repr``.
    """

    def __init__(self, channel: SshChannel):
        self.channel = channel
        self.closed = False
        return

    def write(self, data: Union[bytes, str]) -> int:
        """
            Sends ``data`` to the command's standard input.

            :param data: The data; a ``str`` is encoded as UTF-8.

            :returns: The number of bytes sent.
            :raises: ConnectionError, TimeoutError; ValueError after :meth:`close`.
        """
        if self.closed is True:
            raise ValueError("The stdin of the SSH channel has been closed.")
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.channel.sendall(data)
        rtnval = len(data)
        return rtnval

    def writelines(self, lines):
        """
            Writes each item of ``lines`` with :meth:`write`.
        """
        for line in lines:
            self.write(line)
        return

    def flush(self):
        """
            Nothing to do: :meth:`write` has already sent the data.
        """
        return

    def close(self):
        """
            Sends EOF to the command (SSH_MSG_CHANNEL_EOF); the channel stays open for its output.
        """
        if self.closed is False:
            self.closed = True
            self.channel.shutdown_write()
        return

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def __repr__(self) -> str:
        rtnval = "SshChannelStdinFile(channel={}, closed={})".format(self.channel.local_id, self.closed)
        return rtnval


class SshChannelStderrFile:
    """
        The stderr of :meth:`SshClient.exec_command`, shaped like paramiko's ``ChannelStderrFile``: ``read()``
        returns bytes, ``readline()`` text, ``channel`` is the channel.
    """

    def __init__(self, channel: SshChannel):
        self.channel = channel
        self._buffer = bytearray()
        self._lock = threading.Lock()
        return

    def read(self, size: int = -1) -> bytes:
        """
            Reads up to ``size`` bytes of stderr, or all of it until the end of the stream when ``size`` is
            negative.

            :raises: socket.timeout when the channel timeout expires.
        """
        with self._lock:
            data = bytearray(self._buffer)
            self._buffer.clear()
            while size < 0 or len(data) < size:
                wanted = FILE_READ_CHUNK_SIZE
                if size >= 0:
                    wanted = size - len(data)
                chunk = self.channel.recv_stderr(wanted)
                if len(chunk) == 0:
                    break
                data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def readline(self) -> str:
        """
            Reads one line of stderr, decoded as UTF-8 with its line ending kept; ``""`` at the end.

            :raises: socket.timeout when the channel timeout expires.
        """
        with self._lock:
            while b"\n" not in self._buffer:
                chunk = self.channel.recv_stderr(FILE_READ_CHUNK_SIZE)
                if len(chunk) == 0:
                    break
                self._buffer.extend(chunk)
            end = self._buffer.find(b"\n")
            end = len(self._buffer) if end < 0 else end + 1
            line = bytes(self._buffer[:end])
            del self._buffer[:end]
        rtnval = line.decode("utf-8", errors="replace")
        return rtnval

    def readlines(self) -> list:
        """
            :returns: The remaining lines of stderr.
        """
        rtnval = []
        while True:
            line = self.readline()
            if line == "":
                break
            rtnval.append(line)
        return rtnval

    def __repr__(self) -> str:
        rtnval = "SshChannelStderrFile(channel={})".format(self.channel.local_id)
        return rtnval


class SshChannelSocket:
    """
        A channel seen as a connected socket, so an SSH connection can run over a "direct-tcpip" channel of a jump
        host: :class:`SshTransport` reads with ``recv(n)`` (``b""`` at the end of the stream), writes with
        ``sendall()``, bounds its last writes with ``settimeout()`` and wakes its reader with ``shutdown()``.
        :meth:`SshClient.connect` wraps a channel passed as ``sock`` in one.
    """

    def __init__(self, channel: SshChannel):
        self.channel = channel
        self._timeout = None
        return

    def recv(self, size: int) -> bytes:
        """
            :returns: Up to ``size`` bytes; ``b""`` once the channel ended.
            :raises: socket.timeout when a timeout set with :meth:`settimeout` expires first.
        """
        timeout = self._timeout
        data = self.channel.recv(size, timeout=timeout)
        if len(data) == 0 and timeout is not None and self.channel.closed is not True and \
                self.channel.eof_received is not True:
            raise socket.timeout("No data arrived on the SSH channel within {} seconds.".format(timeout))
        return data

    def sendall(self, data: bytes):
        """
            Sends all of ``data`` on the channel.

            :raises: ConnectionError (an OSError, as a socket raises) when the channel is closed, TimeoutError.
        """
        self.channel.send(data, timeout=self._timeout)
        return

    def send(self, data: bytes) -> int:
        """
            :returns: The number of bytes sent: all of them.
        """
        rtnval = self.channel.send(data, timeout=self._timeout)
        return rtnval

    def settimeout(self, timeout: Optional[float]):
        self._timeout = timeout
        return

    def gettimeout(self) -> Optional[float]:
        return self._timeout

    def getpeername(self) -> tuple:
        """
            :returns: The address the channel connects to, ``("0.0.0.0", 0)`` when it has none.
        """
        rtnval = self.channel.dest_addr if self.channel.dest_addr is not None else ("0.0.0.0", 0)
        return rtnval

    def shutdown(self, how: int):
        """
            ``SHUT_WR`` sends EOF; ``SHUT_RD`` / ``SHUT_RDWR`` close the channel and wake a reader blocked in
            :meth:`recv`, as a socket shutdown wakes one.
        """
        if how == socket.SHUT_WR:
            self.channel.shutdown_write()
        else:
            self.close()
        return

    def close(self):
        """
            Closes the channel and wakes a blocked reader.  Safe to call more than once.
        """
        try:
            if self.channel.closed is not True:
                self.channel.close()
        finally:
            self.channel._signal_end_of_stream()
        return

    def __repr__(self) -> str:
        rtnval = "SshChannelSocket(channel={}, dest_addr={})".format(self.channel.local_id, self.channel.dest_addr)
        return rtnval


class SshConnection:
    """
    Handles multiplexing of channels.
    """
    def __init__(self, transport):
        self.transport = transport
        self.channels = {} # local_id -> SshChannel
        self.next_channel_id = 0
        self.lock = threading.Lock()
        # The default number of seconds 'open_channel' waits for the peer to confirm a channel (the meaning of
        # paramiko's 'channel_timeout').  'None' waits for as long as the transport is open.
        self.channel_timeout = DEFAULT_SSH_TIMEOUT
        # Our want-reply global requests waiting for SSH_MSG_REQUEST_SUCCESS / FAILURE, oldest first (RFC 4254
        # section 4: the peer answers them in order).  '_global_request_lock' keeps the queue in wire order.
        self._pending_global_requests = deque()
        self._global_request_lock = threading.Lock()
        self._global_condition = threading.Condition(threading.Lock())
        # The client's remote forwards (request_port_forward): bound port -> (requested address, handler).
        self._requested_forwards = {}
        # The "forwarded-tcpip" channels the server opened for a remote forward without a handler, for accept().
        self._accept_queue = Queue(maxsize=MAX_PENDING_FORWARDED_CHANNELS)
        return

    def dispatch_message(self, packet: SshPacket):
        bytes_copy = packet.payload[:] 
        msg_id = bytes_copy[0]
        
        # Helper to read from packet while preserving message_id byte if not consumed
        # Actually my Packet interface consumes.
        packet._position = 0
        packet.get_byte() # Skip msg ID
        
        # Channel handlers are called outside of the connection lock: they take the channel's own lock and may
        # send packets, which must not stall other threads that are opening channels.
        if msg_id == sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
            local_id = packet.get_uint32()
            remote_id = packet.get_uint32()
            window_size = packet.get_uint32()
            max_packet = packet.get_uint32()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_open_confirmation(remote_id, window_size, max_packet)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE:
            local_id = packet.get_uint32()
            reason_code = packet.get_uint32()
            description = packet.get_string().decode('utf-8', errors='replace')

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_open_failure(reason_code, description)
                # The peer never allocated its side of the channel, so our channel number is free again.
                with self.lock:
                    self.channels.pop(local_id, None)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_WINDOW_ADJUST:
            local_id = packet.get_uint32()
            bytes_to_add = packet.get_uint32()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_window_adjust(bytes_to_add)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_DATA:
            local_id = packet.get_uint32()
            data = packet.get_string()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_data(data)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_EXTENDED_DATA:
            local_id = packet.get_uint32()
            data_type_code = packet.get_uint32()
            data = packet.get_string()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_extended_data(data_type_code, data)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_EOF:
            local_id = packet.get_uint32()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_eof()

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_SUCCESS or msg_id == sshconstants.SSH_MSG_CHANNEL_FAILURE:
            local_id = packet.get_uint32()
            succeeded = msg_id == sshconstants.SSH_MSG_CHANNEL_SUCCESS

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_request_reply(succeeded)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_REQUEST:
            local_id = packet.get_uint32()
            request_type = packet.get_string().decode('ascii', errors='replace')
            want_reply = packet.get_boolean()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_request(request_type, want_reply, packet)

        elif msg_id == sshconstants.SSH_MSG_REQUEST_SUCCESS or msg_id == sshconstants.SSH_MSG_REQUEST_FAILURE:
            self.handle_global_request_reply(msg_id == sshconstants.SSH_MSG_REQUEST_SUCCESS, bytes(packet.remaining))

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_OPEN:
            self.handle_channel_open(packet)

        elif msg_id == sshconstants.SSH_MSG_GLOBAL_REQUEST:
            request_name = packet.get_string().decode('ascii', errors='replace')
            want_reply = packet.get_boolean()

            # RFC 4254 section 4: a request the recipient does not support is answered with
            # SSH_MSG_REQUEST_FAILURE when the sender wants a reply.  This client supports no global requests.
            logger.debug("Unsupported global request '%s' (want_reply=%s).", request_name, want_reply)
            if want_reply is True:
                reply = SshPacket(sshconstants.SSH_MSG_REQUEST_FAILURE)
                self.transport.send_packet(reply)

        elif msg_id == sshconstants.SSH_MSG_CHANNEL_CLOSE:
            local_id = packet.get_uint32()

            chan = self._find_channel(local_id)
            if chan is not None:
                chan.handle_close()
                # RFC 4254 section 5.3: once both sides have sent SSH_MSG_CHANNEL_CLOSE the channel number may be
                # reused and nothing more arrives for it, so the channel is dropped from the table.  The peer's
                # close is always the last message for a channel, whichever side closed first.  The channel
                # object stays usable by its owner: data already received can still be read.
                if chan._close_sent is True and chan._close_received is True:
                    with self.lock:
                        self.channels.pop(local_id, None)
        # Handle others...
        return

    def handle_transport_closed(self):
        """
            Called once by the transport when it closes for any reason (:meth:`SshTransport.close`, a read error,
            the peer closing the connection or its SSH_MSG_DISCONNECT).  Ends every open channel so that no
            thread stays blocked in a read on a connection that no longer exists.
        """
        with self.lock:
            channels = list(self.channels.values())
            self.channels.clear()

        for chan in channels:
            chan.handle_transport_closed()

        # Wake the threads that wait for the answer to a global request.
        with self._global_condition:
            self._global_condition.notify_all()
        return

    # ----------------------------------------------------------------------------------------------------------
    # Global requests (RFC 4254 section 4)

    def global_request(self, kind: str, data: Optional[Union[bytes, bytearray]] = None, wait: bool = True, *,
                       timeout: Optional[float] = None) -> Optional[SshPacket]:
        """
            Sends SSH_MSG_GLOBAL_REQUEST, shaped like ``paramiko.Transport.global_request``.

            :param kind: The request name, for example ``tcpip-forward``.
            :param data: The request-specific data, already SSH-encoded.
            :param wait: True to ask for a reply and wait for it; False to send it without one.
            :param timeout: The seconds to wait for the reply, ``None`` for the connection's ``channel_timeout``.

            :returns: For ``wait=True``: the reply's request-specific data as an :class:`SshPacket` when the peer
                      answered SSH_MSG_REQUEST_SUCCESS, ``None`` when it answered SSH_MSG_REQUEST_FAILURE.
                      ``None`` for ``wait=False``.
            :raises: ConnectionError if the transport closes first, TimeoutError if the peer does not answer in
                     time, SemanticError if called on the transport's reader thread with ``wait=True``.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_GLOBAL_REQUEST)
        pkt.add_string(kind)
        pkt.add_boolean(wait is True)
        if data is not None:
            pkt.add_bytes(data)

        if wait is not True:
            self.transport.send_packet(pkt)
            return None

        if threading.current_thread() is self.transport:
            raise SemanticError("global_request(wait=True) cannot be called on the SSH transport's reader thread, "
                                "which is the thread that delivers the reply.")

        wait_timeout = timeout
        if wait_timeout is None:
            wait_timeout = self.channel_timeout

        pending = {"kind": kind, "answered": False, "succeeded": None, "data": None}
        with self._global_request_lock:
            with self._global_condition:
                self._pending_global_requests.append(pending)
            try:
                self.transport.send_packet(pkt)
            except Exception:
                # Nothing was sent, so no reply will come; keep the queue aligned with the peer's replies.
                with self._global_condition:
                    self._pending_global_requests.remove(pending)
                raise

        with self._global_condition:
            wait_start = time.monotonic()
            while pending["answered"] is False:
                if self.transport.active is not True:
                    raise ConnectionError("The SSH transport closed before the peer answered the '{}' global "
                                          "request.".format(kind))
                wait_time = WINDOW_WAIT_POLL_INTERVAL
                if wait_timeout is not None:
                    remaining = wait_timeout - (time.monotonic() - wait_start)
                    if remaining <= 0:
                        # The entry stays queued so a late reply is matched to it and not to the next request.
                        raise TimeoutError("The SSH peer did not answer the '{}' global request within {} "
                                           "seconds.".format(kind, wait_timeout))
                    wait_time = min(wait_time, remaining)
                self._global_condition.wait(timeout=wait_time)

        rtnval = None
        if pending["succeeded"] is True:
            rtnval = SshPacket(payload=pending["data"])
        return rtnval

    def handle_global_request_reply(self, succeeded: bool, data: bytes):
        """
            Handles SSH_MSG_REQUEST_SUCCESS / SSH_MSG_REQUEST_FAILURE: the reply to our oldest want-reply global
            request.  A reply that answers nothing is ignored, as OpenSSH ignores it.

            :param succeeded: True for SSH_MSG_REQUEST_SUCCESS.
            :param data: The request-specific data of a success reply.
        """
        with self._global_condition:
            pending = None
            if len(self._pending_global_requests) > 0:
                pending = self._pending_global_requests.popleft()
                pending["succeeded"] = succeeded
                pending["data"] = data
                pending["answered"] = True
                self._global_condition.notify_all()

        if pending is None:
            logger.debug("Ignoring a global request reply (success=%s): no request is waiting for one.", succeeded)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Remote port forwarding (RFC 4254 section 7.1)

    def request_port_forward(self, address: str, port: int, handler=None, *,
                             timeout: Optional[float] = None) -> int:
        """
            Asks the server to listen on ``address``:``port`` and forward the connections it accepts to this client
            ("tcpip-forward"), as ``paramiko.Transport.request_port_forward``.  Each forwarded connection arrives as
            a "forwarded-tcpip" channel: passed to ``handler(channel, (origin_addr, origin_port), (server_addr,
            server_port))`` when one is given (it runs on the transport's reader thread, so it must not block or
            open channels), otherwise queued for :meth:`accept`.

            :param address: The address the server listens on, for example ``127.0.0.1``.
            :param port: The port; 0 lets the server choose one.
            :param handler: An optional callable for the forwarded channels.
            :param timeout: The seconds to wait for the reply, ``None`` for the connection's ``channel_timeout``.

            :returns: The port the server listens on.
            :raises: ConnectionError if the server refuses the forward, TimeoutError, ProtocolError if a success
                     reply to port 0 carries no valid port.
        """
        data = SshPacket()
        data.add_string(address)
        data.add_uint32(port)

        reply = self.global_request(GLOBAL_REQUEST_TCPIP_FORWARD, bytes(data.payload), wait=True, timeout=timeout)
        if reply is None:
            err_msg_lines = [
                "The SSH server refused the remote port forward (tcpip-forward).",
                "LISTEN: {}:{}".format(address, port),
                "",
                "The server may not allow remote forwarding for this user (sshd_config 'AllowTcpForwarding' or",
                "'PermitListen'), or the port may be in use.",
            ]
            raise ConnectionError(os.linesep.join(err_msg_lines))

        bound_port = port
        if port == 0:
            # RFC 4254 section 7.1: the reply to port 0 carries the port the server allocated.
            if len(reply.remaining) != 4:
                raise ProtocolError("The SSH server's reply to a tcpip-forward request for port 0 does not carry "
                                    "the allocated port as one uint32.")
            bound_port = reply.get_uint32()
            if bound_port < 1 or bound_port > 65535:
                raise ProtocolError("The SSH server allocated port {} for a remote forward.".format(bound_port))

        with self.lock:
            self._requested_forwards[bound_port] = (address, handler)
        return bound_port

    def cancel_port_forward(self, address: str, port: int, *, timeout: Optional[float] = None):
        """
            Asks the server to stop a remote forward ("cancel-tcpip-forward"), as
            ``paramiko.Transport.cancel_port_forward``.  Channels already opened for it are not affected.

            :param address: The address the forward was requested on.
            :param port: The port the server listens on (the one :meth:`request_port_forward` returned).
            :param timeout: The seconds to wait for the reply.
        """
        with self.lock:
            self._requested_forwards.pop(port, None)

        data = SshPacket()
        data.add_string(address)
        data.add_uint32(port)
        reply = self.global_request(GLOBAL_REQUEST_CANCEL_TCPIP_FORWARD, bytes(data.payload), wait=True,
                                    timeout=timeout)
        if reply is None:
            logger.debug("The SSH server refused to cancel the remote forward on %s:%s.", address, port)
        return

    def accept(self, timeout: Optional[float] = None) -> Optional[SshChannel]:
        """
            Takes the next "forwarded-tcpip" channel of a remote forward, as ``paramiko.Transport.accept``.

            :param timeout: The seconds to wait, ``None`` for without limit.

            :returns: The channel, or ``None`` if none arrived in time.
        """
        try:
            rtnval = self._accept_queue.get(timeout=timeout)
        except Empty:
            rtnval = None
        return rtnval

    def handle_channel_open(self, packet: SshPacket):
        """
            Handles an SSH_MSG_CHANNEL_OPEN from the server.  Only a "forwarded-tcpip" channel for a remote forward
            this client requested is accepted (RFC 4254 section 7.2); anything else ("session", "x11",
            "auth-agent@openssh.com", "direct-tcpip", a forward that was never requested) is refused with
            SSH_MSG_CHANNEL_OPEN_FAILURE, as the RFC requires, instead of being left unanswered.

            :param packet: The message, positioned after its message number.

            :raises: ProtocolError for a malformed message (trailing bytes, or a maximum packet size of 0).
        """
        kind = packet.get_string().decode("ascii", errors="replace")
        sender_channel = packet.get_uint32()
        initial_window = packet.get_uint32()
        max_packet = packet.get_uint32()

        if kind != "forwarded-tcpip":
            # The type-specific data of other kinds is not parsed: the open is refused either way.
            self._send_open_failure(sender_channel, sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                                    "This client does not accept '{}' channels.".format(kind[:64]))
            return

        connected_address = packet.get_string().decode("utf-8", errors="replace")
        connected_port = packet.get_uint32()
        originator_address = packet.get_string().decode("utf-8", errors="replace")
        originator_port = packet.get_uint32()
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH server's forwarded-tcpip channel open has trailing bytes.")
        if max_packet == 0:
            raise ProtocolError("The SSH server opened a forwarded-tcpip channel with a maximum packet size of 0.")

        with self.lock:
            forward = self._requested_forwards.get(connected_port)

        if forward is None:
            # Like OpenSSH, a connection for a port that was never forwarded is refused.
            self._send_open_failure(sender_channel, sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED,
                                    "No remote forward was requested for this port.")
            return

        _, handler = forward
        if handler is None and self._accept_queue.full():
            self._send_open_failure(sender_channel, sshconstants.SSH_OPEN_RESOURCE_SHORTAGE,
                                    "Too many forwarded connections are waiting to be accepted.")
            return

        with self.lock:
            local_id = self.next_channel_id
            self.next_channel_id += 1
            chan = SshChannel(self, local_id)
            chan.kind = kind
            chan.dest_addr = (connected_address, connected_port)
            chan.src_addr = (originator_address, originator_port)
            chan.remote_id = sender_channel
            chan.remote_window = initial_window
            chan.remote_max_packet_size = max_packet
            chan.active = True
            self.channels[local_id] = chan

        confirmation = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        confirmation.add_uint32(sender_channel)
        confirmation.add_uint32(local_id)
        confirmation.add_uint32(chan.window_size)
        confirmation.add_uint32(chan.max_packet_size)
        self.transport.send_packet(confirmation)

        if handler is not None:
            handler(chan, (originator_address, originator_port), (connected_address, connected_port))
        else:
            self._accept_queue.put(chan)
        return

    def _send_open_failure(self, recipient: int, reason_code: int, description: str):
        """
            Refuses a channel the server opened (SSH_MSG_CHANNEL_OPEN_FAILURE, RFC 4254 section 5.1).
        """
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        pkt.add_uint32(recipient)
        pkt.add_uint32(reason_code)
        pkt.add_string(description)
        pkt.add_string("")
        self.transport.send_packet(pkt)
        return

    def _find_channel(self, local_id: int) -> Optional[SshChannel]:
        """
            Looks up a channel by its local channel number.

            :param local_id: The local channel number the peer addressed.

            :returns: The channel, or None (logged) if no channel has that number.
        """
        with self.lock:
            chan = self.channels.get(local_id)

        if chan is None:
            logger.debug("Ignoring a channel message for unknown local channel %s.", local_id)
        return chan

    def open_channel(self, kind: str = "session", dest_addr: Optional[tuple] = None, src_addr: Optional[tuple] = None,
                     *, timeout: Optional[float] = None) -> SshChannel:
        """
            Opens a channel and waits for the peer to confirm it, so the returned channel already knows the peer's
            channel number, window and maximum packet size and requests can be sent on it immediately.

            :param kind: The channel type, for example ``session`` or ``direct-tcpip``.
            :param dest_addr: For ``direct-tcpip`` / ``forwarded-tcpip``: the ``(host, port)`` the peer connects to.
            :param src_addr: For ``direct-tcpip`` / ``forwarded-tcpip``: the ``(address, port)`` of the originator.
            :param timeout: The maximum number of seconds to wait for the peer's confirmation.  When ``None`` the
                            connection's ``channel_timeout`` is used.

            :returns: The open channel.
            :raises: ConnectionError, TimeoutError, SemanticError
        """
        tcpip_kind = kind in TCPIP_CHANNEL_KINDS
        if tcpip_kind is True:
            if dest_addr is None or src_addr is None:
                err_msg = "A '{}' channel requires both 'dest_addr' and 'src_addr' (RFC 4254 section 7).".format(kind)
                raise SemanticError(err_msg)
        elif dest_addr is not None or src_addr is not None:
            err_msg = "'dest_addr' and 'src_addr' only apply to {} channels, not to '{}' channels.".format(
                TCPIP_CHANNEL_KINDS, kind)
            raise SemanticError(err_msg)

        if threading.current_thread() is self.transport:
            err_msg_lines = [
                "open_channel() was called on the SSH transport's reader thread.",
                "It waits for SSH_MSG_CHANNEL_OPEN_CONFIRMATION, which only that thread can deliver, so it would hang",
                "until it timed out.  Open channels from another thread, not from a message handler.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SemanticError(err_msg)

        wait_timeout = timeout
        if wait_timeout is None:
            wait_timeout = self.channel_timeout

        with self.lock:
            local_id = self.next_channel_id
            self.next_channel_id += 1
            chan = SshChannel(self, local_id)
            chan.kind = kind
            chan.dest_addr = dest_addr
            chan.src_addr = src_addr
            self.channels[local_id] = chan

        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string(kind)
        pkt.add_uint32(local_id)
        pkt.add_uint32(chan.window_size)
        pkt.add_uint32(chan.max_packet_size)

        if tcpip_kind is True:
            dest_host, dest_port = dest_addr
            src_host, src_port = src_addr
            pkt.add_string(dest_host)
            pkt.add_uint32(dest_port)
            pkt.add_string(src_host)
            pkt.add_uint32(src_port)

        self.transport.send_packet(pkt)

        # The confirmation is delivered by the transport thread; it may already have arrived.
        chan.wait_for_open(wait_timeout, kind=kind)
        return chan
