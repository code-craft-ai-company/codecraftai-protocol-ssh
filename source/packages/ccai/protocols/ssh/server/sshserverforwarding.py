"""
    .. module:: sshserverforwarding
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: Port forwarding for the embeddable SSH server (RFC 4254 section 7): the relay between a TCP
                   connection and a channel, the connection a "direct-tcpip" channel asks for, and the listener of
                   a remote forward ("tcpip-forward").

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import errno
import logging
import selectors
import socket
import threading

from typing import Callable, Optional, Tuple

from ccai.protocols.ssh import sshconstants

logger = logging.getLogger(__name__)

# The bytes read from a forwarded TCP connection per channel data message batch.
RELAY_CHUNK_SIZE = 32 * 1024

# The listen() backlog of a remote forward's listening socket.
FORWARD_LISTEN_BACKLOG = 16

# How long cancelling a remote forward waits for its accept thread to end.  The thread wakes at once (it waits on
# a socket pair, not a timer); this only bounds a thread that is stuck handing over a connection.
FORWARD_STOP_TIMEOUT = 5.0

# The longest destination host name accepted in a "direct-tcpip" request (RFC 1035 limits names to 253).
MAX_FORWARD_HOST_LENGTH = 255

# The errno values of a connect() that failed for lack of local resources rather than at the destination.
RESOURCE_ERRNOS = tuple(code for code in (getattr(errno, "EMFILE", None), getattr(errno, "ENFILE", None),
                                          getattr(errno, "ENOBUFS", None), getattr(errno, "ENOMEM", None))
                        if code is not None)


def connect_failure_reason(error: Exception) -> Tuple[int, str]:
    """
        Maps a failed connect of a "direct-tcpip" channel to its SSH_MSG_CHANNEL_OPEN_FAILURE reason (RFC 4254
        section 5.1): a lack of local resources is SSH_OPEN_RESOURCE_SHORTAGE, everything else (refused,
        unreachable, timed out, unknown host) SSH_OPEN_CONNECT_FAILED, as in OpenSSH.

        :param error: The exception of the connect.

        :returns: ``(reason code, description)``; the description is the system's short error text.
    """
    if isinstance(error, socket.timeout):
        rtnval = (sshconstants.SSH_OPEN_CONNECT_FAILED, "Connection timed out")
    elif isinstance(error, socket.gaierror):
        rtnval = (sshconstants.SSH_OPEN_CONNECT_FAILED, "Name or service not known")
    elif isinstance(error, OSError) and error.errno in RESOURCE_ERRNOS:
        rtnval = (sshconstants.SSH_OPEN_RESOURCE_SHORTAGE, "Resource shortage")
    elif isinstance(error, OSError) and error.strerror:
        rtnval = (sshconstants.SSH_OPEN_CONNECT_FAILED, error.strerror)
    else:
        rtnval = (sshconstants.SSH_OPEN_CONNECT_FAILED, "Connect failed")
    return rtnval


def close_socket_quietly(sock: Optional[socket.socket]):
    """
        Shuts down and closes a socket, ignoring errors (the peer may already be gone).
    """
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # Not connected any more; closing is all that is left.
            pass
        try:
            sock.close()
        except OSError:
            # Already closed.
            pass
    return


class SshChannelRelay:
    """
        Moves data both ways between a TCP connection and a forwarding channel, with flow control: the channel's
        send blocks while the client's window is exhausted, and the client gets window back only as the data it
        sent is written to the socket.  Each direction runs on its own thread (the caller runs one of them); EOF
        from either side becomes a half-close on the other (RFC 4254 section 5.3), and the channel and the socket
        are closed when both directions have ended or either side fails or closes.
    """

    def __init__(self, channel, sock: socket.socket):
        """
            :param channel: The open :class:`SshServerChannel`.
            :param sock: The connected TCP socket (blocking).
        """
        self.channel = channel
        self.sock = sock
        self._lock = threading.Lock()
        self._directions_done = 0
        return

    def socket_to_channel(self):
        """
            Copies the socket's data to the channel until the socket's peer closes its side (then EOF is sent
            on the channel), the channel closes, or an error.
        """
        try:
            while True:
                data = self.sock.recv(RELAY_CHUNK_SIZE)
                if len(data) == 0:
                    self.channel.shutdown_write()
                    break
                self.channel.send(data)
        except OSError as relay_err:
            # The socket was reset, or the channel closed or timed out under the send (ConnectionError and
            # TimeoutError are OSErrors): the forward is over.
            logger.debug("Forward on channel %s ended (socket to channel): %s", self.channel.local_id, relay_err)
            self.abort()
        finally:
            self._direction_done()
        return

    def channel_to_socket(self):
        """
            Copies the channel's data to the socket until the client sends EOF (then the socket is shut down for
            writing), the channel closes, or an error.
        """
        try:
            while True:
                data = self.channel.recv(RELAY_CHUNK_SIZE)
                if len(data) == 0:
                    if self.channel.closed is True:
                        self.abort()
                    else:
                        self.sock.shutdown(socket.SHUT_WR)
                    break
                self.sock.sendall(data)
        except OSError as relay_err:
            logger.debug("Forward on channel %s ended (channel to socket): %s", self.channel.local_id, relay_err)
            self.abort()
        finally:
            self._direction_done()
        return

    def abort(self):
        """
            Ends both directions at once: the socket is shut down (which wakes the thread reading it) and the
            channel closed (which wakes the thread reading the channel).
        """
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # Already shut down or reset.
            pass
        self._close_channel()
        return

    def _close_channel(self):
        try:
            self.channel.close()
        except OSError as close_err:
            # The connection is gone; the channel is closed on our side all the same.
            logger.debug("Could not send the close of channel %s: %s", self.channel.local_id, close_err)
        return

    def _direction_done(self):
        with self._lock:
            self._directions_done += 1
            last = self._directions_done == 2
        if last is True:
            self._close_channel()
            close_socket_quietly(self.sock)
        return


class SshRemoteForward:
    """
        The listening socket of one remote forward ("tcpip-forward", RFC 4254 section 7.1) and the thread that
        accepts its connections.  Each accepted connection is handed to ``on_accept``, which opens a
        "forwarded-tcpip" channel to the client.  The thread waits on the listener and a wake-up socket pair, so
        :meth:`close` stops it at once, without polling.
    """

    def __init__(self, requested_address: str, requested_port: int, bind_address: str,
                 on_accept: Callable[["SshRemoteForward", socket.socket, tuple], None], name_suffix: str = ""):
        """
            :param requested_address: The address as the client sent it; channels report it back.
            :param requested_port: The port the client asked for, 0 to have one chosen.
            :param bind_address: The address actually bound (from the handler's bind policy).
            :param on_accept: Called on the accept thread with (forward, socket, peer address).
            :param name_suffix: Added to the thread name.

            :raises: OSError if the address cannot be bound.
        """
        self.requested_address = requested_address
        self.requested_port = requested_port
        self.bind_address = bind_address
        self._on_accept = on_accept

        family = socket.AF_INET6 if ":" in bind_address else socket.AF_INET
        listener = socket.create_server((bind_address, requested_port), family=family,
                                        backlog=FORWARD_LISTEN_BACKLOG)
        try:
            listener.setblocking(False)
            self._wake_receive, self._wake_send = socket.socketpair()
            self._selector = selectors.DefaultSelector()
            self._selector.register(listener, selectors.EVENT_READ)
            self._selector.register(self._wake_receive, selectors.EVENT_READ)
        except Exception:
            listener.close()
            raise
        self._listener = listener
        #: The port listened on (the allocated one when 0 was requested).
        self.port = listener.getsockname()[1]
        self._stopping = threading.Event()
        self._resources_lock = threading.Lock()
        self._resources_closed = False
        self.thread = threading.Thread(target=self._accept_loop, daemon=True,
                                       name="ccai-ssh-server-forward-{}{}".format(self.port, name_suffix))
        return

    def start(self):
        self.thread.start()
        return

    def _accept_loop(self):
        try:
            while self._stopping.is_set() is False:
                events = self._selector.select()
                for key, _ in events:
                    if key.fileobj is self._wake_receive:
                        return
                    self._accept_one()
        except OSError as accept_err:
            if self._stopping.is_set() is False:
                logger.warning("Remote forward on %s port %s stopped: %s", self.bind_address, self.port, accept_err)
        finally:
            self._close_resources()
        return

    def _accept_one(self):
        try:
            sock, peer_address = self._listener.accept()
        except (BlockingIOError, InterruptedError):
            return
        sock.setblocking(True)
        if self._stopping.is_set():
            close_socket_quietly(sock)
            return
        self._on_accept(self, sock, peer_address)
        return

    def close(self, timeout: float = FORWARD_STOP_TIMEOUT):
        """
            Stops listening: the listening socket is closed when this returns (unless the accept thread is stuck
            past ``timeout``).  Connections already forwarded go on.
        """
        self._stopping.set()
        try:
            self._wake_send.send(b"x")
        except OSError:
            # The accept thread has already closed its sockets.
            pass

        if self.thread.ident is None:
            self._close_resources()
        elif self.thread is not threading.current_thread():
            self.thread.join(timeout)
        return

    def _close_resources(self):
        with self._resources_lock:
            if self._resources_closed is True:
                return
            self._resources_closed = True
        for resource in (self._selector, self._listener, self._wake_receive, self._wake_send):
            try:
                resource.close()
            except OSError:
                # Best effort: already closed.
                pass
        return

    def matches(self, address: str, port: int) -> bool:
        """
            :returns: True if a "cancel-tcpip-forward" for ``address``:``port`` names this forward: the address as
                      the client requested it and the port listened on (OpenSSH and paramiko cancel an allocated
                      port by its number, as sshd expects).
        """
        rtnval = address == self.requested_address and port == self.port
        return rtnval

    def __repr__(self) -> str:
        rtnval = "SshRemoteForward(requested={!r}:{}, bound={!r}:{})".format(
            self.requested_address, self.requested_port, self.bind_address, self.port)
        return rtnval


__all__ = [
    "SshChannelRelay",
    "SshRemoteForward",
    "close_socket_quietly",
    "connect_failure_reason",
]
