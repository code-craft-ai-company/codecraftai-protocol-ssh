"""
    .. module:: sshserver
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The embeddable SSH server: a listener that serves each client with an :class:`SshServerConnection`
                   and the application's :class:`SshServerHandler`.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import errno
import logging
import os
import selectors
import socket
import threading
import time

from typing import Callable, List, Sequence, Tuple

from ccai.errors.exceptions import ConfigurationError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshkeys import HostKey
from ccai.protocols.ssh.sshtransport import SshTransport
from ccai.protocols.ssh.server.sshserverconfig import (
    DEFAULT_SSH_SERVER_ASPECTS,
    DEFAULT_SSH_SERVER_CONFIG,
    SshServerAspects,
    SshServerConfig,
)
from ccai.protocols.ssh.server.sshserverconnection import SshServerConnection
from ccai.protocols.ssh.server.sshserverhandler import SshServerHandler

logger = logging.getLogger(__name__)

# The default listening address: the loopback interface only.  Listening anywhere else is an explicit choice.
DEFAULT_LISTEN_HOST = "127.0.0.1"

DISCONNECT_TOO_MANY_CONNECTIONS = "Too many connections"

# Turning a client away takes a thread for a moment (the reason is sent, then the client's own close awaited, so
# the client reads the reason instead of a connection reset).  Beyond this many at once, clients are dropped
# without a reason.
MAX_REFUSING_THREADS = 8

# How long a refused client has to read the reason and close; the refusing thread ends after it in any case.
REFUSAL_LINGER = 2.0
MAX_REFUSAL_DISCARD = 64 * 1024

# The accept() errors that mean the process lacks resources (file descriptors, buffers, memory) rather than that
# one client failed, and how long the accept loop waits before it tries again after one.
ACCEPT_RESOURCE_ERRNOS = tuple(code for code in (getattr(errno, "EMFILE", None), getattr(errno, "ENFILE", None),
                                                 getattr(errno, "ENOBUFS", None), getattr(errno, "ENOMEM", None))
                               if code is not None)
ACCEPT_RETRY_DELAY = 0.1


class SshServer:
    """
        An embeddable SSH server.  It listens on ``host``:``port`` (127.0.0.1 and an ephemeral port by default)
        and serves each client with its own handler, made by ``handler_factory``.  Nothing is allowed unless the
        handler allows it.

        .. code-block:: python

            server = SshServer(MyHandler, [load_server_host_key_file("/etc/myapp/ssh_host_ed25519_key")])
            host, port = server.start()
            ...
            server.close()
    """

    def __init__(self, handler_factory: Callable[[], SshServerHandler], host_keys: Sequence[HostKey], *,
                 host: str = DEFAULT_LISTEN_HOST, port: int = 0, config: SshServerConfig = DEFAULT_SSH_SERVER_CONFIG,
                 aspects: SshServerAspects = DEFAULT_SSH_SERVER_ASPECTS):
        """
            :param handler_factory: Makes the handler of each connection, usually the handler class itself.
            :param host_keys: The private host keys (sshkeys key objects): at most one per key type.
            :param host: The address to listen on; 127.0.0.1 unless the application chooses another.
            :param port: The port; 0 picks a free one (see :meth:`start`'s result).
            :param config: The limits and algorithm policy.
            :param aspects: The timeouts.

            :raises: SemanticError for a missing handler factory, host keys without private keys, two keys of one
                     type, or a policy that leaves none of the host keys usable.
        """
        if not callable(handler_factory):
            raise SemanticError("'handler_factory' must be a callable that returns an SshServerHandler.")
        if not isinstance(config, SshServerConfig):
            raise SemanticError("'config' must be an SshServerConfig.")
        if not isinstance(aspects, SshServerAspects):
            raise SemanticError("'aspects' must be an SshServerAspects.")

        self.handler_factory = handler_factory
        self.host_keys = self._check_host_keys(host_keys, config)
        self.host = host
        self.port = port
        self.config = config
        self.aspects = aspects

        self._listener = None
        self._selector = None
        self._wake_receive = None
        self._wake_send = None
        self._accept_thread = None
        self._stopping = threading.Event()
        self._connections = []
        # Connections that have closed but whose threads (exec workers) may still be ending; joined by close().
        self._closed_connections = []
        self._connections_lock = threading.Lock()
        # The threads turning clients away beyond the connection limit.
        self._refusers = []
        return

    @staticmethod
    def _check_host_keys(host_keys: Sequence[HostKey], config: SshServerConfig) -> List[HostKey]:
        """
            :returns: The host keys as a list.
            :raises: SemanticError if they cannot serve a key exchange.
        """
        keys = list(host_keys) if host_keys is not None else []
        if len(keys) == 0:
            raise SemanticError("The SSH server needs at least one host key.")

        key_types = []
        for key in keys:
            if not isinstance(key, HostKey) or getattr(key, "private_key", None) is None:
                raise SemanticError("Every SSH server host key must be an sshkeys key object with its private key.")
            if key.get_name() in key_types:
                raise SemanticError("The SSH server was given two '{}' host keys; one per type is used.".format(
                    key.get_name()))
            key_types.append(key.get_name())

        # The same offer the connections will compute: at least one host key algorithm must remain.
        probe = SshTransport(None, server_mode=True)
        probe.server_host_keys = keys
        probe.set_allow_legacy_algorithms(config.allow_legacy_algorithms)
        probe.set_disabled_algorithms({category: names for category, names in config.disabled_algorithms.items()
                                       if category != "pubkeys"})
        if len(probe._offered_algorithms("keys")) == 0:
            err_msg_lines = [
                "None of the SSH server's host keys can be used with its algorithm policy.",
                "HOST KEY TYPES: {}".format(", ".join(key_types)),
                "An RSA key needs rsa-sha2-256 or rsa-sha2-512 (or 'ssh-rsa' with allow_legacy_algorithms).",
            ]
            raise SemanticError(os.linesep.join(err_msg_lines))
        return keys

    # ----------------------------------------------------------------------------------------------------------
    # Lifecycle

    def start(self) -> Tuple[str, int]:
        """
            Starts listening and accepting clients on a background thread.

            :returns: The ``(host, port)`` the server listens on.
            :raises: OSError if the address cannot be bound; SemanticError if already started.
        """
        if self._listener is not None:
            raise SemanticError("The SSH server has already been started.")

        family = socket.AF_INET6 if ":" in self.host else socket.AF_INET
        listener = socket.create_server((self.host, self.port), family=family, backlog=self.config.listen_backlog)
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
        self.port = listener.getsockname()[1]

        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True,
                                               name="ccai-ssh-server-accept-{}".format(self.port))
        self._accept_thread.start()
        logger.info("SSH server listening on %s port %s", self.host, self.port)
        rtnval = (self.host, self.port)
        return rtnval

    @property
    def address(self) -> Tuple[str, int]:
        rtnval = (self.host, self.port)
        return rtnval

    @property
    def connections(self) -> List[SshServerConnection]:
        """
            :returns: The connections being served.
        """
        with self._connections_lock:
            rtnval = list(self._connections)
        return rtnval

    def close(self) -> List[threading.Thread]:
        """
            Stops accepting, closes every connection and waits for all of the server's threads to end.  It may be
            called more than once.

            :returns: The threads still running afterwards; empty unless a handler ignored the end of its channel.
        """
        self._stopping.set()

        if self._wake_send is not None:
            try:
                self._wake_send.send(b"x")
            except OSError:
                # The wake-up socket is already closed: the accept loop has ended.
                pass

        remaining = []
        accept_thread = self._accept_thread
        if accept_thread is not None and accept_thread is not threading.current_thread():
            accept_thread.join(self.aspects.shutdown_timeout)
            if accept_thread.is_alive():
                remaining.append(accept_thread)

        for resource in (self._selector, self._listener, self._wake_receive, self._wake_send):
            if resource is not None:
                try:
                    resource.close()
                except OSError:
                    # Best effort: the resource may already be closed.
                    pass

        with self._connections_lock:
            connections = list(self._connections) + list(self._closed_connections)
        for connection in connections:
            remaining.extend(connection.close())
        with self._connections_lock:
            self._closed_connections = []
            refusers = list(self._refusers)
            self._refusers = []
        for refuser in refusers:
            refuser.join(self.aspects.shutdown_timeout)
            if refuser.is_alive():
                remaining.append(refuser)

        if len(remaining) > 0:
            logger.warning("SSH server: threads still running after close: %s",
                           ", ".join(thread.name for thread in remaining))
        return remaining

    def __enter__(self) -> "SshServer":
        if self._listener is None:
            self.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    # ----------------------------------------------------------------------------------------------------------
    # Accepting

    def _accept_loop(self):
        """
            Waits for clients and the wake-up from :meth:`close`; never polls.
        """
        while self._stopping.is_set() is False:
            events = self._selector.select()
            for key, _ in events:
                if key.fileobj is self._wake_receive:
                    return
                self._accept_one()
        return

    def _accept_one(self):
        try:
            sock, remote_address = self._listener.accept()
        except (BlockingIOError, InterruptedError):
            # Another wake-up took the connection, or the call was interrupted: wait again.
            return
        except OSError as accept_err:
            self._accept_failed(accept_err)
            return

        sock.setblocking(True)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            # Not every socket type supports it; it only affects latency.
            pass
        if self.config.tcp_keepalive is True:
            # sshd's TCPKeepAlive: the operating system probes an idle connection, so a client that vanished
            # without closing (a half-open connection) is eventually detected and its slot freed.
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError as keepalive_err:
                logger.debug("SO_KEEPALIVE could not be set on a connection from %s: %s", remote_address[0],
                             keepalive_err)

        with self._connections_lock:
            full = len(self._connections) >= self.config.max_connections

        if full is True or self._stopping.is_set():
            self._start_refusal(sock, remote_address)
            return

        try:
            handler = self.handler_factory()
        except (SemanticError, ConfigurationError):
            # The application's factory is broken: not downgraded.  The accept loop ends with it.
            self._close_socket(sock)
            raise
        except Exception as factory_err:
            # One failed handler costs one client; the server goes on accepting.
            logger.error("The SSH server's handler factory failed: %s", factory_err)
            self._close_socket(sock)
            return

        connection = SshServerConnection(sock, remote_address, handler, self.host_keys, config=self.config,
                                         aspects=self.aspects, on_closed=self._connection_closed)
        with self._connections_lock:
            self._connections.append(connection)
        logger.info("SSH server accepted a connection from %s", remote_address[0])
        try:
            connection.start()
        except RuntimeError as start_err:
            # No thread can be started (a resource limit): this client is dropped and its slot freed; the server
            # goes on accepting.
            logger.error("The SSH server could not start serving %s: %s", remote_address[0], start_err)
            connection.close(timeout=0)
            with self._connections_lock:
                if connection in self._connections:
                    self._connections.remove(connection)
        return

    def _accept_failed(self, accept_err: OSError):
        """
            Handles a failed accept() without ending the accept loop.  A client that reset its connection before it
            was accepted (ECONNABORTED, EPROTO on BSD and macOS) costs nothing.  When the process is out of file
            descriptors or memory the pending connection stays queued and the listener stays readable, so the loop
            waits ACCEPT_RETRY_DELAY before trying again instead of spinning.  Once close() has begun, the error
            of the closed listener is expected.

            :param accept_err: The error of accept().
        """
        if self._stopping.is_set():
            return
        if accept_err.errno in ACCEPT_RESOURCE_ERRNOS:
            logger.error("The SSH server cannot accept connections for now: %s", accept_err)
            self._stopping.wait(ACCEPT_RETRY_DELAY)
        else:
            logger.info("The SSH server could not accept a connection: %s", accept_err)
        return

    def _start_refusal(self, sock: socket.socket, remote_address: tuple):
        """
            Turns a client away beyond the connection limit on a short-lived thread, so accepting goes on.
        """
        logger.warning("SSH server refusing a connection from %s: %d connections are being served.",
                       remote_address[0], self.config.max_connections)
        with self._connections_lock:
            self._refusers = [refuser for refuser in self._refusers if refuser.is_alive()]
            busy = len(self._refusers) >= MAX_REFUSING_THREADS
            refuser = None
            if busy is False:
                refuser = threading.Thread(target=self._refuse, args=(sock,), daemon=True,
                                           name="ccai-ssh-server-refuse-{}".format(self.port))
                self._refusers.append(refuser)

        if refuser is None:
            self._close_socket(sock)
        else:
            refuser.start()
        return

    def _refuse(self, sock: socket.socket):
        """
            Sends the identification string and SSH_MSG_DISCONNECT (TOO_MANY_CONNECTIONS) in the clear, then waits
            briefly for the client to close, discarding what it sends, so it reads the reason before a reset.
        """
        transport = SshTransport(sock, server_mode=True)
        try:
            sock.settimeout(REFUSAL_LINGER)
            transport._send_version()
            transport._send_disconnect(sshconstants.SSH_DISCONNECT_TOO_MANY_CONNECTIONS,
                                       DISCONNECT_TOO_MANY_CONNECTIONS)
            sock.shutdown(socket.SHUT_WR)
            deadline = time.monotonic() + REFUSAL_LINGER
            discarded = 0
            while time.monotonic() < deadline and discarded < MAX_REFUSAL_DISCARD:
                chunk = sock.recv(4096)
                if len(chunk) == 0:
                    break
                discarded += len(chunk)
        except OSError as send_err:
            # The client may already be gone, or did not close in time; it is being turned away either way.
            logger.debug("Refused client: %s", send_err)
        finally:
            self._close_socket(sock)
        return

    @staticmethod
    def _close_socket(sock: socket.socket):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            # Best effort: the client may have closed first.
            pass
        sock.close()
        return

    def _connection_closed(self, connection: SshServerConnection):
        """
            A connection's close handler: frees its slot.
        """
        with self._connections_lock:
            if connection in self._connections:
                self._connections.remove(connection)
            # Keep it until its threads have ended, so close() can still wait for them.
            self._closed_connections = [closed for closed in self._closed_connections if len(closed.threads()) > 0]
            self._closed_connections.append(connection)
        return

    def __repr__(self) -> str:
        rtnval = "SshServer(host={!r}, port={!r}, connections={})".format(self.host, self.port,
                                                                         len(self.connections))
        return rtnval
