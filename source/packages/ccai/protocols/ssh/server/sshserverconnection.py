"""
    .. module:: sshserverconnection
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: One client connection of the embeddable SSH server: its transport, authentication and connection
                   protocol, its timeout and the threads it owns.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import logging
import socket
import threading
import time

from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshtransport import SshTransport
from ccai.protocols.ssh.server.sshserverauth import SshServerAuthenticator, accepted_publickey_algorithms
from ccai.protocols.ssh.server.sshserverchannel import SshServerConnectionLayer
from ccai.protocols.ssh.server.sshserverconfig import SshServerAspects, SshServerConfig

logger = logging.getLogger(__name__)

DISCONNECT_AUTH_TIMEOUT = "Authentication timeout"
# sshd's message when ClientAliveCountMax probes went unanswered.
DISCONNECT_CLIENT_NOT_RESPONDING = "Timeout, client not responding"


class SshServerConnection:
    """
        Serves one client: a server-role :class:`SshTransport` (its reader thread does all protocol work), the
        authentication protocol, then the connection protocol.  It owns these threads, and every one of them ends
        when the connection closes: the transport reader, the authentication timer (until the user authenticates),
        the client-alive prober (when ``client_alive_interval`` is set), one worker per running exec or shell request, the connector and relay threads of forwarded connections,
        and one listener thread per remote forward.

        ``restrictions`` are the authorized_keys restrictions of the key the user logged in with ("no-pty",
        "no-port-forwarding", "restrict", ...); the server enforces "no-pty", "no-port-forwarding" and "restrict"
        itself before asking the handler.
    """

    def __init__(self, sock: socket.socket, remote_address: tuple, handler, host_keys: Sequence, *,
                 config: SshServerConfig, aspects: SshServerAspects,
                 on_closed: Optional[Callable[["SshServerConnection"], None]] = None):
        """
            :param sock: The accepted socket.
            :param remote_address: The client's address, as returned by accept().
            :param handler: The application's :class:`SshServerHandler` for this connection.
            :param host_keys: The server's private host keys.
            :param config: The server's limits and algorithm policy.
            :param aspects: The server's timeouts.
            :param on_closed: Called once, with this connection, when it has closed.
        """
        self.sock = sock
        self.remote_address = remote_address
        self.handler = handler
        self.config = config
        self.aspects = aspects
        self._on_closed = on_closed

        self.username = None
        self.auth_method = None
        self.authenticated = threading.Event()
        self.closed = threading.Event()
        self.connection_layer = None
        self.restrictions = frozenset()
        # The restrictions of the key being checked by the current publickey request, recorded by
        # SshAuthorizedKeys.check(..., connection=); they apply once that key authenticates.
        self.pending_restrictions = frozenset()

        publickey_algorithms = accepted_publickey_algorithms(config.allow_legacy_algorithms,
                                                             config.disabled_algorithms.get("pubkeys", ()))

        transport = SshTransport(sock, server_mode=True)
        transport.name = "ccai-ssh-server-transport-{}".format(self.remote_ip)
        transport.server_host_keys = list(host_keys)
        transport.server_sig_algs = publickey_algorithms
        transport.set_allow_legacy_algorithms(config.allow_legacy_algorithms)
        transport_disabled = {category: names for category, names in config.disabled_algorithms.items()
                              if category != "pubkeys"}
        transport.set_disabled_algorithms(transport_disabled)
        self.transport = transport

        handler.connection = self
        self.authenticator = SshServerAuthenticator(self, transport, handler,
                                                    max_auth_attempts=config.max_auth_attempts,
                                                    publickey_algorithms=publickey_algorithms)
        transport.register_handler(self.authenticator.dispatch_message)
        transport.register_close_handler(self._handle_transport_closed)

        self._auth_timer = threading.Timer(aspects.auth_timeout, self._auth_timed_out)
        self._auth_timer.name = "ccai-ssh-server-auth-timer-{}".format(self.remote_ip)
        self._auth_timer.daemon = True
        # Started once the user authenticated, if the aspects set a client-alive interval.
        self._client_alive_thread = None
        return

    @property
    def remote_ip(self) -> Optional[str]:
        """
            :returns: The client's IP address.
        """
        rtnval = None
        if self.remote_address is not None and len(self.remote_address) > 0:
            rtnval = self.remote_address[0]
        return rtnval

    @property
    def session_id(self) -> Optional[bytes]:
        rtnval = self.transport.session_id
        return rtnval

    def start(self):
        """
            Starts serving the client: the authentication timer and the transport's reader thread.
        """
        self._auth_timer.start()
        self.transport.start_server()
        return

    def is_active(self) -> bool:
        rtnval = self.transport.is_active()
        return rtnval

    def on_authenticated(self, username: str, method: str):
        """
            Called by the authenticator on the transport thread right after SSH_MSG_USERAUTH_SUCCESS: stops the
            authentication timer and hands the following messages to the connection protocol.
        """
        self.username = username
        self.auth_method = method
        self._auth_timer.cancel()

        layer = SshServerConnectionLayer(self, self.transport, self.handler,
                                         max_channels=self.config.max_channels_per_connection,
                                         window_size=self.config.window_size,
                                         max_packet_size=self.config.max_packet_size,
                                         send_timeout=self.aspects.send_timeout,
                                         max_environment_variables=self.config.max_environment_variables,
                                         max_remote_forwards=self.config.max_remote_forwards,
                                         connect_timeout=self.aspects.connect_timeout,
                                         channel_open_timeout=self.aspects.channel_open_timeout,
                                         sftp_limits=self.config.sftp_limits)
        self.connection_layer = layer
        self.transport.register_handler(layer.dispatch_message)
        self.transport.register_close_handler(layer.handle_transport_closed)
        self.authenticated.set()

        if self.aspects.client_alive_interval is not None:
            prober = threading.Thread(target=self._client_alive_loop,
                                      name="ccai-ssh-server-client-alive-{}".format(self.remote_ip), daemon=True)
            self._client_alive_thread = prober
            prober.start()
        return

    def _client_alive_loop(self):
        """
            sshd's ClientAliveInterval / ClientAliveCountMax: when nothing was heard from the client for
            ``client_alive_interval`` seconds, send a keepalive@openssh.com request that asks for a reply; once
            ``client_alive_count_max`` probes in a row went unanswered (no message at all arrived since the first
            of them), disconnect.  This finds a client that vanished without closing its connection.
        """
        interval = self.aspects.client_alive_interval
        count_max = self.aspects.client_alive_count_max
        transport = self.transport
        missed = 0
        # The transport's receive sequence number when the oldest unanswered probe was sent.  A changed number
        # means the client sent something since then, which is the answer; a counter, unlike timestamps, cannot
        # miss an answer that arrives within the clock's resolution or before send_packet() returns.
        probe_seqno = None
        next_check = interval

        while self.closed.wait(next_check) is False and transport.is_active():
            if probe_seqno is not None and transport.seqno_in != probe_seqno:
                missed = 0
                probe_seqno = None

            if missed == 0:
                quiet = time.monotonic() - transport.last_receive_time
                if quiet < interval:
                    next_check = interval - quiet
                    continue

            if missed >= count_max:
                logger.info("Dropping the SSH client %s: %d client-alive probes went unanswered.", self.remote_ip,
                            missed)
                transport.close(reason=sshconstants.SSH_DISCONNECT_BY_APPLICATION,
                                description=DISCONNECT_CLIENT_NOT_RESPONDING)
                break

            if probe_seqno is None:
                probe_seqno = transport.seqno_in
            try:
                self.connection_layer.send_client_alive_probe()
            except (ConnectionError, OSError, TimeoutError) as send_err:
                logger.debug("The client-alive probe to %s could not be sent: %s", self.remote_ip, send_err)
                break
            missed += 1
            next_check = interval
        return

    def add_restrictions(self, restrictions: Iterable[str]):
        """
            Adds authorized_keys style restrictions to the connection ("no-pty", "no-port-forwarding",
            "restrict", ...).  Restrictions only take features away; they cannot be removed.

            :param restrictions: The restriction names.
        """
        self.restrictions = frozenset(self.restrictions) | frozenset(restrictions)
        return

    def port_forwards(self) -> List[Tuple[str, int]]:
        """
            :returns: The client's active remote forwards as ``(bind address, port)`` pairs.
        """
        rtnval = []
        if self.connection_layer is not None:
            rtnval = self.connection_layer.port_forwards()
        return rtnval

    def rekey(self):
        """
            Starts a key re-exchange from the server side (RFC 4253 section 9).  It does nothing while one is
            already in progress.
        """
        self.transport.send_kex_init()
        return

    def _auth_timed_out(self):
        """
            The authentication timer: drops a client that has not authenticated in time.
        """
        if self.authenticated.is_set() is False and self.transport.is_active():
            logger.info("Dropping the SSH client %s: it did not authenticate within %s seconds.", self.remote_ip,
                        self.aspects.auth_timeout)
            self.transport.close(reason=sshconstants.SSH_DISCONNECT_BY_APPLICATION,
                                 description=DISCONNECT_AUTH_TIMEOUT)
        return

    def _handle_transport_closed(self):
        """
            The transport's close handler (runs once, on whichever thread closed it).
        """
        self._auth_timer.cancel()
        self.closed.set()
        on_closed = self._on_closed
        if on_closed is not None:
            on_closed(self)
        return

    def close(self, timeout: Optional[float] = None) -> List[threading.Thread]:
        """
            Closes the connection (SSH_MSG_DISCONNECT) and waits for its threads to end.

            :param timeout: Seconds to wait for each thread; ``None`` for the aspects' ``shutdown_timeout``.

            :returns: The threads still running afterwards (empty when the handler's workers ended).
        """
        if timeout is None:
            timeout = self.aspects.shutdown_timeout

        self.transport.close()
        self._auth_timer.cancel()
        rtnval = self.join(timeout)
        return rtnval

    def join(self, timeout: float) -> List[threading.Thread]:
        """
            Waits for the connection's threads to end.

            :param timeout: Seconds to wait for each thread.

            :returns: The threads still running.
        """
        current = threading.current_thread()
        threads = [self.transport, self._auth_timer]
        if self._client_alive_thread is not None:
            threads.append(self._client_alive_thread)
        for thread in threads:
            if thread is not current and thread.ident is not None:
                thread.join(timeout)

        remaining = [thread for thread in threads if thread.ident is not None and thread.is_alive()]
        if self.connection_layer is not None:
            remaining.extend(self.connection_layer.join_workers(timeout))

        if len(remaining) > 0:
            logger.warning("SSH server connection %s: threads still running after close: %s", self.remote_ip,
                           ", ".join(thread.name for thread in remaining))
        return remaining

    def threads(self) -> List[threading.Thread]:
        """
            :returns: The threads of this connection that are running.
        """
        candidates = [self.transport, self._auth_timer]
        if self._client_alive_thread is not None:
            candidates.append(self._client_alive_thread)
        if self.connection_layer is not None:
            with self.connection_layer._workers_lock:
                candidates.extend(self.connection_layer.workers)
        rtnval = [thread for thread in candidates if thread.ident is not None and thread.is_alive()]
        return rtnval

    def __repr__(self) -> str:
        rtnval = "SshServerConnection(remote={!r}, username={!r}, active={})".format(
            self.remote_address, self.username, self.is_active())
        return rtnval
