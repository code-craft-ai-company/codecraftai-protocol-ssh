"""
SSH Client Implementation
"""
import os
import socket
import logging

from ccai.errors.exceptions import NotSupportedError, ProtocolError, SemanticError

from ccai.protocols.ssh.sshtransport import SshTransport
from ccai.protocols.ssh.sshconnection import (
    SshChannel,
    SshChannelSocket,
    SshChannelStderrFile,
    SshChannelStdinFile,
    SshConnection
)
from ccai.protocols.ssh.sshagentclient import SshAgentClient, SshAgentError
from ccai.protocols.ssh.sshsftp import SshSFTPClient
from ccai.protocols.ssh.sshauth import SshAuthAgent, SshAuthError, SshPasswordKeyboardInteractiveHandler
from ccai.protocols.ssh.sshhostkeys import (
    SshHostKeyError,
    SshHostKeys,
    HOST_KEY_CHANGED,
    HOST_KEY_MATCH,
    HOST_KEY_REVOKED,
    default_known_hosts_path,
    format_known_hosts_name,
    read_key_type
)
from ccai.protocols.ssh.sshkeys import load_private_key_file

logger = logging.getLogger(__name__)

# The private key files that are tried, in order, when 'look_for_keys' is set and nothing else authenticated.
# Only the key types this client implements are listed (id_ecdsa since W12 P1, D60).
DISCOVERABLE_KEY_FILENAMES = ("id_ed25519", "id_ecdsa", "id_rsa")

# The seconds connect() waits for the key exchange, and for the server's identification string when no
# 'banner_timeout' is given, unless 'auth_timeout' says otherwise.
DEFAULT_KEX_TIMEOUT = 30

AUTH_METHOD_PASSWORD = "password"
AUTH_METHOD_KEYBOARD_INTERACTIVE = "keyboard-interactive"


class AutoAddPolicy:
    """
    Host-key policy that trusts and records any host key not already known.
    Convenient for first-use / test environments; not for untrusted networks.
    A key that DIFFERS from the one already recorded for a host is still rejected.
    """
    auto_add = True


class RejectPolicy:
    """
    Host-key policy that rejects any host key that is not already known.
    """
    auto_add = False


class SshClient:
    """
    High-level SSH Client.
    Mimics paramiko.SSHClient interaction where possible.
    """
    def __init__(self):
        self.transport = None
        self.connection = None
        self._policy = None  # Missing host key policy
        self._host_keys = SshHostKeys()  # the trusted host keys: known_hosts files plus keys added while running
        # The names the host of the current connection may be recorded under in the trusted host keys.
        self._host_key_names = []

    def set_missing_host_key_policy(self, policy):
        self._policy = policy
        return

    def load_system_host_keys(self, filename=None):
        """
            Loads trusted host keys from a known_hosts file.

            :param filename: The file to load.  When ``None`` the user's ``~/.ssh/known_hosts`` is loaded if it
                             exists; a user without that file simply has no known hosts yet.

            :raises: OSError if an explicitly named file cannot be read.
        """
        if filename is None:
            default_path = default_known_hosts_path()
            if os.path.isfile(default_path):
                self._host_keys.load(default_path)
        else:
            self._host_keys.load(filename)
        return

    def load_host_keys(self, filename):
        """
            Loads trusted host keys from a known_hosts file, in addition to those already loaded.

            :param filename: The file to load.

            :raises: OSError if the file cannot be read.
        """
        self._host_keys.load(filename)
        return

    def save_host_keys(self, filename):
        """
            Writes the trusted host keys, including keys that were added by :class:`AutoAddPolicy`, to a
            known_hosts file.  Nothing is ever written unless this method is called.

            :param filename: The file to write; it is replaced.

            :raises: OSError if the file cannot be written.
        """
        self._host_keys.save(filename)
        return

    def get_host_keys(self) -> SshHostKeys:
        """
            The trusted host keys of this client.

            :returns: The :class:`SshHostKeys` store, which can be shared with other clients.
        """
        rtnval = self._host_keys
        return rtnval

    def set_host_keys(self, host_keys: SshHostKeys):
        """
            Makes this client use an existing store of trusted host keys, so several clients (for example the
            ones an agent creates for each command) share what was loaded and what was learned.

            :param host_keys: The :class:`SshHostKeys` store to use.
        """
        self._host_keys = host_keys
        return

    def add_host_key(self, hostname, key_blob):
        """
        Record a trusted host-key blob for a host.
        """
        blob = bytes(key_blob)
        self._host_keys.add(hostname, read_key_type(blob), blob)
        return

    def _verify_host_key(self, hostname, key_type, key_blob):
        """
        Host-key trust verifier handed to the transport. Returns True only if
        the key is already trusted for the host, or the policy auto-adds it.
        A key that is unknown under a rejecting policy, that differs from the
        key recorded for the host, or that has been revoked raises SshHostKeyError.
        """
        blob = bytes(key_blob)

        names = list(self._host_key_names)
        if len(names) == 0:
            names = [hostname]

        result = self._host_keys.check(names, key_type, blob)
        if result == HOST_KEY_MATCH:
            rtnval = True
            return rtnval

        known_hosts_files = self._host_keys.filenames

        if result == HOST_KEY_CHANGED:
            logger.error("Rejecting CHANGED host key for %s (%s)", hostname, key_type)
            err_msg_lines = [
                "The {} host key of SSH server '{}' is DIFFERENT from the key recorded for it.".format(
                    key_type, hostname),
                "LOOKED UP AS: {}".format(", ".join(names)),
                "KNOWN HOSTS FILES: {}".format(", ".join(known_hosts_files)),
                "",
                "Either the server was reinstalled (remove its old entry, for example with 'ssh-keygen -R <host>'),",
                "or something between this machine and the server is intercepting the connection.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SshHostKeyError(err_msg)

        if result == HOST_KEY_REVOKED:
            logger.error("Rejecting REVOKED host key for %s (%s)", hostname, key_type)
            err_msg_lines = [
                "The {} host key of SSH server '{}' is marked '@revoked' in a known_hosts file.".format(
                    key_type, hostname),
                "LOOKED UP AS: {}".format(", ".join(names)),
                "KNOWN HOSTS FILES: {}".format(", ".join(known_hosts_files)),
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise SshHostKeyError(err_msg)

        auto_add = getattr(self._policy, "auto_add", False)
        if auto_add is True:
            self._host_keys.add(names[0], key_type, blob)
            logger.warning("Auto-added untrusted host key for %s (%s)", hostname, key_type)
            rtnval = True
            return rtnval

        logger.error("Rejecting unknown host key for %s (%s)", hostname, key_type)
        err_msg_lines = [
            "The {} host key of SSH server '{}' is not known, and unknown host keys are rejected.".format(
                key_type, hostname),
            "LOOKED UP AS: {}".format(", ".join(names)),
            "KNOWN HOSTS FILES: {}".format(", ".join(known_hosts_files)),
            "",
            "Add the server's key to a known_hosts file (for example with 'ssh-keyscan'), or, for lab devices",
            "whose keys change, turn host key verification off explicitly.",
        ]
        err_msg = os.linesep.join(err_msg_lines)
        raise SshHostKeyError(err_msg)

    def connect(self, hostname, port=22, username=None, password=None, pkey=None,
                key_filename=None, timeout=None, allow_agent=False, look_for_keys=True,
                compress=False, sock=None, gss_auth=False, gss_kex=False,
                gss_deleg_creds=False, gss_host=None, banner_timeout=None,
                auth_timeout=None, channel_timeout=None, disabled_algorithms=None,
                passphrase=None, host_key_aliases=None, allow_legacy_algorithms=False,
                keyboard_interactive_handler=None, password_fallback=True):
        """
            Connects to an SSH server and authenticates.

            Authentication is attempted in this order until one method succeeds: the private key ``pkey``, the
            private key files named by ``key_filename``, the keys of the ssh-agent at ``SSH_AUTH_SOCK`` when
            ``allow_agent`` is True, the ``password`` (falling back to keyboard-interactive, see
            ``password_fallback``), keyboard-interactive with ``keyboard_interactive_handler``, and, when
            ``look_for_keys`` is set, the user's ``~/.ssh/id_ed25519``, ``~/.ssh/id_ecdsa`` and ``~/.ssh/id_rsa``.
            When none of these is given the 'none' method is tried.  GSS-API and compression are not implemented.
            Keyboard-interactive answers only ever come from ``keyboard_interactive_handler`` or the ``password``;
            nothing is ever asked on the console.

            :param hostname: The host to connect to; also the name the server's host key is looked up under.
            :param port: The port of the SSH service.
            :param username: The user to authenticate as.
            :param password: The password of the user.  It is also tried as the passphrase of an encrypted
                             private key file when no ``passphrase`` is given.
            :param pkey: A private key, an :class:`SshRSAKey`, :class:`SshEd25519Key` or :class:`SshECDSAKey`.
            :param key_filename: The path, or a list of paths, of private key files (OpenSSH or PEM format).
            :param timeout: The timeout in seconds for establishing the TCP connection.
            :param allow_agent: If True, the keys of the ssh-agent named by ``SSH_AUTH_SOCK`` are tried.  Unlike
                                paramiko the default is False: an agent is only used when the caller opts in.
            :param look_for_keys: If True, try the user's default private key files as a last resort.
            :param compress: Accepted for compatibility with paramiko; compression is not implemented.
            :param sock: An already connected socket (or socket-like object) to use instead of connecting: for
                         example an :class:`SshChannel` of a "direct-tcpip" channel through a jump host, or an
                         :class:`SshProxyCommand`.  The host key is verified as for a direct connection.
            :param gss_auth: GSS-API authentication is not implemented; True raises NotSupportedError.
            :param gss_kex: GSS-API key exchange is not implemented; True raises NotSupportedError.
            :param gss_deleg_creds: Not used.
            :param gss_host: Not used.
            :param banner_timeout: The seconds to wait for the server's identification string ('SSH-2.0-...').
                                   ``None`` uses the key exchange timeout (``auth_timeout``, else 30 seconds).
            :param auth_timeout: The seconds to wait for the key exchange and for each authentication answer.
            :param channel_timeout: The seconds to wait for the server to confirm a channel.
            :param disabled_algorithms: A dictionary of algorithm names that must not be used, by category:
                                        'kex', 'keys' (host key algorithms), 'ciphers', 'macs' and 'pubkeys'
                                        (signature algorithms for public key authentication).
            :param passphrase: The passphrase of the private key files named by ``key_filename``.
            :param host_key_aliases: Other names the host may be recorded under in known_hosts, for example
                                     the configured host name when ``hostname`` is its resolved address.
            :param allow_legacy_algorithms: If ``False`` (default) the legacy SHA-1 based algorithms
                                            (diffie-hellman-group14-sha1, "ssh-rsa" host key and user key
                                            signatures, hmac-sha1) are not offered, and a server that supports
                                            nothing else is refused with a ProtocolError.  Pass ``True`` to offer
                                            them, after every SHA-2 algorithm, for an old server that cannot be
                                            upgraded.  ``disabled_algorithms`` still applies on top.
            :param keyboard_interactive_handler: A callable ``handler(title, instructions, prompts)`` that answers
                                                 keyboard-interactive rounds (RFC 4256; ``prompts`` is a list of
                                                 ``(prompt, echo)``, it returns one ``str`` per prompt), the
                                                 signature of paramiko's ``auth_interactive`` handler.  When given,
                                                 keyboard-interactive is tried after the password.
            :param password_fallback: If True (default, as paramiko's ``auth_password``), a ``password`` the server
                                      refuses because it does not allow the "password" method is answered through
                                      keyboard-interactive instead, when the server allows that: to a single prompt
                                      that does not echo, and to nothing else (see
                                      :class:`SshPasswordKeyboardInteractiveHandler`).  Not used when a
                                      ``keyboard_interactive_handler`` is given.

            :raises: SshHostKeyError, SshAuthError, ConnectionError, TimeoutError, NotSupportedError
        """
        if gss_auth is True or gss_kex is True:
            err_msg = "GSS-API authentication and key exchange ('gss_auth', 'gss_kex') are not implemented by SshClient."
            raise NotSupportedError(err_msg)
        if keyboard_interactive_handler is not None and not callable(keyboard_interactive_handler):
            err_msg = "The 'keyboard_interactive_handler' must be a callable handler(title, instructions, prompts), " \
                      "not a '{}'.".format(type(keyboard_interactive_handler).__name__)
            raise SemanticError(err_msg)
        if not isinstance(password_fallback, bool):
            err_msg = "The 'password_fallback' must be True or False, not {!r}.".format(password_fallback)
            raise SemanticError(err_msg)

        # 1. Create Socket if not provided
        if isinstance(sock, SshChannel):
            # A channel of another connection (a jump host) carries this one: give the transport a socket view.
            sock = SshChannelSocket(sock)
        if sock is None:
            sock = socket.create_connection((hostname, port), timeout=timeout)
            if timeout is not None:
                # 'timeout' bounds establishing the connection only.  Left on the socket it would end the
                # session the first time the server sent nothing for that long.
                sock.settimeout(None)

        # The names this host may be recorded under in the trusted host keys.
        host_key_names = [format_known_hosts_name(hostname, port)]
        if host_key_aliases is not None:
            for alias in host_key_aliases:
                alias_name = format_known_hosts_name(alias, port)
                if alias_name not in host_key_names:
                    host_key_names.append(alias_name)
        self._host_key_names = host_key_names

        # 2. Start Transport and wire host-key trust before the handshake runs.
        self.transport = SshTransport(sock)
        self.transport.hostname = hostname
        self.transport.host_key_verifier = self._verify_host_key
        self.transport.set_allow_legacy_algorithms(allow_legacy_algorithms)
        if disabled_algorithms is not None:
            self.transport.set_disabled_algorithms(disabled_algorithms)
        # Ask the server for a host key of a type that is already recorded for it, if any.
        self.transport.preferred_host_key_types = self._host_keys.key_types(host_key_names)
        kex_timeout = auth_timeout if auth_timeout is not None else DEFAULT_KEX_TIMEOUT
        version_timeout = banner_timeout if banner_timeout is not None else kex_timeout
        try:
            # Sends our identification string, reads the server's (bounded) and starts the key exchange.
            self.transport.connect(banner_timeout=version_timeout)
        except BaseException:
            self.close()
            raise

        # 3. Wait for key exchange to complete (both directions encrypted) before
        # sending any authentication traffic.
        completed = self.transport.kex_complete.wait(timeout=kex_timeout)
        if self.transport.kex_error is not None:
            kex_error = self.transport.kex_error
            self.close()
            raise kex_error
        if completed is not True:
            self.close()
            raise TimeoutError("SSH key exchange did not complete")
        if self.transport.active is not True:
            self.close()
            raise ConnectionError("SSH transport closed during key exchange")

        # 4. Authenticate. Register the auth agent so the transport delivers
        # SERVICE_ACCEPT / USERAUTH_* responses to it.
        auth_agent = SshAuthAgent(self.transport)
        if auth_timeout is not None:
            auth_agent.timeout = auth_timeout
        auth_agent.allow_legacy_algorithms = allow_legacy_algorithms
        if disabled_algorithms is not None and disabled_algorithms.get("pubkeys") is not None:
            auth_agent.disabled_pubkey_algorithms = tuple(disabled_algorithms.get("pubkeys"))
        self.transport.register_handler(auth_agent.dispatch_message)

        try:
            self._authenticate(auth_agent, hostname, username, password, pkey, key_filename, passphrase,
                               allow_agent, look_for_keys, auth_timeout,
                               keyboard_interactive_handler=keyboard_interactive_handler,
                               password_fallback=password_fallback)
        except BaseException:
            # SemanticError / ConfigurationError included: the connection is closed and the error propagates.
            self.close()
            raise

        # 5. Start the connection layer and route subsequent packets to it.
        self.connection = SshConnection(self.transport)
        if channel_timeout is not None:
            # As in paramiko, 'channel_timeout' bounds how long a channel open waits for the peer to confirm it.
            self.connection.channel_timeout = channel_timeout
        self.transport.register_handler(self.connection.dispatch_message)
        # When the transport goes away, for whatever reason, the channels' readers must be woken.
        self.transport.register_close_handler(self.connection.handle_transport_closed)
        # The paramiko-shaped transport methods (open_session, request_port_forward, ...) use the connection
        # layer, and keepalives may be sent from now on.
        self.transport.attach_connection(self.connection)
        return

    def _authenticate(self, auth_agent, hostname, username, password, pkey, key_filename, passphrase,
                      allow_agent, look_for_keys, agent_timeout=None, *, keyboard_interactive_handler=None,
                      password_fallback=True):
        """
            Tries the authentication methods the caller supplied until one succeeds.

            :param auth_agent: The :class:`SshAuthAgent` of the connection.
            :param hostname: The host, for the error message.
            :param username: The user to authenticate as.
            :param password: The password, or ``None``.
            :param pkey: A private key object, or ``None``.
            :param key_filename: A private key file path, a list of them, or ``None``.
            :param passphrase: The passphrase of the private key files, or ``None``.
            :param allow_agent: If True, the keys of the ssh-agent at ``SSH_AUTH_SOCK`` are tried after the
                                explicit keys.
            :param look_for_keys: If True, the user's default private key files are tried last.
            :param agent_timeout: The seconds each ssh-agent request may take, ``None`` for the default.
            :param keyboard_interactive_handler: The caller's keyboard-interactive handler, or ``None``.
            :param password_fallback: Whether a password the server refuses as a method is tried through
                                      keyboard-interactive.

            :raises: SshAuthError when no method succeeded; errors loading an explicitly named key file
                     (OSError, ValueError, TypeError) are raised as they are.
        """
        # What was tried and how it failed, for the error message.
        attempts = []

        # 1. The keys the caller named explicitly.
        explicit_keys = []
        if pkey is not None:
            explicit_keys.append(("pkey", pkey))

        key_filenames = []
        if key_filename is not None:
            if isinstance(key_filename, str):
                key_filenames = [key_filename]
            else:
                key_filenames = list(key_filename)

        for filename in key_filenames:
            file_key = self._load_key_file(filename, passphrase, password)
            explicit_keys.append((filename, file_key))

        for source, key in explicit_keys:
            try:
                auth_agent.authenticate_publickey(username, key)
                return
            except SshAuthError as auth_err:
                # The server refused this key; the remaining methods may still succeed.
                attempts.append("publickey ({}, {}): {}".format(source, key.get_name(), auth_err))

        # 2. The keys of the ssh-agent, only when the caller opted in.
        if allow_agent is True:
            authenticated = self._authenticate_with_agent(auth_agent, username, attempts, agent_timeout)
            if authenticated is True:
                return

        # 3. The password, and keyboard-interactive.
        authenticated = self._authenticate_interactively(auth_agent, username, password, attempts,
                                                         keyboard_interactive_handler, password_fallback)
        if authenticated is True:
            return

        # 4. The user's default key files.
        if look_for_keys is True:
            for source, key in self._discover_keys(passphrase):
                try:
                    auth_agent.authenticate_publickey(username, key)
                    return
                except SshAuthError as auth_err:
                    # The server refused this key; the next one may still succeed.
                    attempts.append("publickey ({}, {}): {}".format(source, key.get_name(), auth_err))

        # 5. Nothing to offer: the 'none' method succeeds on servers that require no authentication, and
        # otherwise reports the methods the server allows.
        if len(attempts) == 0:
            try:
                auth_agent.authenticate_none(username)
                return
            except SshAuthError as auth_err:
                # Reported below together with what the caller could have supplied.
                attempts.append("none: {}".format(auth_err))

        err_msg_lines = [
            "SSH authentication failed for user '{}' on '{}'.".format(username, hostname),
            "ATTEMPTS:"
        ]
        for attempt in attempts:
            err_msg_lines.append("    {}".format(attempt))
        if allow_agent is not True:
            # Agent authentication is opt-in (D2), unlike paramiko's default; say so, since a caller moving from
            # paramiko may expect the agent's keys to have been tried.
            err_msg_lines.append("")
            err_msg_lines.append("NOTE: the keys of an ssh-agent were not tried; pass allow_agent=True to use the "
                                 "agent at SSH_AUTH_SOCK.")
        err_msg = os.linesep.join(err_msg_lines)
        # The methods the server said it allows (paramiko's BadAuthenticationType.allowed_types), from its last
        # SSH_MSG_USERAUTH_FAILURE.
        raise SshAuthError(err_msg, allowed_types=auth_agent.auth_methods)

    @staticmethod
    def _authenticate_interactively(auth_agent, username, password, attempts: list, keyboard_interactive_handler,
                                    password_fallback: bool) -> bool:
        """
            Tries the password, then keyboard-interactive (RFC 4256) with the caller's handler, or, when there is
            none, with the password as the answer to the server's password prompt if the server does not allow the
            "password" method but allows keyboard-interactive (paramiko's ``auth_password`` fallback; OpenSSH's
            servers with ``PasswordAuthentication no`` and PAM behind keyboard-interactive need it).  A refused
            method is recorded in ``attempts``; no secret is ever part of a message.

            :param auth_agent: The :class:`SshAuthAgent` of the connection.
            :param username: The user to authenticate as.
            :param password: The password, or ``None``.
            :param attempts: The list of failed attempts, extended here.
            :param keyboard_interactive_handler: The caller's handler, or ``None``.
            :param password_fallback: Whether the password may be answered through keyboard-interactive.

            :returns: True once a method succeeded.
        """
        authenticated = False
        fallback_handler = None

        if password:
            known_methods = list(auth_agent.auth_methods)
            if len(known_methods) > 0 and AUTH_METHOD_PASSWORD not in known_methods:
                # An earlier failure already listed the methods the server allows, and "password" is not one: a
                # request would only cost one of the server's authentication attempts.
                attempts.append("password: not offered; the server allows {}".format(known_methods))
                refused_as_method = True
            else:
                refused_as_method = False
                try:
                    auth_agent.authenticate_password(username, password)
                    authenticated = True
                except SshAuthError as auth_err:
                    # The server refused the password; keyboard-interactive or discovered keys may still succeed.
                    attempts.append("password: {}".format(auth_err))
                    refused_as_method = len(auth_err.allowed_types) > 0 and \
                        AUTH_METHOD_PASSWORD not in auth_err.allowed_types

            if authenticated is False and password_fallback is True and keyboard_interactive_handler is None and \
                    refused_as_method is True and AUTH_METHOD_KEYBOARD_INTERACTIVE in auth_agent.auth_methods:
                fallback_handler = SshPasswordKeyboardInteractiveHandler(password)

        handler = keyboard_interactive_handler if keyboard_interactive_handler is not None else fallback_handler
        if authenticated is False and handler is not None:
            label = "keyboard-interactive" if fallback_handler is None else "keyboard-interactive (password fallback)"
            try:
                auth_agent.authenticate_keyboard_interactive(username, handler)
                authenticated = True
            except SshAuthError as auth_err:
                attempts.append("{}: {}".format(label, auth_err))

        return authenticated

    @staticmethod
    def _authenticate_with_agent(auth_agent, username, attempts: list, agent_timeout) -> bool:
        """
            Tries the keys of the ssh-agent at ``SSH_AUTH_SOCK``, in the agent's order.  An agent that is missing
            or fails is recorded in ``attempts`` and the remaining methods are still tried.

            :param auth_agent: The :class:`SshAuthAgent` of the connection.
            :param username: The user to authenticate as.
            :param attempts: The list of failed attempts, extended here.
            :param agent_timeout: The seconds each agent request may take, ``None`` for the default.

            :returns: True once a key was accepted.
        """
        authenticated = False
        options = {}
        if agent_timeout is not None:
            options["timeout"] = agent_timeout
        agent_client = SshAgentClient(**options)
        try:
            agent_client.connect()
            agent_keys = agent_client.get_keys()
            if len(agent_keys) == 0:
                attempts.append("agent: the ssh-agent holds no key of a supported type")
            for key in agent_keys:
                try:
                    auth_agent.authenticate_publickey(username, key)
                    authenticated = True
                    break
                except (SshAuthError, SshAgentError) as auth_err:
                    # The server refused this key, or the agent would not sign with it; try the next one.
                    attempts.append("publickey (agent, {}): {}".format(key.get_name(), auth_err))
        except (SshAgentError, ProtocolError) as agent_err:
            attempts.append("agent: {}".format(agent_err))
        finally:
            agent_client.close()
        return authenticated

    def _load_key_file(self, filename, passphrase, password):
        """
            Loads a private key file the caller named.  An encrypted file is opened with ``passphrase``, or,
            as in paramiko, with ``password`` when no passphrase was given.

            :param filename: The path of the private key file ('~' is expanded).
            :param passphrase: The passphrase of the key file, or ``None``.
            :param password: The account password, or ``None``.

            :returns: An :class:`SshRSAKey` or :class:`SshEd25519Key`.
            :raises: OSError, ValueError, TypeError as raised by the key loader.
        """
        key_path = os.path.expanduser(filename)

        key_password = passphrase
        if key_password is None:
            key_password = password

        if key_password is None:
            rtnval = load_private_key_file(key_path, None)
        else:
            try:
                # The loader refuses a passphrase for a key that is not encrypted, so try without one first.
                rtnval = load_private_key_file(key_path, None)
            except TypeError:
                # The key is encrypted: the loader asks for the passphrase with a TypeError.
                rtnval = load_private_key_file(key_path, key_password)

        return rtnval

    def _discover_keys(self, passphrase) -> list:
        """
            Loads the user's default private keys (DISCOVERABLE_KEY_FILENAMES in ``~/.ssh``) that exist and can
            be read.  These files were not named by the caller, so one that cannot be used (encrypted without a
            matching passphrase, or of an unsupported type) is skipped and logged instead of failing the
            connection.

            :param passphrase: The passphrase to try on encrypted key files, or ``None``.

            :returns: A list of ``(path, key)`` tuples.
        """
        rtnval = []

        ssh_dir = os.path.join(os.path.expanduser("~"), ".ssh")
        for key_name in DISCOVERABLE_KEY_FILENAMES:
            key_path = os.path.join(ssh_dir, key_name)
            if os.path.isfile(key_path):
                try:
                    key = self._load_key_file(key_path, passphrase, None)
                    rtnval.append((key_path, key))
                except (OSError, ValueError, TypeError) as load_err:
                    # A default key file that cannot be used is not an error of this connection attempt.
                    logger.debug("Skipping private key file %s: %s", key_path, load_err)

        return rtnval

    def get_transport(self):
        return self.transport

    def open_sftp(self):
        """
        Open SFTP Client.
        """
        chan = self.connection.open_channel("session")
        rtnval = SshSFTPClient(chan)
        return rtnval

    def exec_command(self, command, bufsize=-1, timeout=None, get_pty=False, environment=None):
        """
            Runs a command on a new session channel, as ``paramiko.SSHClient.exec_command``.

            :param command: The command line.
            :param bufsize: Not used (paramiko compatibility).
            :param timeout: The channel timeout (:meth:`SshChannel.settimeout`): reads of the returned stdout and
                            stderr that wait longer raise socket.timeout.  ``None`` waits without limit.
            :param get_pty: True to request a pseudo-terminal first.
            :param environment: Environment variables to send ("env" requests, RFC 4254 section 6.4) before the
                                command; the server keeps only those it accepts (sshd's ``AcceptEnv``).

            :returns: ``(stdin, stdout, stderr)``: an :class:`SshChannelStdinFile` (``write()``, ``close()`` sends
                      EOF), the :class:`SshChannel` itself (``read()``, ``recv()``, ``recv_exit_status()``) and an
                      :class:`SshChannelStderrFile`.  Each has a ``channel`` attribute, as paramiko's files do.
        """
        chan = self.connection.open_channel("session")
        if timeout is not None:
            chan.settimeout(timeout)
        if get_pty:
            chan.request_pty()
        if environment:
            chan.update_environment(environment)
        chan.request_exec(command)

        rtnval = (SshChannelStdinFile(chan), chan, SshChannelStderrFile(chan))
        return rtnval

    def invoke_shell(self, term='vt100', width=80, height=24, width_pixels=0, height_pixels=0, environment=None):
        """
            Starts an interactive shell on a pseudo-terminal, as ``paramiko.SSHClient.invoke_shell``.

            :param environment: Environment variables to send before the shell starts.

            :returns: The :class:`SshChannel`.
        """
        chan = self.connection.open_channel("session")
        if width_pixels or height_pixels:
            chan.request_pty(term=term, width=width, height=height, pixel_width=width_pixels,
                             pixel_height=height_pixels)
        else:
            chan.request_pty(term=term, width=width, height=height)
        if environment:
            chan.update_environment(environment)
        chan.request_shell()
        return chan

    def close(self):
        if self.transport:
            self.transport.close()
        return


class SshJumpedClient(SshClient):
    """
        An :class:`SshClient` whose connection runs over a "direct-tcpip" channel of a second client connected to a
        jump host.  Closing it also closes the jump host's client.  Both hosts' keys are verified, each with the
        host key policy of its own client.

        :param jump_client: The connected client of the jump host.
    """

    def __init__(self, jump_client: SshClient):
        super().__init__()
        self._jump_client = jump_client
        return

    @property
    def jump_client(self) -> SshClient:
        """
            The client connected to the jump host.
        """
        return self._jump_client

    def close(self):
        """
            Closes the connection to the target host and then the one to the jump host.
        """
        try:
            super().close()
        finally:
            self._jump_client.close()
        return
