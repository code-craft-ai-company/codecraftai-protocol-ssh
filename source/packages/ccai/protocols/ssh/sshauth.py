"""
SSH Authentication Layer
"""
import logging
import os
import threading
import time
from ccai.errors.exceptions import SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket

logger = logging.getLogger(__name__)

# The number of seconds to wait for the server to answer a service or authentication request, unless the
# caller sets 'timeout' on the agent (SshClient.connect sets it from its 'auth_timeout').
DEFAULT_AUTH_TIMEOUT = 30

# How often, in seconds, a wait for the server's answer checks that the transport is still open.
AUTH_WAIT_POLL_INTERVAL = 1.0

# The signature algorithms tried for an RSA key, in order.  The SHA-2 signature (RFC 8332) is what current
# servers require (OpenSSH 8.8 and later refuse "ssh-rsa" signatures); the SHA-1 "ssh-rsa" signature is only
# tried afterwards, for servers that predate RFC 8332, and only when the caller opted in to the legacy SHA-1
# algorithms (allow_legacy_algorithms=True, MYT-221).  Every attempt counts against the server's limit of
# authentication attempts, so the list is kept to two.
RSA_PUBLICKEY_ALGORITHMS = ("rsa-sha2-256", "ssh-rsa")

# The public key signature algorithms that are only used after an opt-in to the legacy SHA-1 algorithms.
LEGACY_PUBLICKEY_ALGORITHMS = ("ssh-rsa",)

# The most prompts accepted in one keyboard-interactive SSH_MSG_USERAUTH_INFO_REQUEST (RFC 4256 section 3.2).
MAX_KEYBOARD_INTERACTIVE_PROMPTS = 100

class SshAuthError(Exception):
    """
        The server refused an authentication request, or authentication could not be completed.

        :param message: What failed.
        :param allowed_types: The methods the server said may continue (SSH_MSG_USERAUTH_FAILURE, RFC 4252
                              section 5.1), as paramiko's ``BadAuthenticationType.allowed_types``; empty when the
                              server did not say.
        :param partial_success: True when the method succeeded but the server requires a further one.
    """

    def __init__(self, message: str = "Authentication failed", allowed_types=None, partial_success: bool = False):
        super().__init__(message)
        self.allowed_types = list(allowed_types) if allowed_types is not None else []
        self.partial_success = partial_success
        return


class SshPasswordKeyboardInteractiveHandler:
    """
        The keyboard-interactive handler of the password fallback (RFC 4256): it answers the account password to a
        round with exactly one prompt that does not echo (the password prompt of a PAM stack), and an empty list to
        a round without prompts (some servers send one after the password).  Any other round, for example a
        one-time code or several questions, is refused with SshAuthError: the password is never sent as the answer
        to a question it does not belong to.  Its ``repr`` never shows the password.

        :param password: The account password the caller gave to :meth:`SshClient.connect`.
    """

    def __init__(self, password: str):
        self._password = password
        return

    def __call__(self, title: str, instructions: str, prompts: list) -> list:
        if len(prompts) == 0:
            rtnval = []
        elif len(prompts) == 1 and prompts[0][1] is False:
            rtnval = [self._password]
        else:
            # The prompt texts come from the server and are not quoted; the count and the echo flags are enough.
            err_msg = ("The server's keyboard-interactive round has {} prompt(s) (echo: {}); the password fallback "
                       "answers only a single prompt that does not echo.  Pass keyboard_interactive_handler= to "
                       "answer other questions.").format(len(prompts), [echo for _, echo in prompts])
            raise SshAuthError(err_msg)
        return rtnval

    def __repr__(self) -> str:
        return "SshPasswordKeyboardInteractiveHandler(password=<redacted>)"

class SshAuthAgent:
    """
    Handles Client-side User Authentication.
    """
    def __init__(self, transport):
        self.transport = transport
        self.username = None
        self.service = "ssh-connection"
        self.auth_methods = []
        self.authenticated = False
        self.event = threading.Event()
        self.service_accepted = threading.Event()
        self.last_exception = None
        # True when the last SSH_MSG_USERAUTH_FAILURE said the method succeeded but the server requires
        # further methods (RFC 4252 section 5.1 'partial success').
        self.partial_success = False
        # The number of seconds to wait for the server to answer each request.
        self.timeout = DEFAULT_AUTH_TIMEOUT
        # Public key signature algorithms that must not be used (paramiko's disabled_algorithms['pubkeys']).
        self.disabled_pubkey_algorithms = ()
        # True when the caller opted in to the legacy SHA-1 "ssh-rsa" signature for an old server.
        self.allow_legacy_algorithms = False
        # Keyboard-interactive (RFC 4256): True while authenticate_keyboard_interactive() runs, and the
        # server's latest SSH_MSG_USERAUTH_INFO_REQUEST as (title, instructions, prompts) until it is answered.
        self._keyboard_interactive_active = False
        self._info_request = None
        # The text of the server's SSH_MSG_USERAUTH_BANNER (RFC 4252 section 5.4), or None if it sent none; also
        # recorded on the transport for SshTransport.get_banner() (paramiko's Transport.get_banner()).
        self.banner = None

    def request_userauth_service(self):
        """
        Request the 'ssh-userauth' service and block until the server accepts it.

        RFC 4252 requires the client to send SSH_MSG_SERVICE_REQUEST for
        'ssh-userauth' and receive SSH_MSG_SERVICE_ACCEPT before any
        SSH_MSG_USERAUTH_REQUEST. This is sent once per connection.
        """
        if self.service_accepted.is_set():
            return

        pkt = SshPacket(sshconstants.SSH_MSG_SERVICE_REQUEST)
        pkt.add_string("ssh-userauth")
        self.transport.send_packet(pkt)

        accepted = self._wait_for_event(self.service_accepted)
        if not accepted:
            raise SshAuthError("Timed out waiting for SERVICE_ACCEPT (ssh-userauth)")
        return

    def _wait_for_event(self, event: threading.Event) -> bool:
        """
            Waits for the server's answer for up to ``timeout`` seconds, and stops waiting as soon as the
            transport closes: a server that drops the connection instead of answering (for example after too
            many authentication attempts) must not cost the caller the whole timeout.

            :param event: The event the reader thread sets when the answer arrives.

            :returns: True if the event was set, False if the timeout expired.
            :raises: ConnectionError if the transport closed while waiting.
        """
        wait_start = time.monotonic()

        answered = event.is_set()
        while answered is not True:
            if self.transport.active is False:
                err_msg_lines = [
                    "The SSH transport closed while waiting for the server to answer an authentication request.",
                    "CAUSE: {}".format(getattr(self.transport, "close_error", None)),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                raise ConnectionError(err_msg)

            remaining = self.timeout - (time.monotonic() - wait_start)
            if remaining <= 0:
                break

            wait_time = AUTH_WAIT_POLL_INTERVAL
            if remaining < wait_time:
                wait_time = remaining

            answered = event.wait(timeout=wait_time)

        return answered

    def authenticate_none(self, username: str):
        """
        Attempt 'none' authentication to get list of allowed methods.
        """
        self.username = username
        self.request_userauth_service()
        self._send_auth_request("none")
        self._wait_for_response()
        return self.auth_methods

    def authenticate_password(self, username: str, password: str):
        """
        Attempt password authentication.
        """
        self.username = username
        self.request_userauth_service()
        self._send_auth_request("password", password=password)
        self._wait_for_response()
        return

    def authenticate_publickey(self, username: str, key):
        """
            Attempt public key authentication (RFC 4252 section 7) with a private key.

            The request carries a signature, made with the private key, over the session identifier followed by
            the request itself, which proves possession of the key for this connection only.

            :param username: The name of the user to authenticate as.
            :param key: The private key, an :class:`SshRSAKey` or :class:`SshEd25519Key`.

            :raises: SshAuthError if the server does not accept the key, TimeoutError if it does not answer.
        """
        self.username = username
        self.request_userauth_service()

        session_id = self.transport.session_id
        if session_id is None:
            err_msg = "Public key authentication needs the session identifier of a completed key exchange."
            raise SshAuthError(err_msg)

        key_blob = bytes(key.as_bytes())

        key_type = key.get_name()
        if key_type == "ssh-rsa":
            candidates = RSA_PUBLICKEY_ALGORITHMS
        else:
            candidates = (key_type,)
        if self.allow_legacy_algorithms is not True:
            candidates = [name for name in candidates if name not in LEGACY_PUBLICKEY_ALGORITHMS]
        algorithms = [name for name in candidates if name not in self.disabled_pubkey_algorithms]

        if len(algorithms) == 0:
            err_msg = "Every public key signature algorithm of a '{}' key has been disabled.".format(key_type)
            raise SshAuthError(err_msg)

        last_error = None
        for algorithm in algorithms:
            pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
            pkt.add_string(self.username)
            pkt.add_string(self.service)
            pkt.add_string("publickey")
            pkt.add_boolean(True) # A signature follows
            pkt.add_string(algorithm)
            pkt.add_string(key_blob)

            # The signed data is the session identifier, as a string, followed by the request up to here.
            signed_data = SshPacket()
            signed_data.add_string(session_id)
            signed_data.add_bytes(pkt.to_bytes())

            signature = key.sign(bytes(signed_data.payload), algorithm=algorithm)

            signature_blob = SshPacket()
            signature_blob.add_string(algorithm)
            signature_blob.add_string(signature)
            pkt.add_string(bytes(signature_blob.payload))

            self.event.clear()
            self.transport.send_packet(pkt)

            answered = self._wait_for_event(self.event)
            if answered is not True:
                raise TimeoutError("Auth request timed out")

            if self.authenticated is True:
                last_error = None
                break

            last_error = self.last_exception
            if self.partial_success is True:
                # The key was accepted; a different algorithm would not change what the server still wants.
                break

        if last_error is not None:
            raise last_error

        if self.authenticated is not True:
            raise SshAuthError("Authentication failed")
        return

    def authenticate_keyboard_interactive(self, username: str, handler, submethods: str = ""):
        """
            Attempt keyboard-interactive authentication (RFC 4256).  The server sends zero or more
            SSH_MSG_USERAUTH_INFO_REQUEST messages; each is answered with the responses ``handler`` returns.

            :param username: The name of the user to authenticate as.
            :param handler: A callable ``handler(title, instructions, prompts)`` where ``prompts`` is a list of
                            ``(prompt, echo)`` tuples; it returns a list with one response string per prompt.
                            This is the signature of paramiko's ``auth_interactive`` handler.
            :param submethods: The submethods hint for the server (RFC 4256 section 3.1), usually empty.

            :raises: SshAuthError if the server refuses, TimeoutError if it does not answer.
        """
        self.username = username
        self.request_userauth_service()

        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        pkt.add_string(self.username)
        pkt.add_string(self.service)
        pkt.add_string("keyboard-interactive")
        pkt.add_string("") # language tag (deprecated)
        pkt.add_string(submethods)

        self._info_request = None
        self._keyboard_interactive_active = True
        try:
            self.event.clear()
            self.transport.send_packet(pkt)

            while True:
                answered = self._wait_for_event(self.event)
                if answered is not True:
                    raise TimeoutError("Auth request timed out")

                info_request = self._info_request
                if info_request is None:
                    # SSH_MSG_USERAUTH_SUCCESS or SSH_MSG_USERAUTH_FAILURE.
                    break

                self._info_request = None
                title, instructions, prompts = info_request
                responses = list(handler(title, instructions, prompts))
                if len(responses) != len(prompts):
                    err_msg = "The keyboard-interactive handler returned {} responses for {} prompts.".format(
                        len(responses), len(prompts))
                    raise SshAuthError(err_msg)
                for response in responses:
                    if not isinstance(response, (str, bytes)):
                        # The answers are secrets: only their type is named.
                        err_msg = "The keyboard-interactive handler returned a '{}' response; each must be a " \
                                  "'str'.".format(type(response).__name__)
                        raise SemanticError(err_msg)

                reply = SshPacket(sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE)
                reply.add_uint32(len(responses))
                for response in responses:
                    reply.add_string(response)

                self.event.clear()
                self.transport.send_packet(reply)
        finally:
            self._keyboard_interactive_active = False

        if self.authenticated is not True:
            if self.last_exception is not None:
                raise self.last_exception
            raise SshAuthError("Authentication failed")
        return

    def _handle_info_request(self, packet: SshPacket):
        """
            Records an SSH_MSG_USERAUTH_INFO_REQUEST (RFC 4256 section 3.2) for the waiting
            :meth:`authenticate_keyboard_interactive` and wakes it.

            :param packet: The message, positioned after its message number.
        """
        title = packet.get_string().decode('utf-8', errors='replace')
        instructions = packet.get_string().decode('utf-8', errors='replace')
        packet.get_string() # language tag
        prompt_count = packet.get_uint32()
        if prompt_count > MAX_KEYBOARD_INTERACTIVE_PROMPTS:
            raise SshAuthError("The server sent {} keyboard-interactive prompts; at most {} are accepted.".format(
                prompt_count, MAX_KEYBOARD_INTERACTIVE_PROMPTS))

        prompts = []
        for _ in range(prompt_count):
            prompt = packet.get_string().decode('utf-8', errors='replace')
            echo = packet.get_boolean()
            prompts.append((prompt, echo))

        self._info_request = (title, instructions, prompts)
        self.event.set()
        return

    def _send_auth_request(self, method: str, password: str = None):
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        pkt.add_string(self.username)
        pkt.add_string(self.service)
        pkt.add_string(method)

        if method == "password":
            pkt.add_boolean(False) # Change password?
            pkt.add_string(password)

        self.event.clear()
        self.transport.send_packet(pkt)
        return

    def dispatch_message(self, packet: SshPacket):
        """
        Called by the transport when an auth-related packet is received.
        """
        if not packet.payload:
            return

        msg_id = packet.get_byte()
        if msg_id == sshconstants.SSH_MSG_SERVICE_ACCEPT:
            self.service_accepted.set()
        elif msg_id == sshconstants.SSH_MSG_USERAUTH_SUCCESS:
            self.authenticated = True
            self.event.set()
        elif msg_id == sshconstants.SSH_MSG_USERAUTH_FAILURE:
            # Parse allowed methods
            methods = packet.get_name_list()
            partial_success = packet.get_boolean()
            self.auth_methods = methods
            self.authenticated = False
            self.partial_success = partial_success
            if partial_success is True:
                self.last_exception = SshAuthError(
                    f"Authentication succeeded partially; the server requires a further method. Allowed: {methods}",
                    allowed_types=methods, partial_success=True)
            else:
                self.last_exception = SshAuthError(f"Authentication failed. Allowed: {methods}",
                                                   allowed_types=methods)
            self.event.set()
        elif msg_id == sshconstants.SSH_MSG_USERAUTH_BANNER:
            # RFC 4252 section 5.4 says UTF-8, but a server that sends other bytes must not end the connection
            # (UnicodeDecodeError on the reader thread did), so undecodable bytes are replaced.
            banner = packet.get_string().decode('utf-8', errors='replace')
            self.banner = banner
            self.transport.banner = banner
            logger.info(f"Auth Banner: {banner}")
        elif msg_id == sshconstants.SSH_MSG_USERAUTH_INFO_REQUEST and self._keyboard_interactive_active is True:
            # Number 60 is method specific; it is an INFO_REQUEST only during keyboard-interactive.
            self._handle_info_request(packet)
        else:
            logger.warning(f"Unknown auth packet: {msg_id}")
        return

    def _wait_for_response(self):
        self._wait_for_event(self.event)
        if not self.event.is_set():
             raise TimeoutError("Auth request timed out")
        if not self.authenticated:
             if self.last_exception:
                 raise self.last_exception
             raise SshAuthError("Authentication failed")
        return
