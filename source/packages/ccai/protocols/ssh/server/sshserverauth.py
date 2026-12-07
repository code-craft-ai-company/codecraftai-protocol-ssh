"""
    .. module:: sshserverauth
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The server side of the SSH user authentication protocol (RFC 4252, RFC 4256).

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import logging

from typing import List, Optional, Sequence

from ccai.errors.exceptions import ProtocolError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshkeys import public_key_from_blob
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server.sshserverhandler import (
    AUTH_METHOD_KEYBOARD_INTERACTIVE,
    AUTH_METHOD_PASSWORD,
    AUTH_METHOD_PUBLICKEY,
    SUPPORTED_AUTH_METHODS,
    SshAuthResult,
    SshKeyboardInteractiveQuery,
)

logger = logging.getLogger(__name__)

SERVICE_USERAUTH = "ssh-userauth"
SERVICE_CONNECTION = "ssh-connection"

# The public key signature algorithms accepted for user authentication, most preferred first, and the key type
# each one belongs to.  "ssh-rsa" (SHA-1) only with the legacy opt-in.
PUBLICKEY_ALGORITHM_KEY_TYPES = {
    "ssh-ed25519": "ssh-ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
    "rsa-sha2-512": "ssh-rsa",
    "rsa-sha2-256": "ssh-rsa",
    "ssh-rsa": "ssh-rsa",
}
LEGACY_PUBLICKEY_ALGORITHMS = ("ssh-rsa",)

# The most keyboard-interactive prompts in one round; a handler asking for more is a programming error that is
# answered with a failure rather than sent.
MAX_KEYBOARD_INTERACTIVE_PROMPTS = 100

# The SSH_MSG_DISCONNECT descriptions.  They never repeat what the client sent.
DISCONNECT_TOO_MANY_FAILURES = "Too many authentication failures"


def accepted_publickey_algorithms(allow_legacy_algorithms: bool, disabled: Sequence[str]) -> List[str]:
    """
        :param allow_legacy_algorithms: Whether "ssh-rsa" (SHA-1) signatures are accepted.
        :param disabled: The algorithms disabled by the configuration ('pubkeys').

        :returns: The public key signature algorithms the server accepts, most preferred first.
    """
    rtnval = []
    for name in PUBLICKEY_ALGORITHM_KEY_TYPES:
        if name in LEGACY_PUBLICKEY_ALGORITHMS and allow_legacy_algorithms is not True:
            continue
        if name in disabled:
            continue
        rtnval.append(name)
    return rtnval


class SshServerAuthenticator:
    """
        Runs the user authentication protocol for one connection on its transport thread: the "ssh-userauth"
        service request, then SSH_MSG_USERAUTH_REQUEST messages until one succeeds or the attempts run out.
        Every decision is the handler's (:class:`SshServerHandler`); this class checks the protocol, verifies
        public key signatures over the session identifier and counts failures.
    """

    def __init__(self, connection, transport, handler, *, max_auth_attempts: int,
                 publickey_algorithms: Sequence[str]):
        """
            :param connection: The :class:`SshServerConnection`; told when the user is authenticated.
            :param transport: The connection's server-role :class:`SshTransport`.
            :param handler: The application's :class:`SshServerHandler`.
            :param max_auth_attempts: The failures allowed before the connection is dropped.
            :param publickey_algorithms: The accepted public key signature algorithms.
        """
        self.connection = connection
        self.transport = transport
        self.handler = handler
        self.max_auth_attempts = max_auth_attempts
        self.publickey_algorithms = list(publickey_algorithms)

        self.service_accepted = False
        self.authenticated = False
        self.username = None
        self.service = None
        self.failures = 0
        self._first_none_seen = False
        self._banner_sent = False
        # The prompt count of the keyboard-interactive round waiting for SSH_MSG_USERAUTH_INFO_RESPONSE, or None.
        self._pending_prompt_count = None
        return

    # ----------------------------------------------------------------------------------------------------------
    # Dispatch

    def dispatch_message(self, packet: SshPacket):
        """
            Handles a message that arrived before authentication succeeded (the transport handles its own).

            :param packet: The message, as read from the wire.

            :raises: ProtocolError for a malformed message, which ends the connection.
        """
        msg_id = packet.payload[0]
        packet._position = 1

        if msg_id == sshconstants.SSH_MSG_UNIMPLEMENTED:
            # Never answered (an answer could start an endless exchange with a peer that answers it too).
            logger.debug("The SSH client answered a message with SSH_MSG_UNIMPLEMENTED.")
            return

        if self._keys_in_effect() is not True:
            # Without strict key exchange the transport passes on messages that arrive before the first key
            # exchange has finished, still in the clear.  Nothing of the authentication protocol may run then
            # (a password would be checked before the session was encrypted); OpenSSH answers such messages with
            # SSH_MSG_UNIMPLEMENTED, and so does this server.
            logger.debug("Answering message %s before the first key exchange finished with SSH_MSG_UNIMPLEMENTED.",
                         msg_id)
            self.transport.send_unimplemented(packet)
            return

        if msg_id == sshconstants.SSH_MSG_SERVICE_REQUEST:
            self._handle_service_request(packet)
        elif msg_id == sshconstants.SSH_MSG_USERAUTH_REQUEST:
            self._handle_userauth_request(packet)
        elif msg_id == sshconstants.SSH_MSG_USERAUTH_INFO_RESPONSE:
            self._handle_info_response(packet)
        else:
            # A message this side does not expect now: messages of the connection protocol before authentication,
            # server-to-client authentication messages, unassigned numbers.  OpenSSH answers them with
            # SSH_MSG_UNIMPLEMENTED (RFC 4253 section 11.4); so does this server.
            logger.debug("Answering unexpected message %s with SSH_MSG_UNIMPLEMENTED.", msg_id)
            self.transport.send_unimplemented(packet)
        return

    def _keys_in_effect(self) -> bool:
        """
            :returns: True once the first key exchange has finished in both directions (the client's
                      SSH_MSG_NEWKEYS arrived), so messages from the client are encrypted and authenticated.
        """
        transport = self.transport
        rtnval = transport.session_id is not None and transport.kex_complete.is_set() and transport.kex_error is None
        return rtnval

    @staticmethod
    def _check_end(packet: SshPacket, message_name: str):
        """
            :raises: ProtocolError if bytes follow the last field.
        """
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH client's {} has {} unexpected trailing bytes.".format(
                message_name, len(packet.remaining)))
        return

    def _disconnect(self, reason: int, description: str):
        """
            Sends SSH_MSG_DISCONNECT and closes the connection.
        """
        logger.info("Disconnecting the SSH client: %s", description)
        self.transport.close(reason=reason, description=description)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Service request

    def _handle_service_request(self, packet: SshPacket):
        service = packet.get_string().decode("ascii", errors="replace")
        self._check_end(packet, "SSH_MSG_SERVICE_REQUEST")

        # A client may ask for "ssh-userauth" again before it has authenticated: paramiko does so before every
        # authentication attempt (its password to keyboard-interactive fallback, for one), and OpenSSH's server
        # accepts it each time.  Asking again changes no state: the username, the attempt count and the auth
        # timeout carry on.
        if service == SERVICE_USERAUTH and self.authenticated is False:
            self.service_accepted = True
            reply = SshPacket(sshconstants.SSH_MSG_SERVICE_ACCEPT)
            reply.add_string(SERVICE_USERAUTH)
            self.transport.send_packet(reply)
        else:
            # RFC 4253 section 10: a service that is not available is answered with a disconnect.
            self._disconnect(sshconstants.SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, "Service not available")
        return

    # ----------------------------------------------------------------------------------------------------------
    # USERAUTH_REQUEST

    def _handle_userauth_request(self, packet: SshPacket):
        if self.authenticated is True:
            # RFC 4252 section 5.1: requests after SSH_MSG_USERAUTH_SUCCESS are silently ignored.
            return

        if self.service_accepted is not True:
            raise ProtocolError("The SSH client sent SSH_MSG_USERAUTH_REQUEST before requesting 'ssh-userauth'.")

        username = packet.get_string().decode("utf-8")
        service = packet.get_string().decode("ascii")
        method = packet.get_string().decode("ascii")

        if self.username is None:
            self.username = username
            self.service = service
        elif username != self.username or service != self.service:
            # RFC 4252 section 5 lets the user name change, flushing the state; OpenSSH refuses the change and
            # disconnects, and this server interoperates with OpenSSH.
            self._disconnect(sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR, "Change of username or service not allowed")
            return

        if service != SERVICE_CONNECTION:
            self._disconnect(sshconstants.SSH_DISCONNECT_SERVICE_NOT_AVAILABLE, "Service not available")
            return

        self._send_banner_once()

        # RFC 4252 section 5: a new request aborts a method still in progress.
        self._pending_prompt_count = None

        allowed = method in self._allowed_methods()

        if method == "none":
            counted = self._first_none_seen
            self._first_none_seen = True
            self._send_failure(count=counted)
        elif allowed is not True:
            self._send_failure()
        elif method == AUTH_METHOD_PUBLICKEY:
            self._handle_publickey(packet)
        elif method == AUTH_METHOD_PASSWORD:
            self._handle_password(packet)
        else:
            self._handle_keyboard_interactive(packet)
        return

    def _allowed_methods(self) -> List[str]:
        """
            :returns: The handler's methods for the user that this server implements, in the handler's order.
        """
        offered = self.handler.get_allowed_auths(self.username)
        if isinstance(offered, str):
            offered = offered.split(",")

        rtnval = []
        for name in offered:
            name = name.strip()
            if name in SUPPORTED_AUTH_METHODS and name not in rtnval:
                rtnval.append(name)
        return rtnval

    def _send_banner_once(self):
        """
            Sends the handler's banner before the first answer (RFC 4252 section 5.4).
        """
        if self._banner_sent is False:
            self._banner_sent = True
            banner = self.handler.get_banner()
            if banner:
                pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_BANNER)
                pkt.add_string(banner)
                pkt.add_string("") # language tag
                self.transport.send_packet(pkt)
        return

    def _apply_result(self, result: SshAuthResult, method: str):
        """
            Answers the request with the handler's result.
        """
        if result == SshAuthResult.SUCCESS:
            self._send_success(method)
        elif result == SshAuthResult.PARTIAL_SUCCESS:
            self._send_failure(partial_success=True, count=False)
        else:
            self._send_failure()
        return

    def _send_success(self, method: str):
        self.authenticated = True
        self.transport.send_packet(SshPacket(sshconstants.SSH_MSG_USERAUTH_SUCCESS))
        logger.info("SSH user '%s' authenticated with '%s'.", self.username, method)
        self.connection.on_authenticated(self.username, method)
        return

    def _send_failure(self, partial_success: bool = False, count: bool = True):
        """
            Sends SSH_MSG_USERAUTH_FAILURE with the methods that may continue, or drops the connection once the
            failures reach the limit (as OpenSSH does, without a last failure message).

            :param partial_success: True when the method succeeded but more are required.
            :param count: Whether this failure counts against the limit.
        """
        if count is True:
            self.failures += 1
            if self.failures >= self.max_auth_attempts:
                self._disconnect(sshconstants.SSH_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE,
                                 DISCONNECT_TOO_MANY_FAILURES)
                return

        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_FAILURE)
        pkt.add_name_list(self._allowed_methods())
        pkt.add_boolean(partial_success)
        self.transport.send_packet(pkt)
        return

    # ----------------------------------------------------------------------------------------------------------
    # publickey (RFC 4252 section 7)

    def _handle_publickey(self, packet: SshPacket):
        has_signature = packet.get_boolean()
        algorithm = packet.get_string().decode("ascii")
        key_blob = packet.get_string()
        signature_blob = None
        if has_signature is True:
            signature_blob = packet.get_string()
        self._check_end(packet, "publickey SSH_MSG_USERAUTH_REQUEST")

        key = self._parse_offered_key(algorithm, key_blob)
        if key is None:
            self._send_failure()
            return

        self.connection.pending_restrictions = frozenset()
        result = self.handler.check_auth_publickey(self.username, key)
        acceptable = result in (SshAuthResult.SUCCESS, SshAuthResult.PARTIAL_SUCCESS)

        if has_signature is False:
            if acceptable is True:
                # The query step: the key would be accepted, so the client may sign with it.
                reply = SshPacket(sshconstants.SSH_MSG_USERAUTH_PK_OK)
                reply.add_string(algorithm)
                reply.add_string(key_blob)
                self.transport.send_packet(reply)
            else:
                self._send_failure()
            return

        if acceptable is not True or self._verify_publickey_signature(key, algorithm, key_blob, signature_blob) \
                is not True:
            self._send_failure()
            return

        # The authorized_keys restrictions of the key that authenticated (recorded by SshAuthorizedKeys.check
        # when the handler passes the connection) apply to the rest of the connection.
        self.connection.add_restrictions(self.connection.pending_restrictions)
        self._apply_result(result, AUTH_METHOD_PUBLICKEY)
        return

    def _parse_offered_key(self, algorithm: str, key_blob: bytes):
        """
            :returns: The offered key, or ``None`` if the algorithm is not accepted, the blob is malformed or the
                      blob's key type does not belong to the algorithm.
        """
        rtnval = None
        if algorithm in self.publickey_algorithms:
            try:
                key = public_key_from_blob(key_blob)
            except ValueError as key_err:
                logger.info("Refusing a malformed or unsupported public key: %s", key_err)
                key = None

            if key is not None and key.get_name() == PUBLICKEY_ALGORITHM_KEY_TYPES[algorithm]:
                rtnval = key
        return rtnval

    def _verify_publickey_signature(self, key, algorithm: str, key_blob: bytes, signature_blob: bytes) -> bool:
        """
            Verifies the client's signature over the session identifier and the request (RFC 4252 section 7):
            string session_id, byte SSH_MSG_USERAUTH_REQUEST, string user, string service, string "publickey",
            boolean TRUE, string algorithm, string key blob.

            :returns: True if the signature is valid and made with the requested algorithm.
        """
        signature = SshPacket(payload=bytes(signature_blob))
        try:
            signature_algorithm = signature.get_string().decode("ascii")
            raw_signature = signature.get_string()
            well_formed = len(signature.remaining) == 0
        except (IndexError, UnicodeDecodeError):
            # A malformed signature blob is simply not a valid signature.
            well_formed = False

        valid = False
        if well_formed is True and signature_algorithm == algorithm:
            signed = SshPacket()
            signed.add_string(self.transport.session_id)
            signed.add_byte(sshconstants.SSH_MSG_USERAUTH_REQUEST)
            signed.add_string(self.username)
            signed.add_string(self.service)
            signed.add_string(AUTH_METHOD_PUBLICKEY)
            signed.add_boolean(True)
            signed.add_string(algorithm)
            signed.add_string(key_blob)
            valid = key.verify(bytes(signed.payload), raw_signature, algorithm=algorithm)

        return valid

    # ----------------------------------------------------------------------------------------------------------
    # password (RFC 4252 section 8)

    def _handle_password(self, packet: SshPacket):
        change = packet.get_boolean()
        password = packet.get_string().decode("utf-8")
        new_password = None
        if change is True:
            new_password = packet.get_string().decode("utf-8")
        self._check_end(packet, "password SSH_MSG_USERAUTH_REQUEST")

        if change is True:
            result = self.handler.check_auth_password_change(self.username, password, new_password)
        else:
            result = self.handler.check_auth_password(self.username, password)
        # The secrets are not kept beyond the handler call.
        del password
        del new_password

        if result == SshAuthResult.PASSWORD_CHANGE_REQUIRED:
            prompt = self.handler.get_password_change_prompt(self.username)
            reply = SshPacket(sshconstants.SSH_MSG_USERAUTH_PASSWD_CHANGEREQ)
            reply.add_string(prompt)
            reply.add_string("") # language tag
            self.transport.send_packet(reply)
        else:
            self._apply_result(result, AUTH_METHOD_PASSWORD)
        return

    # ----------------------------------------------------------------------------------------------------------
    # keyboard-interactive (RFC 4256)

    def _handle_keyboard_interactive(self, packet: SshPacket):
        packet.get_string() # language tag (deprecated)
        submethods = packet.get_string().decode("utf-8")
        self._check_end(packet, "keyboard-interactive SSH_MSG_USERAUTH_REQUEST")

        answer = self.handler.start_auth_keyboard_interactive(self.username, submethods)
        self._answer_keyboard_interactive(answer)
        return

    def _handle_info_response(self, packet: SshPacket):
        if self._pending_prompt_count is None:
            # RFC 4256 section 3.4: a response the server did not ask for is a protocol error.
            raise ProtocolError("The SSH client sent SSH_MSG_USERAUTH_INFO_RESPONSE without a request.")

        expected_count = self._pending_prompt_count
        self._pending_prompt_count = None

        response_count = packet.get_uint32()
        if response_count != expected_count:
            # RFC 4256 section 3.4: a response count that does not match the prompts is answered with a failure.
            # Nothing is read for the count, so a huge one allocates nothing.
            logger.info("The SSH client sent %d keyboard-interactive responses for %d prompts.", response_count,
                        expected_count)
            self._send_failure()
            return

        responses = []
        for _ in range(response_count):
            responses.append(packet.get_string().decode("utf-8"))
        self._check_end(packet, "SSH_MSG_USERAUTH_INFO_RESPONSE")

        answer = self.handler.check_auth_keyboard_interactive(self.username, responses)
        # The answers are not kept beyond the handler call.
        del responses
        self._answer_keyboard_interactive(answer)
        return

    def _answer_keyboard_interactive(self, answer):
        """
            Sends the next round of questions, or the result.

            :param answer: An :class:`SshKeyboardInteractiveQuery` or an :class:`SshAuthResult`.
        """
        if isinstance(answer, SshKeyboardInteractiveQuery):
            if len(answer.prompts) > MAX_KEYBOARD_INTERACTIVE_PROMPTS:
                logger.error("The SSH server handler asked %d keyboard-interactive questions; at most %d are sent.",
                             len(answer.prompts), MAX_KEYBOARD_INTERACTIVE_PROMPTS)
                self._send_failure()
                return

            pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_INFO_REQUEST)
            pkt.add_string(answer.name)
            pkt.add_string(answer.instruction)
            pkt.add_string("") # language tag
            pkt.add_uint32(len(answer.prompts))
            for prompt, echo in answer.prompts:
                pkt.add_string(prompt)
                pkt.add_boolean(echo)
            self._pending_prompt_count = len(answer.prompts)
            self.transport.send_packet(pkt)
        else:
            if answer == SshAuthResult.PASSWORD_CHANGE_REQUIRED:
                answer = SshAuthResult.DENIED
            self._apply_result(answer, AUTH_METHOD_KEYBOARD_INTERACTIVE)
        return


def publickey_algorithm_key_type(algorithm: str) -> Optional[str]:
    """
        :param algorithm: A public key signature algorithm.

        :returns: The key type it belongs to, or ``None`` for an unknown algorithm.
    """
    rtnval = PUBLICKEY_ALGORITHM_KEY_TYPES.get(algorithm)
    return rtnval


__all__ = [
    "PUBLICKEY_ALGORITHM_KEY_TYPES",
    "SshServerAuthenticator",
    "accepted_publickey_algorithms",
    "publickey_algorithm_key_type",
]
