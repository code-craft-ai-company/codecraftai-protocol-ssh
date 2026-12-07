"""
    .. module:: sshagentclient
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: A client of the ssh-agent protocol, for public key authentication with the keys an agent holds.

    The agent is reached through ``SSH_AUTH_SOCK``: an AF_UNIX socket on POSIX, a named pipe (``\\\\.\\pipe\\...``)
    on Windows, where the OpenSSH agent listens on ``\\\\.\\pipe\\openssh-ssh-agent``.  Only the two requests public
    key authentication needs are implemented (draft-miller-ssh-agent sections 4.4 and 4.5): list the identities and
    sign with one.  The private keys never leave the agent; nothing this module logs or raises carries key material,
    the data to sign or a signature.
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import hashlib
import base64
import logging
import os
import socket
import struct
import threading

from typing import List, Optional

from ccai.errors.exceptions import ProtocolError

from ccai.protocols.ssh.sshpacket import SshPacket

logger = logging.getLogger(__name__)

# The environment variable that names the agent's socket.
SSH_AUTH_SOCK_VARIABLE = "SSH_AUTH_SOCK"

# The named pipe the Windows OpenSSH agent service listens on, used on Windows when SSH_AUTH_SOCK is not set.
WINDOWS_AGENT_PIPE = r"\\.\pipe\openssh-ssh-agent"

# The message numbers of the agent protocol (draft-miller-ssh-agent section 5.1).
SSH_AGENT_FAILURE = 5
SSH_AGENTC_REQUEST_IDENTITIES = 11
SSH_AGENT_IDENTITIES_ANSWER = 12
SSH_AGENTC_SIGN_REQUEST = 13
SSH_AGENT_SIGN_RESPONSE = 14

# The flags of a sign request that select the SHA-2 signatures of an RSA key (section 5.3).
SSH_AGENT_RSA_SHA2_256 = 0x02
SSH_AGENT_RSA_SHA2_512 = 0x04
RSA_SIGNATURE_FLAGS = {
    "ssh-rsa": 0,
    "rsa-sha2-256": SSH_AGENT_RSA_SHA2_256,
    "rsa-sha2-512": SSH_AGENT_RSA_SHA2_512,
}

# The bounds OpenSSH's agent client applies: the largest message (AGENT_MAX_LEN) and the most identities
# (MAX_AGENT_IDENTITIES).  A larger length field is refused before anything is allocated for it.
MAX_AGENT_MESSAGE_LENGTH = 256 * 1024
MAX_AGENT_IDENTITIES = 2048

# The seconds a request waits for the agent's answer when the caller gives no timeout.
DEFAULT_AGENT_TIMEOUT = 30.0

# The key types this client can authenticate with; an agent's other keys (certificates, security keys) are skipped.
SUPPORTED_AGENT_KEY_TYPES = ("ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                             "ecdsa-sha2-nistp521")


class SshAgentError(Exception):
    """
        The ssh-agent could not be reached, refused a request (SSH_AGENT_FAILURE) or sent a malformed answer.
    """


def is_windows_pipe_path(path: str) -> bool:
    """
        :returns: True if ``path`` names a Windows named pipe (``\\\\.\\pipe\\...`` or ``//./pipe/...``), which is how
                  the Windows OpenSSH agent is reached, rather than a Unix socket.
    """
    rtnval = path.startswith("\\\\.\\pipe\\") or path.startswith("//./pipe/")
    return rtnval


def default_agent_path() -> Optional[str]:
    """
        :returns: The agent socket from ``SSH_AUTH_SOCK``; on Windows the OpenSSH agent's pipe when the variable is
                  not set; otherwise ``None``.
    """
    rtnval = os.environ.get(SSH_AUTH_SOCK_VARIABLE)
    if not rtnval:
        rtnval = None
        if os.name == "nt":
            rtnval = WINDOWS_AGENT_PIPE
    return rtnval


class SshAgentKey:
    """
        A public key an agent holds, usable as the ``key`` of :meth:`SshAuthAgent.authenticate_publickey`: it has
        ``get_name()``, ``as_bytes()`` and ``sign(data, algorithm)``, and the agent makes the signature.  Its
        ``repr`` shows the key type and the SHA-256 fingerprint only.
    """

    def __init__(self, agent: "SshAgentClient", key_blob: bytes, comment: str):
        self._agent = agent
        self._blob = bytes(key_blob)
        self.comment = comment
        name_packet = SshPacket(payload=self._blob)
        self._name = name_packet.get_string().decode("ascii", errors="replace")
        return

    def get_name(self) -> str:
        """
            :returns: The key type, for example ``ssh-ed25519``.
        """
        return self._name

    def as_bytes(self) -> bytes:
        """
            :returns: The public key blob.
        """
        return self._blob

    def get_fingerprint(self) -> str:
        """
            :returns: The OpenSSH style SHA-256 fingerprint, ``SHA256:...``.
        """
        digest = hashlib.sha256(self._blob).digest()
        rtnval = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
        return rtnval

    def sign(self, data: bytes, algorithm: Optional[str] = None) -> bytes:
        """
            Asks the agent to sign ``data``.

            :param data: The data to sign.
            :param algorithm: The signature algorithm, for an RSA key ``rsa-sha2-256``, ``rsa-sha2-512`` or
                              ``ssh-rsa``; ``None`` for the key type's own.

            :returns: The raw signature (the inner string of the agent's signature blob), as the private key
                      classes of :mod:`sshkeys` return it.
            :raises: SshAgentError if the agent refuses or answers with another algorithm.
        """
        if algorithm is None:
            algorithm = self._name
        flags = 0
        if self._name == "ssh-rsa":
            if algorithm not in RSA_SIGNATURE_FLAGS:
                raise SshAgentError("'{}' is not a signature algorithm of an RSA key.".format(algorithm))
            flags = RSA_SIGNATURE_FLAGS[algorithm]
        elif algorithm != self._name:
            raise SshAgentError("'{}' is not a signature algorithm of a '{}' key.".format(algorithm, self._name))

        rtnval = self._agent.sign(self._blob, data, flags, algorithm)
        return rtnval

    def __repr__(self) -> str:
        rtnval = "SshAgentKey({}, {})".format(self._name, self.get_fingerprint())
        return rtnval


class SshAgentClient:
    """
        A connection to an ssh-agent.  One request is in flight at a time; the methods may be called from any
        thread.

        :param path: The agent socket or pipe; ``None`` for :func:`default_agent_path`.
        :param timeout: The seconds to wait for the agent to answer each request.
    """

    def __init__(self, path: Optional[str] = None, timeout: Optional[float] = DEFAULT_AGENT_TIMEOUT):
        self.path = path if path is not None else default_agent_path()
        self.timeout = timeout
        self._sock = None
        self._pipe = None
        self._lock = threading.Lock()
        return

    def connect(self):
        """
            Connects to the agent.

            :raises: SshAgentError if no agent is configured or it cannot be reached.
        """
        if self.path is None:
            raise SshAgentError("No ssh-agent is configured: the SSH_AUTH_SOCK environment variable is not set.")

        try:
            if is_windows_pipe_path(self.path):
                # Windows OpenSSH agent: a named pipe opened as a file.
                self._pipe = self._open_pipe(self.path)
            else:
                if not hasattr(socket, "AF_UNIX"):
                    raise SshAgentError("SSH_AUTH_SOCK names a Unix socket, which this platform does not support.")
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    sock.settimeout(self.timeout)
                    sock.connect(self.path)
                except BaseException:
                    sock.close()
                    raise
                self._sock = sock
        except OSError as conn_err:
            raise SshAgentError("The ssh-agent at SSH_AUTH_SOCK cannot be reached: {}".format(
                conn_err.strerror or type(conn_err).__name__)) from conn_err
        return

    @staticmethod
    def _open_pipe(path: str):
        """
            Opens the Windows OpenSSH agent's named pipe (for example ``\\\\.\\pipe\\openssh-ssh-agent``) as an
            unbuffered binary file for reading and writing, as Win32-OpenSSH's own clients do.  A pipe read is not
            bounded by ``timeout`` (only a socket read is).

            :param path: The pipe path.

            :returns: The raw file object.
            :raises: OSError if the pipe does not exist (the agent service is not running) or cannot be opened.
        """
        rtnval = open(path, "r+b", buffering=0)
        return rtnval

    def close(self):
        """
            Closes the connection to the agent.  Safe to call more than once.
        """
        sock, self._sock = self._sock, None
        pipe, self._pipe = self._pipe, None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                # The agent may already have closed its end.
                pass
            sock.close()
        if pipe is not None:
            pipe.close()
        return

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def get_keys(self) -> List[SshAgentKey]:
        """
            Lists the agent's keys (SSH_AGENTC_REQUEST_IDENTITIES).  Keys of a type this client cannot authenticate
            with are left out.

            :returns: The keys, in the agent's order.
            :raises: SshAgentError, ProtocolError for a malformed answer.
        """
        reply_type, reply = self._request(bytes([SSH_AGENTC_REQUEST_IDENTITIES]))
        if reply_type != SSH_AGENT_IDENTITIES_ANSWER:
            raise SshAgentError("The ssh-agent refused to list its keys (answer type {}).".format(reply_type))

        rtnval = []
        try:
            count = reply.get_uint32()
            if count > MAX_AGENT_IDENTITIES:
                raise ProtocolError("The ssh-agent lists {} keys; at most {} are accepted.".format(
                    count, MAX_AGENT_IDENTITIES))
            for _ in range(count):
                key_blob = reply.get_string()
                comment = reply.get_string().decode("utf-8", errors="replace")
                key = SshAgentKey(self, key_blob, comment)
                if key.get_name() in SUPPORTED_AGENT_KEY_TYPES:
                    rtnval.append(key)
                else:
                    logger.debug("Skipping an ssh-agent key of unsupported type %r.", key.get_name())
        except (IndexError, struct.error) as parse_err:
            raise ProtocolError("The ssh-agent's list of keys is truncated.") from parse_err

        if len(reply.remaining) != 0:
            raise ProtocolError("The ssh-agent's list of keys has {} trailing bytes.".format(len(reply.remaining)))
        return rtnval

    def sign(self, key_blob: bytes, data: bytes, flags: int, algorithm: str) -> bytes:
        """
            Asks the agent to sign ``data`` with the key ``key_blob`` (SSH_AGENTC_SIGN_REQUEST).

            :param key_blob: The public key blob of one of the agent's keys.
            :param data: The data to sign.
            :param flags: The sign request flags (SSH_AGENT_RSA_SHA2_256 / _512 for an RSA key).
            :param algorithm: The signature algorithm expected in the answer.

            :returns: The raw signature, without the algorithm name.
            :raises: SshAgentError if the agent refuses or signs with another algorithm, ProtocolError for a
                     malformed answer.
        """
        request = SshPacket()
        request.add_byte(SSH_AGENTC_SIGN_REQUEST)
        request.add_string(key_blob)
        request.add_string(data)
        request.add_uint32(flags)

        reply_type, reply = self._request(bytes(request.payload))
        if reply_type != SSH_AGENT_SIGN_RESPONSE:
            raise SshAgentError("The ssh-agent refused to sign with the key (answer type {}).".format(reply_type))

        try:
            signature_blob = reply.get_string()
            blob = SshPacket(payload=signature_blob)
            signed_algorithm = blob.get_string().decode("ascii", errors="replace")
            signature = blob.get_string()
        except (IndexError, struct.error) as parse_err:
            raise ProtocolError("The ssh-agent's signature is truncated.") from parse_err
        if len(reply.remaining) != 0 or len(blob.remaining) != 0:
            raise ProtocolError("The ssh-agent's signature has trailing bytes.")
        if signed_algorithm != algorithm:
            raise SshAgentError("The ssh-agent signed with '{}' instead of '{}'.".format(signed_algorithm[:64],
                                                                                        algorithm))
        return signature

    def _request(self, message: bytes) -> tuple:
        """
            Sends one request and reads its answer.

            :param message: The request: its message number followed by its fields.

            :returns: ``(answer type, SshPacket of the answer's fields)``.
            :raises: SshAgentError if the agent is not connected, closes the connection or does not answer in
                     time; ProtocolError for an empty or oversized answer.
        """
        with self._lock:
            if self._sock is None and self._pipe is None:
                raise SshAgentError("The ssh-agent client is not connected.")
            try:
                self._write(struct.pack(">I", len(message)) + message)
                length = struct.unpack(">I", self._read_exactly(4))[0]
                if length == 0 or length > MAX_AGENT_MESSAGE_LENGTH:
                    raise ProtocolError("The ssh-agent sent an answer of {} bytes; 1 to {} are accepted.".format(
                        length, MAX_AGENT_MESSAGE_LENGTH))
                answer = self._read_exactly(length)
            except socket.timeout as timeout_err:
                raise SshAgentError("The ssh-agent did not answer within {} seconds.".format(
                    self.timeout)) from timeout_err
            except OSError as io_err:
                raise SshAgentError("The connection to the ssh-agent failed: {}".format(
                    io_err.strerror or type(io_err).__name__)) from io_err

        rtnval = (answer[0], SshPacket(payload=answer[1:]))
        return rtnval

    def _write(self, data: bytes):
        if self._sock is not None:
            self._sock.sendall(data)
        else:
            # A raw file write may take only part of the data.
            view = memoryview(data)
            while len(view) > 0:
                written = self._pipe.write(view)
                if written is None or written <= 0:
                    raise SshAgentError("The ssh-agent stopped reading its pipe.")
                view = view[written:]
            self._pipe.flush()
        return

    def _read_exactly(self, length: int) -> bytes:
        data = bytearray()
        while len(data) < length:
            if self._sock is not None:
                chunk = self._sock.recv(length - len(data))
            else:
                chunk = self._pipe.read(length - len(data))
            if not chunk:
                raise SshAgentError("The ssh-agent closed the connection during a request.")
            data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def __repr__(self) -> str:
        rtnval = "SshAgentClient(path={!r}, connected={})".format(self.path, self._sock is not None or
                                                                  self._pipe is not None)
        return rtnval
