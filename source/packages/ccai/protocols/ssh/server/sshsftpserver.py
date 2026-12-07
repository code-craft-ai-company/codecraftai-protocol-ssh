"""
    .. module:: sshsftpserver
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The SFTP version 3 subsystem of the embedded SSH server (draft-ietf-secsh-filexfer-02, with the
                   OpenSSH behaviour and extensions OpenSSH clients rely on).  It frames, bounds and parses every
                   request, keeps the session's handles, and passes each operation to an :class:`SshSftpHandler`.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import dataclasses
import logging
import struct

from typing import Dict, List, Optional, Tuple

from ccai.errors.exceptions import SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server.sshsftphandler import (
    SFTP_EXT_FSTATVFS,
    SFTP_EXT_FSYNC,
    SFTP_EXT_HARDLINK,
    SFTP_EXT_POSIX_RENAME,
    SFTP_EXT_STATVFS,
    SFTP_HANDLER_EXTENSIONS,
    STATUS_MESSAGES,
    SshSftpAttributes,
    SshSftpDirectory,
    SshSftpError,
    SshSftpFile,
    SshSftpHandler,
    SshSftpName,
    SshSftpVfsStats,
    sftp_status_from_os_error,
)

logger = logging.getLogger(__name__)

#: The SFTP protocol version the server speaks.
SFTP_PROTOCOL_VERSION = 3

#: The subsystem name of SFTP (RFC 4254 section 6.5).
SFTP_SUBSYSTEM_NAME = "sftp"

#: OpenSSH's limits extension (PROTOCOL section 4.8); the server answers it itself.
SFTP_EXT_LIMITS = "limits@openssh.com"

# The version string each offered extension is announced with in SSH_FXP_VERSION (OpenSSH PROTOCOL section 4).
SFTP_EXTENSION_VERSIONS = {
    SFTP_EXT_POSIX_RENAME: "1",
    SFTP_EXT_STATVFS: "2",
    SFTP_EXT_FSTATVFS: "2",
    SFTP_EXT_HARDLINK: "1",
    SFTP_EXT_FSYNC: "1",
    SFTP_EXT_LIMITS: "1",
}

# The defaults follow OpenSSH's sftp-server: SFTP_MAX_MSG_LENGTH (256 KiB) and a read length 1 KiB below it.
DEFAULT_SFTP_MAX_HANDLES = 64
DEFAULT_SFTP_MAX_PACKET_LENGTH = 256 * 1024
DEFAULT_SFTP_MAX_READ_LENGTH = DEFAULT_SFTP_MAX_PACKET_LENGTH - 1024
# draft-ietf-secsh-filexfer-02 section 3: every implementation must accept packets of 34000 bytes.
MIN_SFTP_PACKET_LENGTH = 34000
MAX_SFTP_PACKET_LENGTH = 16 * 1024 * 1024
# The room a reply keeps for its own header below the packet limit (OpenSSH reserves the same).
SFTP_REPLY_HEADROOM = 1024

# A handle string is at most 256 bytes (draft section 3.2); the server's are 8 bytes.
MAX_HANDLE_LENGTH = 256
# The most entries one SSH_FXP_NAME reply carries (OpenSSH sends up to 100).
READDIR_MAX_ENTRIES = 100

# Requests (after SSH_FXP_INIT) by message number, for logs.
_MESSAGE_NAMES = {
    sshconstants.SSH_FXP_INIT: "INIT", sshconstants.SSH_FXP_OPEN: "OPEN", sshconstants.SSH_FXP_CLOSE: "CLOSE",
    sshconstants.SSH_FXP_READ: "READ", sshconstants.SSH_FXP_WRITE: "WRITE", sshconstants.SSH_FXP_LSTAT: "LSTAT",
    sshconstants.SSH_FXP_FSTAT: "FSTAT", sshconstants.SSH_FXP_SETSTAT: "SETSTAT",
    sshconstants.SSH_FXP_FSETSTAT: "FSETSTAT", sshconstants.SSH_FXP_OPENDIR: "OPENDIR",
    sshconstants.SSH_FXP_READDIR: "READDIR", sshconstants.SSH_FXP_REMOVE: "REMOVE",
    sshconstants.SSH_FXP_MKDIR: "MKDIR", sshconstants.SSH_FXP_RMDIR: "RMDIR",
    sshconstants.SSH_FXP_REALPATH: "REALPATH", sshconstants.SSH_FXP_STAT: "STAT",
    sshconstants.SSH_FXP_RENAME: "RENAME", sshconstants.SSH_FXP_READLINK: "READLINK",
    sshconstants.SSH_FXP_SYMLINK: "SYMLINK", sshconstants.SSH_FXP_EXTENDED: "EXTENDED",
}


@dataclasses.dataclass(frozen=True)
class SshSftpLimits:
    """
        The bounds of one SFTP session (from :class:`SshServerConfig`): open handles, the largest request or
        reply, and the largest READ answered (longer READs are answered short, as OpenSSH does).
    """
    max_handles: int = DEFAULT_SFTP_MAX_HANDLES
    max_packet_length: int = DEFAULT_SFTP_MAX_PACKET_LENGTH
    max_read_length: int = DEFAULT_SFTP_MAX_READ_LENGTH


DEFAULT_SFTP_LIMITS = SshSftpLimits()


class SftpBadMessage(Exception):
    """
        A request is malformed (truncated, trailing bytes, a count larger than its data, a NUL in a path): it is
        answered with SSH_FX_BAD_MESSAGE and the session goes on.
    """


class _EndSession(Exception):
    """
        The session cannot go on (framing lost, protocol order violated, the channel failed); it ends quietly.
    """


@dataclasses.dataclass
class _OpenHandle:
    kind: str  # "file" or "dir"
    target: object
    path: str
    # Directory entries read from the handler but not yet sent (a reply is bounded in size).
    pending: List[SshSftpName] = dataclasses.field(default_factory=list)


def decode_attributes(packet: SshPacket) -> SshSftpAttributes:
    """
        Parses an ATTRS structure (draft section 5).  Flag bits the version does not define carry no data and are
        ignored, as OpenSSH does.

        :raises: SftpBadMessage if it is truncated or its extended count is larger than its data.
    """
    try:
        flags = packet.get_uint32()
        attributes = SshSftpAttributes()
        if flags & sshconstants.SSH_FILEXFER_ATTR_SIZE:
            attributes.size = packet.get_uint64()
        if flags & sshconstants.SSH_FILEXFER_ATTR_UIDGID:
            attributes.uid = packet.get_uint32()
            attributes.gid = packet.get_uint32()
        if flags & sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS:
            attributes.permissions = packet.get_uint32()
        if flags & sshconstants.SSH_FILEXFER_ATTR_ACMODTIME:
            attributes.atime = packet.get_uint32()
            attributes.mtime = packet.get_uint32()
        if flags & sshconstants.SSH_FILEXFER_ATTR_EXTENDED:
            count = packet.get_uint32()
            # Each pair is at least two empty strings (8 bytes): bound the count before looping on it.
            if count > len(packet.remaining) // 8:
                raise SftpBadMessage("extended attribute count {} exceeds the request".format(count))
            for _ in range(count):
                attributes.extended.append((packet.get_string(), packet.get_string()))
    except IndexError as parse_err:
        raise SftpBadMessage("truncated attributes") from parse_err
    return attributes


def encode_attributes(attributes: Optional[SshSftpAttributes]) -> bytes:
    """
        :returns: The ATTRS structure of ``attributes`` (``None`` for none: flags 0).
    """
    pkt = SshPacket()
    if attributes is None:
        pkt.add_uint32(0)
        return bytes(pkt.payload)

    flags = 0
    if attributes.size is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_SIZE
    if attributes.uid is not None and attributes.gid is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_UIDGID
    if attributes.permissions is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS
    if attributes.atime is not None and attributes.mtime is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_ACMODTIME
    if len(attributes.extended) > 0:
        flags |= sshconstants.SSH_FILEXFER_ATTR_EXTENDED

    pkt.add_uint32(flags)
    if flags & sshconstants.SSH_FILEXFER_ATTR_SIZE:
        pkt.add_uint64(attributes.size & 0xFFFFFFFFFFFFFFFF)
    if flags & sshconstants.SSH_FILEXFER_ATTR_UIDGID:
        pkt.add_uint32(attributes.uid & 0xFFFFFFFF)
        pkt.add_uint32(attributes.gid & 0xFFFFFFFF)
    if flags & sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS:
        pkt.add_uint32(attributes.permissions & 0xFFFFFFFF)
    if flags & sshconstants.SSH_FILEXFER_ATTR_ACMODTIME:
        pkt.add_uint32(attributes.atime & 0xFFFFFFFF)
        pkt.add_uint32(attributes.mtime & 0xFFFFFFFF)
    if flags & sshconstants.SSH_FILEXFER_ATTR_EXTENDED:
        pkt.add_uint32(len(attributes.extended))
        for ext_type, ext_data in attributes.extended:
            pkt.add_string(ext_type)
            pkt.add_string(ext_data)
    rtnval = bytes(pkt.payload)
    return rtnval


def encode_path(path: str) -> bytes:
    """
        :returns: A path or name as the bytes sent to the client (UTF-8; surrogate escapes give back the bytes
                  they were decoded from).
    """
    rtnval = path.encode("utf-8", errors="surrogateescape")
    return rtnval


def decode_path(data: bytes) -> str:
    """
        :returns: A path from the client as ``str``: UTF-8, with any other byte kept as a surrogate escape.
        :raises: SftpBadMessage for a NUL byte (no filesystem name holds one).
    """
    if b"\x00" in data:
        raise SftpBadMessage("NUL byte in a path")
    rtnval = data.decode("utf-8", errors="surrogateescape")
    return rtnval


class SshSftpServer:
    """
        Serves one SFTP session on a channel, on the calling thread, until the client ends it.  Requests are
        handled one at a time in the order they arrive, so the replies of pipelined requests come back in order.

        - The first message must be SSH_FXP_INIT; the reply is version 3 (whatever the client asks, as OpenSSH)
          with the extensions the handler implements and limits@openssh.com.  A request before INIT, or a second
          INIT, ends the session (as OpenSSH's sftp-server does).
        - A message longer than ``limits.max_packet_length`` (or shorter than a type byte) is answered with
          SSH_FX_BAD_MESSAGE when its request id can be read, then the session ends: its framing cannot be
          trusted.  Every length and count inside a message is checked against the message before it is used.
        - A malformed request gets SSH_FX_BAD_MESSAGE; an unknown request type or extension SSH_FX_OP_UNSUPPORTED.
        - At most ``limits.max_handles`` files and directories are open at once; a READ longer than
          ``limits.max_read_length`` is answered with that many bytes.
        - Every open file and directory is closed when the session ends for any reason.
    """

    def __init__(self, channel, handler: SshSftpHandler, limits: SshSftpLimits = DEFAULT_SFTP_LIMITS):
        """
            :param channel: The :class:`SshServerChannel` the session runs on.
            :param handler: The filesystem.
            :param limits: The session's bounds.
        """
        self.channel = channel
        self.handler = handler
        self.limits = limits
        self.version = None
        self._handles: Dict[bytes, _OpenHandle] = {}
        self._next_handle = 1
        self._extensions = tuple(name for name in SFTP_HANDLER_EXTENSIONS if name in tuple(handler.extensions)) + \
            (SFTP_EXT_LIMITS,)
        self._requests = {
            sshconstants.SSH_FXP_OPEN: self._handle_open,
            sshconstants.SSH_FXP_CLOSE: self._handle_close,
            sshconstants.SSH_FXP_READ: self._handle_read,
            sshconstants.SSH_FXP_WRITE: self._handle_write,
            sshconstants.SSH_FXP_LSTAT: self._handle_lstat,
            sshconstants.SSH_FXP_FSTAT: self._handle_fstat,
            sshconstants.SSH_FXP_SETSTAT: self._handle_setstat,
            sshconstants.SSH_FXP_FSETSTAT: self._handle_fsetstat,
            sshconstants.SSH_FXP_OPENDIR: self._handle_opendir,
            sshconstants.SSH_FXP_READDIR: self._handle_readdir,
            sshconstants.SSH_FXP_REMOVE: self._handle_remove,
            sshconstants.SSH_FXP_MKDIR: self._handle_mkdir,
            sshconstants.SSH_FXP_RMDIR: self._handle_rmdir,
            sshconstants.SSH_FXP_REALPATH: self._handle_realpath,
            sshconstants.SSH_FXP_STAT: self._handle_stat,
            sshconstants.SSH_FXP_RENAME: self._handle_rename,
            sshconstants.SSH_FXP_READLINK: self._handle_readlink,
            sshconstants.SSH_FXP_SYMLINK: self._handle_symlink,
            sshconstants.SSH_FXP_EXTENDED: self._handle_extended,
        }
        self._extended_requests = {
            SFTP_EXT_POSIX_RENAME: self._handle_posix_rename,
            SFTP_EXT_STATVFS: self._handle_statvfs,
            SFTP_EXT_FSTATVFS: self._handle_fstatvfs,
            SFTP_EXT_HARDLINK: self._handle_hardlink,
            SFTP_EXT_FSYNC: self._handle_fsync,
            SFTP_EXT_LIMITS: self._handle_limits,
        }
        return

    @property
    def open_handle_count(self) -> int:
        """
            :returns: The number of files and directories open in the session.
        """
        rtnval = len(self._handles)
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Session

    def serve(self) -> int:
        """
            Serves requests until the client sends EOF or closes the channel, or the session must end.

            :returns: 0 (the exit status reported for the subsystem).
        """
        self.handler.session_started(self.channel)
        try:
            while True:
                try:
                    message = self._read_message()
                    if message is None:
                        break
                    self._dispatch(*message)
                except _EndSession as end:
                    logger.info("Ending the SFTP session on channel %s: %s", self.channel.local_id, end)
                    break
        finally:
            self._close_all_handles()
            self.handler.session_ended()
        return 0

    def _close_all_handles(self):
        handles = list(self._handles.values())
        self._handles.clear()
        for open_handle in handles:
            try:
                open_handle.target.close()
            except (SshSftpError, OSError) as close_err:
                logger.debug("Closing an SFTP handle at the end of the session failed: %s", close_err)
        return

    def _read_exactly(self, length: int) -> Optional[bytes]:
        """
            :returns: ``length`` bytes of the client's input, or ``None`` if the input ends before the first byte.
            :raises: _EndSession if it ends in the middle.
        """
        data = bytearray()
        while len(data) < length:
            chunk = self.channel.recv(min(length - len(data), 65536))
            if len(chunk) == 0:
                if len(data) == 0:
                    return None
                raise _EndSession("the input ended inside a message ({} of {} bytes)".format(len(data), length))
            data.extend(chunk)
        rtnval = bytes(data)
        return rtnval

    def _read_message(self) -> Optional[Tuple[int, SshPacket]]:
        """
            Reads one message: its uint32 length, bounded before anything else is read, then its body.

            :returns: ``(message type, packet positioned after the type)``, or ``None`` at the end of the input.
            :raises: _EndSession for a length out of bounds.
        """
        header = self._read_exactly(4)
        if header is None:
            return None
        (length,) = struct.unpack(">I", header)

        if length < 1 or length > self.limits.max_packet_length:
            # The rest cannot be framed.  Answer the request id if the client sent one, then end the session.
            if length >= 5:
                prefix = self._read_exactly(5)
                if prefix is not None and self.version is not None:
                    request_id = struct.unpack(">I", prefix[1:5])[0]
                    self._send_status(request_id, sshconstants.SSH_FX_BAD_MESSAGE,
                                      "Message of {} bytes exceeds the limit of {}".format(
                                          length, self.limits.max_packet_length))
            raise _EndSession("a message length of {} bytes is outside 1 to {}".format(
                length, self.limits.max_packet_length))

        body = self._read_exactly(length)
        if body is None:
            raise _EndSession("the input ended after a message length")
        packet = SshPacket(payload=body)
        message_type = packet.get_byte()
        rtnval = (message_type, packet)
        return rtnval

    def _dispatch(self, message_type: int, packet: SshPacket):
        """
            Serves one message.

            :raises: _EndSession when the protocol order is violated.
        """
        if self.version is None:
            if message_type != sshconstants.SSH_FXP_INIT:
                raise _EndSession("message {} before SSH_FXP_INIT".format(message_type))
            self._handle_init(packet)
            return
        if message_type == sshconstants.SSH_FXP_INIT:
            raise _EndSession("a second SSH_FXP_INIT")

        if len(packet.remaining) < 4:
            # Too short to hold a request id; no reply can be matched to it.
            self._send_status(0, sshconstants.SSH_FX_BAD_MESSAGE, "Message without a request id")
            return
        request_id = packet.get_uint32()

        request_handler = self._requests.get(message_type)
        if request_handler is None:
            logger.debug("Unsupported SFTP message %s (request %s).", message_type, request_id)
            self._send_status(request_id, sshconstants.SSH_FX_OP_UNSUPPORTED,
                              "Unsupported message type {}".format(message_type))
            return

        name = _MESSAGE_NAMES.get(message_type, str(message_type))
        try:
            request_handler(request_id, packet)
        except _EndSession:
            # The reply could not be sent: not the handler's failure.
            raise
        except SftpBadMessage as bad_err:
            logger.debug("Malformed SFTP %s request %s: %s", name, request_id, bad_err)
            self._send_status(request_id, sshconstants.SSH_FX_BAD_MESSAGE)
        except SshSftpError as sftp_err:
            self._send_status(request_id, sftp_err.code, sftp_err.message)
        except OSError as os_err:
            # Filesystem errors may name real paths: only the code and the standard text go to the client.
            logger.debug("SFTP %s request %s failed: %s", name, request_id, os_err)
            code, message = sftp_status_from_os_error(os_err)
            self._send_status(request_id, code, message)
        except ValueError as value_err:
            # A name the platform cannot represent (for example an unpaired surrogate on Windows).
            logger.debug("SFTP %s request %s failed: %s", name, request_id, value_err)
            self._send_status(request_id, sshconstants.SSH_FX_FAILURE)
        except Exception as handler_err:
            # A failure of the filesystem handler ends this request only.  SemanticError and ConfigurationError
            # are BaseExceptions and pass through: an application error is not the client's business.
            logger.error("The SFTP handler failed on a %s request: %s", name, handler_err)
            self._send_status(request_id, sshconstants.SSH_FX_FAILURE)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Replies

    def _send(self, message_type: int, payload: bytes):
        """
            :raises: _EndSession if the channel can no longer carry it.
        """
        frame = struct.pack(">IB", len(payload) + 1, message_type) + payload
        try:
            self.channel.send(frame)
        except OSError as send_err:
            # ConnectionError (the channel closed) and TimeoutError (the client stopped reading) are OSErrors.
            raise _EndSession("cannot send a reply: {}".format(str(send_err).splitlines()[0])) from send_err
        return

    def _send_status(self, request_id: int, code: int, message: Optional[str] = None):
        if message is None:
            message = STATUS_MESSAGES.get(code, "Failure")
        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_uint32(code)
        pkt.add_string(message.encode("utf-8", errors="replace"))
        pkt.add_string("")  # language tag
        self._send(sshconstants.SSH_FXP_STATUS, bytes(pkt.payload))
        return

    def _send_handle(self, request_id: int, handle: bytes):
        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_string(handle)
        self._send(sshconstants.SSH_FXP_HANDLE, bytes(pkt.payload))
        return

    def _send_attributes(self, request_id: int, attributes: SshSftpAttributes):
        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_bytes(encode_attributes(attributes))
        self._send(sshconstants.SSH_FXP_ATTRS, bytes(pkt.payload))
        return

    def _send_single_name(self, request_id: int, name: str):
        """
            The SSH_FXP_NAME answer of REALPATH and READLINK: one name, the long name equal to it, no attributes
            (as OpenSSH sends them).
        """
        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_uint32(1)
        pkt.add_string(encode_path(name))
        pkt.add_string(encode_path(name))
        pkt.add_bytes(encode_attributes(None))
        self._send(sshconstants.SSH_FXP_NAME, bytes(pkt.payload))
        return

    # ----------------------------------------------------------------------------------------------------------
    # Parsing helpers

    @staticmethod
    def _get_string(packet: SshPacket) -> bytes:
        try:
            rtnval = packet.get_string()
        except IndexError as parse_err:
            raise SftpBadMessage("truncated string") from parse_err
        return rtnval

    @staticmethod
    def _get_uint32(packet: SshPacket) -> int:
        try:
            rtnval = packet.get_uint32()
        except IndexError as parse_err:
            raise SftpBadMessage("truncated uint32") from parse_err
        return rtnval

    @staticmethod
    def _get_uint64(packet: SshPacket) -> int:
        try:
            rtnval = packet.get_uint64()
        except IndexError as parse_err:
            raise SftpBadMessage("truncated uint64") from parse_err
        return rtnval

    def _get_path(self, packet: SshPacket) -> str:
        rtnval = decode_path(self._get_string(packet))
        return rtnval

    @staticmethod
    def _check_end(packet: SshPacket):
        if len(packet.remaining) != 0:
            raise SftpBadMessage("{} trailing bytes".format(len(packet.remaining)))
        return

    def _get_open_handle(self, packet: SshPacket, kind: str) -> _OpenHandle:
        handle = self._get_string(packet)
        open_handle = self._handles.get(handle)
        if open_handle is None:
            raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Invalid handle")
        if open_handle.kind != kind:
            raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Not a {} handle".format(
                "file" if kind == "file" else "directory"))
        return open_handle

    def _new_handle(self, kind: str, target, path: str) -> bytes:
        handle = struct.pack(">Q", self._next_handle)
        self._next_handle += 1
        self._handles[handle] = _OpenHandle(kind, target, path)
        return handle

    def _check_handle_room(self):
        if len(self._handles) >= self.limits.max_handles:
            raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Too many open handles (the limit is {})".format(
                self.limits.max_handles))
        return

    # ----------------------------------------------------------------------------------------------------------
    # Requests

    def _handle_init(self, packet: SshPacket):
        try:
            client_version = packet.get_uint32()
        except IndexError as parse_err:
            raise _EndSession("a truncated SSH_FXP_INIT") from parse_err
        # Extension pairs the client may append are not used.  Like OpenSSH the server answers version 3 to any
        # client version; a client that cannot speak it closes the session.
        self.version = SFTP_PROTOCOL_VERSION
        logger.debug("SFTP session on channel %s: client version %s, serving version %s.", self.channel.local_id,
                     client_version, SFTP_PROTOCOL_VERSION)

        pkt = SshPacket()
        pkt.add_uint32(SFTP_PROTOCOL_VERSION)
        for name in self._extensions:
            pkt.add_string(name)
            pkt.add_string(SFTP_EXTENSION_VERSIONS[name])
        self._send(sshconstants.SSH_FXP_VERSION, bytes(pkt.payload))
        return

    def _handle_open(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        flags = self._get_uint32(packet)
        attributes = decode_attributes(packet)
        self._check_end(packet)
        self._check_handle_room()

        opened = self.handler.open(path, flags, attributes)
        if not isinstance(opened, SshSftpFile):
            raise SemanticError("{}.open() returned {!r}, not an SshSftpFile.".format(type(self.handler).__name__,
                                                                                      type(opened)))
        handle = self._new_handle("file", opened, path)
        self._send_handle(request_id, handle)
        return

    def _handle_opendir(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self._check_handle_room()

        listing = self.handler.opendir(path)
        if not isinstance(listing, SshSftpDirectory):
            raise SemanticError("{}.opendir() returned {!r}, not an SshSftpDirectory.".format(
                type(self.handler).__name__, type(listing)))
        handle = self._new_handle("dir", listing, path)
        self._send_handle(request_id, handle)
        return

    def _handle_close(self, request_id: int, packet: SshPacket):
        handle = self._get_string(packet)
        self._check_end(packet)
        open_handle = self._handles.pop(handle, None)
        if open_handle is None:
            raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Invalid handle")
        # The handle is gone even if closing reports an error.
        open_handle.target.close()
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_read(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "file")
        offset = self._get_uint64(packet)
        length = self._get_uint32(packet)
        self._check_end(packet)

        # A longer read is answered short (OpenSSH clamps to SFTP_MAX_READ_LENGTH); a short read is legal.
        length = min(length, self.limits.max_read_length)
        data = open_handle.target.read(offset, length) if length > 0 else b""
        if len(data) > length:
            data = data[:length]
        if len(data) == 0:
            self._send_status(request_id, sshconstants.SSH_FX_EOF)
            return

        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_string(data)
        self._send(sshconstants.SSH_FXP_DATA, bytes(pkt.payload))
        return

    def _handle_write(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "file")
        offset = self._get_uint64(packet)
        data = self._get_string(packet)
        self._check_end(packet)
        open_handle.target.write(offset, data)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_stat(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self._send_attributes(request_id, self.handler.stat(path))
        return

    def _handle_lstat(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self._send_attributes(request_id, self.handler.lstat(path))
        return

    def _handle_fstat(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "file")
        self._check_end(packet)
        self._send_attributes(request_id, open_handle.target.stat())
        return

    def _handle_setstat(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        attributes = decode_attributes(packet)
        self._check_end(packet)
        self.handler.setstat(path, attributes)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_fsetstat(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "file")
        attributes = decode_attributes(packet)
        self._check_end(packet)
        open_handle.target.setstat(attributes)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_readdir(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "dir")
        self._check_end(packet)

        names = open_handle.pending
        open_handle.pending = []
        if len(names) == 0:
            names = list(open_handle.target.read_names(READDIR_MAX_ENTRIES))[:READDIR_MAX_ENTRIES]
        if len(names) == 0:
            self._send_status(request_id, sshconstants.SSH_FX_EOF)
            return

        # As many entries as fit below the packet limit; the rest go out with the next READDIR.
        budget = self.limits.max_packet_length - SFTP_REPLY_HEADROOM
        entries = bytearray()
        count = 0
        for index, name in enumerate(names):
            entry = SshPacket()
            entry.add_string(encode_path(name.filename))
            entry.add_string(encode_path(name.longname))
            entry.add_bytes(encode_attributes(name.attributes))
            if count > 0 and len(entries) + len(entry.payload) > budget:
                open_handle.pending = names[index:]
                break
            entries.extend(entry.payload)
            count += 1

        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_uint32(count)
        pkt.add_bytes(bytes(entries))
        self._send(sshconstants.SSH_FXP_NAME, bytes(pkt.payload))
        return

    def _handle_remove(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self.handler.remove(path)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_mkdir(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        attributes = decode_attributes(packet)
        self._check_end(packet)
        self.handler.mkdir(path, attributes)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_rmdir(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self.handler.rmdir(path)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_realpath(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        # OpenSSH resolves an empty path as ".".
        if path == "":
            path = "."
        self._send_single_name(request_id, self.handler.realpath(path))
        return

    def _handle_rename(self, request_id: int, packet: SshPacket):
        old_path = self._get_path(packet)
        new_path = self._get_path(packet)
        self._check_end(packet)
        self.handler.rename(old_path, new_path)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_readlink(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self._send_single_name(request_id, self.handler.readlink(path))
        return

    def _handle_symlink(self, request_id: int, packet: SshPacket):
        # draft-ietf-secsh-filexfer-02 section 6.10 orders the fields linkpath, targetpath, but OpenSSH (client and
        # server) sends the target first and the link second (OpenSSH PROTOCOL section 4.1).  Every client in use
        # (OpenSSH sftp, paramiko, our own) follows OpenSSH, so the server does too.
        target = self._get_path(packet)
        link_path = self._get_path(packet)
        self._check_end(packet)
        self.handler.symlink(target, link_path)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Extensions (OpenSSH PROTOCOL section 4)

    def _handle_extended(self, request_id: int, packet: SshPacket):
        request_name = self._get_string(packet).decode("utf-8", errors="replace")
        extension_handler = self._extended_requests.get(request_name)
        if extension_handler is None or request_name not in self._extensions:
            logger.debug("Unsupported SFTP extension %r (request %s).", request_name, request_id)
            self._send_status(request_id, sshconstants.SSH_FX_OP_UNSUPPORTED,
                              "Unsupported extension {}".format(request_name[:64]))
            return
        extension_handler(request_id, packet)
        return

    def _handle_posix_rename(self, request_id: int, packet: SshPacket):
        old_path = self._get_path(packet)
        new_path = self._get_path(packet)
        self._check_end(packet)
        self.handler.posix_rename(old_path, new_path)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_hardlink(self, request_id: int, packet: SshPacket):
        old_path = self._get_path(packet)
        new_path = self._get_path(packet)
        self._check_end(packet)
        self.handler.hardlink(old_path, new_path)
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_fsync(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "file")
        self._check_end(packet)
        open_handle.target.fsync()
        self._send_status(request_id, sshconstants.SSH_FX_OK)
        return

    def _handle_statvfs(self, request_id: int, packet: SshPacket):
        path = self._get_path(packet)
        self._check_end(packet)
        self._send_vfs_stats(request_id, self.handler.statvfs(path))
        return

    def _handle_fstatvfs(self, request_id: int, packet: SshPacket):
        open_handle = self._get_open_handle(packet, "file")
        self._check_end(packet)
        self._send_vfs_stats(request_id, open_handle.target.statvfs())
        return

    def _send_vfs_stats(self, request_id: int, stats: SshSftpVfsStats):
        pkt = SshPacket()
        pkt.add_uint32(request_id)
        for value in (stats.bsize, stats.frsize, stats.blocks, stats.bfree, stats.bavail, stats.files, stats.ffree,
                      stats.favail, stats.fsid, stats.flag, stats.namemax):
            pkt.add_uint64(int(value) & 0xFFFFFFFFFFFFFFFF)
        self._send(sshconstants.SSH_FXP_EXTENDED_REPLY, bytes(pkt.payload))
        return

    def _handle_limits(self, request_id: int, packet: SshPacket):
        self._check_end(packet)
        pkt = SshPacket()
        pkt.add_uint32(request_id)
        pkt.add_uint64(self.limits.max_packet_length)
        pkt.add_uint64(self.limits.max_read_length)
        # A WRITE carries its handle and offset besides the data; the same headroom as OpenSSH.
        pkt.add_uint64(self.limits.max_packet_length - SFTP_REPLY_HEADROOM)
        pkt.add_uint64(self.limits.max_handles)
        self._send(sshconstants.SSH_FXP_EXTENDED_REPLY, bytes(pkt.payload))
        return


def serve_sftp(channel, handler: SshSftpHandler, limits: Optional[SshSftpLimits] = None) -> int:
    """
        Serves an SFTP session on ``channel`` with ``handler`` until the client ends it (the body of
        :meth:`SshServerHandler.run_subsystem_request` for "sftp").

        :param channel: The :class:`SshServerChannel`.
        :param handler: The filesystem.
        :param limits: The session's bounds; the server configuration's by default.

        :returns: 0.
    """
    if limits is None:
        limits = getattr(channel.connection, "sftp_limits", None) or DEFAULT_SFTP_LIMITS
    server = SshSftpServer(channel, handler, limits)
    rtnval = server.serve()
    return rtnval


__all__ = [
    "DEFAULT_SFTP_LIMITS",
    "DEFAULT_SFTP_MAX_HANDLES",
    "DEFAULT_SFTP_MAX_PACKET_LENGTH",
    "DEFAULT_SFTP_MAX_READ_LENGTH",
    "MAX_SFTP_PACKET_LENGTH",
    "MIN_SFTP_PACKET_LENGTH",
    "READDIR_MAX_ENTRIES",
    "SFTP_EXT_LIMITS",
    "SFTP_PROTOCOL_VERSION",
    "SFTP_SUBSYSTEM_NAME",
    "SFTP_REPLY_HEADROOM",
    "SftpBadMessage",
    "SshSftpLimits",
    "SshSftpServer",
    "decode_attributes",
    "encode_attributes",
    "serve_sftp",
]
