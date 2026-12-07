"""
SFTP Protocol Implementation (Version 3)
"""
import errno
import os
import stat
import struct
import logging
import threading
import time
from typing import Optional, Tuple

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket

logger = logging.getLogger(__name__)

class SshSFTPAttributes:
    """
        The attributes of a remote file (draft-ietf-secsh-filexfer-02 section 5), with the field names of
        ``paramiko.SFTPAttributes`` and :func:`os.stat`: ``st_size``, ``st_uid``, ``st_gid``, ``st_mode``,
        ``st_atime`` and ``st_mtime`` (``None`` when the server did not send one).  The entries of
        :meth:`SshSFTPClient.listdir_attr` also have ``filename`` and ``longname`` (the server's ``ls -l`` style
        line, which ``str()`` returns).
    """

    def __init__(self, size=None, uid=None, gid=None, mode=None, atime=None, mtime=None):
        self.st_size = size
        self.st_uid = uid
        self.st_gid = gid
        self.st_mode = mode
        self.st_atime = atime
        self.st_mtime = mtime
        self.filename = None
        self.longname = None

    def __str__(self) -> str:
        rtnval = self.longname if self.longname is not None else repr(self)
        return rtnval

    def __repr__(self) -> str:
        rtnval = "SshSFTPAttributes(filename={!r}, size={}, mode={})".format(
            self.filename, self.st_size, oct(self.st_mode) if self.st_mode is not None else None)
        return rtnval

    @classmethod
    def from_attrs(cls, attrs):
        # Helper to create from parsed attributes dict (TODO)
        return cls()

class SshSFTPError(OSError):
    """
        An SFTP operation failed.  It is an :class:`OSError`, as paramiko's ``IOError`` is, so callers written
        against ``paramiko.SFTPClient`` that catch ``IOError``/``OSError`` handle every SFTP failure (D66).  When the
        server answered with a status, :attr:`sftp_status` holds its SSH_FX_* code; otherwise it is None.
    """
    sftp_status: Optional[int] = None

class SshSFTPFileNotFoundError(SshSFTPError, FileNotFoundError):
    """
        The server answered SSH_FX_NO_SUCH_FILE.  It is also a :class:`FileNotFoundError`, so callers that were
        written against ``paramiko.SFTPClient`` handle a missing remote path the way they expect.
    """

class SshSFTPPermissionError(SshSFTPError, PermissionError):
    """
        The server answered SSH_FX_PERMISSION_DENIED.  It is also a :class:`PermissionError`.
    """

# The largest SFTP message accepted from the server.  A read reply carries at most the requested length and a
# directory reply is sized by the server, which keeps its messages near the 34000 bytes the draft requires every
# implementation to support; OpenSSH refuses anything over 256 KiB.  Without a bound a corrupt or hostile length
# field would make the client try to buffer up to 4 GiB.
MAX_SFTP_MESSAGE_LENGTH = 256 * 1024

# The amount of file data carried by one read or write request of get() / put().  Every SFTP server accepts
# this size (it is the size paramiko and OpenSSH use).
SFTP_TRANSFER_CHUNK_SIZE = 32768

# The OpenSSH extension that renames over an existing target (POSIX rename(2)); SSH_FXP_RENAME refuses that.
SFTP_EXTENSION_POSIX_RENAME = "posix-rename@openssh.com"

# The most extensions accepted in the server's SSH_FXP_VERSION; OpenSSH's server announces about a dozen.
MAX_SFTP_EXTENSIONS = 256

class SshSFTPClient:
    """
    SFTP Client implementation.
    """
    def __init__(self, channel):
        self.channel = channel
        self.request_id = 0
        self.lock = threading.Lock()
        # The directory that relative paths are resolved against, set by chdir().  While it is None relative
        # paths are sent as they are and the server resolves them against its default directory.
        self._cwd = None
        # The protocol version and the extensions (name -> data) of the server's SSH_FXP_VERSION.
        self.server_version = None
        self.extensions = {}
        self.channel.request_subsystem("sftp")
        self._init_sftp()

    @classmethod
    def from_transport(cls, transport, window_size=None, max_packet_size=None) -> "SshSFTPClient":
        """
            Starts an SFTP session on a new session channel of an authenticated transport, as
            ``paramiko.SFTPClient.from_transport``.

            :param transport: The :class:`SshTransport` of a connected :class:`SshClient` (``get_transport()``).
            :param window_size: Not used (paramiko compatibility); the channel has the client's default window.
            :param max_packet_size: Not used (paramiko compatibility).

            :returns: The SFTP client; :meth:`close` without a handle ends the session and its channel.
            :raises: SemanticError before the client has authenticated; ConnectionError if the server refuses the
                     channel; SshSFTPError if it refuses the "sftp" subsystem.
        """
        channel = transport.open_session()
        try:
            rtnval = cls(channel)
        except BaseException:
            channel.close()
            raise
        return rtnval

    def _init_sftp(self):
        """
        Send INIT and wait for VERSION.
        """
        pkt = SshPacket()
        pkt.add_uint32(3) # Version 3
        self._send_packet(sshconstants.SSH_FXP_INIT, pkt.payload)
        
        msg_id, payload = self._recv_packet()
        if msg_id != sshconstants.SSH_FXP_VERSION:
            raise SshSFTPError(f"Expected SSH_FXP_VERSION, got {msg_id}")

        version, extensions = self._parse_version(payload)
        self.server_version = version
        self.extensions = extensions
        logger.info("SFTP Version: %s, extensions: %s", version, sorted(extensions))

    @staticmethod
    def _parse_version(payload: bytes) -> Tuple[int, dict]:
        """
            Parses the body of SSH_FXP_VERSION: uint32 version, then pairs of strings (extension name and data) to
            the end of the message (draft-ietf-secsh-filexfer-02 section 4).

            :param payload: The message after its type byte.

            :returns: ``(version, {name: data})``.
            :raises: SshSFTPError if the version is missing or an extension pair is truncated or there are more
                     than MAX_SFTP_EXTENSIONS.
        """
        pkt = SshPacket(payload=payload)
        extensions = {}
        try:
            version = pkt.get_uint32()
            while len(pkt.remaining) > 0:
                if len(extensions) >= MAX_SFTP_EXTENSIONS:
                    raise SshSFTPError("The SFTP server announced more than {} extensions.".format(
                        MAX_SFTP_EXTENSIONS))
                name = pkt.get_string().decode("utf-8", errors="replace")
                data = pkt.get_string()
                extensions[name] = data
        except (IndexError, struct.error) as parse_err:
            raise SshSFTPError("The SFTP server's SSH_FXP_VERSION message is malformed.") from parse_err
        rtnval = (version, extensions)
        return rtnval

    def open(self, filename: str, pflags: int = 0, attrs: dict = None) -> bytes:
        """
        Open a file. Returns handle.
        pflags: SSH_FXF_READ, SSH_FXF_WRITE, etc. (Need mapped constants, assuming valid int passed)
        """
        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(filename)
        pkt.add_uint32(0) # Pflags placeholder (TODO: Add mapping) - wait using raw int 
        # Actually pflags logic. 
        # READ=1, WRITE=2, APPEND=4, CREAT=8, TRUNC=16, EXCL=32
        if pflags == 0:
            pflags = 1 # READ default
            
        remote_path = self._adjust_cwd(filename)

        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(remote_path)
        pkt.add_uint32(pflags)
        pkt.add_uint32(0) # Attrs (0)
        
        self._send_packet(sshconstants.SSH_FXP_OPEN, pkt.payload)
        msg_id, payload = self._recv_packet()
        return self._parse_handle_response(msg_id, payload, req_id, path=remote_path)

    def close(self, handle: Optional[bytes] = None):
        """
            Closes a file or directory handle, or, when called without a handle, the SFTP session itself
            (as ``paramiko.SFTPClient.close`` does), which closes the channel the session runs on.

            :param handle: The handle returned by :meth:`open`, or ``None`` to end the SFTP session.
        """
        if handle is None:
            self.channel.close()
            return

        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(handle)
        self._send_packet(sshconstants.SSH_FXP_CLOSE, pkt.payload)
        msg_id, payload = self._recv_packet()
        self._parse_status_response(msg_id, payload, req_id)

    def read(self, handle: bytes, offset: int, length: int) -> bytes:
        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(handle)
        pkt.add_uint64(offset)
        pkt.add_uint32(length)
        
        self._send_packet(sshconstants.SSH_FXP_READ, pkt.payload)
        msg_id, payload = self._recv_packet()
        
        if msg_id == sshconstants.SSH_FXP_DATA:
            pkt = SshPacket(payload=payload)
            pkt.get_uint32() # Req ID
            return pkt.get_string()
        elif msg_id == sshconstants.SSH_FXP_STATUS:
            self._check_status(payload, req_id)
            return b"" # Should raise EOF if status is EOF
        else:
             raise SshSFTPError(f"Unexpected message {msg_id}")

    def write(self, handle: bytes, offset: int, data: bytes):
        """
        Write to a file.
        """
        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(handle)
        pkt.add_uint64(offset)
        pkt.add_string(data)
        
        self._send_packet(sshconstants.SSH_FXP_WRITE, pkt.payload)
        msg_id, payload = self._recv_packet()
        self._parse_status_response(msg_id, payload, req_id)

    def listdir(self, path: str = ".") -> list:
        """
        List directory contents.  The special entries "." and ".." are left out, as they are by
        ``paramiko.SFTPClient.listdir`` and :func:`os.listdir`.
        """
        rtnval = [entry.filename for entry in self.listdir_attr(path)]
        return rtnval

    def listdir_attr(self, path: str = ".") -> list:
        """
            Lists a directory with the attributes the server sends with each name, as
            ``paramiko.SFTPClient.listdir_attr``: no extra request per entry.  "." and ".." are left out.

            :param path: The directory.

            :returns: A list of :class:`SshSFTPAttributes` with ``filename`` and ``longname`` set.
            :raises: FileNotFoundError, PermissionError, SshSFTPError
        """
        remote_path = self._adjust_cwd(path)

        # Open directory
        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(remote_path)
        self._send_packet(sshconstants.SSH_FXP_OPENDIR, pkt.payload)
        msg_id, payload = self._recv_packet()
        handle = self._parse_handle_response(msg_id, payload, req_id, path=remote_path)
        
        items = []
        try:
            while True:
                req_id = self._next_id()
                pkt = SshPacket()
                pkt.add_uint32(req_id)
                pkt.add_string(handle)
                self._send_packet(sshconstants.SSH_FXP_READDIR, pkt.payload)
                
                msg_id, payload = self._recv_packet()
                if msg_id == sshconstants.SSH_FXP_NAME:
                    pkt = SshPacket(payload=payload)
                    rid = pkt.get_uint32()
                    if rid != req_id:
                        raise SshSFTPError("Request ID mismatch")
                    
                    count = pkt.get_uint32()
                    for _ in range(count):
                        filename = pkt.get_string().decode('utf-8')
                        longname = pkt.get_string().decode('utf-8', errors='replace')
                        attributes = self._parse_attrs(pkt)
                        if filename != "." and filename != "..":
                            attributes.filename = filename
                            attributes.longname = longname
                            items.append(attributes)
                elif msg_id == sshconstants.SSH_FXP_STATUS:
                     self._check_status(payload, req_id) # Will raise EOF or error
                     break
                else:
                    raise SshSFTPError(f"Unexpected message {msg_id}")
        except EOFError:
            # SSH_FX_EOF from READDIR marks the end of the directory listing; it is the normal loop exit.
            pass
        finally:
            self.close(handle)
            
        return items

    def stat(self, path: str) -> SshSFTPAttributes:
        """
        Get attributes for a path (follows symlinks).
        """
        return self._request_stat(path, sshconstants.SSH_FXP_STAT)

    def lstat(self, path: str) -> SshSFTPAttributes:
        """
        Get attributes for a path (does not follow symlinks).
        """
        return self._request_stat(path, sshconstants.SSH_FXP_LSTAT)

    def chdir(self, path: Optional[str] = None):
        """
            Sets the directory that relative paths are resolved against by the other methods.  SFTP itself has
            no working directory, so (as in ``paramiko.SFTPClient.chdir``) the directory is remembered by this
            client and prepended to relative paths.

            :param path: The new working directory, or ``None`` to go back to sending relative paths as they are.

            :raises: FileNotFoundError if the path does not exist, NotADirectoryError if it is not a directory.
        """
        if path is None:
            self._cwd = None
            return

        attrs = self.stat(path)
        if attrs.st_mode is not None and not stat.S_ISDIR(attrs.st_mode):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)

        self._cwd = self.normalize(path)
        return

    def getcwd(self) -> Optional[str]:
        """
            The working directory set by :meth:`chdir`.

            :returns: The absolute path of the working directory, or ``None`` if none has been set.
        """
        rtnval = self._cwd
        return rtnval

    def normalize(self, path: str) -> str:
        """
            Asks the server for the absolute, canonical form of a path (SSH_FXP_REALPATH).

            :param path: The path to resolve.  A relative path is resolved against the working directory set by
                         :meth:`chdir`, or by the server against its default directory.

            :returns: The absolute path.
        """
        remote_path = self._adjust_cwd(path)

        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(remote_path)
        self._send_packet(sshconstants.SSH_FXP_REALPATH, pkt.payload)

        msg_id, payload = self._recv_packet()
        if msg_id == sshconstants.SSH_FXP_NAME:
            pkt = SshPacket(payload=payload)
            rid = pkt.get_uint32()
            if rid != req_id:
                raise SshSFTPError("Request ID mismatch")
            count = pkt.get_uint32()
            if count != 1:
                raise SshSFTPError(f"SSH_FXP_REALPATH returned {count} names instead of 1")
            rtnval = pkt.get_string().decode('utf-8')
        elif msg_id == sshconstants.SSH_FXP_STATUS:
            self._check_status(payload, req_id, path=remote_path)
            raise SshSFTPError("SSH_FXP_REALPATH was answered with SSH_FX_OK instead of a name")
        else:
            raise SshSFTPError(f"Unexpected message {msg_id}")

        return rtnval

    def get(self, remotepath: str, localpath: str):
        """
            Copies a remote file to the local machine.

            :param remotepath: The path of the remote file.
            :param localpath: The path of the local file to write; an existing file is replaced.

            :raises: FileNotFoundError / PermissionError if the remote file cannot be opened, OSError if the local
                     file cannot be written, SshSFTPError for any other failure reported by the server.
        """
        handle = self.open(remotepath, sshconstants.SSH_FXF_READ)
        try:
            with open(localpath, "wb") as local_file:
                offset = 0
                while True:
                    try:
                        data = self.read(handle, offset, SFTP_TRANSFER_CHUNK_SIZE)
                    except EOFError:
                        # SSH_FX_EOF from READ marks the end of the file; it is the normal loop exit.
                        break

                    if len(data) == 0:
                        # A server must not answer with empty data; treat it as the end of the file rather
                        # than asking for the same offset forever.
                        break

                    local_file.write(data)
                    offset += len(data)
        finally:
            self.close(handle)
        return

    def put(self, localpath: str, remotepath: str):
        """
            Copies a local file to the remote machine.

            :param localpath: The path of the local file.
            :param remotepath: The path of the remote file to write; an existing file is replaced.

            :raises: OSError if the local file cannot be read, FileNotFoundError / PermissionError if the remote
                     file cannot be created, SshSFTPError for any other failure reported by the server.
        """
        with open(localpath, "rb") as local_file:
            pflags = sshconstants.SSH_FXF_WRITE | sshconstants.SSH_FXF_CREAT | sshconstants.SSH_FXF_TRUNC
            handle = self.open(remotepath, pflags)
            try:
                offset = 0
                while True:
                    data = local_file.read(SFTP_TRANSFER_CHUNK_SIZE)
                    if len(data) == 0:
                        break

                    self.write(handle, offset, data)
                    offset += len(data)
            finally:
                self.close(handle)
        return

    def _adjust_cwd(self, path: str) -> str:
        """
            Resolves a path against the working directory set by :meth:`chdir`.

            :param path: The path the caller passed.

            :returns: The path to send to the server: unchanged if it is absolute or no working directory is set.
        """
        rtnval = path
        if self._cwd is not None and not path.startswith("/"):
            if path == ".":
                rtnval = self._cwd
            elif self._cwd.endswith("/"):
                rtnval = self._cwd + path
            else:
                rtnval = self._cwd + "/" + path
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Changes other than file content (W12 P1), with the names and signatures of paramiko.SFTPClient.

    def rename(self, oldpath: str, newpath: str):
        """
            Renames a file or directory (SSH_FXP_RENAME).  Like ``paramiko.SFTPClient.rename`` (and OpenSSH's
            server) it fails if ``newpath`` exists; use :meth:`posix_rename` to replace it.

            :raises: SshSFTPFileNotFoundError, SshSFTPPermissionError, SshSFTPError (an existing target).
        """
        old_remote = self._adjust_cwd(oldpath)
        new_remote = self._adjust_cwd(newpath)
        pkt = SshPacket()
        pkt.add_string(old_remote)
        pkt.add_string(new_remote)
        self._status_request(sshconstants.SSH_FXP_RENAME, pkt.payload, old_remote)
        return

    def posix_rename(self, oldpath: str, newpath: str):
        """
            Renames a file or directory and replaces an existing ``newpath`` atomically, with OpenSSH's
            "posix-rename@openssh.com" extension (``paramiko.SFTPClient.posix_rename``).

            :raises: SshSFTPError if the server does not announce the extension; the errors of :meth:`rename`.
        """
        if SFTP_EXTENSION_POSIX_RENAME not in self.extensions:
            raise SshSFTPError("The SFTP server does not support the '{}' extension; use rename().".format(
                SFTP_EXTENSION_POSIX_RENAME))
        old_remote = self._adjust_cwd(oldpath)
        new_remote = self._adjust_cwd(newpath)
        pkt = SshPacket()
        pkt.add_string(SFTP_EXTENSION_POSIX_RENAME)
        pkt.add_string(old_remote)
        pkt.add_string(new_remote)
        self._status_request(sshconstants.SSH_FXP_EXTENDED, pkt.payload, old_remote)
        return

    def remove(self, path: str):
        """
            Removes a file (SSH_FXP_REMOVE); not a directory, see :meth:`rmdir`.

            :raises: SshSFTPFileNotFoundError, SshSFTPPermissionError, SshSFTPError
        """
        remote_path = self._adjust_cwd(path)
        pkt = SshPacket()
        pkt.add_string(remote_path)
        self._status_request(sshconstants.SSH_FXP_REMOVE, pkt.payload, remote_path)
        return

    def unlink(self, path: str):
        """
            The same as :meth:`remove`.
        """
        self.remove(path)
        return

    def mkdir(self, path: str, mode: int = 0o777):
        """
            Creates a directory (SSH_FXP_MKDIR) with the permission bits ``mode`` (the server's umask may clear
            some of them).

            :raises: SshSFTPPermissionError, SshSFTPError (for example an existing path)
        """
        remote_path = self._adjust_cwd(path)
        pkt = SshPacket()
        pkt.add_string(remote_path)
        pkt.add_bytes(self._encode_attrs(mode=mode))
        self._status_request(sshconstants.SSH_FXP_MKDIR, pkt.payload, remote_path)
        return

    def rmdir(self, path: str):
        """
            Removes an empty directory (SSH_FXP_RMDIR).

            :raises: SshSFTPFileNotFoundError, SshSFTPPermissionError, SshSFTPError (for example not empty)
        """
        remote_path = self._adjust_cwd(path)
        pkt = SshPacket()
        pkt.add_string(remote_path)
        self._status_request(sshconstants.SSH_FXP_RMDIR, pkt.payload, remote_path)
        return

    def setstat(self, path: str, attributes: SshSFTPAttributes):
        """
            Changes the attributes of a path (SSH_FXP_SETSTAT): the ``st_size``, ``st_uid``/``st_gid``,
            ``st_mode`` and ``st_atime``/``st_mtime`` of ``attributes`` that are not ``None``.

            :raises: SshSFTPFileNotFoundError, SshSFTPPermissionError, SshSFTPError
        """
        remote_path = self._adjust_cwd(path)
        pkt = SshPacket()
        pkt.add_string(remote_path)
        pkt.add_bytes(self._encode_attrs(size=attributes.st_size, uid=attributes.st_uid, gid=attributes.st_gid,
                                         mode=attributes.st_mode, atime=attributes.st_atime,
                                         mtime=attributes.st_mtime))
        self._status_request(sshconstants.SSH_FXP_SETSTAT, pkt.payload, remote_path)
        return

    def chmod(self, path: str, mode: int):
        """
            Sets the permission bits of a path, as :func:`os.chmod`.
        """
        self.setstat(path, SshSFTPAttributes(mode=mode))
        return

    def chown(self, path: str, uid: int, gid: int):
        """
            Sets the owner and group of a path, as :func:`os.chown`.
        """
        self.setstat(path, SshSFTPAttributes(uid=uid, gid=gid))
        return

    def utime(self, path: str, times: Optional[Tuple[float, float]]):
        """
            Sets the access and modification times of a path, as :func:`os.utime`: ``times`` is ``(atime, mtime)``
            in seconds since the epoch, or ``None`` for now.  SFTP v3 carries whole seconds.
        """
        if times is None:
            now = time.time()
            times = (now, now)
        atime, mtime = times
        self.setstat(path, SshSFTPAttributes(atime=int(atime), mtime=int(mtime)))
        return

    def truncate(self, path: str, size: int):
        """
            Sets the size of a file, as :func:`os.truncate`.
        """
        self.setstat(path, SshSFTPAttributes(size=size))
        return

    @staticmethod
    def _encode_attrs(size: Optional[int] = None, uid: Optional[int] = None, gid: Optional[int] = None,
                      mode: Optional[int] = None, atime: Optional[int] = None, mtime: Optional[int] = None) -> bytes:
        """
            Encodes SFTP v3 ATTRS with the fields that are given.  The owner needs both ``uid`` and ``gid``, the
            times both ``atime`` and ``mtime`` (the protocol sends them together).

            :returns: The encoded attributes.
            :raises: SshSFTPError if only one of a pair is given.
        """
        if (uid is None) != (gid is None):
            raise SshSFTPError("SFTP sets the owner and the group together; give both uid and gid.")
        if (atime is None) != (mtime is None):
            raise SshSFTPError("SFTP sets the access and modification times together; give both.")

        flags = 0
        body = SshPacket()
        if size is not None:
            flags |= sshconstants.SSH_FILEXFER_ATTR_SIZE
            body.add_uint64(size)
        if uid is not None:
            flags |= sshconstants.SSH_FILEXFER_ATTR_UIDGID
            body.add_uint32(uid)
            body.add_uint32(gid)
        if mode is not None:
            flags |= sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS
            body.add_uint32(mode)
        if atime is not None:
            flags |= sshconstants.SSH_FILEXFER_ATTR_ACMODTIME
            body.add_uint32(atime & 0xFFFFFFFF)
            body.add_uint32(mtime & 0xFFFFFFFF)

        rtnval = struct.pack(">I", flags) + bytes(body.payload)
        return rtnval

    def _status_request(self, msg_type: int, body: bytes, path: Optional[str]):
        """
            Sends a request whose answer is an SSH_FXP_STATUS and raises for anything but SSH_FX_OK.

            :param msg_type: The request type.
            :param body: The request after its id.
            :param path: The path, for the error.
        """
        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_bytes(body)
        self._send_packet(msg_type, pkt.payload)
        msg_id, payload = self._recv_packet()
        if msg_id != sshconstants.SSH_FXP_STATUS:
            raise SshSFTPError(f"Unexpected message {msg_id}")
        self._check_status(payload, req_id, path=path)
        return

    def _request_stat(self, path: str, msg_code: int) -> SshSFTPAttributes:
        remote_path = self._adjust_cwd(path)

        req_id = self._next_id()
        pkt = SshPacket()
        pkt.add_uint32(req_id)
        pkt.add_string(remote_path)
        self._send_packet(msg_code, pkt.payload)
        
        msg_id, payload = self._recv_packet()
        if msg_id == sshconstants.SSH_FXP_ATTRS:
            pkt = SshPacket(payload=payload)
            rid = pkt.get_uint32()
            if rid != req_id:
                raise SshSFTPError("Request ID mismatch")
            return self._parse_attrs(pkt)
        elif msg_id == sshconstants.SSH_FXP_STATUS:
            self._check_status(payload, req_id, path=remote_path)
            # Should raise error
            return None
        else:
             raise SshSFTPError(f"Unexpected message {msg_id}")

    def _parse_attrs(self, pkt: SshPacket) -> SshSFTPAttributes:
        """
        Parse SFTP Attributes from packet.
        """
        flags = pkt.get_uint32()
        size = None
        uid = None
        gid = None
        mode = None
        atime = None
        mtime = None
        
        if flags & sshconstants.SSH_FILEXFER_ATTR_SIZE:
            size = pkt.get_uint64()
        if flags & sshconstants.SSH_FILEXFER_ATTR_UIDGID:
            uid = pkt.get_uint32()
            gid = pkt.get_uint32()
        if flags & sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS:
            mode = pkt.get_uint32()
        if flags & sshconstants.SSH_FILEXFER_ATTR_ACMODTIME:
            atime = pkt.get_uint32()
            mtime = pkt.get_uint32()
        if flags & sshconstants.SSH_FILEXFER_ATTR_EXTENDED:
            count = pkt.get_uint32()
            for _ in range(count):
                pkt.get_string()
                pkt.get_string()
                
        return SshSFTPAttributes(size, uid, gid, mode, atime, mtime)

    def _next_id(self):
        with self.lock:
            self.request_id += 1
            return self.request_id

    def _send_packet(self, msg_type: int, payload: bytes):
        # Frame: Length (4) + Type (1) + Payload
        length = 1 + len(payload)
        out = struct.pack('>I', length) + bytes([msg_type]) + payload
        self.channel.send(out)

    def _recv_packet(self):
        # Read length
        data = self._read_exactly(4)
        length = struct.unpack('>I', data)[0]

        # The length comes from the server: bound it before reading or buffering that much.  A message holds
        # at least its type byte.
        if length < 1 or length > MAX_SFTP_MESSAGE_LENGTH:
            raise SshSFTPError(
                f"The SFTP server sent a message with an invalid length of {length} bytes "
                f"(allowed: 1 to {MAX_SFTP_MESSAGE_LENGTH}).")
        
        # Read type + payload
        data = self._read_exactly(length)
        msg_type = data[0]
        payload = data[1:]
        return msg_type, payload

    def _read_exactly(self, n):
        data = b""
        while len(data) < n:
            chunk = self.channel.recv(n - len(data))
            if not chunk:
                raise SshSFTPError("Connection closed")
            data += chunk
        return data

    def _parse_handle_response(self, msg_id, payload, req_id, path=None):
        if msg_id == sshconstants.SSH_FXP_HANDLE:
            pkt = SshPacket(payload=payload)
            rid = pkt.get_uint32()
            if rid != req_id:
                raise SshSFTPError("Request ID mismatch")
            return pkt.get_string()
        elif msg_id == sshconstants.SSH_FXP_STATUS:
            self._check_status(payload, req_id, path=path)
            # A non-OK status raises above; an OK status carries no handle.
            return None
        else:
            raise SshSFTPError(f"Unexpected message {msg_id}")

    def _parse_status_response(self, msg_id, payload, req_id):
        if msg_id == sshconstants.SSH_FXP_STATUS:
            self._check_status(payload, req_id)
        else:
             raise SshSFTPError(f"Unexpected message {msg_id}")

    def _check_status(self, payload, req_id, path=None):
        pkt = SshPacket(payload=payload)
        rid = pkt.get_uint32()
        status_code = pkt.get_uint32()
        if rid != req_id:
             raise SshSFTPError("Request ID mismatch in status")
        if status_code != sshconstants.SSH_FX_OK:
            if status_code == sshconstants.SSH_FX_EOF:
                raise EOFError("SFTP EOF")

            # SFTP version 3 follows the code with an error message and a language tag.
            message = ""
            if len(pkt.remaining) >= 4:
                message = pkt.get_string().decode('utf-8', errors='replace')

            # The two codes that callers written against paramiko handle as OSError subclasses.
            if status_code == sshconstants.SSH_FX_NO_SUCH_FILE:
                if len(message) == 0:
                    message = os.strerror(errno.ENOENT)
                notfound_err = SshSFTPFileNotFoundError(errno.ENOENT, message, path)
                notfound_err.sftp_status = status_code
                raise notfound_err
            if status_code == sshconstants.SSH_FX_PERMISSION_DENIED:
                if len(message) == 0:
                    message = os.strerror(errno.EACCES)
                denied_err = SshSFTPPermissionError(errno.EACCES, message, path)
                denied_err.sftp_status = status_code
                raise denied_err

            err_msg = f"SFTP Error Code: {status_code}"
            if len(message) > 0:
                err_msg = f"SFTP Error Code: {status_code} ({message})"
            status_err = SshSFTPError(err_msg)
            status_err.sftp_status = status_code
            raise status_err
