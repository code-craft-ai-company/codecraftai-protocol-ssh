"""
    .. module:: sshsftphandler
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The filesystem side of the embedded SFTP server: the handler interface every SFTP operation goes
                   through, the file and directory objects it returns, the attributes and names it reports, and
                   its errors.  The base handler denies everything (D2), so an application serves exactly the
                   filesystem it implements: a virtual one, or the opt-in confined root
                   (:class:`SshConfinedSftpHandler`).

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import dataclasses
import errno
import os
import stat
import time

from typing import List, Optional, Sequence, Tuple

from ccai.protocols.ssh import sshconstants

# The texts OpenSSH's sftp-server sends with each status code; used when a handler gives no message of its own.
STATUS_MESSAGES = {
    sshconstants.SSH_FX_OK: "Success",
    sshconstants.SSH_FX_EOF: "End of file",
    sshconstants.SSH_FX_NO_SUCH_FILE: "No such file",
    sshconstants.SSH_FX_PERMISSION_DENIED: "Permission denied",
    sshconstants.SSH_FX_FAILURE: "Failure",
    sshconstants.SSH_FX_BAD_MESSAGE: "Bad message",
    sshconstants.SSH_FX_NO_CONNECTION: "No connection",
    sshconstants.SSH_FX_CONNECTION_LOST: "Connection lost",
    sshconstants.SSH_FX_OP_UNSUPPORTED: "Operation unsupported",
}

# The OpenSSH extensions a filesystem handler can implement; a handler lists the ones it does in ``extensions`` and
# the server offers only those (plus limits@openssh.com, which the server answers itself).
SFTP_EXT_POSIX_RENAME = "posix-rename@openssh.com"
SFTP_EXT_STATVFS = "statvfs@openssh.com"
SFTP_EXT_FSTATVFS = "fstatvfs@openssh.com"
SFTP_EXT_HARDLINK = "hardlink@openssh.com"
SFTP_EXT_FSYNC = "fsync@openssh.com"
SFTP_HANDLER_EXTENSIONS = (SFTP_EXT_POSIX_RENAME, SFTP_EXT_STATVFS, SFTP_EXT_FSTATVFS, SFTP_EXT_HARDLINK,
                           SFTP_EXT_FSYNC)

# statvfs@openssh.com flag bits (OpenSSH PROTOCOL section 4.4).
SSH_FXE_STATVFS_ST_RDONLY = 0x1
SSH_FXE_STATVFS_ST_NOSUID = 0x2

# The largest value of a uint32 time field (draft-ietf-secsh-filexfer-02 section 5).
_MAX_UINT32 = 0xFFFFFFFF

# OpenSSH's errno_to_portable(): the errors with a status code other than SSH_FX_FAILURE.  Clients are written
# against these codes, so the server uses the same table.
_ERRNO_STATUS = {
    errno.ENOENT: sshconstants.SSH_FX_NO_SUCH_FILE,
    errno.ENOTDIR: sshconstants.SSH_FX_NO_SUCH_FILE,
    errno.EBADF: sshconstants.SSH_FX_NO_SUCH_FILE,
    errno.ELOOP: sshconstants.SSH_FX_NO_SUCH_FILE,
    errno.EPERM: sshconstants.SSH_FX_PERMISSION_DENIED,
    errno.EACCES: sshconstants.SSH_FX_PERMISSION_DENIED,
    errno.EFAULT: sshconstants.SSH_FX_PERMISSION_DENIED,
    errno.ENAMETOOLONG: sshconstants.SSH_FX_BAD_MESSAGE,
    errno.EINVAL: sshconstants.SSH_FX_BAD_MESSAGE,
    errno.ENOSYS: sshconstants.SSH_FX_OP_UNSUPPORTED,
}


class SshSftpError(Exception):
    """
        Raised by a filesystem handler to answer a request with an SFTP status (draft-ietf-secsh-filexfer-02
        section 7).  The message goes to the client, so it must not reveal anything the client may not know (for
        example the real path of a confined root).
    """

    def __init__(self, code: int, message: Optional[str] = None):
        """
            :param code: The status code, one of the ``SSH_FX_*`` constants other than SSH_FX_OK.
            :param message: The text for the client; the standard text of the code by default.
        """
        if message is None:
            message = STATUS_MESSAGES.get(code, "Failure")
        super().__init__(message)
        self.code = code
        self.message = message
        return


def sftp_status_from_os_error(os_err: OSError) -> Tuple[int, str]:
    """
        Maps an operating system error to the SFTP status OpenSSH's sftp-server would send for it.  The message is
        the error's standard text only, never its file name.

        :param os_err: The error.

        :returns: ``(status code, message)``.
    """
    code = _ERRNO_STATUS.get(os_err.errno, sshconstants.SSH_FX_FAILURE)
    if isinstance(os_err, (FileNotFoundError, NotADirectoryError)):
        code = sshconstants.SSH_FX_NO_SUCH_FILE
    elif isinstance(os_err, PermissionError):
        code = sshconstants.SSH_FX_PERMISSION_DENIED
    message = os.strerror(os_err.errno) if os_err.errno else STATUS_MESSAGES[code]
    rtnval = (code, message)
    return rtnval


def _clamp_time(value) -> int:
    rtnval = min(max(int(value), 0), _MAX_UINT32)
    return rtnval


@dataclasses.dataclass
class SshSftpAttributes:
    """
        The attributes of a file (draft-ietf-secsh-filexfer-02 section 5).  A field that is ``None`` is not sent
        (in a request: not to be changed).  ``uid`` and ``gid`` travel together, as do ``atime`` and ``mtime``.

        :param size: The size in bytes.
        :param uid: The numeric owner.
        :param gid: The numeric group.
        :param permissions: The POSIX mode bits, including the file type bits (``stat.S_IFREG`` ...).
        :param atime: The access time in seconds since the epoch.
        :param mtime: The modification time in seconds since the epoch.
        :param extended: ``(type, data)`` pairs of extended attributes.
    """
    size: Optional[int] = None
    uid: Optional[int] = None
    gid: Optional[int] = None
    permissions: Optional[int] = None
    atime: Optional[int] = None
    mtime: Optional[int] = None
    extended: List[Tuple[bytes, bytes]] = dataclasses.field(default_factory=list)

    @classmethod
    def from_stat(cls, stat_result: os.stat_result) -> "SshSftpAttributes":
        """
            :param stat_result: The result of ``os.stat`` / ``os.lstat`` / ``os.fstat``.

            :returns: The attributes OpenSSH reports for it: size, owner, mode and the two times (whole seconds).
        """
        rtnval = cls(size=stat_result.st_size, uid=stat_result.st_uid, gid=stat_result.st_gid,
                     permissions=stat_result.st_mode, atime=_clamp_time(stat_result.st_atime),
                     mtime=_clamp_time(stat_result.st_mtime))
        return rtnval


@dataclasses.dataclass
class SshSftpName:
    """
        One entry of an SSH_FXP_NAME reply: a directory entry.

        :param filename: The entry's name (no directory part).
        :param longname: The ``ls -l`` style line OpenSSH's ``sftp`` prints for ``ls -l`` (see
                         :func:`format_longname`).
        :param attributes: Its attributes (as ``lstat`` reports them).
    """
    filename: str
    longname: str
    attributes: SshSftpAttributes


@dataclasses.dataclass
class SshSftpVfsStats:
    """
        The answer to statvfs@openssh.com / fstatvfs@openssh.com (OpenSSH PROTOCOL section 4.4), the fields of
        POSIX ``struct statvfs``.
    """
    bsize: int = 0
    frsize: int = 0
    blocks: int = 0
    bfree: int = 0
    bavail: int = 0
    files: int = 0
    ffree: int = 0
    favail: int = 0
    fsid: int = 0
    flag: int = 0
    namemax: int = 0


def _mode_string(mode: int) -> str:
    """
        :returns: The ten character ``ls -l`` mode string, for example ``-rw-r--r--`` (OpenSSH's strmode()).
    """
    kinds = ((stat.S_ISREG, "-"), (stat.S_ISDIR, "d"), (stat.S_ISLNK, "l"), (stat.S_ISCHR, "c"),
             (stat.S_ISBLK, "b"), (stat.S_ISFIFO, "p"), (stat.S_ISSOCK, "s"))
    # strmode(): an unknown file type (or none sent) is "?".
    kind = "?"
    for predicate, letter in kinds:
        if predicate(mode):
            kind = letter
            break

    chars = [kind]
    for read_bit, write_bit, exec_bit, special_bit, special_char in (
            (stat.S_IRUSR, stat.S_IWUSR, stat.S_IXUSR, stat.S_ISUID, "s"),
            (stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP, stat.S_ISGID, "s"),
            (stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH, stat.S_ISVTX, "t")):
        chars.append("r" if mode & read_bit else "-")
        chars.append("w" if mode & write_bit else "-")
        if mode & special_bit:
            chars.append(special_char if mode & exec_bit else special_char.upper())
        else:
            chars.append("x" if mode & exec_bit else "-")
    rtnval = "".join(chars)
    return rtnval


def format_longname(filename: str, attributes: SshSftpAttributes, *, links: int = 1, owner: Optional[str] = None,
                    group: Optional[str] = None, now: Optional[float] = None) -> str:
    """
        Formats the ``longname`` of a directory entry the way OpenSSH's sftp-server does (ls_file()):
        ``mode links owner group size date name``.  ``sftp``'s ``ls -l`` prints it as it is.

        :param filename: The entry's name.
        :param attributes: Its attributes.
        :param links: The hard link count.
        :param owner: The owner's name; the numeric uid by default.
        :param group: The group's name; the numeric gid by default.
        :param now: The current time (for the date format); ``time.time()`` by default.

        :returns: The line, without a newline.
    """
    mode = attributes.permissions or 0
    if owner is None:
        owner = str(attributes.uid) if attributes.uid is not None else "0"
    if group is None:
        group = str(attributes.gid) if attributes.gid is not None else "0"
    mtime = attributes.mtime or 0
    if now is None:
        now = time.time()
    # ls(1): within six months the time of day, otherwise the year.
    six_months = 182 * 24 * 3600
    when = time.localtime(mtime)
    # "%b %e %H:%M" / "%b %e  %Y" as OpenSSH formats it; %e (space padded day) is not portable to Windows.
    day = "{} {:>2}".format(time.strftime("%b", when), when.tm_mday)
    if abs(now - mtime) < six_months:
        date = "{} {}".format(day, time.strftime("%H:%M", when))
    else:
        date = "{}  {}".format(day, when.tm_year)
    rtnval = "{} {:>3} {:<8.8} {:<8.8} {:>8} {} {}".format(_mode_string(mode), links, owner, group,
                                                           attributes.size or 0, date, filename)
    return rtnval


def _denied():
    raise SshSftpError(sshconstants.SSH_FX_PERMISSION_DENIED)


class SshSftpFile:
    """
        An open file, returned by :meth:`SshSftpHandler.open`.  The server calls its methods for READ, WRITE,
        FSTAT, FSETSTAT, fsync@openssh.com and fstatvfs@openssh.com on the handle, and :meth:`close` exactly once
        (on CLOSE, or when the session ends with the handle still open).  Every operation is denied unless a
        subclass implements it.
    """

    def read(self, offset: int, length: int) -> bytes:
        """
            :param offset: The byte offset.
            :param length: The most bytes to return (already bounded by the server's maximum read length).

            :returns: Up to ``length`` bytes; ``b""`` at the end of the file (the server answers SSH_FX_EOF).
            :raises: SshSftpError or OSError.
        """
        _denied()

    def write(self, offset: int, data: bytes):
        """
            Writes ``data`` at ``offset`` (files opened with SSH_FXF_APPEND write at the end).

            :raises: SshSftpError or OSError.
        """
        _denied()

    def stat(self) -> SshSftpAttributes:
        """
            :returns: The open file's attributes.
            :raises: SshSftpError or OSError.
        """
        _denied()

    def setstat(self, attributes: SshSftpAttributes):
        """
            Changes the attributes whose fields are not ``None``.

            :raises: SshSftpError or OSError.
        """
        _denied()

    def fsync(self):
        """
            Flushes the file to stable storage (fsync@openssh.com).

            :raises: SshSftpError or OSError.
        """
        _denied()

    def statvfs(self) -> SshSftpVfsStats:
        """
            :returns: The statistics of the filesystem holding the file (fstatvfs@openssh.com).
            :raises: SshSftpError or OSError.
        """
        _denied()

    def close(self):
        """
            Releases the file.  Called once.

            :raises: SshSftpError or OSError (reported to the client on CLOSE; the handle is gone either way).
        """
        return


class SshSftpDirectory:
    """
        An open directory listing, returned by :meth:`SshSftpHandler.opendir`; READDIR reads it in batches and
        :meth:`close` is called exactly once.
    """

    def read_names(self, max_count: int) -> Sequence[SshSftpName]:
        """
            :param max_count: The most entries to return.

            :returns: The next entries; an empty sequence at the end of the listing (the server answers
                      SSH_FX_EOF).
            :raises: SshSftpError or OSError.
        """
        _denied()

    def close(self):
        """
            Releases the listing.  Called once.
        """
        return


class SshSftpHandler:
    """
        The filesystem behind one SFTP session.  The server parses and bounds every request, then calls one method
        per operation with paths as ``str`` (the client's bytes decoded as UTF-8 with surrogate escapes, so any
        byte string round-trips) and answers with what it returns, or with the status of the
        :class:`SshSftpError` / OSError it raises (OSErrors are mapped as OpenSSH maps them, see
        :func:`sftp_status_from_os_error`).

        Every operation is denied (SSH_FX_PERMISSION_DENIED) unless a subclass implements it, so an application
        serves exactly the filesystem it implements.  :class:`SshConfinedSftpHandler` is an opt-in implementation
        confined to one directory.

        Paths are as the client sent them: absolute (``/a/b``) or relative to the session's starting directory,
        which :meth:`realpath` of ``"."`` names.  SFTP paths always use ``/``.

        One handler serves one session (:meth:`SshServerHandler.create_sftp_handler` makes it); its methods are
        called on the session's thread, one at a time.
    """

    #: The OpenSSH extensions (SFTP_HANDLER_EXTENSIONS) this handler implements; the server offers only these.
    extensions: Tuple[str, ...] = ()

    def session_started(self, channel):
        """
            Called before the first request.

            :param channel: The :class:`SshServerChannel` of the session (``channel.username`` is the user).
        """
        return

    def session_ended(self):
        """
            Called once when the session ends, after every open file and directory has been closed.
        """
        return

    def realpath(self, path: str) -> str:
        """
            :returns: The canonical absolute form of ``path`` (SSH_FXP_REALPATH); ``"."`` names the starting
                      directory.
        """
        _denied()

    def stat(self, path: str) -> SshSftpAttributes:
        """
            :returns: The attributes of ``path``, following symbolic links (SSH_FXP_STAT).
        """
        _denied()

    def lstat(self, path: str) -> SshSftpAttributes:
        """
            :returns: The attributes of ``path`` itself, not following a final symbolic link (SSH_FXP_LSTAT).
        """
        _denied()

    def open(self, path: str, flags: int, attributes: SshSftpAttributes) -> SshSftpFile:
        """
            Opens a file (SSH_FXP_OPEN).

            :param path: The file.
            :param flags: The SSH_FXF_* bits: READ, WRITE, APPEND, CREAT, TRUNC, EXCL.
            :param attributes: The attributes of a file it creates (``permissions`` in particular).

            :returns: The open file.
        """
        _denied()

    def opendir(self, path: str) -> SshSftpDirectory:
        """
            :returns: A listing of the directory ``path`` (SSH_FXP_OPENDIR).
        """
        _denied()

    def remove(self, path: str):
        """
            Removes a file (SSH_FXP_REMOVE).
        """
        _denied()

    def rename(self, old_path: str, new_path: str):
        """
            Renames ``old_path`` to ``new_path``, failing if ``new_path`` exists (SSH_FXP_RENAME, version 3
            semantics).
        """
        _denied()

    def posix_rename(self, old_path: str, new_path: str):
        """
            Renames, replacing ``new_path`` if it exists (posix-rename@openssh.com).
        """
        _denied()

    def mkdir(self, path: str, attributes: SshSftpAttributes):
        """
            Creates a directory (SSH_FXP_MKDIR) with ``attributes.permissions`` if given.
        """
        _denied()

    def rmdir(self, path: str):
        """
            Removes an empty directory (SSH_FXP_RMDIR).
        """
        _denied()

    def setstat(self, path: str, attributes: SshSftpAttributes):
        """
            Changes the attributes of ``path`` whose fields are not ``None``, following symbolic links
            (SSH_FXP_SETSTAT).
        """
        _denied()

    def readlink(self, path: str) -> str:
        """
            :returns: The target of the symbolic link ``path`` (SSH_FXP_READLINK).
        """
        _denied()

    def symlink(self, target: str, link_path: str):
        """
            Creates the symbolic link ``link_path`` pointing at ``target`` (SSH_FXP_SYMLINK; the server has
            already undone OpenSSH's reversed argument order).
        """
        _denied()

    def hardlink(self, old_path: str, new_path: str):
        """
            Creates the hard link ``new_path`` to ``old_path`` (hardlink@openssh.com).
        """
        _denied()

    def statvfs(self, path: str) -> SshSftpVfsStats:
        """
            :returns: The statistics of the filesystem holding ``path`` (statvfs@openssh.com).
        """
        _denied()


__all__ = [
    "SFTP_EXT_FSTATVFS",
    "SFTP_EXT_FSYNC",
    "SFTP_EXT_HARDLINK",
    "SFTP_EXT_POSIX_RENAME",
    "SFTP_EXT_STATVFS",
    "SFTP_HANDLER_EXTENSIONS",
    "SSH_FXE_STATVFS_ST_NOSUID",
    "SSH_FXE_STATVFS_ST_RDONLY",
    "STATUS_MESSAGES",
    "SshSftpAttributes",
    "SshSftpDirectory",
    "SshSftpError",
    "SshSftpFile",
    "SshSftpHandler",
    "SshSftpName",
    "SshSftpVfsStats",
    "format_longname",
    "sftp_status_from_os_error",
]
