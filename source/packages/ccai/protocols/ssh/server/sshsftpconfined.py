"""
    .. module:: sshsftpconfined
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: An opt-in SFTP filesystem confined to one directory (D2: never the default).  Every path is
                   resolved inside the root: ``..``, absolute paths, symbolic links (whatever they point at) and
                   rename or link targets can never reach outside it.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import collections
import errno
import logging
import os
import shutil
import stat

from typing import Dict, Iterator, List, Optional, Sequence, Tuple

from ccai.errors.exceptions import ConfigurationError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.server.sshsftphandler import (
    SFTP_EXT_FSTATVFS,
    SFTP_EXT_FSYNC,
    SFTP_EXT_HARDLINK,
    SFTP_EXT_POSIX_RENAME,
    SFTP_EXT_STATVFS,
    SSH_FXE_STATVFS_ST_NOSUID,
    SSH_FXE_STATVFS_ST_RDONLY,
    SshSftpAttributes,
    SshSftpDirectory,
    SshSftpError,
    SshSftpFile,
    SshSftpHandler,
    SshSftpName,
    SshSftpVfsStats,
    format_longname,
)

try:
    import grp
    import pwd
except ImportError:
    # Windows: owners are shown as numbers.
    grp = None
    pwd = None

logger = logging.getLogger(__name__)

# The symbolic links one path may pass through before the walk gives up with ELOOP (Linux's limit).
MAX_SYMLINK_FOLLOWS = 40
# Bounds of one resolution: the components processed (including those symbolic links add) and the depth below
# the root.  They keep a hostile path from making the server open directories without end.
MAX_PATH_COMPONENTS = 1024
MAX_PATH_DEPTH = 256

# The largest file offset or size the platform's off_t holds.
MAX_FILE_OFFSET = (1 << 63) - 1

_O_BINARY = getattr(os, "O_BINARY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
# Linux's O_PATH opens a directory for traversal without read permission (search is enough), as path resolution
# itself does.
_O_PATH = getattr(os, "O_PATH", 0)

#: True where the walk uses directory descriptors (``openat`` and friends with O_NOFOLLOW): each component is opened
#: relative to the directory before it, so a symbolic link swapped in between a check and its use is never followed.
DIR_FD_SUPPORTED = (
    os.name == "posix" and _O_NOFOLLOW != 0 and _O_DIRECTORY != 0 and
    all(function in os.supports_dir_fd for function in (os.open, os.stat, os.readlink, os.mkdir, os.rmdir,
                                                         os.unlink, os.rename, os.symlink)) and
    os.scandir in os.supports_fd
)
_LINK_NOFOLLOW_SUPPORTED = os.link in os.supports_follow_symlinks if hasattr(os, "link") else False
_PROC_SELF_FD = "/proc/self/fd"

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Names Windows maps to devices in every directory, with or without an extension.
_WINDOWS_RESERVED_NAMES = frozenset(["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"] +
                                    ["COM{}".format(index) for index in range(1, 10)] +
                                    ["LPT{}".format(index) for index in range(1, 10)])
_WINDOWS_BAD_CHARACTERS = frozenset('<>:"|?*\\') | frozenset(chr(code) for code in range(32))


def windows_name_allowed(name: str) -> bool:
    """
        :param name: One path component.

        :returns: False for a name Windows would reinterpret rather than store as given: one with ``\\``, ``:``
                  (alternate data streams, drives), ``<>"|?*`` or a control character, one ending in a dot or a
                  space (Windows drops them), or a device name such as ``CON`` or ``COM1.txt``.
    """
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    rtnval = not (any(char in _WINDOWS_BAD_CHARACTERS for char in name) or name.endswith((".", " ")) or
                  stem in _WINDOWS_RESERVED_NAMES)
    return rtnval


def _os_error(code: int) -> OSError:
    rtnval = OSError(code, os.strerror(code))
    return rtnval


def _denied(message: str = "Permission denied") -> SshSftpError:
    rtnval = SshSftpError(sshconstants.SSH_FX_PERMISSION_DENIED, message)
    return rtnval


class _Dir:
    """
        A directory of the walk: a descriptor (directory-descriptor mode) or a real path (path mode).  ``owned``
        descriptors are closed by the walk; the root's is not.
    """

    def __init__(self, fd: Optional[int] = None, real: Optional[str] = None, owned: bool = False):
        self.fd = fd
        self.real = real
        self.owned = owned
        return

    def close(self):
        if self.owned is True and self.fd is not None:
            os.close(self.fd)
            self.fd = None
        return


class _Resolved:
    """
        The result of resolving a client path: the directory that holds the target, the target's name in it
        (``None`` when the target is that directory itself), and the virtual path of the directory.  A context
        manager: the directory's descriptor is closed on exit.
    """

    def __init__(self, directory: _Dir, names: List[str], name: Optional[str]):
        self.directory = directory
        self.names = names
        self.name = name
        return

    @property
    def virtual(self) -> str:
        parts = list(self.names)
        if self.name is not None:
            parts.append(self.name)
        rtnval = "/" + "/".join(parts)
        return rtnval

    def at(self) -> Tuple[str, dict]:
        """
            :returns: The ``(path, keyword arguments)`` to pass to an ``os`` function for the target: its name
                      and ``dir_fd``, or its real path.
        """
        rtnval = _location(self.directory, self.name)
        return rtnval

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.directory.close()
        return False


def _location(directory: _Dir, name: Optional[str]) -> Tuple[str, dict]:
    if name is None:
        name = "."
    if directory.fd is not None:
        rtnval = (name, {"dir_fd": directory.fd})
    else:
        rtnval = (os.path.join(directory.real, name), {})
    return rtnval


def _two_locations(source: _Resolved, destination: _Resolved) -> Tuple[str, str, dict]:
    source_path, source_kwargs = source.at()
    destination_path, destination_kwargs = destination.at()
    kwargs = {}
    if "dir_fd" in source_kwargs:
        kwargs["src_dir_fd"] = source_kwargs["dir_fd"]
    if "dir_fd" in destination_kwargs:
        kwargs["dst_dir_fd"] = destination_kwargs["dir_fd"]
    rtnval = (source_path, destination_path, kwargs)
    return rtnval


class _ConfinedFile(SshSftpFile):
    """
        A file opened by :class:`SshConfinedSftpHandler`: a descriptor, read and written at explicit offsets.
    """

    def __init__(self, fd: int, *, readable: bool, writable: bool, append: bool, read_only: bool,
                 real_path: Optional[str]):
        self._fd = fd
        self._readable = readable
        self._writable = writable
        self._append = append
        self._read_only = read_only
        # Only used where the platform cannot change attributes through a descriptor (Windows).
        self._real_path = real_path
        return

    def _descriptor(self) -> int:
        if self._fd is None:
            raise _os_error(errno.EBADF)
        return self._fd

    def read(self, offset: int, length: int) -> bytes:
        if self._readable is False:
            raise _denied("The file was not opened for reading")
        if offset > MAX_FILE_OFFSET:
            return b""
        fd = self._descriptor()
        if hasattr(os, "pread"):
            rtnval = os.pread(fd, length, offset)
        else:
            os.lseek(fd, offset, os.SEEK_SET)
            rtnval = os.read(fd, length)
        return rtnval

    def write(self, offset: int, data: bytes):
        if self._writable is False:
            raise _denied("The file was not opened for writing")
        if offset > MAX_FILE_OFFSET - len(data):
            raise _os_error(errno.EFBIG)
        fd = self._descriptor()
        view = memoryview(data)
        if self._append is True:
            # O_APPEND: every write goes to the end, whatever the offset (as OpenSSH does).
            while len(view) > 0:
                view = view[os.write(fd, view):]
        elif hasattr(os, "pwrite"):
            while len(view) > 0:
                written = os.pwrite(fd, view, offset)
                view = view[written:]
                offset += written
        else:
            os.lseek(fd, offset, os.SEEK_SET)
            while len(view) > 0:
                view = view[os.write(fd, view):]
        return

    def stat(self) -> SshSftpAttributes:
        rtnval = SshSftpAttributes.from_stat(os.fstat(self._descriptor()))
        return rtnval

    def setstat(self, attributes: SshSftpAttributes):
        if self._read_only is True:
            raise _denied("The filesystem is read-only")
        fd = self._descriptor()
        if attributes.size is not None:
            if self._writable is False:
                raise _denied("The file was not opened for writing")
            if attributes.size > MAX_FILE_OFFSET:
                raise _os_error(errno.EFBIG)
            os.ftruncate(fd, attributes.size)
        if attributes.permissions is not None:
            if os.chmod in os.supports_fd:
                os.chmod(fd, attributes.permissions & 0o7777)
            else:
                os.chmod(self._real_path, attributes.permissions & 0o7777)
        if attributes.atime is not None and attributes.mtime is not None:
            if os.utime in os.supports_fd:
                os.utime(fd, (attributes.atime, attributes.mtime))
            else:
                os.utime(self._real_path, (attributes.atime, attributes.mtime))
        if attributes.uid is not None and attributes.gid is not None:
            if not hasattr(os, "fchown"):
                raise SshSftpError(sshconstants.SSH_FX_OP_UNSUPPORTED, "Owners cannot be changed here")
            os.fchown(fd, attributes.uid, attributes.gid)
        return

    def fsync(self):
        os.fsync(self._descriptor())
        return

    def statvfs(self) -> SshSftpVfsStats:
        fd = self._descriptor()
        if hasattr(os, "fstatvfs"):
            rtnval = _vfs_stats(os.fstatvfs(fd), self._read_only)
        else:
            # Windows: the free space of the directory holding the file.
            rtnval = _disk_usage_stats(os.path.dirname(self._real_path), self._read_only)
        return rtnval

    def close(self):
        fd = self._fd
        self._fd = None
        if fd is not None:
            os.close(fd)
        return


class _ConfinedDirectory(SshSftpDirectory):
    """
        A directory listing of :class:`SshConfinedSftpHandler`; entries are reported as ``lstat`` sees them (a
        symbolic link as a link, as OpenSSH does).  "." and ".." are not listed.
    """

    def __init__(self, handler: "SshConfinedSftpHandler", fd: Optional[int], real_path: Optional[str]):
        self._handler = handler
        self._fd = fd
        self._real_path = real_path
        self._scanner = os.scandir(fd if fd is not None else real_path)
        self._entries: Iterator = iter(self._scanner)
        return

    def read_names(self, max_count: int) -> Sequence[SshSftpName]:
        names = []
        while len(names) < max_count:
            entry = next(self._entries, None)
            if entry is None:
                break
            try:
                if self._fd is not None:
                    entry_stat = os.stat(entry.name, dir_fd=self._fd, follow_symlinks=False)
                else:
                    entry_stat = os.stat(os.path.join(self._real_path, entry.name), follow_symlinks=False)
            except OSError as stat_err:
                # Removed since the directory was read.
                logger.debug("Skipping a directory entry that cannot be read: %s", stat_err)
                continue
            names.append(self._handler.name_entry(entry.name, entry_stat))
        return names

    def close(self):
        scanner = self._scanner
        self._scanner = None
        fd = self._fd
        self._fd = None
        try:
            if scanner is not None:
                scanner.close()
        finally:
            if fd is not None:
                os.close(fd)
        return


def _vfs_stats(result, read_only: bool) -> SshSftpVfsStats:
    flag = 0
    if result.f_flag & getattr(os, "ST_RDONLY", 1) or read_only is True:
        flag |= SSH_FXE_STATVFS_ST_RDONLY
    if result.f_flag & getattr(os, "ST_NOSUID", 2):
        flag |= SSH_FXE_STATVFS_ST_NOSUID
    rtnval = SshSftpVfsStats(bsize=result.f_bsize, frsize=result.f_frsize, blocks=result.f_blocks,
                             bfree=result.f_bfree, bavail=result.f_bavail, files=result.f_files,
                             ffree=result.f_ffree, favail=result.f_favail, fsid=getattr(result, "f_fsid", 0),
                             flag=flag, namemax=result.f_namemax)
    return rtnval


def _disk_usage_stats(real_path: str, read_only: bool) -> SshSftpVfsStats:
    """
        statvfs for platforms without it (Windows): the sizes from ``shutil.disk_usage`` in 4 KiB blocks.
    """
    usage = shutil.disk_usage(real_path)
    block = 4096
    rtnval = SshSftpVfsStats(bsize=block, frsize=block, blocks=usage.total // block, bfree=usage.free // block,
                             bavail=usage.free // block, namemax=255,
                             flag=SSH_FXE_STATVFS_ST_RDONLY if read_only else 0)
    return rtnval


class SshConfinedSftpHandler(SshSftpHandler):
    """
        An opt-in SFTP filesystem confined to the directory ``root`` (D2: the server never uses it unless the
        application returns it from :meth:`SshServerHandler.create_sftp_handler`).  It runs with the server's
        own OS user and permissions.

        The client sees ``root`` as ``/``, which is also its starting directory.  Every path is resolved inside
        the root, with chroot semantics:

        - ``..`` at the root stays at the root; absolute paths start at the root.
        - Symbolic links are followed inside the root: an absolute target starts at the root and ``..`` in a
          target stops at the root, so a link that points outside (``/etc``, ``../../..``), whether it was
          there before or created by a client, resolves to a path inside.  At most 40 links per path.
        - SYMLINK stores the target relative to the link's directory and normalized inside the root, so the link
          also stays inside for every other reader of the directory.  READLINK returns what is stored.
        - RENAME, posix-rename and hard links resolve both paths the same way; a hard link is made to the entry
          itself, never to what a symbolic link points at.
        - Only regular files can be opened (a FIFO or device in the root cannot block or reach hardware).

        Race safety: on POSIX (DIR_FD_SUPPORTED) each component is opened relative to the directory before it
        with O_NOFOLLOW and every operation is made relative to the directory's descriptor, so a symbolic link
        that appears between a check and its use is detected (ELOOP) or not followed; ``..`` re-opens the parent
        from the root instead of following the on-disk "..".  The residual risk: a local process that can write
        both inside and outside the root, and moves a directory out of the root while a request walks through
        it, can make that one request operate in the moved directory.  SFTP clients cannot do this (no request
        reaches outside).  On Linux, attributes are changed through O_PATH descriptors (/proc/self/fd); where
        neither that nor a no-follow variant exists, an lstat check precedes the change (a narrow race).

        Without directory descriptors (Windows, or ``use_dir_fd=False``) every component is checked with lstat
        before it is used and opened files are compared with that check afterwards; a link swapped in between a
        check and a path-based operation other than open can still be followed (a race window, not a logic
        hole).  Windows reparse points other than symbolic links (junctions, mount points) are refused, and so
        are names Windows would reinterpret (``:``, ``\\``, device names such as ``CON``, trailing dots or
        spaces).

        ``read_only=True`` refuses every change (SSH_FX_PERMISSION_DENIED): opening for writing, SETSTAT,
        REMOVE, MKDIR, RMDIR, RENAME, SYMLINK and the posix-rename and hardlink extensions.

        One instance serves one session; it keeps a descriptor of the root open until the session ends.
    """

    extensions = (SFTP_EXT_POSIX_RENAME, SFTP_EXT_STATVFS, SFTP_EXT_FSTATVFS, SFTP_EXT_HARDLINK, SFTP_EXT_FSYNC)

    def __init__(self, root: str, *, read_only: bool = False, use_dir_fd: Optional[bool] = None):
        """
            :param root: The directory the client sees as ``/``.  It must exist.
            :param read_only: True to refuse every change.
            :param use_dir_fd: ``None`` uses directory descriptors where the platform supports them
                               (DIR_FD_SUPPORTED); ``False`` forces the path-checking mode Windows uses.

            :raises: ConfigurationError if ``root`` is not a directory; SemanticError for ``use_dir_fd=True``
                     where the platform cannot do it.
        """
        super().__init__()
        if not isinstance(root, str) or not os.path.isdir(root):
            raise ConfigurationError("The SFTP root {!r} is not a directory.".format(root))
        if use_dir_fd is True and DIR_FD_SUPPORTED is False:
            raise SemanticError("use_dir_fd=True: this platform has no openat()-style directory descriptors.")
        self.root = os.path.abspath(root)
        self.read_only = bool(read_only)
        self.use_dir_fd = DIR_FD_SUPPORTED if use_dir_fd is None else bool(use_dir_fd)
        self._root_real = os.path.realpath(self.root)
        self._root_fd = None
        self._owner_names: Dict[int, str] = {}
        self._group_names: Dict[int, str] = {}
        if not _LINK_NOFOLLOW_SUPPORTED and os.name != "nt":
            # Without linkat() a POSIX link() may follow a symbolic link that appears between the check and the
            # call, linking its target: the extension is not offered.
            self.extensions = tuple(name for name in self.extensions if name != SFTP_EXT_HARDLINK)
        return

    # ----------------------------------------------------------------------------------------------------------
    # Session

    def session_ended(self):
        self.close()
        return

    def close(self):
        """
            Closes the root's descriptor (it is opened again if the handler is used after this).
        """
        fd = self._root_fd
        self._root_fd = None
        if fd is not None:
            os.close(fd)
        return

    def _root_dir(self) -> _Dir:
        if self.use_dir_fd is True:
            if self._root_fd is None:
                self._root_fd = os.open(self.root, (_O_PATH or os.O_RDONLY) | _O_DIRECTORY | _O_CLOEXEC)
            rtnval = _Dir(fd=self._root_fd)
        else:
            rtnval = _Dir(real=self._root_real)
        return rtnval

    def _check_writable(self):
        if self.read_only is True:
            raise _denied("The filesystem is read-only")
        return

    # ----------------------------------------------------------------------------------------------------------
    # Resolution

    @staticmethod
    def _split(path: str) -> List[str]:
        if os.name == "nt":
            rtnval = path.replace("\\", "/").split("/")
        else:
            rtnval = path.split("/")
        return rtnval

    @staticmethod
    def _is_absolute_target(target: str) -> bool:
        """
            :returns: True for a link target that starts at the root; raises for Windows targets with a drive or
                      a UNC prefix, which have no meaning inside the root.
        """
        if os.name == "nt":
            drive, _ = os.path.splitdrive(target)
            if drive != "":
                raise _denied("Symbolic link target outside the root")
            rtnval = target.startswith(("/", "\\"))
        else:
            rtnval = target.startswith("/")
        return rtnval

    @staticmethod
    def _check_component(name: str):
        """
            :raises: SshSftpError for a name the platform would reinterpret (Windows only; on POSIX every name
                     without "/" and NUL is literal).
        """
        if os.name == "nt" and windows_name_allowed(name) is False:
            raise _denied("File name not allowed")
        return

    @staticmethod
    def _check_not_reparse_point(entry_stat: os.stat_result):
        attributes = getattr(entry_stat, "st_file_attributes", 0)
        if attributes & _FILE_ATTRIBUTE_REPARSE_POINT and not stat.S_ISLNK(entry_stat.st_mode):
            raise _denied("Junctions and mount points are not followed")
        return

    def _enter(self, current: _Dir, name: str) -> Tuple[Optional[_Dir], Optional[str]]:
        """
            Steps into the directory ``name`` of ``current``.

            :returns: ``(directory, None)``, or ``(None, link target)`` when ``name`` is a symbolic link.
            :raises: OSError (ENOTDIR for anything else that is not a directory).
        """
        if current.fd is not None:
            try:
                fd = os.open(name, (_O_PATH or os.O_RDONLY) | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                             dir_fd=current.fd)
            except OSError as open_err:
                # A symbolic link fails O_NOFOLLOW with ELOOP (ENOTDIR with O_PATH, EMLINK on FreeBSD).
                if open_err.errno not in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                    raise
                try:
                    target = os.readlink(name, dir_fd=current.fd)
                except OSError:
                    raise open_err from None
                return (None, target)
            rtnval = (_Dir(fd=fd, owned=True), None)
        else:
            real = os.path.join(current.real, name)
            entry_stat = os.lstat(real)
            if stat.S_ISLNK(entry_stat.st_mode):
                return (None, os.readlink(real))
            self._check_not_reparse_point(entry_stat)
            if not stat.S_ISDIR(entry_stat.st_mode):
                raise _os_error(errno.ENOTDIR)
            rtnval = (_Dir(real=real), None)
        return rtnval

    def _link_target_or_none(self, current: _Dir, name: str) -> Optional[str]:
        """
            :returns: The target if ``name`` in ``current`` is a symbolic link; ``None`` if it is anything else or
                      does not exist.
        """
        rtnval = None
        if current.fd is not None:
            try:
                rtnval = os.readlink(name, dir_fd=current.fd)
            except OSError as readlink_err:
                # EINVAL: not a symbolic link.  ENOENT: not there (it may be about to be created).
                if readlink_err.errno not in (errno.EINVAL, errno.ENOENT):
                    raise
        else:
            real = os.path.join(current.real, name)
            try:
                entry_stat = os.lstat(real)
            except FileNotFoundError:
                return None
            if stat.S_ISLNK(entry_stat.st_mode):
                rtnval = os.readlink(real)
            else:
                self._check_not_reparse_point(entry_stat)
        return rtnval

    def _reenter(self, current: _Dir, names: List[str]) -> _Dir:
        """
            Goes back to the directory ``names`` below the root (after ".."), opening each component again with
            O_NOFOLLOW: the on-disk ".." is never followed, so a directory moved elsewhere cannot lead outside.
        """
        current.close()
        directory = self._root_dir()
        if directory.fd is not None:
            for name in names:
                entered, target = self._enter(directory, name)
                directory.close()
                if entered is None:
                    # A directory of the path became a symbolic link meanwhile.
                    raise _os_error(errno.ELOOP)
                directory = entered
        else:
            directory = _Dir(real=os.path.join(self._root_real, *names)) if names else directory
        return directory

    def resolve(self, path: str, *, follow_last: bool = True) -> _Resolved:
        """
            Resolves a client path inside the root (see the class description).

            :param path: The path as the client sent it.
            :param follow_last: Whether a symbolic link as the last component is followed (STAT, OPEN) or is
                                itself the target (LSTAT, REMOVE, RENAME, READLINK).

            :returns: A :class:`_Resolved` (a context manager that releases its descriptor).
            :raises: OSError (ENOENT, ENOTDIR, ELOOP, ENAMETOOLONG) or SshSftpError.
        """
        if len(path) > 1:
            # A trailing slash names the same entry, as POSIX resolution allows for directories.
            path = path.rstrip("/") or "/"
        components = collections.deque(self._split(path))
        names: List[str] = []
        current = self._root_dir()
        result_name = None
        links = 0
        processed = 0
        try:
            while len(components) > 0:
                component = components.popleft()
                processed += 1
                if processed > MAX_PATH_COMPONENTS:
                    raise _os_error(errno.ENAMETOOLONG)
                if component in ("", "."):
                    continue
                if component == "..":
                    if len(names) > 0:
                        names.pop()
                        current = self._reenter(current, names)
                    continue
                self._check_component(component)

                is_last = len(components) == 0
                target = None
                if is_last is True:
                    if follow_last is True:
                        target = self._link_target_or_none(current, component)
                    if target is None:
                        result_name = component
                        break
                else:
                    entered, target = self._enter(current, component)
                    if entered is not None:
                        current.close()
                        current = entered
                        names.append(component)
                        if len(names) > MAX_PATH_DEPTH:
                            raise _os_error(errno.ENAMETOOLONG)
                        continue

                # A symbolic link: continue with its target, inside the root.
                links += 1
                if links > MAX_SYMLINK_FOLLOWS:
                    raise _os_error(errno.ELOOP)
                if self._is_absolute_target(target):
                    current.close()
                    current = self._root_dir()
                    names = []
                components.extendleft(reversed(self._split(target)))
        except BaseException:
            current.close()
            raise
        rtnval = _Resolved(current, names, result_name)
        return rtnval

    @staticmethod
    def _require_name(resolved: _Resolved):
        if resolved.name is None:
            raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Not allowed on this directory")
        return

    def _check_path_mode_entry(self, resolved: _Resolved) -> Optional[os.stat_result]:
        """
            Path mode: the target must not be a symbolic link (the walk resolved them; one now is a race) or a
            reparse point.

            :returns: Its lstat, or ``None`` if it does not exist.
        """
        rtnval = None
        if resolved.directory.fd is None:
            path, _ = resolved.at()
            try:
                rtnval = os.lstat(path)
            except FileNotFoundError:
                return None
            if stat.S_ISLNK(rtnval.st_mode):
                raise _os_error(errno.ELOOP)
            self._check_not_reparse_point(rtnval)
        return rtnval

    # ----------------------------------------------------------------------------------------------------------
    # Names and attributes

    def name_entry(self, filename: str, entry_stat: os.stat_result) -> SshSftpName:
        """
            :returns: The directory entry of ``filename``, with OpenSSH's long name (owner and group names where
                      the platform has them).
        """
        attributes = SshSftpAttributes.from_stat(entry_stat)
        longname = format_longname(filename, attributes, links=entry_stat.st_nlink,
                                   owner=self._owner_name(entry_stat.st_uid),
                                   group=self._group_name(entry_stat.st_gid))
        rtnval = SshSftpName(filename, longname, attributes)
        return rtnval

    def _owner_name(self, uid: int) -> Optional[str]:
        if pwd is None:
            return None
        if uid not in self._owner_names:
            try:
                self._owner_names[uid] = pwd.getpwuid(uid).pw_name
            except KeyError:
                self._owner_names[uid] = str(uid)
        return self._owner_names[uid]

    def _group_name(self, gid: int) -> Optional[str]:
        if grp is None:
            return None
        if gid not in self._group_names:
            try:
                self._group_names[gid] = grp.getgrgid(gid).gr_name
            except KeyError:
                self._group_names[gid] = str(gid)
        return self._group_names[gid]

    # ----------------------------------------------------------------------------------------------------------
    # Operations

    def realpath(self, path: str) -> str:
        with self.resolve(path, follow_last=True) as resolved:
            rtnval = resolved.virtual
        return rtnval

    def stat(self, path: str) -> SshSftpAttributes:
        with self.resolve(path, follow_last=True) as resolved:
            self._check_path_mode_entry(resolved)
            location, kwargs = resolved.at()
            rtnval = SshSftpAttributes.from_stat(os.stat(location, follow_symlinks=False, **kwargs))
        return rtnval

    def lstat(self, path: str) -> SshSftpAttributes:
        with self.resolve(path, follow_last=False) as resolved:
            location, kwargs = resolved.at()
            rtnval = SshSftpAttributes.from_stat(os.stat(location, follow_symlinks=False, **kwargs))
        return rtnval

    def open(self, path: str, flags: int, attributes: SshSftpAttributes) -> SshSftpFile:
        changing = sshconstants.SSH_FXF_WRITE | sshconstants.SSH_FXF_APPEND | sshconstants.SSH_FXF_CREAT | \
            sshconstants.SSH_FXF_TRUNC
        if flags & changing:
            self._check_writable()

        readable = bool(flags & sshconstants.SSH_FXF_READ)
        writable = bool(flags & (sshconstants.SSH_FXF_WRITE | sshconstants.SSH_FXF_APPEND))
        if readable and writable:
            os_flags = os.O_RDWR
        elif writable:
            os_flags = os.O_WRONLY
        else:
            # Neither READ nor WRITE: read-only, as OpenSSH's flags_from_portable() does.
            os_flags = os.O_RDONLY
            readable = True
        append = bool(flags & sshconstants.SSH_FXF_APPEND)
        if append:
            os_flags |= os.O_APPEND
        if flags & sshconstants.SSH_FXF_CREAT:
            os_flags |= os.O_CREAT
        if flags & sshconstants.SSH_FXF_TRUNC:
            os_flags |= os.O_TRUNC
        exclusive = bool(flags & sshconstants.SSH_FXF_EXCL)
        if exclusive:
            os_flags |= os.O_EXCL
        # O_NONBLOCK keeps a FIFO from blocking the open; it is cleared once the file is known to be regular.
        os_flags |= _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY
        mode = (attributes.permissions & 0o7777) if attributes.permissions is not None else 0o666

        # O_CREAT|O_EXCL never follows a final symbolic link, so neither does the walk.
        with self.resolve(path, follow_last=not exclusive) as resolved:
            self._require_name(resolved)
            before = self._check_path_mode_entry(resolved)
            location, kwargs = resolved.at()
            fd = os.open(location, os_flags, mode, **kwargs)
            try:
                opened_stat = os.fstat(fd)
                if resolved.directory.fd is None:
                    self._check_same_file(location, before, opened_stat)
                if not stat.S_ISREG(opened_stat.st_mode):
                    raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Not a regular file")
                if _O_NONBLOCK:
                    os.set_blocking(fd, True)
            except BaseException:
                os.close(fd)
                raise
            real_path = location if resolved.directory.fd is None else None
        rtnval = _ConfinedFile(fd, readable=readable, writable=writable, append=append, read_only=self.read_only,
                               real_path=real_path)
        return rtnval

    @staticmethod
    def _check_same_file(location: str, before: Optional[os.stat_result], opened_stat: os.stat_result):
        """
            Path mode: the file opened must be the entry checked before (and still at the path), not a link or
            file swapped in between.
        """
        after = os.lstat(location)
        same = (after.st_dev, after.st_ino) == (opened_stat.st_dev, opened_stat.st_ino)
        if before is not None:
            same = same and (before.st_dev, before.st_ino) == (opened_stat.st_dev, opened_stat.st_ino)
        if same is False or stat.S_ISLNK(after.st_mode):
            raise _os_error(errno.ELOOP)
        return

    def opendir(self, path: str) -> SshSftpDirectory:
        with self.resolve(path, follow_last=True) as resolved:
            if resolved.directory.fd is not None:
                name = resolved.name if resolved.name is not None else "."
                fd = os.open(name, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                             dir_fd=resolved.directory.fd)
                try:
                    rtnval = _ConfinedDirectory(self, fd, None)
                except BaseException:
                    os.close(fd)
                    raise
            else:
                entry_stat = self._check_path_mode_entry(resolved)
                location, _ = resolved.at()
                if entry_stat is None:
                    raise _os_error(errno.ENOENT)
                if not stat.S_ISDIR(entry_stat.st_mode):
                    raise _os_error(errno.ENOTDIR)
                rtnval = _ConfinedDirectory(self, None, location)
        return rtnval

    def remove(self, path: str):
        self._check_writable()
        with self.resolve(path, follow_last=False) as resolved:
            self._require_name(resolved)
            location, kwargs = resolved.at()
            os.unlink(location, **kwargs)
        return

    def mkdir(self, path: str, attributes: SshSftpAttributes):
        self._check_writable()
        mode = (attributes.permissions & 0o7777) if attributes.permissions is not None else 0o777
        with self.resolve(path, follow_last=False) as resolved:
            if resolved.name is None:
                raise _os_error(errno.EEXIST)
            location, kwargs = resolved.at()
            os.mkdir(location, mode, **kwargs)
        return

    def rmdir(self, path: str):
        self._check_writable()
        with self.resolve(path, follow_last=False) as resolved:
            self._require_name(resolved)
            location, kwargs = resolved.at()
            os.rmdir(location, **kwargs)
        return

    def rename(self, old_path: str, new_path: str):
        """
            Version 3 RENAME fails if ``new_path`` exists.  As OpenSSH's sftp-server: a regular file is linked to
            the new name and then unlinked (no window in which an existing file could be replaced); where the
            filesystem cannot link, and for other entries, the new name is checked and then renamed.
        """
        self._check_writable()
        with self.resolve(old_path, follow_last=False) as source, \
                self.resolve(new_path, follow_last=False) as destination:
            self._require_name(source)
            self._require_name(destination)
            source_path, destination_path, kwargs = _two_locations(source, destination)
            source_location, source_kwargs = source.at()
            destination_location, destination_kwargs = destination.at()
            source_stat = os.stat(source_location, follow_symlinks=False, **source_kwargs)

            if os.name == "nt":
                # Windows' rename already fails when the new name exists.
                os.rename(source_path, destination_path, **kwargs)
                return

            if stat.S_ISREG(source_stat.st_mode) and _LINK_NOFOLLOW_SUPPORTED:
                try:
                    os.link(source_path, destination_path, follow_symlinks=False, **kwargs)
                except OSError as link_err:
                    if link_err.errno not in (errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS, errno.EXDEV,
                                              errno.EPERM, errno.EMLINK):
                        raise
                    logger.debug("Hard links unavailable for RENAME (%s); checking and renaming.", link_err)
                else:
                    try:
                        os.unlink(source_location, **source_kwargs)
                    except OSError:
                        os.unlink(destination_location, **destination_kwargs)
                        raise
                    return

            if self._exists(destination_location, destination_kwargs):
                raise _os_error(errno.EEXIST)
            os.rename(source_path, destination_path, **kwargs)
        return

    @staticmethod
    def _exists(location: str, kwargs: dict) -> bool:
        try:
            os.stat(location, follow_symlinks=False, **kwargs)
        except FileNotFoundError:
            return False
        return True

    def posix_rename(self, old_path: str, new_path: str):
        self._check_writable()
        with self.resolve(old_path, follow_last=False) as source, \
                self.resolve(new_path, follow_last=False) as destination:
            self._require_name(source)
            self._require_name(destination)
            source_path, destination_path, kwargs = _two_locations(source, destination)
            os.replace(source_path, destination_path, **kwargs)
        return

    def hardlink(self, old_path: str, new_path: str):
        self._check_writable()
        with self.resolve(old_path, follow_last=False) as source, \
                self.resolve(new_path, follow_last=False) as destination:
            self._require_name(source)
            self._require_name(destination)
            source_path, destination_path, kwargs = _two_locations(source, destination)
            if _LINK_NOFOLLOW_SUPPORTED:
                # Never AT_SYMLINK_FOLLOW: a link to a symbolic link is another link, not its target.
                os.link(source_path, destination_path, follow_symlinks=False, **kwargs)
            elif os.name == "nt":
                # Windows' CreateHardLink links the entry itself; reparse points are refused.
                self._check_path_mode_entry(source)
                os.link(source_path, destination_path, **kwargs)
            else:
                raise SshSftpError(sshconstants.SSH_FX_OP_UNSUPPORTED, "Hard links are not supported here")
        return

    def readlink(self, path: str) -> str:
        with self.resolve(path, follow_last=False) as resolved:
            self._require_name(resolved)
            location, kwargs = resolved.at()
            rtnval = os.readlink(location, **kwargs)
        return rtnval

    def symlink(self, target: str, link_path: str):
        self._check_writable()
        if target == "":
            raise _os_error(errno.ENOENT)
        with self.resolve(link_path, follow_last=False) as resolved:
            self._require_name(resolved)
            stored = self.confined_link_target(resolved.names, target)
            location, kwargs = resolved.at()
            os.symlink(stored, location, **kwargs)
        return

    def confined_link_target(self, link_directory: Sequence[str], target: str) -> str:
        """
            The target a new symbolic link stores: ``target`` normalized inside the root (``..`` stops at the
            root, an absolute target starts there) and written relative to the link's directory, so that every
            reader of the directory, not only this server, stays inside the root.

            :param link_directory: The link's directory, as names below the root.
            :param target: The target the client asked for.

            :returns: The relative target to store.
        """
        base = [] if self._is_absolute_target(target) else list(link_directory)
        for part in self._split(target):
            if part in ("", "."):
                continue
            if part == "..":
                if len(base) > 0:
                    base.pop()
                continue
            self._check_component(part)
            base.append(part)

        common = 0
        while common < len(base) and common < len(link_directory) and base[common] == link_directory[common]:
            common += 1
        parts = [".."] * (len(link_directory) - common) + base[common:]
        separator = "\\" if os.name == "nt" else "/"
        rtnval = separator.join(parts) if len(parts) > 0 else "."
        return rtnval

    def setstat(self, path: str, attributes: SshSftpAttributes):
        self._check_writable()
        with self.resolve(path, follow_last=True) as resolved:
            self._check_path_mode_entry(resolved)
            location, kwargs = resolved.at()
            if attributes.size is not None:
                self._truncate_at(resolved, attributes.size)
            if attributes.permissions is not None:
                self._chmod_at(location, kwargs, attributes.permissions & 0o7777)
            if attributes.atime is not None and attributes.mtime is not None:
                self._change_at(os.utime, location, kwargs, (attributes.atime, attributes.mtime))
            if attributes.uid is not None and attributes.gid is not None:
                if not hasattr(os, "chown"):
                    raise SshSftpError(sshconstants.SSH_FX_OP_UNSUPPORTED, "Owners cannot be changed here")
                self._change_at(os.chown, location, kwargs, attributes.uid, attributes.gid)
        return

    def _truncate_at(self, resolved: _Resolved, size: int):
        if size > MAX_FILE_OFFSET:
            raise _os_error(errno.EFBIG)
        location, kwargs = resolved.at()
        fd = os.open(location, os.O_WRONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY, **kwargs)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise SshSftpError(sshconstants.SSH_FX_FAILURE, "Not a regular file")
            os.ftruncate(fd, size)
        finally:
            os.close(fd)
        return

    @staticmethod
    def _check_not_link(location: str, kwargs: dict):
        if stat.S_ISLNK(os.stat(location, follow_symlinks=False, **kwargs).st_mode):
            raise _os_error(errno.ELOOP)
        return

    def _chmod_at(self, location: str, kwargs: dict, mode: int):
        """
            Changes the mode of the entry itself, never of a symbolic link's target: with fchmodat's
            AT_SYMLINK_NOFOLLOW where it exists, else (Linux) through an O_PATH descriptor of the entry, else after
            an lstat check.
        """
        if "dir_fd" not in kwargs:
            self._check_not_link(location, kwargs)
            os.chmod(location, mode)
        elif os.chmod in os.supports_follow_symlinks:
            os.chmod(location, mode, follow_symlinks=False, **kwargs)
        elif _O_PATH and os.path.isdir(_PROC_SELF_FD):
            fd = os.open(location, _O_PATH | _O_NOFOLLOW | _O_CLOEXEC, **kwargs)
            try:
                if stat.S_ISLNK(os.fstat(fd).st_mode):
                    raise _os_error(errno.ELOOP)
                os.chmod("{}/{}".format(_PROC_SELF_FD, fd), mode)
            finally:
                os.close(fd)
        else:
            self._check_not_link(location, kwargs)
            os.chmod(location, mode, **kwargs)
        return

    def _change_at(self, function, location: str, kwargs: dict, *arguments):
        """
            Calls ``os.utime`` / ``os.chown`` on the entry itself (no-follow where supported, else after an
            lstat check).
        """
        if function in os.supports_follow_symlinks and ("dir_fd" not in kwargs or function in os.supports_dir_fd):
            function(location, *arguments, follow_symlinks=False, **kwargs)
        else:
            self._check_not_link(location, kwargs)
            function(location, *arguments, **kwargs)
        return

    def statvfs(self, path: str) -> SshSftpVfsStats:
        with self.resolve(path, follow_last=True) as resolved:
            location, kwargs = resolved.at()
            if not hasattr(os, "fstatvfs"):
                self._check_path_mode_entry(resolved)
                return _disk_usage_stats(location, self.read_only)
            try:
                fd = os.open(location, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC, **kwargs)
            except PermissionError:
                # Not readable: the directory holding it is on the same filesystem.
                parent, parent_kwargs = _location(resolved.directory, None)
                fd = os.open(parent, os.O_RDONLY | _O_CLOEXEC, **parent_kwargs)
            try:
                rtnval = _vfs_stats(os.fstatvfs(fd), self.read_only)
            finally:
                os.close(fd)
        return rtnval


__all__ = [
    "DIR_FD_SUPPORTED",
    "MAX_PATH_COMPONENTS",
    "MAX_PATH_DEPTH",
    "MAX_SYMLINK_FOLLOWS",
    "SshConfinedSftpHandler",
    "windows_name_allowed",
]
