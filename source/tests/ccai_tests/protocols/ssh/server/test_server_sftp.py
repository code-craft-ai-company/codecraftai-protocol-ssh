"""
    W12 S3: the SFTP subsystem of SshServer.

    - Matrix (a): our client's SshSFTPClient against our server with the confined-root filesystem: get, put, reads
      and writes at offsets, transfers beyond the channel window, listdir (several READDIR rounds), stat, lstat,
      normalize and chdir.  What the client lacks (rename, remove, mkdir, rmdir, chmod, utime) is an expected failure,
      as in the P0 sshd tests; the server side of each is tested with raw SFTP requests below.
    - Every SFTP v3 request and the OpenSSH extensions as raw messages over our client's channel.
    - Negative tests of everything the server parses: requests before INIT, a second INIT, unknown types and
      extensions, truncated requests, trailing bytes, oversized messages, READ and WRITE lengths, bogus and closed
      handles, handle exhaustion, handles freed at the end of the channel and of the connection.
    - Default deny: the subsystem is refused unless the handler accepts it, and an accepted session without a
      filesystem denies every operation.
    - The confined root (SshConfinedSftpHandler) directly, in both of its modes (directory descriptors and path
      checks): every way out of the root (``..``, absolute paths, symbolic links that point outside, links created
      by a client, rename and link targets, links swapped in during a request), read-only mode and its limits.
"""

import errno
import os
import stat
import struct
import threading
import time
import unittest

from unittest import mock

from ccai.errors.exceptions import ConfigurationError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server import (
    DIR_FD_SUPPORTED,
    SshConfinedSftpHandler,
    SshServerConfig,
    SshSftpAttributes,
    SshSftpDirectory,
    SshSftpError,
    SshSftpFile,
    SshSftpHandler,
)
from ccai.protocols.ssh.server.sshsftpconfined import MAX_SYMLINK_FOLLOWS, windows_name_allowed

from ccai_tests.protocols.ssh.opensshfixture import make_private_dir, wait_until
from ccai_tests.protocols.ssh.server.serverfixture import SshServerTestCase, pattern_bytes

SECRET = b"the secret outside the root\n"
INSIDE = b"inside the root\n"

SYMLINKS = os.name != "nt"
SYMLINK_SKIP = "Creating symbolic links on Windows needs a privilege the test runner does not have."
POSIX_MODES = os.name != "nt"
POSIX_MODES_SKIP = "Windows has no POSIX permission bits or owners."
# A host path given as an SFTP path: inside the root it does not exist (POSIX), or its drive letter is a name the
# root refuses (Windows, "C:").
HOST_PATH_ERRORS = (FileNotFoundError, PermissionError)

ATTRS_NONE = struct.pack(">I", 0)

FXF_READ = sshconstants.SSH_FXF_READ
FXF_WRITE = sshconstants.SSH_FXF_WRITE
FXF_APPEND = sshconstants.SSH_FXF_APPEND
FXF_CREAT = sshconstants.SSH_FXF_CREAT
FXF_TRUNC = sshconstants.SSH_FXF_TRUNC
FXF_EXCL = sshconstants.SSH_FXF_EXCL


def s(value) -> bytes:
    """
        An SFTP string field.
    """
    if isinstance(value, str):
        value = value.encode("utf-8")
    rtnval = struct.pack(">I", len(value)) + bytes(value)
    return rtnval


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def attrs(permissions=None, size=None, times=None, owner=None) -> bytes:
    flags = 0
    body = b""
    if size is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_SIZE
        body += u64(size)
    if owner is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_UIDGID
        body += u32(owner[0]) + u32(owner[1])
    if permissions is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS
        body += u32(permissions)
    if times is not None:
        flags |= sshconstants.SSH_FILEXFER_ATTR_ACMODTIME
        body += u32(times[0]) + u32(times[1])
    rtnval = u32(flags) + body
    return rtnval


def write_file(path: str, content: bytes):
    with open(path, "wb") as new_file:
        new_file.write(content)
    return


def read_file(path: str) -> bytes:
    with open(path, "rb") as existing_file:
        rtnval = existing_file.read()
    return rtnval


class RawSftp:
    """
        An SFTP client at the message level over a channel of our client, for protocol and negative tests.
    """

    def __init__(self, channel):
        self.channel = channel
        self.next_id = 100
        self._buffer = bytearray()
        return

    def send_bytes(self, data: bytes):
        self.channel.send(bytes(data))
        return

    def send(self, msg_type: int, payload: bytes = b""):
        body = bytes([msg_type]) + bytes(payload)
        self.send_bytes(struct.pack(">I", len(body)) + body)
        return

    def _read(self, length: int, timeout: float):
        deadline = time.monotonic() + timeout
        while len(self._buffer) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("No SFTP reply within {} seconds".format(timeout))
            chunk = self.channel.recv(65536, timeout=min(remaining, 1.0))
            if len(chunk) == 0 and (self.channel.closed or self.channel.eof_received) and \
                    not self.channel.recv_ready():
                return None
            self._buffer.extend(chunk)
        data = bytes(self._buffer[:length])
        del self._buffer[:length]
        return data

    def recv(self, timeout: float = 20):
        """
            :returns: ``(message type, packet after the type)``, or ``None`` when the server ended the session.
        """
        header = self._read(4, timeout)
        if header is None:
            return None
        body = self._read(struct.unpack(">I", header)[0], timeout)
        if body is None:
            return None
        packet = SshPacket(payload=body)
        rtnval = (packet.get_byte(), packet)
        return rtnval

    def init(self, version: int = 3):
        """
            :returns: ``(version, {extension: data})``.
        """
        self.send(sshconstants.SSH_FXP_INIT, u32(version))
        msg_type, packet = self.recv()
        assert msg_type == sshconstants.SSH_FXP_VERSION, msg_type
        server_version = packet.get_uint32()
        extensions = {}
        while len(packet.remaining) > 0:
            name = packet.get_string().decode("utf-8")
            extensions[name] = packet.get_string().decode("utf-8")
        rtnval = (server_version, extensions)
        return rtnval

    def request(self, msg_type: int, *parts: bytes):
        """
            Sends a request with the next id and returns the reply, checking that it answers that id.
        """
        request_id = self.next_id
        self.next_id += 1
        self.send(msg_type, u32(request_id) + b"".join(parts))
        reply = self.recv()
        assert reply is not None, "the server ended the session"
        reply_id = reply[1].get_uint32()
        assert reply_id == request_id, (reply_id, request_id)
        return reply

    @staticmethod
    def status_of(reply):
        """
            :returns: ``(code, message)`` of an SSH_FXP_STATUS reply.
        """
        msg_type, packet = reply
        assert msg_type == sshconstants.SSH_FXP_STATUS, msg_type
        code = packet.get_uint32()
        message = packet.get_string().decode("utf-8")
        packet.get_string()
        rtnval = (code, message)
        return rtnval

    def open(self, path, flags: int, attributes: bytes = ATTRS_NONE) -> bytes:
        msg_type, packet = self.request(sshconstants.SSH_FXP_OPEN, s(path), u32(flags), attributes)
        assert msg_type == sshconstants.SSH_FXP_HANDLE, (msg_type, bytes(packet.remaining))
        rtnval = packet.get_string()
        return rtnval

    def opendir(self, path) -> bytes:
        msg_type, packet = self.request(sshconstants.SSH_FXP_OPENDIR, s(path))
        assert msg_type == sshconstants.SSH_FXP_HANDLE, (msg_type, bytes(packet.remaining))
        rtnval = packet.get_string()
        return rtnval

    def close_handle(self, handle: bytes) -> int:
        rtnval = self.status_of(self.request(sshconstants.SSH_FXP_CLOSE, s(handle)))[0]
        return rtnval

    def realpath(self, path) -> str:
        msg_type, packet = self.request(sshconstants.SSH_FXP_REALPATH, s(path))
        assert msg_type == sshconstants.SSH_FXP_NAME, (msg_type, bytes(packet.remaining))
        assert packet.get_uint32() == 1
        rtnval = packet.get_string().decode("utf-8")
        return rtnval

    def readdir_all(self, handle: bytes):
        """
            :returns: ``({filename: (longname, packet after the name)}, number of NAME replies)``.
        """
        names = {}
        replies = 0
        while True:
            msg_type, packet = self.request(sshconstants.SSH_FXP_READDIR, s(handle))
            if msg_type == sshconstants.SSH_FXP_STATUS:
                assert packet.get_uint32() == sshconstants.SSH_FX_EOF
                break
            assert msg_type == sshconstants.SSH_FXP_NAME, msg_type
            replies += 1
            for _ in range(packet.get_uint32()):
                filename = packet.get_string().decode("utf-8")
                longname = packet.get_string().decode("utf-8")
                names[filename] = (longname, parse_attrs(packet))
        rtnval = (names, replies)
        return rtnval

    def ended(self, timeout: float = 10) -> bool:
        """
            :returns: True once the server has ended the session (EOF or closed channel).
        """
        rtnval = wait_until(lambda: self.channel.closed or self.channel.eof_received, timeout)
        return rtnval


def parse_attrs(packet: SshPacket) -> dict:
    flags = packet.get_uint32()
    rtnval = {}
    if flags & sshconstants.SSH_FILEXFER_ATTR_SIZE:
        rtnval["size"] = packet.get_uint64()
    if flags & sshconstants.SSH_FILEXFER_ATTR_UIDGID:
        rtnval["uid"] = packet.get_uint32()
        rtnval["gid"] = packet.get_uint32()
    if flags & sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS:
        rtnval["permissions"] = packet.get_uint32()
    if flags & sshconstants.SSH_FILEXFER_ATTR_ACMODTIME:
        rtnval["atime"] = packet.get_uint32()
        rtnval["mtime"] = packet.get_uint32()
    if flags & sshconstants.SSH_FILEXFER_ATTR_EXTENDED:
        for _ in range(packet.get_uint32()):
            packet.get_string()
            packet.get_string()
    return rtnval


class TrackingSftpHandler(SshConfinedSftpHandler):
    """
        The confined root, recording the files and directories it opens and the end of its session.
    """

    def __init__(self, root: str, **options):
        super().__init__(root, **options)
        self.opened = []
        self.ended = threading.Event()
        return

    def open(self, path, flags, attributes):
        rtnval = super().open(path, flags, attributes)
        self.opened.append(rtnval)
        return rtnval

    def opendir(self, path):
        rtnval = super().opendir(path)
        self.opened.append(rtnval)
        return rtnval

    def session_ended(self):
        super().session_ended()
        self.ended.set()
        return

    def all_closed(self) -> bool:
        rtnval = all(getattr(item, "_fd", None) is None and getattr(item, "_scanner", None) is None
                     for item in self.opened)
        return rtnval


class SftpServerTestCase(SshServerTestCase):
    """
        A server whose handler accepts the "sftp" subsystem and serves a confined root; ``self.outside`` is a
        sibling directory of the root with a secret file no request may reach.
    """

    def setUp(self):
        super().setUp()
        self.base = self.private_dir()
        self.root = os.path.join(self.base, "root")
        os.mkdir(self.root)
        self.outside = os.path.join(self.base, "outside")
        os.mkdir(self.outside)
        write_file(os.path.join(self.outside, "secret.txt"), SECRET)
        self.settings.allow_subsystems = ("sftp",)
        self.settings.sftp_root = self.root
        return

    def in_root(self, *parts: str) -> str:
        rtnval = os.path.join(self.root, *parts)
        return rtnval

    def start_sftp_server(self, **config_options):
        config = SshServerConfig(**config_options) if config_options else None
        rtnval = self.start_server(config=config)
        return rtnval

    def own_sftp(self, server, client=None):
        if client is None:
            client = self.connect_client(server)
        sftp = client.open_sftp()
        self.track(sftp.close)
        return sftp

    def raw_sftp(self, server, client=None, init: bool = True) -> RawSftp:
        if client is None:
            client = self.connect_client(server)
        channel = client.connection.open_channel("session")
        self.track(channel.close)
        channel.request_subsystem("sftp")
        raw = RawSftp(channel)
        if init is True:
            raw.init()
        return raw

    def assert_status(self, reply, code: int):
        status = RawSftp.status_of(reply)
        self.assertEqual(status[0], code, status)
        return

    def assert_outside_untouched(self):
        self.assertEqual(sorted(os.listdir(self.outside)), ["secret.txt"])
        self.assertEqual(read_file(os.path.join(self.outside, "secret.txt")), SECRET)
        return


# --------------------------------------------------------------------------------------------------------------------
# Matrix (a): our client


class TestOwnClientSftp(SftpServerTestCase):

    TEST_TIMEOUT = 120.0

    def test_get_reads_a_file(self):
        content = pattern_bytes(300000, seed=1)
        write_file(self.in_root("source.bin"), content)
        local_path = os.path.join(self.base, "copy.bin")
        sftp = self.own_sftp(self.start_sftp_server())

        sftp.get("/source.bin", local_path)

        self.assertEqual(read_file(local_path), content)
        return

    def test_put_writes_and_replaces_a_file(self):
        content = pattern_bytes(300000, seed=2)
        local_path = os.path.join(self.base, "upload.bin")
        write_file(local_path, content)
        write_file(self.in_root("upload.bin"), b"x" * 400000)
        sftp = self.own_sftp(self.start_sftp_server())

        sftp.put(local_path, "upload.bin")

        self.assertEqual(read_file(self.in_root("upload.bin")), content)
        return

    def test_large_put_and_get_beyond_the_window(self):
        # 5 MiB each way: more than the 2 MiB channel window in both directions.
        content = pattern_bytes(5 * 1024 * 1024, seed=3)
        local_path = os.path.join(self.base, "large.bin")
        write_file(local_path, content)
        sftp = self.own_sftp(self.start_sftp_server())

        sftp.put(local_path, "/large.bin")
        self.assertEqual(read_file(self.in_root("large.bin")), content)
        back_path = os.path.join(self.base, "large-back.bin")
        sftp.get("/large.bin", back_path)
        self.assertEqual(read_file(back_path), content)
        return

    def test_open_read_and_write_at_offsets(self):
        content = pattern_bytes(100000, seed=4)
        write_file(self.in_root("source.bin"), content)
        sftp = self.own_sftp(self.start_sftp_server())

        handle = sftp.open("/source.bin", FXF_READ)
        try:
            self.assertEqual(sftp.read(handle, 0, 1000), content[:1000])
            self.assertEqual(sftp.read(handle, 50000, 4096), content[50000:54096])
            with self.assertRaises(EOFError):
                sftp.read(handle, len(content), 10)
        finally:
            sftp.close(handle)

        handle = sftp.open("/written.bin", FXF_WRITE | FXF_CREAT | FXF_TRUNC)
        try:
            sftp.write(handle, 0, b"hello ")
            sftp.write(handle, 6, b"world")
        finally:
            sftp.close(handle)
        self.assertEqual(read_file(self.in_root("written.bin")), b"hello world")
        return

    def test_listdir_takes_several_readdir_rounds(self):
        expected = ["file-{:04d}".format(index) for index in range(250)] + ["subdir"]
        for name in expected[:-1]:
            write_file(self.in_root(name), b"")
        os.mkdir(self.in_root("subdir"))
        sftp = self.own_sftp(self.start_sftp_server())

        self.assertEqual(sorted(sftp.listdir("/")), expected)
        self.assertEqual(sftp.listdir("/subdir"), [])
        return

    def test_stat_lstat_normalize_and_chdir(self):
        write_file(self.in_root("sized.bin"), b"z" * 12345)
        os.mkdir(self.in_root("subdir"))
        write_file(self.in_root("subdir", "inner"), b"inner")
        local_stat = os.stat(self.in_root("sized.bin"))
        sftp = self.own_sftp(self.start_sftp_server())

        file_attrs = sftp.stat("/sized.bin")
        self.assertEqual(file_attrs.st_size, 12345)
        self.assertTrue(stat.S_ISREG(file_attrs.st_mode))
        self.assertEqual(file_attrs.st_mtime, int(local_stat.st_mtime))
        self.assertTrue(stat.S_ISDIR(sftp.stat("/subdir").st_mode))
        self.assertTrue(stat.S_ISDIR(sftp.lstat("/").st_mode))

        self.assertEqual(sftp.normalize("."), "/")
        self.assertEqual(sftp.normalize("../../.."), "/")
        sftp.chdir("subdir")
        self.assertEqual(sftp.getcwd(), "/subdir")
        self.assertEqual(sftp.listdir("."), ["inner"])
        self.assertEqual(sftp.normalize(".."), "/")
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_lstat_does_not_follow_a_symlink(self):
        write_file(self.in_root("target"), b"t")
        os.symlink("target", self.in_root("link"))
        sftp = self.own_sftp(self.start_sftp_server())

        self.assertTrue(stat.S_ISLNK(sftp.lstat("/link").st_mode))
        self.assertTrue(stat.S_ISREG(sftp.stat("/link").st_mode))
        return

    def test_missing_paths_and_escapes_raise_file_not_found(self):
        sftp = self.own_sftp(self.start_sftp_server())

        with self.assertRaises(FileNotFoundError):
            sftp.stat("/missing")
        with self.assertRaises(FileNotFoundError):
            sftp.get("../outside/secret.txt", os.path.join(self.base, "stolen"))
        with self.assertRaises(HOST_PATH_ERRORS):
            sftp.get(os.path.join(self.outside, "secret.txt"), os.path.join(self.base, "stolen"))
        self.assertFalse(os.path.exists(os.path.join(self.base, "stolen")) and
                         read_file(os.path.join(self.base, "stolen")) == SECRET)
        return

    def test_read_only_root_refuses_put(self):
        self.settings.sftp_read_only = True
        write_file(self.in_root("kept.bin"), b"kept")
        local_path = os.path.join(self.base, "upload.bin")
        write_file(local_path, b"new")
        sftp = self.own_sftp(self.start_sftp_server())

        with self.assertRaises(PermissionError):
            sftp.put(local_path, "/kept.bin")
        self.assertEqual(read_file(self.in_root("kept.bin")), b"kept")
        local_copy = os.path.join(self.base, "kept-copy.bin")
        sftp.get("/kept.bin", local_copy)
        self.assertEqual(read_file(local_copy), b"kept")
        return

    def test_agent_file_push_and_pull(self):
        # The SshAgent file API over SFTP, as interop uses it.
        content = pattern_bytes(200000, seed=5)
        local_path = os.path.join(self.base, "local.bin")
        write_file(local_path, content)
        # SshAgent logs in with a password (the fixture handler allows it); each call has its own connection.
        agent = self.new_agent(self.start_sftp_server())
        agent.file_push(local_path, "/pushed.bin")
        agent.file_pull("/pushed.bin", os.path.join(self.base, "pulled.bin"))
        self.assertTrue(agent.file_exists("/pushed.bin"))
        self.assertTrue(agent.directory_exists("/"))
        self.assertFalse(agent.file_exists("/missing.bin"))
        self.assertEqual(read_file(self.in_root("pushed.bin")), content)
        self.assertEqual(read_file(os.path.join(self.base, "pulled.bin")), content)
        return

    # What the client lacks (P1 sftp-write, as test_openssh_sftp.py records against sshd).  The server side of each
    # is tested with raw requests in TestSftpRequests.

    @unittest.expectedFailure
    def test_rename(self):
        """
            P1 sftp-write: SshSFTPClient has no rename() (SSH_FXP_RENAME).
        """
        write_file(self.in_root("old-name"), b"moved")
        sftp = self.own_sftp(self.start_sftp_server())
        sftp.rename("/old-name", "/new-name")
        self.assertEqual(read_file(self.in_root("new-name")), b"moved")
        return

    @unittest.expectedFailure
    def test_remove(self):
        """
            P1 sftp-write: SshSFTPClient has no remove() (SSH_FXP_REMOVE).
        """
        write_file(self.in_root("doomed"), b"gone")
        sftp = self.own_sftp(self.start_sftp_server())
        sftp.remove("/doomed")
        self.assertFalse(os.path.exists(self.in_root("doomed")))
        return

    @unittest.expectedFailure
    def test_mkdir(self):
        """
            P1 sftp-write: SshSFTPClient has no mkdir() (SSH_FXP_MKDIR).
        """
        sftp = self.own_sftp(self.start_sftp_server())
        sftp.mkdir("/new-dir")
        self.assertTrue(os.path.isdir(self.in_root("new-dir")))
        return

    @unittest.expectedFailure
    def test_rmdir(self):
        """
            P1 sftp-write: SshSFTPClient has no rmdir() (SSH_FXP_RMDIR).
        """
        os.mkdir(self.in_root("old-dir"))
        sftp = self.own_sftp(self.start_sftp_server())
        sftp.rmdir("/old-dir")
        self.assertFalse(os.path.exists(self.in_root("old-dir")))
        return

    @unittest.expectedFailure
    def test_chmod_sets_attributes(self):
        """
            P1 sftp-write: SshSFTPClient has no chmod() / setstat (SSH_FXP_SETSTAT).
        """
        write_file(self.in_root("mode"), b"m")
        sftp = self.own_sftp(self.start_sftp_server())
        sftp.chmod("/mode", 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(self.in_root("mode")).st_mode), 0o640)
        return

    @unittest.expectedFailure
    def test_utime_sets_times(self):
        """
            P1 sftp-write: SshSFTPClient has no utime() / setstat (SSH_FXP_SETSTAT).
        """
        write_file(self.in_root("times"), b"t")
        when = int(time.time()) - 86400
        sftp = self.own_sftp(self.start_sftp_server())
        sftp.utime("/times", (when, when))
        self.assertEqual(int(os.stat(self.in_root("times")).st_mtime), when)
        return


# --------------------------------------------------------------------------------------------------------------------
# Default deny


class TestSftpDefaultDeny(SftpServerTestCase):

    def test_subsystem_is_refused_unless_the_handler_accepts_it(self):
        self.settings.allow_subsystems = ()
        server = self.start_sftp_server()
        client = self.connect_client(server)

        with self.assertRaises(ConnectionError):
            client.open_sftp()
        self.assertEqual(self.settings.calls_named("subsystem"), ["sftp"])
        return

    def test_base_handler_refuses_every_subsystem(self):
        from ccai.protocols.ssh.server import SshServerHandler
        self.assertFalse(SshServerHandler().check_channel_subsystem_request(None, "sftp"))
        self.assertIs(type(SshServerHandler().create_sftp_handler(None)), SshSftpHandler)
        return

    def test_accepted_session_without_a_filesystem_denies_every_operation(self):
        self.settings.sftp_root = None
        write_file(self.in_root("present"), b"p")
        raw = self.raw_sftp(self.start_sftp_server(), init=False)

        version, extensions = raw.init()
        self.assertEqual(version, 3)
        self.assertEqual(list(extensions), ["limits@openssh.com"])
        denied = sshconstants.SSH_FX_PERMISSION_DENIED
        requests = [
            (sshconstants.SSH_FXP_REALPATH, s(".")),
            (sshconstants.SSH_FXP_STAT, s("/present")),
            (sshconstants.SSH_FXP_LSTAT, s("/present")),
            (sshconstants.SSH_FXP_OPEN, s("/present") + u32(FXF_READ) + ATTRS_NONE),
            (sshconstants.SSH_FXP_OPENDIR, s("/")),
            (sshconstants.SSH_FXP_REMOVE, s("/present")),
            (sshconstants.SSH_FXP_MKDIR, s("/new") + ATTRS_NONE),
            (sshconstants.SSH_FXP_RMDIR, s("/new")),
            (sshconstants.SSH_FXP_SETSTAT, s("/present") + attrs(permissions=0o600)),
            (sshconstants.SSH_FXP_RENAME, s("/present") + s("/other")),
            (sshconstants.SSH_FXP_READLINK, s("/present")),
            (sshconstants.SSH_FXP_SYMLINK, s("/present") + s("/link")),
        ]
        for msg_type, payload in requests:
            with self.subTest(msg_type=msg_type):
                self.assert_status(raw.request(msg_type, payload), denied)
        # Extensions the handler does not implement are not offered, and not served.
        reply = raw.request(sshconstants.SSH_FXP_EXTENDED, s("posix-rename@openssh.com"), s("/present"), s("/x"))
        self.assert_status(reply, sshconstants.SSH_FX_OP_UNSUPPORTED)
        self.assertEqual(sorted(os.listdir(self.root)), ["present"])
        return

    def test_unknown_subsystem_accepted_by_the_handler_ends_with_status_255(self):
        self.settings.allow_subsystems = ("sftp", "netconf")
        client = self.connect_client(self.start_sftp_server())
        channel = client.connection.open_channel("session")
        self.track(channel.close)

        channel.request_subsystem("netconf")

        self.assertTrue(wait_until(lambda: channel.exit_status is not None, 10))
        self.assertEqual(channel.exit_status, 255)
        return

    def test_invalid_subsystem_names_are_refused_without_asking(self):
        server = self.start_sftp_server()
        peer = self.authenticated_peer(server)
        for name in (b"", b"sftp\x00", b"s" * 65, b"sf tp", b"\xff"):
            with self.subTest(name=name):
                channel_id = peer.open_session()
                self.assertEqual(peer.channel_request(channel_id, "subsystem", s(name)),
                                 sshconstants.SSH_MSG_CHANNEL_FAILURE)
        self.assertEqual(self.settings.calls_named("subsystem"), [])
        return

    def test_subsystem_after_exec_is_refused(self):
        self.settings.release.clear()
        server = self.start_sftp_server()
        peer = self.authenticated_peer(server)
        channel_id = peer.open_session()
        self.assertEqual(peer.channel_request(channel_id, "exec", s("wait-for-release")),
                         sshconstants.SSH_MSG_CHANNEL_SUCCESS)
        self.assertEqual(peer.channel_request(channel_id, "subsystem", s("sftp")),
                         sshconstants.SSH_MSG_CHANNEL_FAILURE)
        self.settings.release.set()
        return

    def test_base_filesystem_objects_deny(self):
        handler = SshSftpHandler()
        calls = [lambda: handler.realpath("."), lambda: handler.stat("/"), lambda: handler.lstat("/"),
                 lambda: handler.open("/", FXF_READ, SshSftpAttributes()), lambda: handler.opendir("/"),
                 lambda: handler.remove("/a"), lambda: handler.rename("/a", "/b"),
                 lambda: handler.posix_rename("/a", "/b"), lambda: handler.mkdir("/a", SshSftpAttributes()),
                 lambda: handler.rmdir("/a"), lambda: handler.setstat("/a", SshSftpAttributes()),
                 lambda: handler.readlink("/a"), lambda: handler.symlink("/a", "/b"),
                 lambda: handler.hardlink("/a", "/b"), lambda: handler.statvfs("/")]
        sftp_file = SshSftpFile()
        directory = SshSftpDirectory()
        calls += [lambda: sftp_file.read(0, 1), lambda: sftp_file.write(0, b"x"), sftp_file.stat,
                  lambda: sftp_file.setstat(SshSftpAttributes()), sftp_file.fsync, sftp_file.statvfs,
                  lambda: directory.read_names(10)]
        for index, call in enumerate(calls):
            with self.subTest(index=index):
                with self.assertRaises(SshSftpError) as raised:
                    call()
                self.assertEqual(raised.exception.code, sshconstants.SSH_FX_PERMISSION_DENIED)
        self.assertEqual(handler.extensions, ())
        return


# --------------------------------------------------------------------------------------------------------------------
# Every request, as raw messages


class TestSftpRequests(SftpServerTestCase):

    TEST_TIMEOUT = 90.0

    def test_init_answers_version_3_with_the_implemented_extensions(self):
        raw = self.raw_sftp(self.start_sftp_server(), init=False)
        version, extensions = raw.init(version=6)
        self.assertEqual(version, 3)
        expected = {"posix-rename@openssh.com": "1", "statvfs@openssh.com": "2", "fstatvfs@openssh.com": "2",
                    "hardlink@openssh.com": "1", "fsync@openssh.com": "1", "limits@openssh.com": "1"}
        if os.name != "nt" and os.link not in os.supports_follow_symlinks:
            del expected["hardlink@openssh.com"]
        self.assertEqual(extensions, expected)
        return

    def test_open_flags(self):
        raw = self.raw_sftp(self.start_sftp_server())
        ok = sshconstants.SSH_FX_OK

        # CREAT with permissions, WRITE.
        handle = raw.open("/new.txt", FXF_WRITE | FXF_CREAT, attrs(permissions=0o640))
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(b"0123456789")), ok)
        self.assertEqual(raw.close_handle(handle), ok)
        self.assertEqual(read_file(self.in_root("new.txt")), b"0123456789")
        if POSIX_MODES:
            self.assertEqual(stat.S_IMODE(os.stat(self.in_root("new.txt")).st_mode) & 0o640, 0o640)

        # EXCL on an existing file fails; without CREAT a missing file is not created.
        reply = raw.request(sshconstants.SSH_FXP_OPEN, s("/new.txt"), u32(FXF_WRITE | FXF_CREAT | FXF_EXCL),
                            ATTRS_NONE)
        self.assert_status(reply, sshconstants.SSH_FX_FAILURE)
        reply = raw.request(sshconstants.SSH_FXP_OPEN, s("/absent.txt"), u32(FXF_WRITE), ATTRS_NONE)
        self.assert_status(reply, sshconstants.SSH_FX_NO_SUCH_FILE)

        # APPEND writes at the end whatever the offset.
        handle = raw.open("/new.txt", FXF_WRITE | FXF_APPEND)
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(b"AB")), ok)
        raw.close_handle(handle)
        self.assertEqual(read_file(self.in_root("new.txt")), b"0123456789AB")

        # TRUNC empties it; READ|WRITE reads back what it wrote.
        handle = raw.open("/new.txt", FXF_READ | FXF_WRITE | FXF_TRUNC)
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(3), s(b"xyz")), ok)
        msg_type, packet = raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0), u32(100))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_DATA)
        self.assertEqual(packet.get_string(), b"\x00\x00\x00xyz")
        self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(6), u32(100)),
                           sshconstants.SSH_FX_EOF)
        raw.close_handle(handle)

        # A handle opened for reading cannot write, and the reverse.
        handle = raw.open("/new.txt", FXF_READ)
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(b"no")),
                           sshconstants.SSH_FX_PERMISSION_DENIED)
        raw.close_handle(handle)
        handle = raw.open("/new.txt", FXF_WRITE)
        self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0), u32(10)),
                           sshconstants.SSH_FX_PERMISSION_DENIED)
        raw.close_handle(handle)

        # A directory is not a file.
        os.mkdir(self.in_root("dir"))
        self.assert_status(raw.request(sshconstants.SSH_FXP_OPEN, s("/dir"), u32(FXF_READ), ATTRS_NONE),
                           sshconstants.SSH_FX_FAILURE if os.name != "nt" else sshconstants.SSH_FX_PERMISSION_DENIED)
        return

    def test_stat_lstat_fstat_setstat_and_fsetstat(self):
        write_file(self.in_root("file.bin"), b"q" * 1000)
        raw = self.raw_sftp(self.start_sftp_server())

        msg_type, packet = raw.request(sshconstants.SSH_FXP_STAT, s("/file.bin"))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_ATTRS)
        attributes = parse_attrs(packet)
        self.assertEqual(attributes["size"], 1000)
        self.assertTrue(stat.S_ISREG(attributes["permissions"]))
        msg_type, packet = raw.request(sshconstants.SSH_FXP_LSTAT, s("/file.bin"))
        self.assertEqual(parse_attrs(packet)["size"], 1000)

        when = int(time.time()) - 7 * 86400
        changes = attrs(size=10, times=(when, when), permissions=0o600 if POSIX_MODES else None)
        self.assert_status(raw.request(sshconstants.SSH_FXP_SETSTAT, s("/file.bin"), changes), sshconstants.SSH_FX_OK)
        local_stat = os.stat(self.in_root("file.bin"))
        self.assertEqual(local_stat.st_size, 10)
        self.assertEqual(int(local_stat.st_mtime), when)
        if POSIX_MODES:
            self.assertEqual(stat.S_IMODE(local_stat.st_mode), 0o600)

        handle = raw.open("/file.bin", FXF_READ | FXF_WRITE)
        changes = attrs(size=4, times=(when + 60, when + 60), permissions=0o640 if POSIX_MODES else None)
        self.assert_status(raw.request(sshconstants.SSH_FXP_FSETSTAT, s(handle), changes), sshconstants.SSH_FX_OK)
        msg_type, packet = raw.request(sshconstants.SSH_FXP_FSTAT, s(handle))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_ATTRS)
        attributes = parse_attrs(packet)
        self.assertEqual((attributes["size"], attributes["mtime"]), (4, when + 60))
        if POSIX_MODES:
            self.assertEqual(stat.S_IMODE(attributes["permissions"]), 0o640)
            # The owner may be "changed" to itself (chgrp to one's own group).
            local_stat = os.stat(self.in_root("file.bin"))
            reply = raw.request(sshconstants.SSH_FXP_FSETSTAT, s(handle),
                                attrs(owner=(local_stat.st_uid, local_stat.st_gid)))
            self.assert_status(reply, sshconstants.SSH_FX_OK)
            reply = raw.request(sshconstants.SSH_FXP_SETSTAT, s("/file.bin"),
                                attrs(owner=(local_stat.st_uid, local_stat.st_gid)))
            self.assert_status(reply, sshconstants.SSH_FX_OK)
        raw.close_handle(handle)
        self.assert_status(raw.request(sshconstants.SSH_FXP_STAT, s("/missing")), sshconstants.SSH_FX_NO_SUCH_FILE)
        return

    def test_opendir_readdir_with_long_names(self):
        names = ["entry-{:03d}".format(index) for index in range(130)]
        for name in names:
            write_file(self.in_root(name), name.encode("ascii"))
        os.mkdir(self.in_root("subdir"))
        raw = self.raw_sftp(self.start_sftp_server())

        handle = raw.opendir("/")
        listing, replies = raw.readdir_all(handle)
        # Reading past the end keeps answering EOF.
        self.assert_status(raw.request(sshconstants.SSH_FXP_READDIR, s(handle)), sshconstants.SSH_FX_EOF)
        self.assertEqual(raw.close_handle(handle), sshconstants.SSH_FX_OK)

        self.assertEqual(sorted(listing), sorted(names + ["subdir"]))
        self.assertGreaterEqual(replies, 2)
        longname, attributes = listing["entry-007"]
        self.assertTrue(longname.startswith("-"), longname)
        self.assertTrue(longname.endswith(" entry-007"), longname)
        self.assertEqual(attributes["size"], len("entry-007"))
        self.assertTrue(listing["subdir"][0].startswith("d"), listing["subdir"][0])
        self.assert_status(raw.request(sshconstants.SSH_FXP_OPENDIR, s("/entry-001")),
                           sshconstants.SSH_FX_NO_SUCH_FILE)
        return

    def test_readdir_replies_stay_below_the_packet_limit(self):
        # 100 entries with 200-character names: one READDIR batch is larger than a 34000-byte packet.
        names = ["{:03d}-".format(index) + "n" * 195 for index in range(100)]
        for name in names:
            write_file(self.in_root(name), b"")
        raw = self.raw_sftp(self.start_sftp_server(sftp_max_packet_length=34000, sftp_max_read_length=32000))

        handle = raw.opendir("/")
        listing, replies = raw.readdir_all(handle)
        raw.close_handle(handle)

        self.assertEqual(sorted(listing), sorted(names))
        self.assertGreaterEqual(replies, 2)
        return

    def test_remove_mkdir_rmdir_rename_and_posix_rename(self):
        write_file(self.in_root("a.txt"), b"a")
        write_file(self.in_root("b.txt"), b"b")
        raw = self.raw_sftp(self.start_sftp_server())
        ok = sshconstants.SSH_FX_OK

        self.assert_status(raw.request(sshconstants.SSH_FXP_MKDIR, s("/made"), attrs(permissions=0o750)), ok)
        self.assertTrue(os.path.isdir(self.in_root("made")))
        self.assert_status(raw.request(sshconstants.SSH_FXP_MKDIR, s("/made"), ATTRS_NONE), sshconstants.SSH_FX_FAILURE)

        # RENAME refuses an existing target (version 3); posix-rename replaces it.
        self.assert_status(raw.request(sshconstants.SSH_FXP_RENAME, s("/a.txt"), s("/b.txt")),
                           sshconstants.SSH_FX_FAILURE)
        self.assertEqual(read_file(self.in_root("b.txt")), b"b")
        self.assert_status(raw.request(sshconstants.SSH_FXP_RENAME, s("/a.txt"), s("/made/a.txt")), ok)
        self.assertEqual(read_file(self.in_root("made", "a.txt")), b"a")
        self.assertFalse(os.path.exists(self.in_root("a.txt")))
        reply = raw.request(sshconstants.SSH_FXP_EXTENDED, s("posix-rename@openssh.com"), s("/made/a.txt"),
                            s("/b.txt"))
        self.assert_status(reply, ok)
        self.assertEqual(read_file(self.in_root("b.txt")), b"a")
        # A directory renamed (not a regular file: checked and renamed).
        self.assert_status(raw.request(sshconstants.SSH_FXP_RENAME, s("/made"), s("/moved")), ok)
        self.assertTrue(os.path.isdir(self.in_root("moved")))
        self.assert_status(raw.request(sshconstants.SSH_FXP_RENAME, s("/moved"), s("/b.txt")),
                           sshconstants.SSH_FX_FAILURE)

        self.assert_status(raw.request(sshconstants.SSH_FXP_REMOVE, s("/b.txt")), ok)
        self.assertFalse(os.path.exists(self.in_root("b.txt")))
        self.assert_status(raw.request(sshconstants.SSH_FXP_REMOVE, s("/b.txt")), sshconstants.SSH_FX_NO_SUCH_FILE)
        self.assert_status(raw.request(sshconstants.SSH_FXP_RMDIR, s("/moved")), ok)
        self.assertFalse(os.path.exists(self.in_root("moved")))
        self.assert_status(raw.request(sshconstants.SSH_FXP_RMDIR, s("/")), sshconstants.SSH_FX_FAILURE)
        return

    def test_realpath(self):
        os.mkdir(self.in_root("dir"))
        raw = self.raw_sftp(self.start_sftp_server())

        self.assertEqual(raw.realpath("."), "/")
        self.assertEqual(raw.realpath(""), "/")
        self.assertEqual(raw.realpath("/dir/../dir/./"), "/dir")
        self.assertEqual(raw.realpath("../../../.."), "/")
        self.assertEqual(raw.realpath("dir/not-yet"), "/dir/not-yet")
        self.assert_status(raw.request(sshconstants.SSH_FXP_REALPATH, s("/missing/below")),
                           sshconstants.SSH_FX_NO_SUCH_FILE)
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_symlink_readlink_and_hardlink(self):
        write_file(self.in_root("target.txt"), INSIDE)
        os.mkdir(self.in_root("dir"))
        raw = self.raw_sftp(self.start_sftp_server())
        ok = sshconstants.SSH_FX_OK

        # OpenSSH's order: target first, then the link.
        self.assert_status(raw.request(sshconstants.SSH_FXP_SYMLINK, s("target.txt"), s("/link")), ok)
        self.assertEqual(os.readlink(self.in_root("link")), "target.txt")
        msg_type, packet = raw.request(sshconstants.SSH_FXP_READLINK, s("/link"))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_NAME)
        self.assertEqual(packet.get_uint32(), 1)
        self.assertEqual(packet.get_string(), b"target.txt")
        # An absolute target is stored relative to the link, inside the root.
        self.assert_status(raw.request(sshconstants.SSH_FXP_SYMLINK, s("/target.txt"), s("/dir/abs-link")), ok)
        self.assertEqual(os.readlink(self.in_root("dir", "abs-link")), "../target.txt")
        self.assertEqual(read_file(self.in_root("dir", "abs-link")), INSIDE)
        self.assert_status(raw.request(sshconstants.SSH_FXP_READLINK, s("/target.txt")),
                           sshconstants.SSH_FX_BAD_MESSAGE)

        reply = raw.request(sshconstants.SSH_FXP_EXTENDED, s("hardlink@openssh.com"), s("/target.txt"),
                            s("/dir/hard.txt"))
        if os.link in os.supports_follow_symlinks:
            self.assert_status(reply, ok)
            self.assertEqual(os.stat(self.in_root("dir", "hard.txt")).st_nlink, 2)
        else:
            # Not offered without linkat(): a hard link could otherwise follow a link swapped in.
            self.assert_status(reply, sshconstants.SSH_FX_OP_UNSUPPORTED)
        return

    def test_statvfs_fstatvfs_fsync_and_limits(self):
        write_file(self.in_root("f.bin"), b"f")
        raw = self.raw_sftp(self.start_sftp_server(sftp_max_handles=7, sftp_max_read_length=100000))

        msg_type, packet = raw.request(sshconstants.SSH_FXP_EXTENDED, s("statvfs@openssh.com"), s("/"))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_EXTENDED_REPLY)
        values = [packet.get_uint64() for _ in range(11)]
        self.assertGreater(values[2], 0)  # blocks
        self.assertGreater(values[10], 0)  # name max

        handle = raw.open("/f.bin", FXF_READ | FXF_WRITE)
        msg_type, packet = raw.request(sshconstants.SSH_FXP_EXTENDED, s("fstatvfs@openssh.com"), s(handle))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_EXTENDED_REPLY)
        self.assertEqual(len(packet.remaining), 11 * 8)
        self.assert_status(raw.request(sshconstants.SSH_FXP_EXTENDED, s("fsync@openssh.com"), s(handle)),
                           sshconstants.SSH_FX_OK)
        raw.close_handle(handle)

        msg_type, packet = raw.request(sshconstants.SSH_FXP_EXTENDED, s("limits@openssh.com"))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_EXTENDED_REPLY)
        self.assertEqual([packet.get_uint64() for _ in range(4)], [256 * 1024, 100000, 255 * 1024, 7])
        return

    def test_pipelined_requests_are_answered_in_order(self):
        content = pattern_bytes(64 * 1024, seed=6)
        write_file(self.in_root("p.bin"), content)
        raw = self.raw_sftp(self.start_sftp_server())
        handle = raw.open("/p.bin", FXF_READ)

        for index in range(16):
            raw.send(sshconstants.SSH_FXP_READ, u32(1000 + index) + s(handle) + u64(index * 4096) + u32(4096))
        received = bytearray()
        for index in range(16):
            msg_type, packet = raw.recv()
            self.assertEqual((msg_type, packet.get_uint32()), (sshconstants.SSH_FXP_DATA, 1000 + index))
            received.extend(packet.get_string())
        self.assertEqual(bytes(received), content)
        raw.close_handle(handle)
        return

    def test_unicode_and_arbitrary_byte_names_round_trip(self):
        raw = self.raw_sftp(self.start_sftp_server())
        name = "café-日本.txt"
        handle = raw.open("/" + name, FXF_WRITE | FXF_CREAT)
        raw.close_handle(handle)
        self.assertTrue(os.path.exists(self.in_root(name)))
        handle = raw.opendir("/")
        listing, _ = raw.readdir_all(handle)
        raw.close_handle(handle)
        self.assertIn(name, listing)
        if os.name == "posix" and not os.uname().sysname == "Darwin":
            # Linux names are bytes: a name that is not UTF-8 comes back as the same bytes.
            handle = raw.open(b"/raw-\xff\xfe", FXF_WRITE | FXF_CREAT)
            raw.close_handle(handle)
            self.assertIn(b"raw-\xff\xfe", os.listdir(os.fsencode(self.root)))
        return


# --------------------------------------------------------------------------------------------------------------------
# Negative tests


class TestSftpNegative(SftpServerTestCase):

    def assert_session_works(self, raw: RawSftp):
        self.assertEqual(raw.realpath("."), "/")
        return

    def test_requests_before_init_end_the_session(self):
        for msg_type, payload in ((sshconstants.SSH_FXP_REALPATH, u32(1) + s(".")),
                                  (sshconstants.SSH_FXP_OPEN, u32(1) + s("/x") + u32(FXF_READ) + ATTRS_NONE),
                                  (77, u32(1))):
            with self.subTest(msg_type=msg_type):
                raw = self.raw_sftp(self.start_sftp_server(), init=False)
                raw.send(msg_type, payload)
                self.assertIsNone(raw.recv())
                self.assertTrue(raw.ended())
        return

    def test_second_init_ends_the_session(self):
        raw = self.raw_sftp(self.start_sftp_server())
        raw.send(sshconstants.SSH_FXP_INIT, u32(3))
        self.assertIsNone(raw.recv())
        return

    def test_truncated_init_ends_the_session(self):
        raw = self.raw_sftp(self.start_sftp_server(), init=False)
        raw.send(sshconstants.SSH_FXP_INIT, b"\x00\x00")
        self.assertIsNone(raw.recv())
        return

    def test_unknown_message_types_and_extensions_are_unsupported(self):
        raw = self.raw_sftp(self.start_sftp_server())
        for msg_type in (0, 21, 99, 101, 105, 200 + 1, 255):
            with self.subTest(msg_type=msg_type):
                self.assert_status(raw.request(msg_type), sshconstants.SSH_FX_OP_UNSUPPORTED)
        for name in ("copy-data", "expand-path@openssh.com", "lsetstat@openssh.com", "x" * 1000, ""):
            with self.subTest(extension=name[:20]):
                self.assert_status(raw.request(sshconstants.SSH_FXP_EXTENDED, s(name), s("/")),
                                   sshconstants.SSH_FX_OP_UNSUPPORTED)
        self.assert_session_works(raw)
        return

    def test_truncated_requests_are_bad_messages(self):
        write_file(self.in_root("f"), b"f")
        raw = self.raw_sftp(self.start_sftp_server())
        handle = raw.open("/f", FXF_READ | FXF_WRITE)
        cases = {
            "open without flags": (sshconstants.SSH_FXP_OPEN, s("/f")),
            "open without attrs": (sshconstants.SSH_FXP_OPEN, s("/f") + u32(FXF_READ)),
            "open with a cut size": (sshconstants.SSH_FXP_OPEN, s("/f") + u32(FXF_READ) + u32(1) + b"\x00\x00"),
            "string longer than the message": (sshconstants.SSH_FXP_STAT, u32(4000) + b"/f"),
            "string length 0xFFFFFFFF": (sshconstants.SSH_FXP_STAT, u32(0xFFFFFFFF) + b"/f"),
            "read without length": (sshconstants.SSH_FXP_READ, s(handle) + u64(0)),
            "write data cut short": (sshconstants.SSH_FXP_WRITE, s(handle) + u64(0) + u32(100) + b"abc"),
            "write length 0xFFFFFFFF": (sshconstants.SSH_FXP_WRITE, s(handle) + u64(0) + u32(0xFFFFFFFF)),
            "rename without new path": (sshconstants.SSH_FXP_RENAME, s("/f")),
            "symlink without link": (sshconstants.SSH_FXP_SYMLINK, s("/f")),
            "setstat cut times": (sshconstants.SSH_FXP_SETSTAT, s("/f") + u32(8) + u32(1)),
            "extended count beyond data": (sshconstants.SSH_FXP_SETSTAT,
                                           s("/f") + u32(sshconstants.SSH_FILEXFER_ATTR_EXTENDED) + u32(0x7FFFFFFF)),
            "close without handle": (sshconstants.SSH_FXP_CLOSE, b""),
            "extended without name": (sshconstants.SSH_FXP_EXTENDED, b"\x00\x00"),
            "posix-rename cut": (sshconstants.SSH_FXP_EXTENDED, s("posix-rename@openssh.com") + s("/f")),
            "trailing bytes": (sshconstants.SSH_FXP_STAT, s("/f") + b"junk"),
            "realpath trailing bytes": (sshconstants.SSH_FXP_REALPATH, s(".") + u32(0)),
            "limits with arguments": (sshconstants.SSH_FXP_EXTENDED, s("limits@openssh.com") + u32(1)),
            "NUL in a path": (sshconstants.SSH_FXP_STAT, s(b"/f\x00/etc/passwd")),
        }
        for label, (msg_type, payload) in cases.items():
            with self.subTest(case=label):
                self.assert_status(raw.request(msg_type, payload), sshconstants.SSH_FX_BAD_MESSAGE)
        raw.close_handle(handle)
        self.assertEqual(read_file(self.in_root("f")), b"f")
        self.assert_session_works(raw)
        return

    def test_message_without_a_request_id(self):
        raw = self.raw_sftp(self.start_sftp_server())
        raw.send(sshconstants.SSH_FXP_STAT, b"\x01\x02")
        msg_type, packet = raw.recv()
        self.assertEqual((msg_type, packet.get_uint32(), packet.get_uint32()),
                         (sshconstants.SSH_FXP_STATUS, 0, sshconstants.SSH_FX_BAD_MESSAGE))
        self.assert_session_works(raw)
        return

    def test_oversized_message_is_refused_and_ends_the_session(self):
        raw = self.raw_sftp(self.start_sftp_server())
        # The length is checked before anything else is read or allocated: only the type and id follow.
        raw.send_bytes(u32(256 * 1024 + 1) + bytes([sshconstants.SSH_FXP_WRITE]) + u32(4242))
        msg_type, packet = raw.recv()
        self.assertEqual((msg_type, packet.get_uint32(), packet.get_uint32()),
                         (sshconstants.SSH_FXP_STATUS, 4242, sshconstants.SSH_FX_BAD_MESSAGE))
        self.assertIsNone(raw.recv())
        return

    def test_huge_and_zero_lengths_end_the_session(self):
        for length in (0xFFFFFFFF, 0):
            with self.subTest(length=length):
                raw = self.raw_sftp(self.start_sftp_server())
                raw.send_bytes(u32(length))
                if length != 0:
                    raw.send_bytes(bytes([sshconstants.SSH_FXP_READ]) + u32(9))
                    msg_type, packet = raw.recv()
                    self.assertEqual((msg_type, packet.get_uint32(), packet.get_uint32()),
                                     (sshconstants.SSH_FXP_STATUS, 9, sshconstants.SSH_FX_BAD_MESSAGE))
                self.assertIsNone(raw.recv())
        return

    def test_a_write_as_large_as_the_limit_is_accepted(self):
        raw = self.raw_sftp(self.start_sftp_server())
        handle = raw.open("/big.bin", FXF_WRITE | FXF_CREAT)
        data = pattern_bytes(255 * 1024, seed=7)
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(data)),
                           sshconstants.SSH_FX_OK)
        raw.close_handle(handle)
        self.assertEqual(read_file(self.in_root("big.bin")), data)
        return

    def test_oversized_read_length_is_answered_short(self):
        content = pattern_bytes(1024 * 1024, seed=8)
        write_file(self.in_root("big.bin"), content)
        raw = self.raw_sftp(self.start_sftp_server(sftp_max_read_length=40000))
        handle = raw.open("/big.bin", FXF_READ)

        msg_type, packet = raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0), u32(0xFFFFFFFF))
        self.assertEqual(msg_type, sshconstants.SSH_FXP_DATA)
        self.assertEqual(packet.get_string(), content[:40000])
        self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(1 << 62), u32(10)),
                           sshconstants.SSH_FX_EOF)
        self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0xFFFFFFFFFFFFFFFF), u32(10)),
                           sshconstants.SSH_FX_EOF)
        raw.close_handle(handle)
        return

    def test_bogus_handles(self):
        write_file(self.in_root("f"), b"f")
        raw = self.raw_sftp(self.start_sftp_server())
        directory = raw.opendir("/")
        failure = sshconstants.SSH_FX_FAILURE
        for handle in (b"", b"\x00" * 8, b"nonsense", b"\xff" * 256, b"x" * 5000):
            with self.subTest(handle=handle[:10]):
                self.assert_status(raw.request(sshconstants.SSH_FXP_CLOSE, s(handle)), failure)
                self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0), u32(1)), failure)
                self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(b"x")), failure)
                self.assert_status(raw.request(sshconstants.SSH_FXP_FSTAT, s(handle)), failure)
                self.assert_status(raw.request(sshconstants.SSH_FXP_READDIR, s(handle)), failure)
        # A directory handle is not a file handle, nor the reverse.
        self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(directory), u64(0), u32(1)), failure)
        file_handle = raw.open("/f", FXF_READ)
        self.assert_status(raw.request(sshconstants.SSH_FXP_READDIR, s(file_handle)), failure)
        raw.close_handle(file_handle)
        raw.close_handle(directory)
        self.assert_session_works(raw)
        return

    def test_operations_after_close(self):
        write_file(self.in_root("f"), b"f")
        raw = self.raw_sftp(self.start_sftp_server())
        handle = raw.open("/f", FXF_READ | FXF_WRITE)
        self.assertEqual(raw.close_handle(handle), sshconstants.SSH_FX_OK)

        failure = sshconstants.SSH_FX_FAILURE
        self.assertEqual(raw.close_handle(handle), failure)
        self.assert_status(raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0), u32(1)), failure)
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(b"x")), failure)
        self.assert_status(raw.request(sshconstants.SSH_FXP_FSETSTAT, s(handle), attrs(size=0)), failure)
        directory = raw.opendir("/")
        raw.close_handle(directory)
        self.assert_status(raw.request(sshconstants.SSH_FXP_READDIR, s(directory)), failure)
        # A new handle never reuses a closed one.
        self.assertNotEqual(raw.open("/f", FXF_READ), handle)
        self.assertEqual(read_file(self.in_root("f")), b"f")
        return

    def test_handle_exhaustion(self):
        write_file(self.in_root("f"), b"f")
        raw = self.raw_sftp(self.start_sftp_server(sftp_max_handles=4))
        handles = [raw.open("/f", FXF_READ) for _ in range(3)] + [raw.opendir("/")]

        reply = raw.request(sshconstants.SSH_FXP_OPEN, s("/f"), u32(FXF_READ), ATTRS_NONE)
        self.assertEqual(RawSftp.status_of(reply), (sshconstants.SSH_FX_FAILURE,
                                                    "Too many open handles (the limit is 4)"))
        self.assert_status(raw.request(sshconstants.SSH_FXP_OPENDIR, s("/")), sshconstants.SSH_FX_FAILURE)
        raw.close_handle(handles[0])
        handles[0] = raw.open("/f", FXF_READ)
        for handle in handles:
            self.assertEqual(raw.close_handle(handle), sshconstants.SSH_FX_OK)
        return

    def test_handles_are_freed_when_the_channel_closes(self):
        write_file(self.in_root("f"), b"f")
        handlers = []

        def factory(channel):
            handler = TrackingSftpHandler(self.root)
            handlers.append(handler)
            return handler

        self.settings.sftp_handler_factory = factory
        raw = self.raw_sftp(self.start_sftp_server())
        raw.open("/f", FXF_READ)
        raw.open("/f", FXF_READ | FXF_WRITE)
        raw.opendir("/")

        raw.channel.close()

        self.assertTrue(handlers[0].ended.wait(10))
        self.assertEqual(len(handlers[0].opened), 3)
        self.assertTrue(handlers[0].all_closed())
        self.assertIsNone(handlers[0]._root_fd)
        return

    def test_handles_are_freed_when_the_connection_ends(self):
        write_file(self.in_root("f"), b"f")
        handlers = []

        def factory(channel):
            handler = TrackingSftpHandler(self.root)
            handlers.append(handler)
            return handler

        self.settings.sftp_handler_factory = factory
        client = self.connect_client(self.start_sftp_server())
        raw = self.raw_sftp(None, client=client)
        raw.open("/f", FXF_READ)
        raw.opendir("/")

        client.close()

        self.assertTrue(handlers[0].ended.wait(10))
        self.assertTrue(handlers[0].all_closed())
        return

    def test_handler_failures(self):
        # An unexpected error of the filesystem handler answers FAILURE (without its text) and the session goes on;
        # API misuse (open() returning something that is not a file) is a SemanticError that is never downgraded.
        test = self

        class BrokenHandler(SshConfinedSftpHandler):
            def stat(self, path):
                if path == "/boom":
                    raise RuntimeError("internal detail /secret")
                return super().stat(path)

            def open(self, path, flags, attributes):
                if path == "/misuse":
                    return "not a file"
                return super().open(path, flags, attributes)

        self.settings.sftp_handler_factory = lambda channel: BrokenHandler(test.root)
        hooked = []
        with mock.patch("threading.excepthook", side_effect=lambda args: hooked.append(args.exc_type)):
            raw = self.raw_sftp(self.start_sftp_server())
            status = RawSftp.status_of(raw.request(sshconstants.SSH_FXP_STAT, s("/boom")))
            self.assertEqual(status[0], sshconstants.SSH_FX_FAILURE)
            self.assertNotIn("secret", status[1])
            self.assert_session_works(raw)

            raw.send(sshconstants.SSH_FXP_OPEN, u32(1) + s("/misuse") + u32(FXF_READ) + ATTRS_NONE)
            self.assertTrue(wait_until(lambda: SemanticError in hooked, 10), hooked)
            self.assertIsNone(raw.recv())
        return

    def test_read_only_mode_violations(self):
        self.settings.sftp_read_only = True
        write_file(self.in_root("f"), b"original")
        os.mkdir(self.in_root("dir"))
        raw = self.raw_sftp(self.start_sftp_server())
        denied = sshconstants.SSH_FX_PERMISSION_DENIED
        requests = {
            "open write": (sshconstants.SSH_FXP_OPEN, s("/f") + u32(FXF_WRITE) + ATTRS_NONE),
            "open append": (sshconstants.SSH_FXP_OPEN, s("/f") + u32(FXF_READ | FXF_APPEND) + ATTRS_NONE),
            "open creat": (sshconstants.SSH_FXP_OPEN, s("/new") + u32(FXF_READ | FXF_CREAT) + ATTRS_NONE),
            "open trunc": (sshconstants.SSH_FXP_OPEN, s("/f") + u32(FXF_READ | FXF_TRUNC) + ATTRS_NONE),
            "setstat": (sshconstants.SSH_FXP_SETSTAT, s("/f") + attrs(size=0)),
            "remove": (sshconstants.SSH_FXP_REMOVE, s("/f")),
            "mkdir": (sshconstants.SSH_FXP_MKDIR, s("/new") + ATTRS_NONE),
            "rmdir": (sshconstants.SSH_FXP_RMDIR, s("/dir")),
            "rename": (sshconstants.SSH_FXP_RENAME, s("/f") + s("/g")),
            "symlink": (sshconstants.SSH_FXP_SYMLINK, s("/f") + s("/l")),
            "posix-rename": (sshconstants.SSH_FXP_EXTENDED, s("posix-rename@openssh.com") + s("/f") + s("/g")),
            "hardlink": (sshconstants.SSH_FXP_EXTENDED, s("hardlink@openssh.com") + s("/f") + s("/h")),
        }
        for label, (msg_type, payload) in requests.items():
            with self.subTest(request=label):
                code = RawSftp.status_of(raw.request(msg_type, payload))[0]
                if label == "hardlink" and code == sshconstants.SSH_FX_OP_UNSUPPORTED:
                    # Not offered where the platform has no linkat().
                    continue
                self.assertEqual(code, denied)
        handle = raw.open("/f", FXF_READ)
        self.assert_status(raw.request(sshconstants.SSH_FXP_FSETSTAT, s(handle), attrs(size=0)), denied)
        self.assert_status(raw.request(sshconstants.SSH_FXP_WRITE, s(handle), u64(0), s(b"x")), denied)
        msg_type, packet = raw.request(sshconstants.SSH_FXP_READ, s(handle), u64(0), u32(100))
        self.assertEqual(packet.get_string(), b"original")
        raw.close_handle(handle)
        msg_type, packet = raw.request(sshconstants.SSH_FXP_EXTENDED, s("statvfs@openssh.com"), s("/"))
        values = [packet.get_uint64() for _ in range(11)]
        self.assertTrue(values[9] & 1, "statvfs reports the read-only flag")
        self.assertEqual(sorted(os.listdir(self.root)), ["dir", "f"])
        self.assertEqual(read_file(self.in_root("f")), b"original")
        return

    def test_escape_attempts_through_requests(self):
        raw = self.raw_sftp(self.start_sftp_server())
        no_such = sshconstants.SSH_FX_NO_SUCH_FILE
        outside_secret = os.path.join(self.outside, "secret.txt").replace("\\", "/")
        for path in ("../outside/secret.txt", "/../outside/secret.txt", "../../../../../../outside/secret.txt",
                     outside_secret, "/./../outside/./secret.txt"):
            expected = no_such
            if path == outside_secret and os.name == "nt":
                # "C:" is not a name the root accepts.
                expected = sshconstants.SSH_FX_PERMISSION_DENIED
            with self.subTest(path=path):
                self.assert_status(raw.request(sshconstants.SSH_FXP_OPEN, s(path), u32(FXF_READ), ATTRS_NONE),
                                   expected)
                self.assert_status(raw.request(sshconstants.SSH_FXP_STAT, s(path)), expected)
                self.assert_status(raw.request(sshconstants.SSH_FXP_REMOVE, s(path)), expected)
                self.assert_status(raw.request(sshconstants.SSH_FXP_SETSTAT, s(path), attrs(size=0)), expected)
        write_file(self.in_root("mine"), b"mine")
        self.assert_status(raw.request(sshconstants.SSH_FXP_RENAME, s("/mine"), s("../outside/mine")), no_such)
        self.assert_status(raw.request(sshconstants.SSH_FXP_EXTENDED, s("posix-rename@openssh.com"), s("/mine"),
                                       s("../outside/secret.txt")), no_such)
        self.assert_status(raw.request(sshconstants.SSH_FXP_MKDIR, s("../outside/made"), ATTRS_NONE), no_such)
        self.assertEqual(raw.realpath("../outside"), "/outside")
        self.assert_outside_untouched()
        self.assertEqual(read_file(self.in_root("mine")), b"mine")
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_escape_through_symlinks_in_requests(self):
        os.symlink(self.outside, self.in_root("abs-escape"))
        os.symlink("../outside", self.in_root("rel-escape"))
        os.symlink(os.path.join(self.outside, "secret.txt"), self.in_root("file-escape"))
        raw = self.raw_sftp(self.start_sftp_server())
        no_such = sshconstants.SSH_FX_NO_SUCH_FILE
        for path in ("/abs-escape/secret.txt", "/rel-escape/secret.txt", "/file-escape"):
            with self.subTest(path=path):
                self.assert_status(raw.request(sshconstants.SSH_FXP_OPEN, s(path), u32(FXF_READ), ATTRS_NONE),
                                   no_such)
                self.assert_status(raw.request(sshconstants.SSH_FXP_SETSTAT, s(path), attrs(size=0)), no_such)
        self.assert_status(raw.request(sshconstants.SSH_FXP_OPENDIR, s("/abs-escape")), no_such)
        self.assert_status(raw.request(sshconstants.SSH_FXP_REMOVE, s("/rel-escape/secret.txt")), no_such)
        # A link the client creates to a place outside points inside, for every reader.
        self.assert_status(raw.request(sshconstants.SSH_FXP_SYMLINK, s(os.path.join(self.outside, "secret.txt")),
                                       s("/made-escape")), sshconstants.SSH_FX_OK)
        self.assertTrue(os.path.realpath(self.in_root("made-escape")).startswith(os.path.realpath(self.root)))
        self.assert_status(raw.request(sshconstants.SSH_FXP_STAT, s("/made-escape")), no_such)
        self.assert_outside_untouched()
        return


# --------------------------------------------------------------------------------------------------------------------
# The confined root, directly, in both modes


class ConfinedRootTests:
    """
        Tests of SshConfinedSftpHandler; subclasses choose the mode with USE_DIR_FD.
    """

    USE_DIR_FD = None

    def setUp(self):
        self.base = make_private_dir("ccai-s3-")
        self.addCleanup(self._remove_base)
        self.root = os.path.join(self.base, "root")
        os.mkdir(self.root)
        self.outside = os.path.join(self.base, "outside")
        os.mkdir(self.outside)
        write_file(os.path.join(self.outside, "secret.txt"), SECRET)
        self.handler = self.make_handler()
        return

    def _remove_base(self):
        import shutil
        shutil.rmtree(self.base, ignore_errors=True)
        return

    def make_handler(self, handler_class=SshConfinedSftpHandler, **options):
        handler = handler_class(self.root, use_dir_fd=self.USE_DIR_FD, **options)
        self.addCleanup(handler.close)
        return handler

    def in_root(self, *parts: str) -> str:
        rtnval = os.path.join(self.root, *parts)
        return rtnval

    def read_through(self, handler, path: str) -> bytes:
        opened = handler.open(path, FXF_READ, SshSftpAttributes())
        try:
            rtnval = opened.read(0, 1 << 16)
        finally:
            opened.close()
        return rtnval

    def assert_outside_untouched(self):
        self.assertEqual(sorted(os.listdir(self.outside)), ["secret.txt"])
        self.assertEqual(read_file(os.path.join(self.outside, "secret.txt")), SECRET)
        if POSIX_MODES:
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.outside, "secret.txt")).st_mode) & 0o600, 0o600)
        return

    # Paths ------------------------------------------------------------------------------------------------------

    def test_root_is_slash_and_dotdot_stops_there(self):
        os.mkdir(self.in_root("a"))
        for path, expected in ((".", "/"), ("/", "/"), ("..", "/"), ("/../../..", "/"), ("a/../..", "/"),
                               ("a/./", "/a"), ("//a//", "/a"), ("missing", "/missing"), ("../outside", "/outside")):
            with self.subTest(path=path):
                self.assertEqual(self.handler.realpath(path), expected)
        with self.assertRaises(FileNotFoundError):
            self.handler.realpath("missing/below")
        return

    def test_dotdot_and_absolute_paths_stay_inside(self):
        secret_path = os.path.join(self.outside, "secret.txt")
        for path in ("../outside/secret.txt", "/../outside/secret.txt", "a/../../outside/secret.txt",
                     "../" * 30 + "outside/secret.txt", secret_path):
            errors = (FileNotFoundError, SshSftpError) if path == secret_path else FileNotFoundError
            with self.subTest(path=path):
                with self.assertRaises(errors):
                    self.read_through(self.handler, path)
                with self.assertRaises(errors):
                    self.handler.stat(path)
        # The same structure inside the root is what those paths reach.
        os.makedirs(self.in_root("outside"))
        write_file(self.in_root("outside", "secret.txt"), INSIDE)
        self.assertEqual(self.read_through(self.handler, "../outside/secret.txt"), INSIDE)
        self.assert_outside_untouched()
        return

    def test_trailing_slash_and_file_as_directory(self):
        write_file(self.in_root("file"), b"x")
        os.mkdir(self.in_root("dir"))
        self.assertTrue(stat.S_ISDIR(self.handler.stat("dir/").permissions))
        with self.assertRaises((NotADirectoryError, FileNotFoundError)):
            self.handler.stat("file/inner")
        return

    def test_path_bounds(self):
        with self.assertRaises(OSError) as raised:
            self.handler.realpath("a/" * 2000)
        self.assertIn(raised.exception.errno, (errno.ENAMETOOLONG, errno.ENOENT))
        with self.assertRaises(OSError) as raised:
            self.handler.realpath("./" * 2000 + "x")
        self.assertEqual(raised.exception.errno, errno.ENAMETOOLONG)
        return

    # Symbolic links -----------------------------------------------------------------------------------------------

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_absolute_symlink_to_outside_resolves_inside(self):
        os.symlink(self.outside, self.in_root("escape"))
        os.symlink(os.path.join(self.outside, "secret.txt"), self.in_root("file-escape"))
        for path in ("escape/secret.txt", "file-escape"):
            with self.subTest(path=path):
                with self.assertRaises(FileNotFoundError):
                    self.read_through(self.handler, path)
        with self.assertRaises(FileNotFoundError):
            self.handler.opendir("escape")
        self.assertTrue(stat.S_ISLNK(self.handler.lstat("escape").permissions))
        self.assertEqual(self.handler.readlink("escape"), self.outside)
        # Chroot semantics: the link's absolute target is looked up below the root.
        inside_copy = self.in_root(*self.outside.strip(os.sep).split(os.sep))
        os.makedirs(inside_copy)
        write_file(os.path.join(inside_copy, "secret.txt"), INSIDE)
        self.assertEqual(self.read_through(self.handler, "escape/secret.txt"), INSIDE)
        self.assertEqual(self.read_through(self.handler, "file-escape"), INSIDE)
        self.assertEqual(self.handler.realpath("escape"), "/" + "/".join(self.outside.strip(os.sep).split(os.sep)))
        self.assert_outside_untouched()
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_relative_symlink_to_outside_stops_at_the_root(self):
        os.mkdir(self.in_root("dir"))
        os.symlink("../outside", self.in_root("escape"))
        os.symlink("../../../../../outside/secret.txt", self.in_root("dir", "deep-escape"))
        with self.assertRaises(FileNotFoundError):
            self.read_through(self.handler, "escape/secret.txt")
        with self.assertRaises(FileNotFoundError):
            self.read_through(self.handler, "dir/deep-escape")
        os.mkdir(self.in_root("outside"))
        write_file(self.in_root("outside", "secret.txt"), INSIDE)
        self.assertEqual(self.read_through(self.handler, "escape/secret.txt"), INSIDE)
        self.assertEqual(self.read_through(self.handler, "dir/deep-escape"), INSIDE)
        self.assertEqual(self.handler.realpath("dir/deep-escape"), "/outside/secret.txt")
        self.assert_outside_untouched()
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_symlink_in_the_middle_of_a_path(self):
        os.makedirs(self.in_root("a", "b"))
        os.symlink("../../..", self.in_root("a", "b", "up"))
        with self.assertRaises(FileNotFoundError):
            self.handler.stat("a/b/up/outside/secret.txt")
        self.assertEqual(self.handler.realpath("a/b/up/a"), "/a")
        self.assertEqual(self.handler.realpath("a/b/up/.."), "/")
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_symlink_loops_and_the_follow_limit(self):
        os.symlink("loop-b", self.in_root("loop-a"))
        os.symlink("loop-a", self.in_root("loop-b"))
        os.symlink("self", self.in_root("self"))
        for path in ("loop-a", "self", "self/x"):
            with self.subTest(path=path):
                with self.assertRaises(OSError) as raised:
                    self.handler.stat(path)
                self.assertEqual(raised.exception.errno, errno.ELOOP)
        write_file(self.in_root("end"), b"end")
        previous = "end"
        for index in range(MAX_SYMLINK_FOLLOWS + 1):
            name = "chain-{}".format(index)
            os.symlink(previous, self.in_root(name))
            previous = name
        self.assertEqual(self.read_through(self.handler, "chain-{}".format(MAX_SYMLINK_FOLLOWS - 1)), b"end")
        with self.assertRaises(OSError) as raised:
            self.handler.stat("chain-{}".format(MAX_SYMLINK_FOLLOWS))
        self.assertEqual(raised.exception.errno, errno.ELOOP)
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_created_symlinks_point_inside_for_every_reader(self):
        os.makedirs(self.in_root("d", "e"))
        cases = (("/etc/passwd", "l1", "etc/passwd"),
                 ("../../../outside/secret.txt", "d/l2", "../outside/secret.txt"),
                 (os.path.join(self.outside, "secret.txt"), "d/e/l3", None),
                 ("../e/./x", "d/e/l4", "x"),
                 ("/", "d/l5", ".."),
                 ("..", "l6", "."))
        real_root = os.path.realpath(self.root)
        for target, link, expected in cases:
            with self.subTest(target=target):
                self.handler.symlink(target, link)
                stored = os.readlink(self.in_root(*link.split("/")))
                if expected is not None:
                    self.assertEqual(stored, expected)
                self.assertTrue(os.path.realpath(self.in_root(*link.split("/"))).startswith(real_root), stored)
        with self.assertRaises(FileNotFoundError):
            self.handler.symlink("", "empty")
        self.assert_outside_untouched()
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_rename_and_link_targets_cannot_leave_the_root(self):
        write_file(self.in_root("mine"), b"mine")
        os.symlink(self.outside, self.in_root("escape-dir"))
        os.symlink(os.path.join(self.outside, "secret.txt"), self.in_root("escape-file"))
        for operation in (self.handler.rename, self.handler.posix_rename, self.handler.hardlink):
            for target in ("../outside/moved", "escape-dir/moved", os.path.join(self.outside, "moved"),
                           "escape-dir/secret.txt"):
                with self.subTest(operation=operation.__name__, target=target):
                    with self.assertRaises(FileNotFoundError):
                        operation("mine", target)
        with self.assertRaises(FileNotFoundError):
            self.handler.hardlink("../outside/secret.txt", "stolen")
        with self.assertRaises(FileNotFoundError):
            self.handler.rename("escape-dir/secret.txt", "stolen")
        # A hard link to a symbolic link is another link, not the file it points at.
        if "hardlink@openssh.com" in self.handler.extensions:
            self.handler.hardlink("escape-file", "copy")
            self.assertTrue(stat.S_ISLNK(os.lstat(self.in_root("copy")).st_mode))
            with self.assertRaises(FileNotFoundError):
                self.read_through(self.handler, "copy")
        # Renaming the escaping link itself moves the link, not the target.
        self.handler.rename("escape-file", "renamed-link")
        self.assertTrue(stat.S_ISLNK(os.lstat(self.in_root("renamed-link")).st_mode))
        self.assert_outside_untouched()
        self.assertEqual(read_file(self.in_root("mine")), b"mine")
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_changes_through_escaping_links_stay_inside(self):
        os.symlink(self.outside, self.in_root("escape-dir"))
        os.symlink(os.path.join(self.outside, "secret.txt"), self.in_root("escape-file"))
        attempts = (lambda: self.handler.remove("escape-dir/secret.txt"),
                    lambda: self.handler.mkdir("escape-dir/made", SshSftpAttributes()),
                    lambda: self.handler.rmdir("escape-dir"),
                    lambda: self.handler.setstat("escape-file", SshSftpAttributes(permissions=0o000, size=0)),
                    lambda: self.handler.setstat("escape-dir/secret.txt", SshSftpAttributes(size=0)),
                    lambda: self.handler.open("escape-file", FXF_WRITE | FXF_TRUNC, SshSftpAttributes()),
                    lambda: self.handler.open("escape-dir/new", FXF_WRITE | FXF_CREAT, SshSftpAttributes()),
                    lambda: self.handler.statvfs("escape-dir/secret.txt"))
        for index, attempt in enumerate(attempts):
            with self.subTest(index=index):
                with self.assertRaises((FileNotFoundError, NotADirectoryError)):
                    attempt()
        # Removing the link removes the link only.
        self.handler.remove("escape-file")
        self.assertFalse(os.path.lexists(self.in_root("escape-file")))
        self.assert_outside_untouched()
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_symlink_swapped_in_after_resolution_is_not_followed(self):
        write_file(self.in_root("victim"), b"victim")
        outside_secret = os.path.join(self.outside, "secret.txt")
        test = self

        class SwappingHandler(SshConfinedSftpHandler):
            # Replaces the target with a link to the outside file right after the walk checked it, as a local
            # attacker racing the request would.
            def resolve(self, path, *, follow_last=True):
                resolved = super().resolve(path, follow_last=follow_last)
                if path == "victim" and os.path.lexists(test.in_root("victim")):
                    os.unlink(test.in_root("victim"))
                    os.symlink(outside_secret, test.in_root("victim"))
                return resolved

        attempts = (lambda handler: test.read_through(handler, "victim"),
                    lambda handler: handler.open("victim", FXF_WRITE | FXF_TRUNC, SshSftpAttributes()),
                    lambda handler: handler.setstat("victim", SshSftpAttributes(size=0)),
                    lambda handler: handler.setstat("victim", SshSftpAttributes(permissions=0o000)),
                    lambda handler: handler.setstat("victim", SshSftpAttributes(atime=1, mtime=1)))
        for index, attempt in enumerate(attempts):
            with self.subTest(index=index):
                if os.path.lexists(self.in_root("victim")):
                    os.unlink(self.in_root("victim"))
                write_file(self.in_root("victim"), b"victim")
                handler = self.make_handler(SwappingHandler)
                try:
                    result = attempt(handler)
                except OSError as race_err:
                    self.assertIn(race_err.errno, (errno.ELOOP, errno.EMLINK, errno.ENOTDIR, errno.EOPNOTSUPP,
                                                   errno.ENOENT))
                    result = None
                if result is not None and not isinstance(result, bytes):
                    result.close()
                self.assertNotEqual(result, SECRET)
                self.assertTrue(stat.S_ISLNK(os.lstat(self.in_root("victim")).st_mode))
                # The swapped-in link points at the outside file.  The link itself may have been changed (macOS has
                # lchmod, so mode 000 lands on the link and makes it unreadable: no realpath() here); the outside
                # file never.
                self.assertGreater(os.stat(outside_secret).st_mtime, 1)
        self.assert_outside_untouched()
        return

    @unittest.skipUnless(SYMLINKS, SYMLINK_SKIP)
    def test_directory_swapped_for_a_symlink_during_the_walk(self):
        os.mkdir(self.in_root("sub"))
        write_file(self.in_root("sub", "secret.txt"), INSIDE)
        test = self

        class SwappingHandler(SshConfinedSftpHandler):
            # Moves "sub" away and puts a link to the outside directory in its place just before the walk
            # enters it.
            def _enter(self, current, name):
                if name == "sub" and not os.path.islink(test.in_root("sub")):
                    os.rename(test.in_root("sub"), test.in_root("sub-moved"))
                    os.symlink(test.outside, test.in_root("sub"))
                return super()._enter(current, name)

        handler = self.make_handler(SwappingHandler)
        with self.assertRaises(FileNotFoundError):
            self.read_through(handler, "sub/secret.txt")
        self.assert_outside_untouched()
        return

    # Files ----------------------------------------------------------------------------------------------------------

    @unittest.skipUnless(hasattr(os, "mkfifo"), "No FIFOs on this platform.")
    def test_only_regular_files_are_opened(self):
        os.mkfifo(self.in_root("fifo"))
        os.mkdir(self.in_root("dir"))
        for path in ("fifo", "dir"):
            with self.subTest(path=path):
                with self.assertRaises(SshSftpError) as raised:
                    self.handler.open(path, FXF_READ, SshSftpAttributes())
                self.assertEqual(raised.exception.code, sshconstants.SSH_FX_FAILURE)
        # Truncating needs a writer's open, which a FIFO without a reader refuses at once (ENXIO), never blocking.
        with self.assertRaises((SshSftpError, OSError)):
            self.handler.setstat("fifo", SshSftpAttributes(size=0))
        return

    def test_file_operations(self):
        created = self.handler.open("new.bin", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_EXCL,
                                    SshSftpAttributes(permissions=0o600))
        try:
            created.write(0, b"hello")
            created.write(10, b"world")
            self.assertEqual(created.read(0, 100), b"hello\x00\x00\x00\x00\x00world")
            self.assertEqual(created.stat().size, 15)
            created.setstat(SshSftpAttributes(size=5))
            created.fsync()
            self.assertGreater(created.statvfs().blocks, 0)
            with self.assertRaises(OSError):
                created.write((1 << 63) - 2, b"xyz")
        finally:
            created.close()
        created.close()
        self.assertEqual(read_file(self.in_root("new.bin")), b"hello")
        with self.assertRaises(FileExistsError):
            self.handler.open("new.bin", FXF_WRITE | FXF_CREAT | FXF_EXCL, SshSftpAttributes())
        appended = self.handler.open("new.bin", FXF_WRITE | FXF_APPEND, SshSftpAttributes())
        try:
            appended.write(0, b"!")
        finally:
            appended.close()
        self.assertEqual(read_file(self.in_root("new.bin")), b"hello!")
        self.assertGreater(self.handler.statvfs("/").namemax, 0)
        return

    def test_directory_listing(self):
        for name in ("one", "two", "three"):
            write_file(self.in_root(name), name.encode("ascii"))
        listing = self.handler.opendir("/")
        try:
            first = listing.read_names(2)
            rest = listing.read_names(10)
            self.assertEqual(listing.read_names(10), [])
        finally:
            listing.close()
        listing.close()
        names = {entry.filename: entry for entry in list(first) + list(rest)}
        self.assertEqual((len(first), sorted(names)), (2, ["one", "three", "two"]))
        self.assertEqual(names["three"].attributes.size, 5)
        self.assertIn(" three", names["three"].longname)
        return

    def test_read_only_mode(self):
        write_file(self.in_root("f"), b"f")
        os.mkdir(self.in_root("dir"))
        handler = self.make_handler(read_only=True)
        attempts = (lambda: handler.open("f", FXF_WRITE, SshSftpAttributes()),
                    lambda: handler.open("g", FXF_READ | FXF_CREAT, SshSftpAttributes()),
                    lambda: handler.setstat("f", SshSftpAttributes(size=0)),
                    lambda: handler.remove("f"), lambda: handler.mkdir("new", SshSftpAttributes()),
                    lambda: handler.rmdir("dir"), lambda: handler.rename("f", "g"),
                    lambda: handler.posix_rename("f", "g"), lambda: handler.hardlink("f", "g"),
                    lambda: handler.symlink("f", "g"))
        for index, attempt in enumerate(attempts):
            with self.subTest(index=index):
                with self.assertRaises(SshSftpError) as raised:
                    attempt()
                self.assertEqual(raised.exception.code, sshconstants.SSH_FX_PERMISSION_DENIED)
        opened = handler.open("f", FXF_READ, SshSftpAttributes())
        try:
            with self.assertRaises(SshSftpError):
                opened.setstat(SshSftpAttributes(permissions=0o600))
            self.assertEqual(opened.read(0, 10), b"f")
        finally:
            opened.close()
        self.assertEqual(sorted(os.listdir(self.root)), ["dir", "f"])
        return

    def test_root_must_be_a_directory(self):
        with self.assertRaises(ConfigurationError):
            SshConfinedSftpHandler(os.path.join(self.base, "missing"))
        with self.assertRaises(ConfigurationError):
            SshConfinedSftpHandler(os.path.join(self.outside, "secret.txt"))
        return


@unittest.skipUnless(DIR_FD_SUPPORTED, "This platform has no openat()-style directory descriptors.")
class TestConfinedRootWithDirectoryDescriptors(ConfinedRootTests, unittest.TestCase):
    USE_DIR_FD = True

    def test_use_dir_fd_is_the_default_here(self):
        self.assertTrue(SshConfinedSftpHandler(self.root).use_dir_fd)
        return


class TestConfinedRootWithPathChecks(ConfinedRootTests, unittest.TestCase):
    USE_DIR_FD = False

    def test_dir_fd_cannot_be_forced_where_unsupported(self):
        with mock.patch("ccai.protocols.ssh.server.sshsftpconfined.DIR_FD_SUPPORTED", False):
            with self.assertRaises(SemanticError):
                SshConfinedSftpHandler(self.root, use_dir_fd=True)
        return


class TestWindowsNameRules(unittest.TestCase):

    def test_names_windows_would_reinterpret(self):
        for name in ("a:b", "stream::$DATA", "back\\slash", "CON", "con.txt", "COM1", "lpt9.log", "NUL",
                     "trailing.", "trailing ", "pipe|", "ques?", "star*", "lt<", "gt>", 'quote"', "ctl\x01"):
            with self.subTest(name=name):
                self.assertFalse(windows_name_allowed(name))
        for name in ("file.txt", "CONSOLE", "com10", "a.b.c", ".hidden", "café"):
            with self.subTest(name=name):
                self.assertTrue(windows_name_allowed(name))
        return


if __name__ == "__main__":
    unittest.main()
