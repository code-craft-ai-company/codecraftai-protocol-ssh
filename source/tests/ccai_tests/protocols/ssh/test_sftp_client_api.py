import errno
import os
import stat
import struct
import tempfile
import unittest
from unittest.mock import MagicMock

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshsftp import (
    SshSFTPClient,
    SshSFTPError,
    MAX_SFTP_MESSAGE_LENGTH,
    SFTP_TRANSFER_CHUNK_SIZE
)


def sftp_message(msg_type: int, payload: bytes) -> bytes:
    message = struct.pack('>I', 1 + len(payload)) + bytes([msg_type]) + payload
    return message


def version_reply() -> bytes:
    return sftp_message(sshconstants.SSH_FXP_VERSION, struct.pack('>I', 3))


def handle_reply(request_id: int, handle: bytes = b"handle1") -> bytes:
    pkt = SshPacket()
    pkt.add_uint32(request_id)
    pkt.add_string(handle)
    return sftp_message(sshconstants.SSH_FXP_HANDLE, bytes(pkt.payload))


def status_reply(request_id: int, code: int, message: str = "") -> bytes:
    pkt = SshPacket()
    pkt.add_uint32(request_id)
    pkt.add_uint32(code)
    pkt.add_string(message)
    pkt.add_string("")
    return sftp_message(sshconstants.SSH_FXP_STATUS, bytes(pkt.payload))


def data_reply(request_id: int, data: bytes) -> bytes:
    pkt = SshPacket()
    pkt.add_uint32(request_id)
    pkt.add_string(data)
    return sftp_message(sshconstants.SSH_FXP_DATA, bytes(pkt.payload))


def attrs_reply(request_id: int, mode: int) -> bytes:
    pkt = SshPacket()
    pkt.add_uint32(request_id)
    pkt.add_uint32(sshconstants.SSH_FILEXFER_ATTR_PERMISSIONS)
    pkt.add_uint32(mode)
    return sftp_message(sshconstants.SSH_FXP_ATTRS, bytes(pkt.payload))


def name_reply(request_id: int, names: list) -> bytes:
    pkt = SshPacket()
    pkt.add_uint32(request_id)
    pkt.add_uint32(len(names))
    for name in names:
        pkt.add_string(name)
        pkt.add_string("longname " + name)
        pkt.add_uint32(0) # attribute flags: no attributes
    return sftp_message(sshconstants.SSH_FXP_NAME, bytes(pkt.payload))


class TestSFTPClientApi(unittest.TestCase):
    """
        MYT-060: the paramiko style methods that :class:`SshBase` and the listing helpers call on the SFTP
        client.  The server's replies are scripted on a mock channel, as in test_sftp.py.
    """

    def setUp(self):
        self.mock_channel = MagicMock()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        return

    def open_client(self, *replies) -> SshSFTPClient:
        """
            Creates a client whose channel returns the VERSION reply followed by the given replies.  Each reply
            is handed out as the client asks for it: the 4 byte length, then the rest.
        """
        chunks = []
        for reply in (version_reply(),) + replies:
            chunks.append(reply[:4])
            chunks.append(reply[4:])
        self.mock_channel.recv.side_effect = chunks
        client = SshSFTPClient(self.mock_channel)
        return client

    def sent_requests(self) -> list:
        """
            The requests the client sent after SSH_FXP_INIT, as ``(type, SshPacket positioned after the type)``.
        """
        requests = []
        for call in self.mock_channel.send.call_args_list[1:]:
            frame = call[0][0]
            requests.append((frame[4], SshPacket(payload=frame[5:])))
        return requests

    def test_close_without_a_handle_closes_the_session(self):
        sftp = self.open_client()

        sftp.close()

        self.mock_channel.close.assert_called_once()
        self.assertEqual(self.sent_requests(), [])
        return

    def test_listdir_defaults_to_the_current_directory_and_omits_dot_entries(self):
        sftp = self.open_client(
            handle_reply(1),
            name_reply(2, [".", "..", "file1", "dir1"]),
            status_reply(3, sshconstants.SSH_FX_EOF),
            status_reply(4, sshconstants.SSH_FX_OK),
        )

        items = sftp.listdir()

        self.assertEqual(items, ["file1", "dir1"])
        request_type, request = self.sent_requests()[0]
        self.assertEqual(request_type, sshconstants.SSH_FXP_OPENDIR)
        request.get_uint32()
        self.assertEqual(request.get_string(), b".")
        return

    def test_chdir_makes_later_relative_paths_absolute(self):
        sftp = self.open_client(
            attrs_reply(1, stat.S_IFDIR | 0o755),
            name_reply(2, ["/home/user/data"]),
            attrs_reply(3, stat.S_IFREG | 0o644),
        )

        sftp.chdir("data")
        info = sftp.lstat("file1")

        self.assertEqual(sftp.getcwd(), "/home/user/data")
        self.assertTrue(stat.S_ISREG(info.st_mode))

        requests = self.sent_requests()
        self.assertEqual([request_type for request_type, _ in requests],
                         [sshconstants.SSH_FXP_STAT, sshconstants.SSH_FXP_REALPATH, sshconstants.SSH_FXP_LSTAT])
        lstat_request = requests[2][1]
        lstat_request.get_uint32()
        self.assertEqual(lstat_request.get_string(), b"/home/user/data/file1")
        return

    def test_absolute_paths_ignore_the_working_directory(self):
        sftp = self.open_client(
            attrs_reply(1, stat.S_IFDIR | 0o755),
            name_reply(2, ["/home/user"]),
            attrs_reply(3, stat.S_IFREG | 0o644),
        )

        sftp.chdir("/home/user")
        sftp.stat("/etc/hostname")

        stat_request = self.sent_requests()[2][1]
        stat_request.get_uint32()
        self.assertEqual(stat_request.get_string(), b"/etc/hostname")
        return

    def test_chdir_to_a_file_is_refused(self):
        sftp = self.open_client(attrs_reply(1, stat.S_IFREG | 0o644))

        with self.assertRaises(NotADirectoryError):
            sftp.chdir("/etc/hostname")

        self.assertIsNone(sftp.getcwd())
        return

    def test_missing_path_raises_file_not_found(self):
        sftp = self.open_client(status_reply(1, sshconstants.SSH_FX_NO_SUCH_FILE, "No such file"))

        with self.assertRaises(FileNotFoundError) as raised:
            sftp.stat("/no/such/path")

        # Callers written against paramiko catch FileNotFoundError / IOError; SFTP aware callers can still
        # catch the client's own error type.
        self.assertIsInstance(raised.exception, SshSFTPError)
        self.assertIsInstance(raised.exception, IOError)
        self.assertEqual(raised.exception.errno, errno.ENOENT)
        self.assertEqual(raised.exception.filename, "/no/such/path")
        return

    def test_permission_denied_raises_permission_error(self):
        sftp = self.open_client(status_reply(1, sshconstants.SSH_FX_PERMISSION_DENIED, "Permission denied"))

        with self.assertRaises(PermissionError) as raised:
            sftp.listdir("/root")

        self.assertIsInstance(raised.exception, SshSFTPError)
        self.assertEqual(raised.exception.errno, errno.EACCES)
        return

    def test_other_failures_stay_sftp_errors(self):
        sftp = self.open_client(status_reply(1, sshconstants.SSH_FX_FAILURE, "Failure"))

        with self.assertRaisesRegex(SshSFTPError, "SFTP Error Code: 4") as raised:
            sftp.stat("/some/path")

        # D66 (user, 2026-12-07): every SFTP failure is an OSError, as paramiko's IOError is; the status code
        # stays available.  Missing paths and refusals keep their specific types (the tests above).
        self.assertIsInstance(raised.exception, OSError)
        self.assertEqual(raised.exception.sftp_status, sshconstants.SSH_FX_FAILURE)
        self.assertIsNone(raised.exception.errno)
        return

    def test_get_copies_the_remote_file_to_the_local_path(self):
        sftp = self.open_client(
            handle_reply(1),
            data_reply(2, b"hello "),
            data_reply(3, b"world"),
            status_reply(4, sshconstants.SSH_FX_EOF),
            status_reply(5, sshconstants.SSH_FX_OK),
        )
        local_path = os.path.join(self.temp_dir.name, "pulled.txt")

        sftp.get("/remote/file.txt", local_path)

        with open(local_path, "rb") as local_file:
            self.assertEqual(local_file.read(), b"hello world")

        requests = self.sent_requests()
        self.assertEqual([request_type for request_type, _ in requests],
                         [sshconstants.SSH_FXP_OPEN, sshconstants.SSH_FXP_READ, sshconstants.SSH_FXP_READ,
                          sshconstants.SSH_FXP_READ, sshconstants.SSH_FXP_CLOSE])

        open_request = requests[0][1]
        open_request.get_uint32()
        self.assertEqual(open_request.get_string(), b"/remote/file.txt")
        self.assertEqual(open_request.get_uint32(), sshconstants.SSH_FXF_READ)

        offsets = []
        for _, read_request in requests[1:4]:
            read_request.get_uint32()
            self.assertEqual(read_request.get_string(), b"handle1")
            offsets.append(read_request.get_uint64())
            self.assertEqual(read_request.get_uint32(), SFTP_TRANSFER_CHUNK_SIZE)
        self.assertEqual(offsets, [0, 6, 11])
        return

    def test_get_of_a_missing_file_raises_file_not_found(self):
        sftp = self.open_client(status_reply(1, sshconstants.SSH_FX_NO_SUCH_FILE, "No such file"))
        local_path = os.path.join(self.temp_dir.name, "pulled.txt")

        with self.assertRaises(FileNotFoundError):
            sftp.get("/remote/missing.txt", local_path)

        self.assertFalse(os.path.exists(local_path), "no local file should be created for a missing remote file")
        return

    def test_put_copies_the_local_file_to_the_remote_path(self):
        content = os.urandom(SFTP_TRANSFER_CHUNK_SIZE + 1000)
        local_path = os.path.join(self.temp_dir.name, "to-push.bin")
        with open(local_path, "wb") as local_file:
            local_file.write(content)

        sftp = self.open_client(
            handle_reply(1),
            status_reply(2, sshconstants.SSH_FX_OK),
            status_reply(3, sshconstants.SSH_FX_OK),
            status_reply(4, sshconstants.SSH_FX_OK),
        )

        sftp.put(local_path, "/remote/pushed.bin")

        requests = self.sent_requests()
        self.assertEqual([request_type for request_type, _ in requests],
                         [sshconstants.SSH_FXP_OPEN, sshconstants.SSH_FXP_WRITE, sshconstants.SSH_FXP_WRITE,
                          sshconstants.SSH_FXP_CLOSE])

        open_request = requests[0][1]
        open_request.get_uint32()
        self.assertEqual(open_request.get_string(), b"/remote/pushed.bin")
        expected_flags = sshconstants.SSH_FXF_WRITE | sshconstants.SSH_FXF_CREAT | sshconstants.SSH_FXF_TRUNC
        self.assertEqual(open_request.get_uint32(), expected_flags)

        written = b""
        offsets = []
        for _, write_request in requests[1:3]:
            write_request.get_uint32()
            self.assertEqual(write_request.get_string(), b"handle1")
            offsets.append(write_request.get_uint64())
            written += write_request.get_string()
        self.assertEqual(offsets, [0, SFTP_TRANSFER_CHUNK_SIZE])
        self.assertEqual(written, content)
        return

    def test_message_with_an_oversize_length_is_refused_before_it_is_read(self):
        # MYT-220: the length is whatever the server says it is.
        sftp = self.open_client()
        self.mock_channel.recv.reset_mock()
        self.mock_channel.recv.side_effect = [struct.pack('>I', MAX_SFTP_MESSAGE_LENGTH + 1)]

        with self.assertRaisesRegex(SshSFTPError, "invalid length"):
            sftp.stat("/some/path")

        self.assertEqual(self.mock_channel.recv.call_count, 1)
        return

    def test_message_with_a_zero_length_is_refused(self):
        sftp = self.open_client()
        self.mock_channel.recv.side_effect = [struct.pack('>I', 0)]

        with self.assertRaisesRegex(SshSFTPError, "invalid length"):
            sftp.stat("/some/path")
        return


if __name__ == '__main__':
    unittest.main()
