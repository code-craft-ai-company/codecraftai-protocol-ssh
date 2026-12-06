"""
    W12 P0: SFTP against a real OpenSSH server ('Subsystem sftp internal-sftp', see ``opensshfixture.py``): read,
    write, list, stat, rename, remove, mkdir and attributes.  The server runs on this machine, so what the client
    wrote is checked by reading the files directly, and what it reads is created directly.

    Each test is written against the current client.  A test of something the client lacks is an expected failure
    whose docstring names the P1 item that closes it (w12-paramiko-plan.md).
"""
import os
import random
import stat
import time
import unittest

from ccai.protocols.ssh import sshconstants

from ccai_tests.protocols.ssh.opensshfixture import OpenSshTestCase, bounded_by


def pattern_bytes(length: int, seed: int) -> bytes:
    """
        Reproducible, non-repeating file content, so lost, repeated or reordered chunks are noticed.
    """
    rtnval = random.Random(seed).randbytes(length)
    return rtnval


class TestOpenSshSftp(OpenSshTestCase):

    def setUp(self):
        super().setUp()
        self.client = self.connect()
        self.sftp = self.client.open_sftp()
        self.track(self.sftp.close)

        # A directory of its own for each test, inside the server's private directory.
        self.remote_dir = self.server.path("files", self._testMethodName)
        os.mkdir(self.remote_dir, 0o700)
        self.local_dir = self.server.path("files", self._testMethodName + "-local")
        os.mkdir(self.local_dir, 0o700)
        return

    def remote(self, name: str) -> str:
        rtnval = os.path.join(self.remote_dir, name)
        return rtnval

    def make_file(self, path: str, content: bytes):
        with open(path, "wb") as new_file:
            new_file.write(content)
        return

    def read_file(self, path: str) -> bytes:
        with open(path, "rb") as existing_file:
            rtnval = existing_file.read()
        return rtnval

    # ----------------------------------------------------------------------------------------------------------------
    # Read

    def test_get_reads_a_file(self):
        content = pattern_bytes(300000, 1)
        self.make_file(self.remote("source.bin"), content)
        local_path = os.path.join(self.local_dir, "copy.bin")

        self.sftp.get(self.remote("source.bin"), local_path)

        self.assertEqual(self.read_file(local_path), content)
        return

    def test_open_and_read_at_offsets(self):
        content = pattern_bytes(100000, 2)
        self.make_file(self.remote("source.bin"), content)

        handle = self.sftp.open(self.remote("source.bin"), sshconstants.SSH_FXF_READ)
        try:
            self.assertEqual(self.sftp.read(handle, 0, 1000), content[:1000])
            self.assertEqual(self.sftp.read(handle, 50000, 4096), content[50000:54096])
            with self.assertRaises(EOFError):
                self.sftp.read(handle, len(content), 10)
        finally:
            self.sftp.close(handle)
        return

    def test_get_of_a_missing_file_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            self.sftp.get(self.remote("missing.bin"), os.path.join(self.local_dir, "missing.bin"))
        return

    # ----------------------------------------------------------------------------------------------------------------
    # Write

    def test_put_writes_a_file(self):
        content = pattern_bytes(300000, 3)
        local_path = os.path.join(self.local_dir, "upload.bin")
        self.make_file(local_path, content)

        self.sftp.put(local_path, self.remote("upload.bin"))

        self.assertEqual(self.read_file(self.remote("upload.bin")), content)
        return

    def test_put_replaces_an_existing_file(self):
        self.make_file(self.remote("upload.bin"), b"x" * 10000)
        local_path = os.path.join(self.local_dir, "upload.bin")
        self.make_file(local_path, b"short")

        self.sftp.put(local_path, self.remote("upload.bin"))

        self.assertEqual(self.read_file(self.remote("upload.bin")), b"short")
        return

    def test_open_and_write_at_offsets(self):
        flags = sshconstants.SSH_FXF_WRITE | sshconstants.SSH_FXF_CREAT | sshconstants.SSH_FXF_TRUNC
        handle = self.sftp.open(self.remote("written.bin"), flags)
        try:
            self.sftp.write(handle, 0, b"hello ")
            self.sftp.write(handle, 6, b"world")
        finally:
            self.sftp.close(handle)

        self.assertEqual(self.read_file(self.remote("written.bin")), b"hello world")
        return

    @bounded_by(120)
    def test_large_put_and_get_round_trip(self):
        # 5 MiB each way: more than the SFTP channel's window in both directions.
        content = pattern_bytes(5 * 1024 * 1024, 4)
        local_path = os.path.join(self.local_dir, "large.bin")
        self.make_file(local_path, content)

        self.sftp.put(local_path, self.remote("large.bin"))
        self.assertEqual(self.read_file(self.remote("large.bin")), content)

        back_path = os.path.join(self.local_dir, "large-back.bin")
        self.sftp.get(self.remote("large.bin"), back_path)
        self.assertEqual(self.read_file(back_path), content)
        return

    # ----------------------------------------------------------------------------------------------------------------
    # List and stat

    def test_listdir(self):
        for name in ("alpha", "beta", "gamma"):
            self.make_file(self.remote(name), name.encode("ascii"))
        os.mkdir(self.remote("subdir"))

        names = self.sftp.listdir(self.remote_dir)

        self.assertEqual(sorted(names), ["alpha", "beta", "gamma", "subdir"])
        return

    def test_listdir_of_a_large_directory(self):
        # More entries than one SSH_FXP_NAME reply carries, so the listing takes several READDIR rounds.
        expected = ["file-{:04d}".format(index) for index in range(600)]
        for name in expected:
            self.make_file(self.remote(name), b"")

        self.assertEqual(sorted(self.sftp.listdir(self.remote_dir)), expected)
        return

    def test_stat_of_a_file_and_a_directory(self):
        self.make_file(self.remote("sized.bin"), b"z" * 12345)
        os.chmod(self.remote("sized.bin"), 0o640)
        local_stat = os.stat(self.remote("sized.bin"))

        file_attrs = self.sftp.stat(self.remote("sized.bin"))
        dir_attrs = self.sftp.stat(self.remote_dir)

        self.assertEqual(file_attrs.st_size, 12345)
        self.assertTrue(stat.S_ISREG(file_attrs.st_mode))
        self.assertEqual(stat.S_IMODE(file_attrs.st_mode), 0o640)
        self.assertEqual(file_attrs.st_uid, local_stat.st_uid)
        self.assertEqual(file_attrs.st_mtime, int(local_stat.st_mtime))
        self.assertTrue(stat.S_ISDIR(dir_attrs.st_mode))
        return

    def test_lstat_does_not_follow_a_symlink(self):
        self.make_file(self.remote("target"), b"t")
        os.symlink(self.remote("target"), self.remote("link"))

        self.assertTrue(stat.S_ISLNK(self.sftp.lstat(self.remote("link")).st_mode))
        self.assertTrue(stat.S_ISREG(self.sftp.stat(self.remote("link")).st_mode))
        return

    def test_stat_of_a_missing_path_raises_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            self.sftp.stat(self.remote("missing"))
        return

    def test_normalize_and_chdir(self):
        os.mkdir(self.remote("subdir"))
        self.make_file(self.remote("subdir/inner"), b"inner")

        self.sftp.chdir(self.remote("subdir"))

        self.assertEqual(self.sftp.getcwd(), os.path.realpath(self.remote("subdir")))
        self.assertEqual(self.sftp.listdir("."), ["inner"])
        self.assertEqual(self.sftp.normalize(".."), os.path.realpath(self.remote_dir))
        return

    # ----------------------------------------------------------------------------------------------------------------
    # Changes other than writing file content

    @unittest.expectedFailure
    def test_rename(self):
        """
            P1 sftp-write: SshSFTPClient has no rename() (SSH_FXP_RENAME).
        """
        self.make_file(self.remote("old-name"), b"moved")

        self.sftp.rename(self.remote("old-name"), self.remote("new-name"))

        self.assertFalse(os.path.exists(self.remote("old-name")))
        self.assertEqual(self.read_file(self.remote("new-name")), b"moved")
        return

    @unittest.expectedFailure
    def test_remove(self):
        """
            P1 sftp-write: SshSFTPClient has no remove() (SSH_FXP_REMOVE).
        """
        self.make_file(self.remote("doomed"), b"gone")

        self.sftp.remove(self.remote("doomed"))

        self.assertFalse(os.path.exists(self.remote("doomed")))
        return

    @unittest.expectedFailure
    def test_mkdir(self):
        """
            P1 sftp-write: SshSFTPClient has no mkdir() (SSH_FXP_MKDIR).
        """
        self.sftp.mkdir(self.remote("new-dir"))

        self.assertTrue(os.path.isdir(self.remote("new-dir")))
        return

    @unittest.expectedFailure
    def test_rmdir(self):
        """
            P1 sftp-write: SshSFTPClient has no rmdir() (SSH_FXP_RMDIR).
        """
        os.mkdir(self.remote("old-dir"))

        self.sftp.rmdir(self.remote("old-dir"))

        self.assertFalse(os.path.exists(self.remote("old-dir")))
        return

    @unittest.expectedFailure
    def test_chmod_sets_attributes(self):
        """
            P1 sftp-write: SshSFTPClient has no chmod() / setstat (SSH_FXP_SETSTAT).
        """
        self.make_file(self.remote("mode"), b"m")
        os.chmod(self.remote("mode"), 0o600)

        self.sftp.chmod(self.remote("mode"), 0o640)

        self.assertEqual(stat.S_IMODE(os.stat(self.remote("mode")).st_mode), 0o640)
        return

    @unittest.expectedFailure
    def test_utime_sets_times(self):
        """
            P1 sftp-write: SshSFTPClient has no utime() / setstat (SSH_FXP_SETSTAT).
        """
        self.make_file(self.remote("times"), b"t")
        when = int(time.time()) - 86400

        self.sftp.utime(self.remote("times"), (when, when))

        self.assertEqual(int(os.stat(self.remote("times")).st_mtime), when)
        return


class TestOpenSshFileTransferApi(OpenSshTestCase):
    """
        The high-level SshAgent file operations over SFTP.
    """

    def test_agent_file_push_and_pull(self):
        work_dir = self.server.path("files", self._testMethodName)
        os.mkdir(work_dir, 0o700)
        content = pattern_bytes(200000, 5)
        local_path = os.path.join(work_dir, "local.bin")
        with open(local_path, "wb") as local_file:
            local_file.write(content)
        agent = self.new_agent()

        agent.file_push(local_path, os.path.join(work_dir, "pushed.bin"))
        agent.file_pull(os.path.join(work_dir, "pushed.bin"), os.path.join(work_dir, "pulled.bin"))

        with open(os.path.join(work_dir, "pushed.bin"), "rb") as pushed_file:
            self.assertEqual(pushed_file.read(), content)
        with open(os.path.join(work_dir, "pulled.bin"), "rb") as pulled_file:
            self.assertEqual(pulled_file.read(), content)
        self.assertTrue(agent.file_exists(os.path.join(work_dir, "pushed.bin")))
        self.assertTrue(agent.directory_exists(work_dir))
        return


if __name__ == '__main__':
    unittest.main()
