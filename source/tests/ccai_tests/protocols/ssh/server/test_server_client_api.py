"""
    W12 P1c (D66): our client's paramiko-shaped API against our server, for everything the in-process third-party
    client and server tests checked that the other modules do not already check (the replaced tests and where
    each went are in the P1c record).  With the OpenSSH tests (``test_server_openssh.py`` for OpenSSH's client
    against our server, ``test_openssh_*.py`` for our client against sshd) every behaviour is checked against an
    independent implementation and between our own client and server.

    - authentication: the "none" method's list (``SshAuthError.allowed_types``) and the banner
      (``SshTransport.get_banner()``), failures that name every attempt, and close() ending the reader thread;
    - output that arrives after the exit status (MYT-153);
    - channel refusals with their reason code (``SshChannelOpenError.code``), direct-tcpip channels, a keepalive
      global request and the server's client-alive probes;
    - invoke_shell / get_pty / resize_pty with the Python handler and the process handler;
    - SFTP: from_transport, listdir_attr with long names, truncate / utime / chmod / chown / setstat, rename /
      posix_rename / remove / mkdir / rmdir, escapes and a read-only root;
    - the new client features: ``SshChannel.fileno()`` with select, ``banner_timeout``.
"""

import errno
import os
import select
import socket
import stat
import threading
import time
import unittest

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.server import PTY_SUPPORTED, SshServerAspects
from ccai.protocols.ssh.sshauth import SshAuthError
from ccai.protocols.ssh.sshconnection import SshChannelOpenError
from ccai.protocols.ssh.sshkeys import SshEd25519Key
from ccai.protocols.ssh.sshsftp import SshSFTPAttributes, SshSFTPClient, SshSFTPError

from ccai_tests.protocols.ssh.opensshfixture import LoopbackEchoServer, wait_until
from ccai_tests.protocols.ssh.server.serverfixture import (
    BANNER,
    LOOPBACK,
    PASSWORD,
    USERNAME,
    SshServerTestCase,
    cached_key,
    channel_read_until,
    free_port,
    pattern_bytes,
)

SFTP_SECRET = b"the secret outside the root\n"


def _read(path: str) -> bytes:
    with open(path, "rb") as existing_file:
        rtnval = existing_file.read()
    return rtnval


def _write(path: str, content: bytes):
    with open(path, "wb") as new_file:
        new_file.write(content)
    return


def recv_exactly_from_channel(channel, length: int, timeout: float = 30) -> bytes:
    data = bytearray()
    deadline = time.monotonic() + timeout
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("{} of {} bytes within {} seconds".format(len(data), length, timeout))
        chunk = channel.recv(length - len(data), timeout=min(remaining, 1.0))
        if len(chunk) == 0 and (channel.eof_received is True or channel.closed is True):
            break
        data.extend(chunk)
    rtnval = bytes(data)
    return rtnval


class TestAuthenticationResults(SshServerTestCase):

    def test_none_lists_the_methods_and_the_banner_arrives(self):
        self.settings.banner = BANNER
        server = self.start_server()
        client = self.new_client(server)
        with self.assertRaises(SshAuthError) as raised:
            self.connect_client(server, client, pkey=None)

        self.assertEqual(raised.exception.allowed_types, ["publickey", "password", "keyboard-interactive"])
        self.assertFalse(raised.exception.partial_success)
        self.assertEqual(client.get_transport().get_banner(), BANNER)
        return

    def test_unauthorized_key_and_wrong_password_name_every_attempt(self):
        server = self.start_server()
        with self.assertRaises(SshAuthError) as raised:
            self.connect_client(server, pkey=SshEd25519Key(), password="wrong-" + PASSWORD)

        message = str(raised.exception)
        self.assertIn("publickey", message)
        self.assertIn("password: ", message)
        self.assertNotIn("wrong-" + PASSWORD, message)
        return

    def test_authorized_keys_line_from_get_base64(self):
        key = cached_key("ecdsa-sha2-nistp256/user")
        self.settings.authorized_keys.add_line("{} {} p1c".format(key.get_name(), key.get_base64()))
        server = self.start_server()
        client = self.connect_client(server, pkey=key)
        self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
        # The transport's socket, as interop reads the peer address from it.
        self.assertEqual(client.get_transport().sock.getpeername()[:2], (LOOPBACK, server.port))
        return

    def test_nothing_listening_is_a_connection_error(self):
        # paramiko's NoValidConnectionsError is an OSError subclass; ours is the socket's own error.
        from ccai.protocols.ssh.sshclient import SshClient
        client = SshClient()
        self.track(client.close)
        with self.assertRaises(ConnectionRefusedError):
            client.connect(LOOPBACK, port=free_port(), username=USERNAME, password=PASSWORD, timeout=5,
                           look_for_keys=False)
        return

    def test_close_ends_the_reader_thread(self):
        server = self.start_server()
        client = self.connect_client(server, password=PASSWORD)
        transport = client.get_transport()
        self.assertTrue(transport.is_alive())

        client.close()

        self.assertTrue(wait_until(lambda: not transport.is_alive(), 10))
        self.assertFalse(transport.is_active())
        return


class TestChannels(SshServerTestCase):

    def setUp(self):
        super().setUp()
        self.echo = LoopbackEchoServer()
        self.track(self.echo.close)
        return

    def test_output_after_the_exit_status_is_complete(self):
        # MYT-153: the exit status overtakes the output; only EOF / close ends the output.
        server = self.start_server()
        client = self.connect_client(server)

        status, stdout, _ = self.execute(client, "status-first 100000", inactivity_timeout=10,
                                         inactivity_interval=0.05)

        self.assertEqual((status, len(stdout)), (0, 100000))
        channel = client.get_transport().open_session(timeout=20)
        channel.exec_command("status-first 100000")
        self.assertTrue(wait_until(channel.exit_status_ready, 10))
        self.assertEqual(channel.recv_exit_status(), 0)
        self.assertEqual(recv_exactly_from_channel(channel, 100000), pattern_bytes(100000))
        return

    def test_refused_channel_types_carry_the_reason_code(self):
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertRaises(SshChannelOpenError) as raised:
            client.get_transport().open_channel("direct-tcpip", (LOOPBACK, 22), (LOOPBACK, 5555), timeout=10)

        self.assertIsInstance(raised.exception, ConnectionError)
        self.assertEqual(raised.exception.code, sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
        self.assertIsInstance(raised.exception.text, str)
        self.assertIn("ADMINISTRATIVELY_PROHIBITED", str(raised.exception))
        return

    def test_direct_tcpip_channel(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port)]
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.get_transport().open_channel("direct-tcpip", (LOOPBACK, self.echo.port),
                                                      (LOOPBACK, 5555), timeout=10)
        payload = pattern_bytes(1024 * 1024, seed=2)
        channel.sendall(payload)
        self.assertEqual(recv_exactly_from_channel(channel, len(payload)), payload)
        channel.close()
        return

    def test_direct_tcpip_refusals_carry_the_reason_code(self):
        self.settings.allow_direct = [(LOOPBACK, self.echo.port), (LOOPBACK, 1)]
        server = self.start_server()
        client = self.connect_client(server)
        transport = client.get_transport()
        with self.assertRaises(SshChannelOpenError) as raised:
            transport.open_channel("direct-tcpip", (LOOPBACK, free_port()), (LOOPBACK, 5555), timeout=10)
        self.assertEqual(raised.exception.code, sshconstants.SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
        with self.assertRaises(SshChannelOpenError) as raised:
            transport.open_channel("direct-tcpip", (LOOPBACK, 1), (LOOPBACK, 5555), timeout=10)
        self.assertEqual(raised.exception.code, sshconstants.SSH_OPEN_CONNECT_FAILED)
        return

    def test_keepalive_global_request(self):
        server = self.start_server()
        client = self.connect_client(server)
        # Our server answers keepalive@openssh.com with SSH_MSG_REQUEST_FAILURE, as sshd does: no data.
        self.assertIsNone(client.get_transport().global_request("keepalive@openssh.com", wait=True))
        self.assertEqual(self.execute(client, "echo alive"), (0, "alive\n", ""))
        return

    def test_client_alive_probes_are_answered(self):
        server = self.start_server(aspects=SshServerAspects(client_alive_interval=0.2, client_alive_count_max=1))
        client = self.connect_client(server)

        idle_until = time.monotonic() + 1.2
        while time.monotonic() < idle_until:
            self.settings.release.wait(0.1)

        self.assertTrue(client.get_transport().is_active())
        self.assertEqual(self.execute(client, "echo alive"), (0, "alive\n", ""))
        return


class TestFileno(SshServerTestCase):
    """
        ``SshChannel.fileno()`` with select, as interop's tunnel relays a channel and a socket.
    """

    def test_select_reports_data_and_the_end_of_the_stream(self):
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.get_transport().open_session(timeout=20)
        channel.exec_command("cat")
        descriptor = channel.fileno()
        self.assertEqual(channel.fileno(), descriptor)

        self.assertEqual(select.select([channel], [], [], 0.2)[0], [])
        channel.sendall(b"ping")
        self.assertEqual(select.select([channel], [], [], 10)[0], [channel])
        self.assertEqual(channel.recv(4), b"ping")
        # Everything was read: no longer ready.
        self.assertEqual(select.select([channel], [], [], 0.2)[0], [])

        channel.shutdown_write()
        self.assertEqual(select.select([channel], [], [], 10)[0], [channel])
        self.assertTrue(wait_until(lambda: channel.recv(10, timeout=1) == b"" and channel.eof_received, 10))
        # The end of the stream keeps it readable, as a socket at EOF.
        self.assertEqual(select.select([channel], [], [], 0.2)[0], [channel])
        channel.close()
        return

    def test_stderr_makes_it_readable_too(self):
        # As paramiko's: either stream sets the descriptor.
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.get_transport().open_session(timeout=20)
        channel.fileno()
        channel.exec_command("stderr only-stderr")
        self.assertEqual(select.select([channel], [], [], 10)[0], [channel])
        self.assertEqual(channel.recv_stderr(64, timeout=10), b"only-stderr\n")
        self.assertEqual(channel.recv_exit_status(), 1)
        channel.close()
        return

    def test_tunnel_relay_with_select(self):
        echo = LoopbackEchoServer()
        self.track(echo.close)
        self.settings.allow_direct = [(LOOPBACK, echo.port)]
        server = self.start_server()
        client = self.connect_client(server)

        listener = socket.create_server((LOOPBACK, 0))
        self.track(listener.close)
        local_port = listener.getsockname()[1]
        payload = pattern_bytes(512 * 1024, seed=4)
        received = bytearray()

        def local_user():
            with socket.create_connection((LOOPBACK, local_port), timeout=20) as user:
                user.sendall(payload)
                while len(received) < len(payload):
                    chunk = user.recv(65536)
                    if not chunk:
                        break
                    received.extend(chunk)
            return

        user_thread = threading.Thread(target=local_user, name="ccai-test-tunnel-user", daemon=True)
        user_thread.start()
        conn, _ = listener.accept()
        self.track(conn.close)
        channel = client.get_transport().open_channel("direct-tcpip", (LOOPBACK, echo.port), conn.getsockname(),
                                                      timeout=10)
        # The relay loop of interop's sshtunnel: select over the socket and the channel.
        deadline = time.monotonic() + 30
        relayed = 0
        while relayed < len(payload) and time.monotonic() < deadline:
            ready, _, _ = select.select([conn, channel], [], [], 1.0)
            if conn in ready:
                data = conn.recv(65536)
                if len(data) == 0:
                    break
                channel.sendall(data)
            if channel in ready:
                data = channel.recv(65536)
                if len(data) == 0:
                    break
                conn.sendall(data)
                relayed += len(data)
        user_thread.join(20)
        channel.close()
        self.assertEqual(bytes(received), payload)
        return

    def test_close_releases_the_descriptor(self):
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.get_transport().open_session(timeout=20)
        channel.fileno()
        event = channel._ready_event
        channel.close()
        self.assertIsNone(channel._ready_event)
        self.assertTrue(event._closed)
        return


class TestBannerTimeout(SshServerTestCase):

    def silent_server(self) -> int:
        """
            A TCP server that accepts and never sends an identification string.
        """
        listener = socket.create_server((LOOPBACK, 0))
        self.track(listener.close)
        accepted = []

        def accept():
            try:
                conn, _ = listener.accept()
                accepted.append(conn)
            except OSError:
                # The listener was closed at the end of the test.
                pass
            return

        thread = threading.Thread(target=accept, name="ccai-test-silent-server", daemon=True)
        thread.start()

        def close():
            for conn in accepted:
                conn.close()
            listener.close()
            thread.join(5)
            return

        self.track(close)
        rtnval = listener.getsockname()[1]
        return rtnval

    def test_banner_timeout_bounds_the_wait_for_the_identification(self):
        port = self.silent_server()
        from ccai.protocols.ssh.sshclient import AutoAddPolicy, SshClient
        client = SshClient()
        client.set_missing_host_key_policy(AutoAddPolicy())
        self.track(client.close)

        started = time.monotonic()
        with self.assertRaises(TimeoutError) as raised:
            client.connect(LOOPBACK, port=port, username=USERNAME, password=PASSWORD, timeout=5, banner_timeout=0.5,
                           look_for_keys=False)
        elapsed = time.monotonic() - started

        self.assertIn("banner_timeout", str(raised.exception))
        self.assertLess(elapsed, 5)
        self.assertFalse(client.get_transport() is not None and client.get_transport().is_active())
        return

    def test_default_banner_wait_follows_auth_timeout(self):
        port = self.silent_server()
        from ccai.protocols.ssh.sshclient import AutoAddPolicy, SshClient
        client = SshClient()
        client.set_missing_host_key_policy(AutoAddPolicy())
        self.track(client.close)

        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            client.connect(LOOPBACK, port=port, username=USERNAME, password=PASSWORD, timeout=5, auth_timeout=0.7,
                           look_for_keys=False)
        self.assertLess(time.monotonic() - started, 5)
        return


class TestShellsAndPtys(SshServerTestCase):

    def test_invoke_shell_and_resize_pty(self):
        self.settings.allow_pty = True
        self.settings.allow_shell = True
        server = self.start_server()
        client = self.connect_client(server, password=PASSWORD)
        channel = client.invoke_shell(term="vt220", width=100, height=40)
        channel_read_until(channel, b"$ ")
        channel.send(b"size\r")
        channel_read_until(channel, b"100 40 0 0")
        channel.resize_pty(width=70, height=20, pixel_width=560, pixel_height=320)
        channel.send(b"size\r")
        channel_read_until(channel, b"70 20 560 320")
        channel.send(b"exit 6\r")
        self.assertEqual(channel.recv_exit_status(), 6)
        self.assertEqual(self.settings.calls_named("pty")[0].term, "vt220")
        return

    @unittest.skipIf(not PTY_SUPPORTED, "The process handler serves PTYs on POSIX only.")
    def test_get_pty_and_exec_with_the_process_handler(self):
        server = self.start_process_server()
        client = self.connect_client(server, password=PASSWORD)
        channel = client.get_transport().open_session(timeout=10)
        channel.get_pty(term="xterm", width=90, height=30)
        channel.exec_command("stty size; [ -t 0 ] && echo tty; echo $TERM")
        output = channel_read_until(channel, b"xterm\r\n")
        self.assertIn(b"30 90\r\ntty\r\n", output)
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    @unittest.skipIf(not PTY_SUPPORTED, "The process handler serves PTYs and shells on POSIX only.")
    def test_invoke_shell_and_resize_with_the_process_handler(self):
        server = self.start_process_server()
        client = self.connect_client(server, password=PASSWORD)
        channel = client.invoke_shell(term="xterm", width=120, height=50)
        channel.send(b"stty size; echo MARK$((6*7))\n")
        self.assertIn(b"50 120", channel_read_until(channel, b"MARK42"))
        channel.resize_pty(width=80, height=25)
        channel.send(b"stty size; echo MARK$((6*8))\n")
        self.assertIn(b"25 80", channel_read_until(channel, b"MARK48"))
        channel.send(b"exit 2\n")
        self.assertEqual(channel.recv_exit_status(), 2)
        return


class TestSftpClientOperations(SshServerTestCase):
    """
        Every SshSFTPClient operation the suite and the migration page use, against the confined root.
    """

    def setUp(self):
        super().setUp()
        self.base = self.private_dir()
        self.root = os.path.join(self.base, "root")
        self.outside = os.path.join(self.base, "outside")
        os.mkdir(self.root)
        os.mkdir(self.outside)
        _write(os.path.join(self.outside, "secret.txt"), SFTP_SECRET)
        self.settings.allow_subsystems = ("sftp",)
        self.settings.sftp_root = self.root
        return

    def open_sftp(self, server=None) -> SshSFTPClient:
        client = self.connect_client(server or self.start_server(), password=PASSWORD)
        sftp = SshSFTPClient.from_transport(client.get_transport())
        self.track(sftp.close)
        return sftp

    def assert_outside_untouched(self):
        self.assertEqual(sorted(os.listdir(self.outside)), ["secret.txt"])
        self.assertEqual(_read(os.path.join(self.outside, "secret.txt")), SFTP_SECRET)
        return

    def test_from_transport_and_close(self):
        _write(os.path.join(self.root, "f"), b"from-transport")
        server = self.start_server()
        client = self.connect_client(server)
        sftp = SshSFTPClient.from_transport(client.get_transport())
        self.assertEqual(sftp.stat("/f").st_size, 14)
        channel = sftp.channel
        sftp.close()
        self.assertTrue(wait_until(lambda: channel.closed, 10))
        # The connection goes on.
        self.assertEqual(self.execute(client, "echo after-sftp"), (0, "after-sftp\n", ""))
        return

    def test_from_transport_refused_subsystem_closes_its_channel(self):
        self.settings.allow_subsystems = ()
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertRaises(Exception) as raised:
            SshSFTPClient.from_transport(client.get_transport())
        self.assertNotIsInstance(raised.exception, AssertionError)
        connection_layer = client.get_transport().connection
        self.assertTrue(wait_until(lambda: all(channel.closed for channel in connection_layer.channels.values()),
                                   10))
        return

    def test_listdir_attr_with_long_names(self):
        for index in range(120):
            _write(os.path.join(self.root, "f{:03d}".format(index)), b"x" * index)
        os.mkdir(os.path.join(self.root, "sub"))
        sftp = self.open_sftp()

        entries = {entry.filename: entry for entry in sftp.listdir_attr("/")}
        self.assertEqual(len(entries), 121)
        self.assertEqual(entries["f042"].st_size, 42)
        self.assertTrue(stat.S_ISDIR(entries["sub"].st_mode))
        self.assertTrue(str(entries["f042"]).endswith(" f042"), str(entries["f042"]))
        self.assertIsInstance(entries["f042"], SshSFTPAttributes)
        self.assertEqual(sorted(sftp.listdir("/")), sorted(entries))
        return

    def test_truncate_utime_chmod_chown_and_setstat(self):
        _write(os.path.join(self.root, "f"), b"z" * 100)
        sftp = self.open_sftp()
        when = int(time.time()) - 3 * 86400

        # Truncating changes the modification time, so it goes first.
        sftp.truncate("/f", 10)
        sftp.utime("/f", (when, when))
        local = os.stat(os.path.join(self.root, "f"))
        self.assertEqual((int(local.st_mtime), local.st_size), (when, 10))
        self.assertEqual(sftp.stat("/f").st_mtime, when)

        attributes = SshSFTPAttributes(size=4, atime=when - 60, mtime=when - 60)
        sftp.setstat("/f", attributes)
        local = os.stat(os.path.join(self.root, "f"))
        self.assertEqual((int(local.st_mtime), local.st_size), (when - 60, 4))
        if os.name != "nt":
            sftp.chmod("/f", 0o604)
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.root, "f")).st_mode), 0o604)
            self.assertEqual(stat.S_IMODE(sftp.stat("/f").st_mode), 0o604)
            sftp.chown("/f", local.st_uid, local.st_gid)
            self.assertEqual((sftp.stat("/f").st_uid, sftp.stat("/f").st_gid), (local.st_uid, local.st_gid))
        return

    def test_rename_posix_rename_remove_mkdir_rmdir(self):
        _write(os.path.join(self.root, "a"), b"a")
        _write(os.path.join(self.root, "b"), b"b")
        sftp = self.open_sftp()

        sftp.mkdir("/dir", 0o755)
        self.assertTrue(os.path.isdir(os.path.join(self.root, "dir")))
        # SSH_FXP_RENAME does not replace an existing file (draft-ietf-secsh-filexfer-02 section 6.5).  The
        # failure is an SshSFTPError, not an OSError as paramiko's IOError (test_sftp_client_api keeps that).
        with self.assertRaises(SshSFTPError):
            sftp.rename("/a", "/b")
        sftp.rename("/a", "/dir/a")
        # posix-rename@openssh.com does.
        sftp.posix_rename("/dir/a", "/b")
        self.assertEqual(_read(os.path.join(self.root, "b")), b"a")
        sftp.remove("/b")
        sftp.rmdir("/dir")
        self.assertEqual(os.listdir(self.root), [])
        with self.assertRaises(FileNotFoundError):
            sftp.remove("/b")
        return

    def test_cannot_leave_the_root(self):
        _write(os.path.join(self.root, "mine"), b"mine")
        sftp = self.open_sftp()

        for path in ("../outside/secret.txt", "/../outside/secret.txt", "/" + "../" * 20 + "outside/secret.txt"):
            with self.subTest(path=path):
                with self.assertRaises(FileNotFoundError):
                    sftp.stat(path)
                with self.assertRaises(FileNotFoundError):
                    sftp.remove(path)
        with self.assertRaises(FileNotFoundError):
            sftp.rename("/mine", "../outside/mine")
        with self.assertRaises(FileNotFoundError):
            sftp.posix_rename("/mine", "../outside/secret.txt")
        with self.assertRaises(FileNotFoundError):
            sftp.truncate("../outside/secret.txt", 0)
        self.assertEqual(sftp.normalize("../.."), "/")
        self.assert_outside_untouched()
        return

    def test_read_only_root(self):
        self.settings.sftp_read_only = True
        _write(os.path.join(self.root, "kept"), b"kept")
        sftp = self.open_sftp()

        local = os.path.join(self.base, "kept-copy")
        sftp.get("/kept", local)
        self.assertEqual(_read(local), b"kept")
        for name, attempt in (("put", lambda: sftp.put(local, "/new")), ("remove", lambda: sftp.remove("/kept")),
                              ("mkdir", lambda: sftp.mkdir("/dir")), ("rename", lambda: sftp.rename("/kept", "/m")),
                              ("posix_rename", lambda: sftp.posix_rename("/kept", "/m")),
                              ("utime", lambda: sftp.utime("/kept", (1, 1))),
                              ("truncate", lambda: sftp.truncate("/kept", 0)),
                              ("chmod", lambda: sftp.chmod("/kept", 0o600))):
            with self.subTest(operation=name):
                with self.assertRaises(PermissionError) as raised:
                    attempt()
                self.assertEqual(raised.exception.errno, errno.EACCES)
        self.assertEqual(os.listdir(self.root), ["kept"])
        self.assertEqual(_read(os.path.join(self.root, "kept")), b"kept")
        return


if __name__ == "__main__":
    unittest.main()
