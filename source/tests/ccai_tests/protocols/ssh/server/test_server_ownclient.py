"""
    W12 S1/S2 matrix (a): our SshClient against our SshServer.  Every key exchange method with every host key
    type, the three authentication methods (success and failure), exec with exit statuses, large output and stdin,
    re-keying from either side, the server's limits and timeouts, and a shutdown that ends every thread.  S2: the
    session requests (pty-req, shell, window-change, env, signal, exit-signal) through the raw channel API with a
    handler written in Python, and the authorized_keys restrictions the server enforces.  The process handler and
    forwarding have their own modules (test_server_process.py, test_server_forwarding.py).
"""

import threading
import time
import unittest

from ccai.errors.exceptions import SemanticError
from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshauth import SshAuthAgent
from ccai.protocols.ssh.sshauth import SshAuthError
from ccai.protocols.ssh.sshclient import RejectPolicy
from ccai.protocols.ssh.sshkeys import SshEd25519Key
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.server import SshServer, SshServerAspects, SshServerConfig, SshServerHandler

from ccai_tests.protocols.ssh.opensshfixture import wait_until
from ccai_tests.protocols.ssh.server.serverfixture import (
    BANNER,
    HOST_KEY_ALGORITHMS,
    HOST_KEY_LABELS,
    KBD_ANSWERS,
    LEGACY_KEX_ALGORITHM,
    LOOPBACK,
    PASSWORD,
    SERVER_KEX_ALGORITHMS,
    USERNAME,
    SshServerTestCase,
    cached_key,
    channel_read_all,
    channel_read_until,
    pattern_bytes,
)


def _other_kex(kex: str) -> list:
    rtnval = [name for name in SERVER_KEX_ALGORITHMS + (LEGACY_KEX_ALGORITHM,) if name != kex]
    return rtnval


class TestOwnClientKexMatrix(SshServerTestCase):
    """
        Every key exchange method of the server's offer with every host key type and algorithm.  The client is
        limited to one method with disabled_algorithms; it knows the host key, so it asks for its type.
    """

    TEST_TIMEOUT = 120.0

    def _check_matrix(self, host_key_label: str):
        server = self.start_server(host_keys=[cached_key(host_key_label)])
        for host_key_algorithm in HOST_KEY_ALGORITHMS[host_key_label]:
            other_host_key_algorithms = [name for name in HOST_KEY_ALGORITHMS[host_key_label]
                                         if name != host_key_algorithm]
            for kex in SERVER_KEX_ALGORITHMS:
                with self.subTest(kex=kex, host_key_algorithm=host_key_algorithm):
                    client = self.connect_client(server, disabled_algorithms={
                        "kex": _other_kex(kex), "keys": other_host_key_algorithms})
                    transport = client.get_transport()
                    self.assertEqual(transport.kex_algorithm, kex)
                    self.assertEqual(transport.host_key_algorithm, host_key_algorithm)
                    self.assertTrue(transport.strict_kex, "strict kex should be negotiated with our own server")
                    self.assertEqual(self.execute(client, "echo {}".format(kex)), (0, kex + "\n", ""))
                    client.close()
        return

    def test_ed25519_host_key(self):
        self._check_matrix("ssh-ed25519")
        return

    def test_ecdsa_nistp256_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp256")
        return

    def test_ecdsa_nistp384_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp384")
        return

    def test_ecdsa_nistp521_host_key(self):
        self._check_matrix("ecdsa-sha2-nistp521")
        return

    def test_rsa_host_key_with_sha2_signatures(self):
        self._check_matrix("ssh-rsa")
        return

    def test_server_with_every_host_key_type_serves_each_one(self):
        server = self.start_server(host_keys=[cached_key(label) for label in HOST_KEY_LABELS])
        for label in HOST_KEY_LABELS:
            with self.subTest(host_key=label):
                client = self.new_client(server, known=False)
                client.add_host_key("[{}]:{}".format(LOOPBACK, server.port), cached_key(label).as_bytes())
                client.set_missing_host_key_policy(RejectPolicy())
                self.connect_client(server, client)
                self.assertIn(client.get_transport().host_key_algorithm, HOST_KEY_ALGORITHMS[label])
                client.close()
        return

    def test_legacy_sha1_group_needs_the_opt_in_on_both_sides(self):
        default_server = self.start_server()
        with self.assertRaises(Exception):
            self.connect_client(default_server, allow_legacy_algorithms=True,
                                disabled_algorithms={"kex": _other_kex(LEGACY_KEX_ALGORITHM)})

        legacy_server = self.start_server(config=SshServerConfig(allow_legacy_algorithms=True))
        client = self.connect_client(legacy_server, allow_legacy_algorithms=True,
                                     disabled_algorithms={"kex": _other_kex(LEGACY_KEX_ALGORITHM)})
        self.assertEqual(client.get_transport().kex_algorithm, LEGACY_KEX_ALGORITHM)
        self.assertEqual(self.execute(client, "exit 0")[0], 0)
        return

    def test_disabled_algorithms_are_not_offered(self):
        server = self.start_server(config=SshServerConfig(disabled_algorithms={"kex": ["curve25519-sha256"]}))
        client = self.connect_client(server)
        self.assertEqual(client.get_transport().kex_algorithm, "curve25519-sha256@libssh.org")
        return


class TestOwnClientAuthentication(SshServerTestCase):

    def test_publickey_success_with_each_user_key_type(self):
        server = self.start_server()
        for label in ("ssh-ed25519/user2", "ecdsa-sha2-nistp256/user", "ecdsa-sha2-nistp521/user", "ssh-rsa/user"):
            with self.subTest(user_key=label):
                key = cached_key(label)
                self.settings.authorize(key)
                client = self.connect_client(server, pkey=key)
                self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
                self.assertEqual(server.connections[-1].auth_method, "publickey")
                client.close()
        return

    def test_publickey_failure_with_an_unauthorized_key(self):
        server = self.start_server()
        with self.assertRaises(SshAuthError):
            self.connect_client(server, pkey=cached_key("ssh-ed25519/stranger"))
        return

    def test_password_success(self):
        server = self.start_server()
        client = self.connect_client(server, password=PASSWORD)
        self.assertEqual(self.execute(client, "whoami"), (0, USERNAME + "\n", ""))
        return

    def test_password_failure(self):
        server = self.start_server()
        with self.assertRaises(SshAuthError):
            self.connect_client(server, password="wrong-" + PASSWORD)
        return

    def test_password_denied_when_the_handler_does_not_allow_the_method(self):
        self.settings.allowed_auths = ["publickey"]
        server = self.start_server()
        with self.assertRaises(SshAuthError):
            self.connect_client(server, password=PASSWORD)
        self.assertEqual(self.settings.calls_named("password"), [])
        return

    def test_wrong_user_is_denied_before_the_handler_checks_a_secret(self):
        server = self.start_server()
        with self.assertRaises(SshAuthError):
            self.connect_client(server, username="mallory", password=PASSWORD)
        self.assertEqual(self.settings.calls_named("password"), [])
        return

    def test_keyboard_interactive_success(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        agent = self._agent(peer)
        prompts_seen = []

        def answer(title, instructions, prompts):
            prompts_seen.append((title, instructions, list(prompts)))
            return list(KBD_ANSWERS)

        agent.authenticate_keyboard_interactive(USERNAME, answer)
        self.assertTrue(agent.authenticated)
        self.assertEqual(prompts_seen[0][2], [("Password: ", False), ("Verification code: ", True)])
        return

    def test_keyboard_interactive_with_a_second_round(self):
        self.settings.kbd_rounds = 2
        server = self.start_server()
        peer = self.connect_transport(server)
        agent = self._agent(peer)
        rounds = []

        def answer(title, instructions, prompts):
            rounds.append(len(prompts))
            return list(KBD_ANSWERS) if len(prompts) > 0 else []

        agent.authenticate_keyboard_interactive(USERNAME, answer)
        self.assertTrue(agent.authenticated)
        self.assertEqual(rounds, [2, 0])
        return

    def test_keyboard_interactive_failure(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        agent = self._agent(peer)
        with self.assertRaises(SshAuthError):
            agent.authenticate_keyboard_interactive(USERNAME, lambda title, instructions, prompts: ["no", "0"])
        return

    def test_none_is_denied_and_lists_the_allowed_methods(self):
        server = self.start_server()
        peer = self.connect_transport(server)
        agent = self._agent(peer)
        with self.assertRaises(SshAuthError):
            agent.authenticate_none(USERNAME)
        self.assertEqual(agent.auth_methods, ["publickey", "password", "keyboard-interactive"])
        return

    def test_default_handler_denies_everything(self):
        server = self.start_server(handler_factory=SshServerHandler)
        peer = self.connect_transport(server)
        agent = self._agent(peer)
        with self.assertRaises(SshAuthError):
            agent.authenticate_password(USERNAME, PASSWORD)
        self.assertEqual(agent.auth_methods, [])
        return

    def test_attempt_limit_disconnects(self):
        server = self.start_server(config=SshServerConfig(max_auth_attempts=3))
        peer = self.connect_transport(server)
        agent = self._agent(peer)
        for _ in range(2):
            with self.assertRaises(SshAuthError):
                agent.authenticate_password(USERNAME, "wrong")
        with self.assertRaises((SshAuthError, TimeoutError, ConnectionError)):
            agent.authenticate_password(USERNAME, "wrong")
        self.assertTrue(peer.wait_closed())
        self.assertIn("Too many authentication failures", peer.close_reason())
        self.assertIn("NO_MORE_AUTH_METHODS_AVAILABLE", peer.close_reason())
        return

    def test_unauthenticated_timeout_disconnects(self):
        server = self.start_server(aspects=SshServerAspects(auth_timeout=1.0))
        peer = self.connect_transport(server)
        self.assertTrue(peer.wait_closed(10))
        self.assertIn("Authentication timeout", peer.close_reason())
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        return

    def test_authenticated_connection_outlives_the_auth_timeout(self):
        server = self.start_server(aspects=SshServerAspects(auth_timeout=1.0))
        client = self.connect_client(server)
        time.sleep(1.5)
        self.assertEqual(self.execute(client, "echo still-here"), (0, "still-here\n", ""))
        return

    def test_banner_is_sent_before_authentication(self):
        self.settings.banner = BANNER
        server = self.start_server()
        peer = self.connect_transport(server)
        peer.request_userauth_service()
        pkt = SshPacket(sshconstants.SSH_MSG_USERAUTH_REQUEST)
        pkt.add_string(USERNAME)
        pkt.add_string("ssh-connection")
        pkt.add_string("none")
        peer.transport.send_packet(pkt)

        banner = peer.next_message(skip=())
        self.assertEqual(banner.payload[0], sshconstants.SSH_MSG_USERAUTH_BANNER)
        self.assertEqual(banner.get_string().decode("utf-8"), BANNER)
        failure = peer.next_message(skip=())
        self.assertEqual(failure.payload[0], sshconstants.SSH_MSG_USERAUTH_FAILURE)
        return

    def test_secrets_never_reach_the_logs(self):
        server = self.start_server()
        with self.assertLogs("ccai.protocols.ssh", level="DEBUG") as captured:
            with self.assertRaises(SshAuthError):
                self.connect_client(server, password="wrong-" + PASSWORD)
            client = self.connect_client(server, password=PASSWORD)
            client.close()
        joined = "\n".join(captured.output)
        self.assertNotIn(PASSWORD, joined)
        self.assertNotIn("wrong-", joined)
        return

    def _agent(self, peer) -> SshAuthAgent:
        agent = SshAuthAgent(peer.transport)
        agent.timeout = 20
        peer.transport.register_handler(agent.dispatch_message)
        return agent


class TestOwnClientExec(SshServerTestCase):

    def test_exit_statuses(self):
        server = self.start_server()
        client = self.connect_client(server)
        for status in (0, 1, 3, 127, 255):
            with self.subTest(status=status):
                self.assertEqual(self.execute(client, "exit {}".format(status))[0], status)
        return

    def test_stdout_and_stderr(self):
        server = self.start_server()
        client = self.connect_client(server)
        self.assertEqual(self.execute(client, "echo hello world"), (0, "hello world\n", ""))
        self.assertEqual(self.execute(client, "stderr oops"), (1, "", "oops\n"))
        return

    def test_handler_failure_reports_status_255_and_the_connection_goes_on(self):
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertLogs("ccai.protocols.ssh.server", level="ERROR"):
            self.assertEqual(self.execute(client, "fail")[0], 255)
        self.assertEqual(self.execute(client, "echo next"), (0, "next\n", ""))
        return

    def test_semantic_error_of_a_handler_is_not_downgraded(self):
        from unittest import mock
        from ccai_tests.protocols.ssh.server.serverfixture import FixtureHandler
        settings = self.settings

        class BrokenHandler(FixtureHandler):
            def run_exec_request(self, channel, command):
                if command == b"misuse":
                    raise SemanticError("the handler misused the API")
                return FixtureHandler.run_exec_request(self, channel, command)

            def check_auth_password(self, username, password):
                raise SemanticError("the handler is broken")

        hooked = []
        with mock.patch("threading.excepthook", side_effect=lambda args: hooked.append(args.exc_type)):
            server = self.start_server(handler_factory=lambda: BrokenHandler(settings))
            client = self.connect_client(server)
            self.assertEqual(self.execute(client, "misuse")[0], 255)
            self.assertTrue(wait_until(lambda: SemanticError in hooked, 5))
            self.assertEqual(self.execute(client, "echo still-serving"), (0, "still-serving\n", ""))

            hooked.clear()
            with self.assertRaises((SshAuthError, ConnectionError, TimeoutError)):
                self.connect_client(server, password=PASSWORD)
            self.assertTrue(wait_until(lambda: SemanticError in hooked, 5))
        return

    def test_refused_exec_request(self):
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertRaisesRegex(ConnectionError, "refused the 'exec' request"):
            self.execute(client, "forbidden")
        return

    def test_large_output_beyond_the_window(self):
        server = self.start_server()
        client = self.connect_client(server)
        size = 5 * 1024 * 1024
        status, stdout, stderr = self._raw_execute(client, "big {}".format(size))
        self.assertEqual(status, 0)
        self.assertEqual(len(stdout), size)
        self.assertEqual(stdout, pattern_bytes(size))
        return

    def test_large_stdout_and_stderr_together(self):
        server = self.start_server()
        client = self.connect_client(server)
        size = 3 * 1024 * 1024
        status, stdout, stderr = self._raw_execute(client, "bigboth {}".format(size))
        self.assertEqual((status, len(stdout), len(stderr)), (0, size, size))
        self.assertEqual(stderr, pattern_bytes(size, seed=7))
        return

    def test_stdin_is_delivered_until_eof(self):
        server = self.start_server()
        client = self.connect_client(server)
        data = "abcdefghij" * 400000
        self.assertEqual(self.execute(client, "count-stdin", input=data), (0, "{}\n".format(len(data)), ""))
        return

    def test_stdin_round_trip(self):
        server = self.start_server()
        client = self.connect_client(server)
        data = "line one\nline two\n" * 1000
        self.assertEqual(self.execute(client, "cat", input=data), (0, data, ""))
        return

    def test_concurrent_channels_on_one_connection(self):
        server = self.start_server()
        client = self.connect_client(server)
        results = {}

        def run(index):
            results[index] = self.execute(client, "echo channel-{}".format(index))
            return

        workers = [threading.Thread(target=run, args=(index,)) for index in range(5)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(30)
        self.assertEqual(results, {index: (0, "channel-{}\n".format(index), "") for index in range(5)})
        return

    def test_channel_limit_refuses_with_resource_shortage(self):
        self.settings.release.clear()
        server = self.start_server(config=SshServerConfig(max_channels_per_connection=1))
        peer = self.authenticated_peer(server)
        self._open_session(peer, 0)
        confirmation = peer.next_message()
        self.assertEqual(confirmation.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
        self._open_session(peer, 1)
        refusal = peer.next_message()
        self.assertEqual(refusal.payload[0], sshconstants.SSH_MSG_CHANNEL_OPEN_FAILURE)
        self.assertEqual(refusal.get_uint32(), 1)
        self.assertEqual(refusal.get_uint32(), sshconstants.SSH_OPEN_RESOURCE_SHORTAGE)
        return

    def test_rekey_started_by_the_client(self):
        server = self.start_server()
        client = self.connect_client(server)
        transport = client.get_transport()
        session_id = transport.session_id
        before = transport.hmac_in_key
        transport.send_kex_init()
        self.assertTrue(wait_until(lambda: transport.hmac_in_key != before, 10))
        self.assertEqual(transport.session_id, session_id)
        self.assertEqual(self.execute(client, "echo after-rekey"), (0, "after-rekey\n", ""))
        return

    def test_rekey_started_by_the_server(self):
        server = self.start_server()
        client = self.connect_client(server)
        transport = client.get_transport()
        before = transport.hmac_in_key
        server.connections[0].rekey()
        self.assertTrue(wait_until(lambda: transport.hmac_in_key != before, 10))
        self.assertEqual(self.execute(client, "echo after-rekey"), (0, "after-rekey\n", ""))
        return

    def test_rekey_during_a_large_transfer(self):
        server = self.start_server()
        client = self.connect_client(server)
        transport = client.get_transport()
        before = transport.hmac_in_key
        size = 4 * 1024 * 1024
        result = {}
        worker = threading.Thread(target=lambda: result.update(out=self._raw_execute(client, "big {}".format(size))))
        worker.start()
        server.connections[0].rekey()
        worker.join(60)
        self.assertNotEqual(transport.hmac_in_key, before)
        self.assertEqual(result["out"][1], pattern_bytes(size))
        return

    def _open_session(self, peer, sender_channel: int):
        pkt = SshPacket(sshconstants.SSH_MSG_CHANNEL_OPEN)
        pkt.add_string("session")
        pkt.add_uint32(sender_channel)
        pkt.add_uint32(1 << 20)
        pkt.add_uint32(32768)
        peer.transport.send_packet(pkt)
        return

    def _raw_execute(self, client, command: str):
        """
            Runs a command and collects stdout and stderr as bytes.
        """
        status, stdout, stderr = self.execute(client, command, decode=False)
        rtnval = (status, bytes(stdout), bytes(stderr))
        return rtnval


class TestServerLifecycle(SshServerTestCase):

    def test_default_bind_is_loopback(self):
        server = self.start_server()
        self.assertEqual(server.address[0], "127.0.0.1")
        self.assertEqual(server._listener.getsockname()[0], "127.0.0.1")
        return

    def test_connection_limit(self):
        server = self.start_server(config=SshServerConfig(max_connections=1))
        first = self.connect_client(server)
        with self.assertRaisesRegex(Exception, "TOO_MANY_CONNECTIONS|Too many connections"):
            self.connect_client(server)
        self.assertEqual(self.execute(first, "echo first"), (0, "first\n", ""))
        first.close()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        second = self.connect_client(server)
        self.assertEqual(self.execute(second, "echo second"), (0, "second\n", ""))
        return

    def test_close_ends_every_thread_with_a_command_running(self):
        server = SshServer(self._factory(), [cached_key("ssh-ed25519")])
        server.start()
        self.track(server.close)
        client = self.connect_client(server)
        client.exec_command("wait-for-release", timeout=30)
        self.assertTrue(wait_until(lambda: len(self.settings.calls_named("exec")) == 1, 5))
        self.assertTrue(wait_until(lambda: any(len(c.threads()) >= 2 for c in server.connections), 5))

        remaining = server.close()
        self.assertEqual(remaining, [])
        self.assertTrue(wait_until(lambda: client.get_transport().is_active() is False, 5))
        for thread in threading.enumerate():
            self.assertFalse(thread.name.startswith("ccai-ssh-server"), thread.name)
        return

    def test_client_disconnect_frees_the_connection_and_its_threads(self):
        server = self.start_server()
        client = self.connect_client(server)
        self.assertEqual(len(server.connections), 1)
        connection = server.connections[0]
        client.close()
        self.assertTrue(wait_until(lambda: len(server.connections) == 0, 5))
        self.assertTrue(wait_until(lambda: connection.threads() == [], 5))
        return

    def test_context_manager(self):
        with SshServer(self._factory(), [cached_key("ssh-ed25519")]) as server:
            client = self.connect_client(server)
            self.assertEqual(self.execute(client, "exit 0")[0], 0)
            client.close()
        self.assertFalse(server._accept_thread.is_alive())
        return

    def test_close_twice_and_start_twice(self):
        server = self.start_server()
        with self.assertRaises(SemanticError):
            server.start()
        self.assertEqual(server.close(), [])
        self.assertEqual(server.close(), [])
        return

    def test_constructor_validation(self):
        key = cached_key("ssh-ed25519")
        with self.assertRaises(SemanticError):
            SshServer(self._factory(), [])
        with self.assertRaises(SemanticError):
            SshServer(self._factory(), [key, SshEd25519Key()])
        with self.assertRaises(SemanticError):
            SshServer(self._factory(), [SshEd25519Key(pub_key=key.public_key)])
        with self.assertRaises(SemanticError):
            SshServer(None, [key])
        with self.assertRaises(SemanticError):
            SshServer(self._factory(), [cached_key("ssh-rsa")],
                      config=SshServerConfig(disabled_algorithms={"keys": ["rsa-sha2-256", "rsa-sha2-512"]}))
        return

    def _factory(self):
        from ccai_tests.protocols.ssh.server.serverfixture import FixtureHandler
        settings = self.settings

        def factory():
            return FixtureHandler(settings)
        return factory


class TestOwnClientSession(SshServerTestCase):
    """
        Session requests with the fixture handler's Python shell (no process runs).
    """

    def wait_exit(self, channel, timeout: float = 20):
        self.assertTrue(wait_until(channel.exit_status_ready, timeout), "no exit status")
        return

    def test_pty_shell_and_window_change(self):
        self.settings.allow_pty = True
        self.settings.allow_shell = True
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.invoke_shell(term="xterm-256color", width=120, height=50)
        self.track(channel.close)
        channel_read_until(channel, b"$ ")
        channel.send("size\r")
        self.assertIn(b"120 50 0 0", channel_read_until(channel, b"120 50 0 0"))
        channel.resize_pty(90, 30, 720, 480)
        channel.send("size\r")
        self.assertIn(b"90 30 720 480", channel_read_until(channel, b"90 30 720 480"))
        channel.send("exit 4\r")
        self.wait_exit(channel)
        self.assertEqual(channel.recv_exit_status(), 4)
        pty = self.settings.calls_named("pty")[0]
        self.assertEqual((pty.term, pty.width, pty.height), ("xterm-256color", 120, 50))
        self.assertEqual(self.settings.calls_named("window-change"), [(90, 30, 720, 480)])
        return

    def test_shell_without_a_pty(self):
        self.settings.allow_shell = True
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.connection.open_channel("session", timeout=20)
        self.track(channel.close)
        channel.request_shell()
        channel.send("size\necho hi\n")
        channel.shutdown_write()
        self.assertEqual(channel_read_all(channel), b"$ no-pty\n$ hi\n$ ")
        self.wait_exit(channel)
        self.assertEqual(channel.recv_exit_status(), 0)
        return

    def test_pty_and_shell_are_refused_by_default(self):
        server = self.start_server()
        client = self.connect_client(server)
        with self.assertRaises(ConnectionError):
            client.connection.open_channel("session", timeout=20).request_pty()
        with self.assertRaises(ConnectionError):
            client.connection.open_channel("session", timeout=20).request_shell()
        self.assertEqual(len(self.settings.calls_named("pty")), 1)
        self.assertEqual(len(self.settings.calls_named("shell")), 1)
        return

    def test_environment_variables_the_handler_accepts(self):
        self.settings.allow_env = ("CCAI_ONE",)
        server = self.start_server()
        client = self.connect_client(server)
        for name, expected in (("CCAI_ONE", b"first\n"), ("CCAI_TWO", b"\n")):
            with self.subTest(name=name):
                channel = client.connection.open_channel("session", timeout=20)
                self.track(channel.close)
                channel.update_environment({"CCAI_ONE": "first", "CCAI_TWO": "second"})
                channel.request_exec("env {}".format(name))
                self.assertEqual(channel_read_all(channel), expected)
        self.assertEqual(self.settings.calls_named("env"), ["CCAI_ONE", "CCAI_TWO"] * 2)
        return

    def test_signal_is_delivered_and_exit_signal_reported(self):
        self.settings.allow_signals = True
        server = self.start_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("wait-signal")
        channel.send_signal("USR1")
        self.wait_exit(channel)
        self.assertEqual((channel.exit_signal, channel.exit_signal_core_dumped, channel.exit_signal_message),
                         ("USR1", True, "killed by USR1"))
        self.assertEqual(channel.recv_exit_status(), -1)
        return

    def test_signal_refused_by_default(self):
        server = self.start_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("sleep 1")
        channel.send_signal("TERM")
        self.wait_exit(channel)
        self.assertEqual((channel.exit_signal, channel.recv_exit_status()), (None, 0))
        self.assertEqual(self.settings.calls_named("signal"), ["TERM"])
        return

    def test_exit_signal_fields(self):
        server = self.start_server()
        client = self.connect_client(server)
        _, channel, _ = client.exec_command("exit-signal SEGV")
        self.wait_exit(channel)
        self.assertEqual((channel.exit_signal, channel.exit_signal_core_dumped, channel.exit_signal_message),
                         ("SEGV", True, "fixture signal"))
        return


class TestAuthorizedKeyRestrictions(SshServerTestCase):
    """
        The authorized_keys restrictions the server enforces itself once a handler allows the feature.
    """

    def connect_with_options(self, server, options: str, label: str):
        from ccai_tests.protocols.ssh.server.serverfixture import _b64
        key = cached_key(label)
        self.settings.authorized_keys.add_line("{} {} {} restricted".format(options, key.get_name(),
                                                                           _b64(key.as_bytes())))
        rtnval = self.connect_client(server, pkey=key)
        return rtnval

    def test_no_pty_refuses_the_pty(self):
        self.settings.allow_pty = True
        server = self.start_server()
        client = self.connect_with_options(server, "no-pty", "ssh-ed25519/no-pty")
        with self.assertRaises(ConnectionError):
            client.connection.open_channel("session", timeout=20).request_pty()
        # The handler is not asked.
        self.assertEqual(self.settings.calls_named("pty"), [])
        self.assertEqual(server.connections[0].restrictions, frozenset({"no-pty"}))
        return

    def test_no_port_forwarding_refuses_both_kinds(self):
        self.settings.allow_direct = "any"
        self.settings.allow_forward = True
        server = self.start_server()
        client = self.connect_with_options(server, "no-port-forwarding", "ssh-ed25519/no-forward")
        with self.assertRaises(ConnectionError) as raised:
            client.connection.open_channel("direct-tcpip", (LOOPBACK, server.port), (LOOPBACK, 1), timeout=20)
        self.assertIn("ADMINISTRATIVELY_PROHIBITED", str(raised.exception))
        self.assertEqual(self.settings.calls_named("direct-tcpip"), [])
        return

    def test_restrict_implies_every_restriction(self):
        self.settings.allow_pty = True
        self.settings.allow_direct = "any"
        server = self.start_server()
        client = self.connect_with_options(server, "restrict", "ssh-ed25519/restrict")
        with self.assertRaises(ConnectionError):
            client.connection.open_channel("session", timeout=20).request_pty()
        with self.assertRaises(ConnectionError):
            client.connection.open_channel("direct-tcpip", (LOOPBACK, server.port), (LOOPBACK, 1), timeout=20)
        self.assertEqual(self.execute(client, "echo exec-still-works"), (0, "exec-still-works\n", ""))
        return

    def test_unrestricted_key_keeps_the_features(self):
        self.settings.allow_pty = True
        server = self.start_server()
        client = self.connect_client(server)
        channel = client.connection.open_channel("session", timeout=20)
        self.track(channel.close)
        channel.request_pty()
        self.assertEqual(server.connections[0].restrictions, frozenset())
        return


if __name__ == "__main__":
    unittest.main()
