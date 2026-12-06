"""
    W12 P0: transport behaviour against a real OpenSSH server (see ``opensshfixture.py``): key re-exchange in long
    transfers (sshd with a tiny 'RekeyLimit', and the client's own limit made tiny) and keepalives in both
    directions.

    Each test is written against the current client.  A test of something the client lacks is an expected failure
    whose docstring names the P1 item that closes it (w12-paramiko-plan.md).
"""
import time
import unittest

from unittest import mock

from ccai.protocols.ssh import sshtransport

from ccai_tests.protocols.ssh.opensshfixture import OpenSshTestCase, bounded_by


def count_key_exchanges(client) -> list:
    """
        Counts the client's SSH_MSG_KEXINIT messages from now on: one per key exchange, whichever side starts it.

        :returns: A one-element list holding the count, updated as exchanges happen.
    """
    transport = client.get_transport()
    original = transport.send_kex_init
    counter = [0]

    def counting_send_kex_init(*args, **kwargs):
        sent_before = transport.client_kex_init_payload
        result = original(*args, **kwargs)
        if transport.client_kex_init_payload is not sent_before:
            counter[0] += 1
        return result

    transport.send_kex_init = counting_send_kex_init
    return counter


class TestOpenSshServerRekey(OpenSshTestCase):
    """
        sshd re-keys every 64 KiB ('RekeyLimit 64K'); the client must answer each exchange without losing data.
    """

    SERVER_OPTIONS = {"rekey_limit": "64K"}

    def setUp(self):
        super().setUp()
        self.client = self.connect()
        self.session_id = self.client.get_transport().session_id
        self.exchanges = count_key_exchanges(self.client)
        return

    @bounded_by(120)
    def test_rekeying_during_a_long_download(self):
        status, stdout, _ = self.execute(self.client, "seq 1 300000", inactivity_timeout=60)

        self.assertEqual(status, 0)
        self.assertEqual(stdout, "".join("{}\n".format(number) for number in range(1, 300001)))
        self.assertGreaterEqual(self.exchanges[0], 5, "sshd should have re-keyed many times")
        # RFC 4253 section 7.2: the session identifier stays the one from the first exchange.
        self.assertEqual(self.client.get_transport().session_id, self.session_id)
        return

    @bounded_by(120)
    def test_rekeying_during_a_long_upload(self):
        # 4 MiB.  sshd checks its limit only when it sends a packet, and while it receives it sends little more
        # than window adjustments, so it re-keys far less often than every 64 KiB of upload; how often depends on
        # timing.  At least two exchanges are certain.
        data = b"rekey-upload-dat" * (256 * 1024)

        status, stdout, _ = self.execute(self.client, "wc -c", input=data, inactivity_timeout=60)

        self.assertEqual(status, 0)
        self.assertEqual(stdout.strip(), str(len(data)))
        self.assertGreaterEqual(self.exchanges[0], 2, "sshd should have re-keyed during the upload")
        self.assertEqual(self.client.get_transport().session_id, self.session_id)
        return

    @bounded_by(120)
    def test_rekeying_during_an_sftp_transfer(self):
        sftp = self.client.open_sftp()
        self.track(sftp.close)
        source = self.server.path("files", "rekey-source.bin")
        with open(source, "wb") as source_file:
            source_file.write(bytes(range(256)) * 4096)
        copy = self.server.path("files", "rekey-copy.bin")

        sftp.get(source, copy)

        with open(copy, "rb") as copy_file:
            self.assertEqual(copy_file.read(), bytes(range(256)) * 4096)
        self.assertGreaterEqual(self.exchanges[0], 5, "sshd should have re-keyed many times")
        return


class TestOpenSshClientTransport(OpenSshTestCase):
    """
        Behaviour the client starts itself, against an sshd with default settings.
    """

    @bounded_by(120)
    def test_client_initiated_rekeying(self):
        # The client's re-key threshold (RFC 4344: 1 GiB) is made tiny for this test only.
        # The data that is already in flight while an exchange runs is not counted towards the next one, so how
        # many exchanges a transfer takes depends on timing (4 to 9 for 1.3 MB in 25 runs); at least two are
        # certain.
        with mock.patch.object(sshtransport, "REKEY_BYTES", 64 * 1024):
            client = self.connect()
            session_id = client.get_transport().session_id
            exchanges = count_key_exchanges(client)

            status, stdout, _ = self.execute(client, "seq 1 200000", inactivity_timeout=60)
            after_status, after_stdout, _ = self.execute(client, "echo after-rekeying")

        self.assertEqual(status, 0)
        self.assertEqual(stdout, "".join("{}\n".format(number) for number in range(1, 200001)))
        self.assertGreaterEqual(exchanges[0], 2, "the client should have re-keyed during the transfer")
        self.assertEqual((after_status, after_stdout), (0, "after-rekeying\n"))
        self.assertEqual(client.get_transport().session_id, session_id)
        return

    @unittest.expectedFailure
    def test_client_keepalive(self):
        """
            P1 keepalive: the client cannot send keepalives (no Transport.set_keepalive(); interop and paramiko
            callers use it to keep idle connections through NAT and firewalls).
        """
        client = self.connect()
        transport = client.get_transport()

        transport.set_keepalive(1)
        sent_before = transport.seqno_out
        time.sleep(3.5)

        self.assertGreaterEqual(transport.seqno_out - sent_before, 2, "no keepalive was sent while idle")
        return


class TestOpenSshServerKeepalive(OpenSshTestCase):
    """
        sshd probes the client every second and drops it after two unanswered probes ('ClientAliveInterval 1',
        'ClientAliveCountMax 2'), so the connection only survives an idle period if the client answers.
    """

    SERVER_OPTIONS = {"client_alive_interval": 1, "client_alive_count_max": 2}

    def test_idle_connection_answers_server_keepalives(self):
        client = self.connect()
        received_before = client.get_transport().seqno_in

        # Idle for longer than sshd allows without answers (about 3 seconds).
        time.sleep(5)

        self.assertGreaterEqual(client.get_transport().seqno_in - received_before, 3, "sshd sent no probes")
        self.assertTrue(client.get_transport().is_active())
        status, stdout, _ = self.execute(client, "echo still-connected")
        self.assertEqual((status, stdout), (0, "still-connected\n"))
        return

    def test_idle_session_channel_answers_server_keepalives(self):
        client = self.connect()
        # With a session open sshd sends its probes as channel requests on that session.
        _, channel, _ = client.exec_command("sleep 5; echo done")

        self.assertEqual(self.read_channel(channel, timeout=20), b"done\n")
        self.wait_for_exit(channel)
        self.assertEqual(channel.recv_exit_status(), 0)
        self.assertTrue(client.get_transport().is_active())
        return


if __name__ == '__main__':
    unittest.main()
