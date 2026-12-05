import base64
import hashlib
import hmac
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from ccai.protocols.ssh.sshclient import AutoAddPolicy, RejectPolicy, SshClient
from ccai.protocols.ssh.sshhostkeys import (
    SshHostKeyError,
    SshHostKeys,
    HOST_KEY_CHANGED,
    HOST_KEY_MATCH,
    HOST_KEY_REVOKED,
    HOST_KEY_UNKNOWN,
    format_known_hosts_name,
    read_key_type
)
from ccai.protocols.ssh.sshkeys import SshEd25519Key, SshRSAKey


def known_hosts_line(names: str, key, marker: str = None) -> str:
    """
        Formats a known_hosts line for a key object.
    """
    blob = bytes(key.as_bytes())
    line = "{} {} {}".format(names, key.get_name(), base64.b64encode(blob).decode("ascii"))
    if marker is not None:
        line = "{} {}".format(marker, line)
    return line


def hashed_name(name: str) -> str:
    """
        Hashes a host name the way 'ssh-keygen -H' does: '|1|salt|HMAC-SHA1(salt, name)', both base64.
    """
    salt = os.urandom(20)
    digest = hmac.new(salt, name.encode("utf-8"), hashlib.sha1).digest()
    hashed = "|1|{}|{}".format(base64.b64encode(salt).decode("ascii"), base64.b64encode(digest).decode("ascii"))
    return hashed


class TestSshHostKeys(unittest.TestCase):
    """
        MYT-219: the known_hosts trust store.
    """

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.key = SshEd25519Key()
        self.other_key = SshEd25519Key()
        self.blob = bytes(self.key.as_bytes())
        self.other_blob = bytes(self.other_key.as_bytes())
        return

    def write_known_hosts(self, lines: list) -> str:
        path = os.path.join(self.temp_dir.name, "known_hosts")
        with open(path, "w") as known_hosts_file:
            known_hosts_file.write("\n".join(lines) + "\n")
        return path

    def load(self, lines: list) -> SshHostKeys:
        host_keys = SshHostKeys()
        host_keys.load(self.write_known_hosts(lines))
        return host_keys

    def test_plain_entry_matches_each_listed_name(self):
        host_keys = self.load([
            "# a comment",
            "",
            known_hosts_line("server.example,192.0.2.10", self.key) + " some comment",
        ])

        self.assertEqual(len(host_keys), 1)
        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.blob), HOST_KEY_MATCH)
        self.assertEqual(host_keys.check(["192.0.2.10"], "ssh-ed25519", self.blob), HOST_KEY_MATCH)
        self.assertEqual(host_keys.check(["other.example"], "ssh-ed25519", self.blob), HOST_KEY_UNKNOWN)
        return

    def test_different_key_of_the_same_type_is_reported_as_changed(self):
        host_keys = self.load([known_hosts_line("server.example", self.key)])

        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.other_blob), HOST_KEY_CHANGED)
        return

    def test_key_of_another_type_is_unknown_not_changed(self):
        host_keys = self.load([known_hosts_line("server.example", self.key)])
        rsa_key = SshRSAKey()

        result = host_keys.check(["server.example"], "ssh-rsa", bytes(rsa_key.as_bytes()))

        self.assertEqual(result, HOST_KEY_UNKNOWN)
        self.assertEqual(host_keys.key_types(["server.example"]), ["ssh-ed25519"])
        return

    def test_hashed_entry_matches_only_its_host(self):
        host_keys = self.load([known_hosts_line(hashed_name("server.example"), self.key)])

        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.blob), HOST_KEY_MATCH)
        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.other_blob), HOST_KEY_CHANGED)
        self.assertEqual(host_keys.check(["other.example"], "ssh-ed25519", self.blob), HOST_KEY_UNKNOWN)
        return

    def test_non_default_port_uses_the_bracketed_form(self):
        self.assertEqual(format_known_hosts_name("server.example", 22), "server.example")
        self.assertEqual(format_known_hosts_name("server.example", 2222), "[server.example]:2222")

        host_keys = self.load([known_hosts_line("[server.example]:2222", self.key)])

        name = format_known_hosts_name("server.example", 2222)
        self.assertEqual(host_keys.check([name], "ssh-ed25519", self.blob), HOST_KEY_MATCH)
        # The key of the service on port 2222 says nothing about the service on port 22.
        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.blob), HOST_KEY_UNKNOWN)
        return

    def test_wildcard_and_negated_patterns(self):
        host_keys = self.load([known_hosts_line("*.lab.example,!bad.lab.example", self.key)])

        self.assertEqual(host_keys.check(["node1.lab.example"], "ssh-ed25519", self.blob), HOST_KEY_MATCH)
        self.assertEqual(host_keys.check(["bad.lab.example"], "ssh-ed25519", self.blob), HOST_KEY_UNKNOWN)
        self.assertEqual(host_keys.check(["node1.example"], "ssh-ed25519", self.blob), HOST_KEY_UNKNOWN)
        return

    def test_revoked_key_is_reported_even_when_it_is_also_listed_as_trusted(self):
        host_keys = self.load([
            known_hosts_line("server.example", self.key),
            known_hosts_line("*", self.key, marker="@revoked"),
        ])

        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.blob), HOST_KEY_REVOKED)
        return

    def test_cert_authority_and_malformed_lines_are_skipped(self):
        host_keys = self.load([
            known_hosts_line("*.example", self.key, marker="@cert-authority"),
            "server.example ssh-ed25519 not-base64!!",
            "too-few-fields",
        ])

        self.assertEqual(len(host_keys), 0)
        self.assertEqual(host_keys.check(["server.example"], "ssh-ed25519", self.blob), HOST_KEY_UNKNOWN)
        return

    def test_match_under_any_of_the_names_given(self):
        # The agent connects to an address but known_hosts usually records the host name.
        host_keys = self.load([known_hosts_line("server.example", self.key)])

        result = host_keys.check(["192.0.2.10", "server.example"], "ssh-ed25519", self.blob)

        self.assertEqual(result, HOST_KEY_MATCH)
        return

    def test_saved_file_can_be_loaded_again(self):
        host_keys = SshHostKeys()
        host_keys.add("server.example", "ssh-ed25519", self.blob)
        host_keys.add("[other.example]:2222", "ssh-ed25519", self.other_blob)
        saved_path = os.path.join(self.temp_dir.name, "saved_known_hosts")

        host_keys.save(saved_path)

        reloaded = SshHostKeys()
        reloaded.load(saved_path)
        self.assertEqual(reloaded.check(["server.example"], "ssh-ed25519", self.blob), HOST_KEY_MATCH)
        self.assertEqual(reloaded.check(["[other.example]:2222"], "ssh-ed25519", self.other_blob), HOST_KEY_MATCH)
        self.assertEqual(reloaded.filenames, [saved_path])
        return

    def test_read_key_type(self):
        self.assertEqual(read_key_type(self.blob), "ssh-ed25519")
        self.assertEqual(read_key_type(bytes(SshRSAKey().as_bytes())), "ssh-rsa")
        with self.assertRaises(ValueError):
            read_key_type(b"\x00\x00")
        return


class TestClientHostKeyPolicy(unittest.TestCase):
    """
        MYT-059 / MYT-219: how :class:`SshClient` decides whether a server's host key is trusted.
    """

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.client = SshClient()
        self.key = SshEd25519Key()
        self.other_key = SshEd25519Key()
        self.blob = bytes(self.key.as_bytes())
        self.other_blob = bytes(self.other_key.as_bytes())
        return

    def write_known_hosts(self, lines: list) -> str:
        path = os.path.join(self.temp_dir.name, "known_hosts")
        with open(path, "w") as known_hosts_file:
            known_hosts_file.write("\n".join(lines) + "\n")
        return path

    def test_unknown_key_is_rejected_without_a_policy(self):
        with self.assertRaises(SshHostKeyError):
            self.client._verify_host_key("server.example", "ssh-ed25519", self.blob)
        return

    def test_unknown_key_is_rejected_by_reject_policy(self):
        self.client.set_missing_host_key_policy(RejectPolicy())

        with self.assertRaisesRegex(SshHostKeyError, "not known"):
            self.client._verify_host_key("server.example", "ssh-ed25519", self.blob)
        return

    def test_key_from_a_loaded_known_hosts_file_is_trusted(self):
        path = self.write_known_hosts([known_hosts_line("server.example", self.key)])
        self.client.load_host_keys(path)
        self.client.set_missing_host_key_policy(RejectPolicy())

        self.assertTrue(self.client._verify_host_key("server.example", "ssh-ed25519", self.blob))
        return

    def test_load_system_host_keys_reads_the_users_known_hosts(self):
        path = self.write_known_hosts([known_hosts_line("server.example", self.key)])
        self.client.set_missing_host_key_policy(RejectPolicy())

        with patch('ccai.protocols.ssh.sshclient.default_known_hosts_path', return_value=path):
            self.client.load_system_host_keys()

        self.assertTrue(self.client._verify_host_key("server.example", "ssh-ed25519", self.blob))
        return

    def test_load_system_host_keys_tolerates_a_user_without_known_hosts(self):
        missing_path = os.path.join(self.temp_dir.name, "no-such-file")

        with patch('ccai.protocols.ssh.sshclient.default_known_hosts_path', return_value=missing_path):
            self.client.load_system_host_keys()

        self.assertEqual(len(self.client.get_host_keys()), 0)
        return

    def test_explicitly_named_known_hosts_file_must_exist(self):
        missing_path = os.path.join(self.temp_dir.name, "no-such-file")

        with self.assertRaises(FileNotFoundError):
            self.client.load_host_keys(missing_path)
        with self.assertRaises(FileNotFoundError):
            self.client.load_system_host_keys(missing_path)
        return

    def test_auto_add_policy_accepts_and_remembers_an_unknown_key(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())

        self.assertTrue(self.client._verify_host_key("server.example", "ssh-ed25519", self.blob))

        result = self.client.get_host_keys().check(["server.example"], "ssh-ed25519", self.blob)
        self.assertEqual(result, HOST_KEY_MATCH)
        return

    def test_auto_add_policy_still_rejects_a_changed_key(self):
        # Auto-adding must never replace the key that is already recorded for a host.
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.client.add_host_key("server.example", self.blob)

        with self.assertRaisesRegex(SshHostKeyError, "DIFFERENT"):
            self.client._verify_host_key("server.example", "ssh-ed25519", self.other_blob)
        return

    def test_revoked_key_is_rejected_under_any_policy(self):
        path = self.write_known_hosts([known_hosts_line("*", self.key, marker="@revoked")])
        self.client.load_host_keys(path)
        self.client.set_missing_host_key_policy(AutoAddPolicy())

        with self.assertRaisesRegex(SshHostKeyError, "revoked"):
            self.client._verify_host_key("server.example", "ssh-ed25519", self.blob)
        return

    def test_auto_added_keys_are_only_written_when_asked(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.client._verify_host_key("server.example", "ssh-ed25519", self.blob)
        saved_path = os.path.join(self.temp_dir.name, "saved_known_hosts")

        self.assertFalse(os.path.exists(saved_path))
        self.client.save_host_keys(saved_path)

        other_client = SshClient()
        other_client.load_host_keys(saved_path)
        other_client.set_missing_host_key_policy(RejectPolicy())
        self.assertTrue(other_client._verify_host_key("server.example", "ssh-ed25519", self.blob))
        return

    def test_clients_can_share_one_trust_store(self):
        self.client.set_missing_host_key_policy(AutoAddPolicy())
        self.client._verify_host_key("server.example", "ssh-ed25519", self.blob)

        other_client = SshClient()
        other_client.set_host_keys(self.client.get_host_keys())
        other_client.set_missing_host_key_policy(AutoAddPolicy())

        with self.assertRaises(SshHostKeyError):
            other_client._verify_host_key("server.example", "ssh-ed25519", self.other_blob)
        return

    @patch('ccai.protocols.ssh.sshclient.socket.create_connection')
    @patch('ccai.protocols.ssh.sshclient.SshTransport')
    @patch('ccai.protocols.ssh.sshclient.SshConnection')
    @patch('ccai.protocols.ssh.sshclient.SshAuthAgent')
    def test_connect_looks_the_host_up_by_address_port_and_alias(self, MockAuth, MockConn, MockTransport, MockSocket):
        rsa_key = SshRSAKey()
        path = self.write_known_hosts([known_hosts_line("[server.example]:2222", rsa_key)])
        self.client.load_host_keys(path)
        self.client.set_missing_host_key_policy(RejectPolicy())

        mock_transport = MagicMock()
        mock_transport.kex_error = None
        mock_transport.active = True
        mock_transport.kex_complete.wait.return_value = True
        MockTransport.return_value = mock_transport

        self.client.connect('192.0.2.10', port=2222, username='user', password='password', look_for_keys=False,
                            host_key_aliases=["server.example"])

        # The server is asked for the key type that is on record for it.
        self.assertEqual(mock_transport.preferred_host_key_types, ["ssh-rsa"])
        # The verifier the transport calls with the address finds the key under the alias.
        self.assertEqual(mock_transport.host_key_verifier, self.client._verify_host_key)
        self.assertTrue(self.client._verify_host_key('192.0.2.10', "ssh-rsa", bytes(rsa_key.as_bytes())))
        return


if __name__ == '__main__':
    unittest.main()
