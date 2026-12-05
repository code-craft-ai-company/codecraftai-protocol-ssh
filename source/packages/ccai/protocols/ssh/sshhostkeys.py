"""
    .. module:: sshhostkeys
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Module containing the :class:`SshHostKeys` trust store, which reads and writes OpenSSH
               ``known_hosts`` files.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>

"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


from typing import List, Optional, Sequence

import base64
import binascii
import hashlib
import hmac
import logging
import os
import re
import struct

logger = logging.getLogger(__name__)

# The results of :meth:`SshHostKeys.check`.
HOST_KEY_MATCH = "match"
HOST_KEY_CHANGED = "changed"
HOST_KEY_REVOKED = "revoked"
HOST_KEY_UNKNOWN = "unknown"

# The markers that can start a known_hosts line (sshd(8), "SSH_KNOWN_HOSTS FILE FORMAT").
MARKER_REVOKED = "@revoked"
MARKER_CERT_AUTHORITY = "@cert-authority"

# A hashed host name: '|1|<base64 salt>|<base64 HMAC-SHA1 of the host name keyed with the salt>'.
HASHED_HOST_PREFIX = "|1|"

DEFAULT_SSH_PORT = 22


class SshHostKeyError(Exception):
    """
        Raised when the host key a server presents is not trusted: it is unknown and the policy rejects unknown
        keys, it differs from the key recorded for the host, or it has been revoked.
    """


def format_known_hosts_name(hostname: str, port: int = DEFAULT_SSH_PORT) -> str:
    """
        Formats a host name the way it is recorded in a known_hosts file: the bare name for the default port
        and ``[name]:port`` for any other port.

        :param hostname: The host name or address.
        :param port: The port of the SSH service.

        :returns: The name to look up or record.
    """
    rtnval = hostname
    if port is not None and port != DEFAULT_SSH_PORT:
        rtnval = "[{}]:{}".format(hostname, port)
    return rtnval


def read_key_type(key_blob: bytes) -> str:
    """
        Reads the key type from a public key blob, whose first field is the type as an SSH string.

        :param key_blob: The public key blob.

        :returns: The key type, for example ``ssh-ed25519``.
        :raises: ValueError if the blob does not start with an SSH string.
    """
    if len(key_blob) < 4:
        raise ValueError("The host key blob is too short to hold a key type.")

    type_length = struct.unpack(">I", bytes(key_blob[:4]))[0]
    if type_length < 1 or 4 + type_length > len(key_blob):
        raise ValueError("The host key blob does not start with a key type.")

    rtnval = bytes(key_blob[4:4 + type_length]).decode("ascii", errors="replace")
    return rtnval


class SshHostKeyEntry:
    """
        One line of a known_hosts file: the host names it applies to, a public key and an optional marker.
    """

    def __init__(self, patterns: Sequence[str], key_type: str, key_blob: bytes, marker: Optional[str] = None,
                 comment: str = ""):
        """
            :param patterns: The host name patterns of the line, or a single hashed host name.
            :param key_type: The key type, for example ``ssh-ed25519``.
            :param key_blob: The public key blob.
            :param marker: ``@revoked`` or ``None``.
            :param comment: The comment at the end of the line.
        """
        self.patterns = list(patterns)
        self.key_type = key_type
        self.key_blob = bytes(key_blob)
        self.marker = marker
        self.comment = comment
        return

    def matches(self, name: str) -> bool:
        """
            Checks whether this line applies to a host name.  A hashed host name matches exactly; plain
            patterns may use the ``*`` and ``?`` wildcards and a pattern that starts with ``!`` excludes the
            hosts it matches.

            :param name: The name to look up, as formatted by :func:`format_known_hosts_name`.

            :returns: True if the line applies to the name.
        """
        matched = False

        for pattern in self.patterns:
            if pattern.startswith(HASHED_HOST_PREFIX):
                if self._matches_hashed(pattern, name) is True:
                    matched = True
            elif pattern.startswith("!"):
                if self._matches_wildcard(pattern[1:], name) is True:
                    # A negated pattern that matches excludes the host, whatever else is on the line.
                    matched = False
                    break
            elif self._matches_wildcard(pattern, name) is True:
                matched = True

        return matched

    @staticmethod
    def _matches_hashed(pattern: str, name: str) -> bool:
        matched = False

        parts = pattern.split("|")
        # '|1|salt|hash' splits into ['', '1', salt, hash]
        if len(parts) == 4:
            try:
                salt = base64.b64decode(parts[2])
                expected = base64.b64decode(parts[3])
            except (binascii.Error, ValueError):
                salt = None
                expected = None

            if salt is not None and expected is not None:
                actual = hmac.new(salt, name.encode("utf-8"), hashlib.sha1).digest()
                matched = hmac.compare_digest(actual, expected)

        return matched

    @staticmethod
    def _matches_wildcard(pattern: str, name: str) -> bool:
        # known_hosts patterns are not shell patterns: only '*' and '?' are special, and '[' and ']' are the
        # literal brackets of the '[host]:port' form.
        regex_parts = []
        for char in pattern:
            if char == "*":
                regex_parts.append(".*")
            elif char == "?":
                regex_parts.append(".")
            else:
                regex_parts.append(re.escape(char))

        regex = "".join(regex_parts)
        matched = re.fullmatch(regex, name) is not None
        return matched

    def to_line(self) -> str:
        """
            Formats the entry as a known_hosts line, without the line ending.

            :returns: The known_hosts line.
        """
        fields = []
        if self.marker is not None:
            fields.append(self.marker)
        fields.append(",".join(self.patterns))
        fields.append(self.key_type)
        fields.append(base64.b64encode(self.key_blob).decode("ascii"))
        if len(self.comment) > 0:
            fields.append(self.comment)

        rtnval = " ".join(fields)
        return rtnval


class SshHostKeys:
    """
        The host keys a client trusts.  Entries come from known_hosts files (plain and hashed host names, the
        ``[host]:port`` form, wildcard patterns and ``@revoked`` lines) and from keys added while running.
    """

    def __init__(self):
        self._entries: List[SshHostKeyEntry] = []
        # The files that have been loaded, for error messages.
        self._filenames: List[str] = []
        return

    @property
    def filenames(self) -> List[str]:
        """
            The known_hosts files that have been loaded into this store.
        """
        rtnval = list(self._filenames)
        return rtnval

    def __len__(self) -> int:
        return len(self._entries)

    def load(self, filename: str):
        """
            Adds the entries of a known_hosts file to the store.  Lines that cannot be parsed and
            ``@cert-authority`` lines (certificates are not supported) are skipped.

            :param filename: The path of the known_hosts file.

            :raises: OSError if the file cannot be read.
        """
        with open(filename, "r", encoding="utf-8", errors="replace") as kfile:
            content = kfile.read()

        line_number = 0
        for line in content.splitlines():
            line_number += 1
            entry = self._parse_line(line)
            if entry is not None:
                self._entries.append(entry)
            elif len(line.strip()) > 0 and not line.strip().startswith("#"):
                logger.debug("Skipping line %d of known_hosts file %s.", line_number, filename)

        self._filenames.append(filename)
        return

    @staticmethod
    def _parse_line(line: str) -> Optional[SshHostKeyEntry]:
        entry = None

        text = line.strip()
        if len(text) > 0 and not text.startswith("#"):
            fields = text.split()

            marker = None
            if fields[0].startswith("@"):
                marker = fields[0]
                fields = fields[1:]

            usable = len(fields) >= 3
            if marker is not None and marker != MARKER_REVOKED:
                usable = False

            if usable is True:
                key_blob = None
                try:
                    key_blob = base64.b64decode(fields[2], validate=True)
                except (binascii.Error, ValueError):
                    key_blob = None

                if key_blob is not None and len(key_blob) > 0:
                    comment = " ".join(fields[3:])
                    entry = SshHostKeyEntry(fields[0].split(","), fields[1], key_blob, marker=marker,
                                            comment=comment)

        return entry

    def add(self, name: str, key_type: str, key_blob: bytes):
        """
            Records a trusted host key.

            :param name: The host name, as formatted by :func:`format_known_hosts_name`.
            :param key_type: The key type, for example ``ssh-ed25519``.
            :param key_blob: The public key blob.
        """
        entry = SshHostKeyEntry([name], key_type, key_blob)
        self._entries.append(entry)
        return

    def save(self, filename: str):
        """
            Writes every entry of the store to a known_hosts file, replacing the file.

            :param filename: The path of the file to write.

            :raises: OSError if the file cannot be written.
        """
        lines = [entry.to_line() for entry in self._entries]
        content = "\n".join(lines)
        if len(lines) > 0:
            content += "\n"

        # known_hosts is read by OpenSSH on every platform with "\n" line endings.
        with open(filename, "w", encoding="utf-8", newline="") as kfile:
            kfile.write(content)
        return

    def key_types(self, names: Sequence[str]) -> List[str]:
        """
            Lists the types of the keys that are trusted for a host, in the order they were loaded.

            :param names: The names the host may be recorded under.

            :returns: The key types, without duplicates.
        """
        rtnval = []
        for entry in self._entries:
            if entry.marker is None and entry.key_type not in rtnval:
                for name in names:
                    if entry.matches(name) is True:
                        rtnval.append(entry.key_type)
                        break
        return rtnval

    def check(self, names: Sequence[str], key_type: str, key_blob: bytes) -> str:
        """
            Compares the key a server presented with the keys recorded for the host.

            :param names: The names the host may be recorded under.
            :param key_type: The type of the presented key.
            :param key_blob: The presented public key blob.

            :returns: ``HOST_KEY_REVOKED`` if the key is on a ``@revoked`` line, ``HOST_KEY_MATCH`` if it is
                      recorded for one of the names, ``HOST_KEY_CHANGED`` if a different key of the same type is
                      recorded for one of the names, otherwise ``HOST_KEY_UNKNOWN``.
        """
        blob = bytes(key_blob)

        revoked = False
        matched = False
        changed = False

        for entry in self._entries:
            if entry.marker == MARKER_REVOKED:
                if entry.key_blob == blob:
                    for name in names:
                        if entry.matches(name) is True:
                            revoked = True
                            break
            elif entry.key_type == key_type:
                for name in names:
                    if entry.matches(name) is True:
                        if entry.key_blob == blob:
                            matched = True
                        else:
                            changed = True
                        break

        rtnval = HOST_KEY_UNKNOWN
        if revoked is True:
            rtnval = HOST_KEY_REVOKED
        elif matched is True:
            rtnval = HOST_KEY_MATCH
        elif changed is True:
            rtnval = HOST_KEY_CHANGED

        return rtnval


def default_known_hosts_path() -> str:
    """
        The known_hosts file of the current user, ``~/.ssh/known_hosts``.

        :returns: The path, which may not exist.
    """
    rtnval = os.path.join(os.path.expanduser("~"), ".ssh", "known_hosts")
    return rtnval
