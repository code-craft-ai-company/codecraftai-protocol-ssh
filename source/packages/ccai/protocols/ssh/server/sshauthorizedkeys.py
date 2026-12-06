"""
    .. module:: sshauthorizedkeys
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: Reads OpenSSH authorized_keys files for public key authentication by the embeddable SSH server.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import base64
import binascii
import calendar
import fnmatch
import hmac
import ipaddress
import logging
import time

from typing import List, Optional, Sequence, Tuple

from ccai.protocols.ssh.sshkeys import ECDSA_KEY_TYPES, public_key_from_blob
from ccai.protocols.ssh.server.sshserverhandler import SshAuthResult

logger = logging.getLogger(__name__)

# The key types an authorized_keys line may carry for this server: the types it can verify signatures of.
AUTHORIZED_KEY_TYPES = ("ssh-ed25519", "ssh-rsa") + tuple(ECDSA_KEY_TYPES.keys())

# The options this helper understands (sshd(8) AUTHORIZED_KEYS FILE FORMAT; option names are case-insensitive).
# The restriction flags only take features away.  They are kept on the entry; check(..., connection=) records them
# on the connection, where the server enforces "no-pty", "no-port-forwarding" and "restrict" itself.  The server
# never offers agent forwarding, X11 or ~/.ssh/rc, so the other flags hold without enforcement.
RESTRICTION_OPTIONS = ("restrict", "no-pty", "no-port-forwarding", "no-agent-forwarding", "no-x11-forwarding",
                       "no-user-rc")
# 'from' (source address patterns) and 'expiry-time' are enforced by the helper itself.
VALUED_OPTIONS = ("from", "expiry-time")
# Any other option (for example 'command', 'environment', 'permitopen', 'principals', 'cert-authority') makes the
# helper refuse the key: an option that is not understood must not be silently ignored, because ignoring a
# restriction would grant more than the file says.


class SshAuthorizedKeyEntry:
    """
        One usable line of an authorized_keys file.
    """

    def __init__(self, key_type: str, key_blob: bytes, comment: str, restrictions: Sequence[str],
                 from_patterns: Optional[List[str]], expiry_time: Optional[float], source: str):
        """
            :param key_type: The key type, for example "ssh-ed25519".
            :param key_blob: The public key blob.
            :param comment: The comment at the end of the line.
            :param restrictions: The restriction options of the line (see RESTRICTION_OPTIONS).
            :param from_patterns: The 'from' patterns, or ``None`` when the line has none.
            :param expiry_time: The 'expiry-time' as a UNIX time, or ``None``.
            :param source: Where the line came from, "<file>:<line>", for logs.
        """
        self.key_type = key_type
        self.key_blob = key_blob
        self.comment = comment
        self.restrictions = frozenset(restrictions)
        self.from_patterns = from_patterns
        self.expiry_time = expiry_time
        self.source = source
        return

    def matches_key(self, key_blob: bytes) -> bool:
        """
            :param key_blob: The blob of the key the client offered.

            :returns: True if it is this entry's key (compared in constant time).
        """
        rtnval = hmac.compare_digest(self.key_blob, bytes(key_blob))
        return rtnval

    def permits(self, remote_address: Optional[str], now: Optional[float] = None) -> bool:
        """
            Checks the conditions of the line: the 'from' patterns against the client's address and the
            'expiry-time'.

            :param remote_address: The client's IP address, or ``None`` if unknown (a 'from' line then refuses).
            :param now: The current UNIX time, for tests; ``None`` for the clock.

            :returns: True if the key may be used now from that address.
        """
        if now is None:
            now = time.time()

        permitted = True
        if self.expiry_time is not None and now >= self.expiry_time:
            permitted = False

        if permitted is True and self.from_patterns is not None:
            permitted = remote_address is not None and match_address_patterns(remote_address, self.from_patterns)

        return permitted

    def __repr__(self) -> str:
        rtnval = "SshAuthorizedKeyEntry(key_type={!r}, comment={!r}, source={!r})".format(
            self.key_type, self.comment, self.source)
        return rtnval


def match_address_patterns(address: str, patterns: Sequence[str]) -> bool:
    """
        Matches an IP address against a 'from' pattern list as sshd does (without DNS): each pattern is an
        address, a wildcard pattern ('*' and '?') or a CIDR network, optionally negated with '!'.  A matching
        negated pattern refuses; otherwise any matching pattern accepts.

        :param address: The client's IP address.
        :param patterns: The patterns.

        :returns: True if the address is accepted.
    """
    try:
        ip_address = ipaddress.ip_address(address)
    except ValueError:
        ip_address = None

    accepted = False
    refused = False
    for raw_pattern in patterns:
        negated = raw_pattern.startswith("!")
        pattern = raw_pattern[1:] if negated else raw_pattern

        matched = False
        if "/" in pattern:
            try:
                network = ipaddress.ip_network(pattern, strict=False)
                matched = ip_address is not None and ip_address.version == network.version and \
                    ip_address in network
            except ValueError:
                # Not a network: sshd treats a malformed CIDR as not matching.
                matched = False
        else:
            matched = fnmatch.fnmatchcase(address.lower(), pattern.lower())

        if matched is True and negated is True:
            refused = True
        elif matched is True:
            accepted = True

    rtnval = accepted is True and refused is False
    return rtnval


def _parse_expiry_time(value: str) -> float:
    """
        Parses an 'expiry-time' value: YYYYMMDD[HHMM[SS]] in local time, or UTC with a trailing 'Z'.

        :returns: The UNIX time.
        :raises: ValueError for any other form.
    """
    utc = value.endswith("Z") or value.endswith("z")
    digits = value[:-1] if utc else value
    if not digits.isdigit() or len(digits) not in (8, 12, 14):
        raise ValueError("expiry-time must be YYYYMMDD[HHMM[SS]][Z]")

    padded = digits + "0" * (14 - len(digits))
    parsed = time.strptime(padded, "%Y%m%d%H%M%S")
    if utc is True:
        rtnval = float(calendar.timegm(parsed))
    else:
        rtnval = time.mktime(parsed)
    return rtnval


def _split_options(text: str) -> Tuple[List[Tuple[str, Optional[str]]], str]:
    """
        Splits the options field at the start of a line.  Options are separated by commas; a value is in double
        quotes and may contain spaces, commas and escaped quotes (\\").

        :param text: The line, starting with the options.

        :returns: The ``(name, value)`` pairs (value ``None`` for a flag) and the rest of the line.
        :raises: ValueError for an unterminated quote or a malformed option.
    """
    options = []
    position = 0
    length = len(text)
    while True:
        name_start = position
        while position < length and text[position] not in ",= \t":
            position += 1
        name = text[name_start:position]
        if len(name) == 0:
            raise ValueError("empty option name")

        value = None
        if position < length and text[position] == "=":
            position += 1
            if position >= length or text[position] != '"':
                raise ValueError("the value of option '{}' is not quoted".format(name))
            position += 1
            value_chars = []
            closed = False
            while position < length:
                char = text[position]
                if char == "\\" and position + 1 < length and text[position + 1] == '"':
                    value_chars.append('"')
                    position += 2
                elif char == '"':
                    position += 1
                    closed = True
                    break
                else:
                    value_chars.append(char)
                    position += 1
            if closed is False:
                raise ValueError("the value of option '{}' has no closing quote".format(name))
            value = "".join(value_chars)

        options.append((name, value))

        if position < length and text[position] == ",":
            position += 1
            continue
        break

    if position < length and text[position] not in " \t":
        raise ValueError("unexpected character after the options")

    rest = text[position:].lstrip(" \t")
    return options, rest


class SshAuthorizedKeys:
    """
        The public keys of an OpenSSH authorized_keys file, for :meth:`SshServerHandler.check_auth_publickey`.

        Lines with key types the server cannot verify, malformed keys, or options this helper does not understand
        are refused: they are left out (and listed in ``refused``) rather than used with their options ignored.
    """

    def __init__(self):
        self.entries: List[SshAuthorizedKeyEntry] = []
        # (source, reason) of each line that was refused.
        self.refused: List[Tuple[str, str]] = []
        return

    def __len__(self) -> int:
        rtnval = len(self.entries)
        return rtnval

    def load(self, filename: str):
        """
            Adds the keys of an authorized_keys file.

            :param filename: The file.

            :raises: OSError if it cannot be read.
        """
        with open(filename, "r", encoding="utf-8", errors="replace") as keys_file:
            text = keys_file.read()
        self.add_text(text, source=filename)
        return

    def add_text(self, text: str, source: str = "<text>"):
        """
            Adds the keys of authorized_keys text.

            :param text: The file's contents.
            :param source: The name used in logs and in ``refused``.
        """
        for line_number, line in enumerate(text.splitlines(), start=1):
            self.add_line(line, source="{}:{}".format(source, line_number))
        return

    def add_line(self, line: str, source: str = "<line>") -> Optional[SshAuthorizedKeyEntry]:
        """
            Adds one authorized_keys line.  Blank lines and comments are skipped.

            :param line: The line.
            :param source: The name used in logs and in ``refused``.

            :returns: The entry, or ``None`` for a skipped or refused line.
        """
        stripped = line.strip()
        entry = None
        if len(stripped) > 0 and not stripped.startswith("#"):
            try:
                entry = self._parse_line(stripped, source)
                self.entries.append(entry)
            except ValueError as parse_err:
                # A line that cannot be used safely is refused; the rest of the file stays usable.
                reason = str(parse_err)
                self.refused.append((source, reason))
                logger.warning("Refusing authorized_keys line %s: %s", source, reason)
        return entry

    @staticmethod
    def _parse_line(line: str, source: str) -> SshAuthorizedKeyEntry:
        """
            :raises: ValueError if the line cannot be used.
        """
        first_field = line.split(None, 1)[0]
        options = []
        rest = line
        if first_field not in AUTHORIZED_KEY_TYPES:
            if first_field.startswith("@"):
                raise ValueError("markers such as '{}' are not supported".format(first_field))
            if first_field.startswith(("ssh-", "ecdsa-", "sk-")) and "=" not in first_field:
                # A key type without options, but one this server cannot verify (DSA, security keys,
                # certificates).
                raise ValueError("unsupported key type '{}'".format(first_field))
            options, rest = _split_options(line)

        fields = rest.split(None, 2)
        if len(fields) < 2:
            raise ValueError("no key type and key")
        key_type, key_base64 = fields[0], fields[1]
        comment = fields[2] if len(fields) > 2 else ""

        if key_type not in AUTHORIZED_KEY_TYPES:
            raise ValueError("unsupported key type '{}'".format(key_type))

        try:
            key_blob = base64.b64decode(key_base64, validate=True)
        except (binascii.Error, ValueError) as decode_err:
            raise ValueError("the key is not valid base64") from decode_err

        key = public_key_from_blob(key_blob)
        if key.get_name() != key_type:
            raise ValueError("the key is a '{}' key, not '{}'".format(key.get_name(), key_type))

        restrictions = []
        from_patterns = None
        expiry_time = None
        for name, value in options:
            option = name.lower()
            if option in RESTRICTION_OPTIONS and value is None:
                restrictions.append(option)
            elif option == "from" and value is not None:
                from_patterns = [pattern for pattern in value.split(",") if len(pattern) > 0]
            elif option == "expiry-time" and value is not None:
                expiry_time = _parse_expiry_time(value)
            else:
                raise ValueError("option '{}' is not supported by this server".format(name))

        rtnval = SshAuthorizedKeyEntry(key_type, key_blob, comment, restrictions, from_patterns, expiry_time,
                                       source)
        return rtnval

    def find(self, key, remote_address: Optional[str] = None) -> Optional[SshAuthorizedKeyEntry]:
        """
            Finds the entry that authorizes ``key`` from ``remote_address`` now.

            :param key: The public key object the client offered.
            :param remote_address: The client's IP address.

            :returns: The first matching entry whose conditions hold, or ``None``.
        """
        key_blob = bytes(key.as_bytes())
        rtnval = None
        for entry in self.entries:
            if entry.matches_key(key_blob) and entry.permits(remote_address):
                rtnval = entry
                break
        return rtnval

    def check(self, key, remote_address: Optional[str] = None, *, connection=None) -> SshAuthResult:
        """
            The answer for :meth:`SshServerHandler.check_auth_publickey`.  Pass the handler's ``connection`` so
            the restrictions of the matching line ("no-pty", "no-port-forwarding", "restrict") are enforced once
            the key authenticates.  Without it they could not be enforced, so a line with restrictions is refused
            (secure default); lines without restrictions are unaffected.

            .. code-block:: python

                def check_auth_publickey(self, username, key):
                    return self.authorized_keys.check(key, self.connection.remote_ip, connection=self.connection)

            :param key: The public key object the client offered.
            :param remote_address: The client's IP address.
            :param connection: The :class:`SshServerConnection` being authenticated, or ``None``.

            :returns: SshAuthResult.SUCCESS if an entry authorizes the key, otherwise DENIED.  DENIED also when the
                      matching entry has restrictions and no ``connection`` was passed to enforce them.
        """
        rtnval = SshAuthResult.DENIED
        entry = self.find(key, remote_address)
        if entry is not None:
            if connection is not None:
                connection.pending_restrictions = entry.restrictions
                rtnval = SshAuthResult.SUCCESS
            elif len(entry.restrictions) > 0:
                # Restrictions that cannot be enforced are not silently dropped: the key is refused (D2).
                logger.warning("The authorized key %s has restrictions (%s), but no connection was passed to "
                               "SshAuthorizedKeys.check() to enforce them, so the key is refused.", entry.source,
                               ", ".join(sorted(entry.restrictions)))
            else:
                rtnval = SshAuthResult.SUCCESS
        return rtnval
