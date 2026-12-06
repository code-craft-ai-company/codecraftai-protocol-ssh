"""
    .. module:: sshserversession
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: The session channel requests of the embeddable SSH server (RFC 4254 section 6, RFC 4335): the
                   pseudo-terminal a client asks for, its terminal modes, environment variables, signal names and
                   the exit signal a program reports.  Every field from the client is bounded and validated here
                   before the handler sees it.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import dataclasses
import re

from typing import Dict, Optional

from ccai.errors.exceptions import ProtocolError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket

# The standard signal names of RFC 4254 section 6.9, without the "SIG" prefix.  Other signals are named
# "name@domain" (section 6.10 and RFC 4251 section 4.6.1).
SSH_SIGNAL_NAMES = ("ABRT", "ALRM", "FPE", "HUP", "ILL", "INT", "KILL", "PIPE", "QUIT", "SEGV", "TERM", "USR1",
                    "USR2")

# The name OpenSSH's sshd reports for a signal that has no RFC 4254 name; the server uses it too, so OpenSSH
# clients recognise it.
SSH_UNKNOWN_SIGNAL_NAME = "SIG@openssh.com"

# Bounds on what a client may send in session requests.  They are far above what real terminals and programs use,
# and each one is checked before anything is allocated or passed to the handler.
MAX_TERMINAL_NAME_LENGTH = 256
# A terminal dimension (characters or pixels) must fit the 16-bit fields of the POSIX struct winsize.
MAX_TERMINAL_DIMENSION = 0xFFFF
# Each RFC 4254 section 8 mode is 5 bytes; there are fewer than 100 defined opcodes.
MAX_TERMINAL_MODES_LENGTH = 4096
MAX_ENV_NAME_LENGTH = 256
MAX_ENV_VALUE_LENGTH = 32 * 1024
MAX_SIGNAL_NAME_LENGTH = 64
# RFC 4335 section 3: the break length is in milliseconds; a server may clamp it.
MAX_BREAK_LENGTH = 3000

# RFC 4254 section 8: opcodes 1 to 159 carry a uint32 argument; 160 to 255 are not yet defined and stop the
# parsing, since their argument size is unknown.
TTY_OP_LAST_WITH_ARGUMENT = 159

_ENV_NAME_PATTERN = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_SIGNAL_NAME_PATTERN = re.compile(r"\A[A-Za-z0-9_.+-]+@[A-Za-z0-9.-]+\Z")
_TERMINAL_NAME_PATTERN = re.compile(r"\A[\x21-\x7e]*\Z")


@dataclasses.dataclass
class SshPtyRequest:
    """
        A pseudo-terminal request ("pty-req", RFC 4254 section 6.2), already validated.  The server keeps it on
        the channel as ``channel.pty`` once the handler accepts it, and updates the size on every accepted
        "window-change".

        :param term: The TERM environment variable value, for example "xterm-256color"; may be empty.
        :param width: The width in characters (0 when the client only gives pixels).
        :param height: The height in rows.
        :param pixel_width: The width in pixels (often 0).
        :param pixel_height: The height in pixels (often 0).
        :param modes: The terminal modes, opcode (RFC 4254 section 8) to value; later duplicates win.
    """
    term: str = ""
    width: int = 80
    height: int = 24
    pixel_width: int = 0
    pixel_height: int = 0
    modes: Dict[int, int] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class SshExitSignal:
    """
        How a program ended when a signal killed it: returned by ``run_exec_request`` / ``run_shell_request`` in
        place of an exit status, the server reports it with an "exit-signal" request (RFC 4254 section 6.10).

        :param signal_name: The signal name without "SIG" (see SSH_SIGNAL_NAMES), or "name@domain".
        :param core_dumped: Whether the program dumped core.
        :param message: A human readable message, may be empty.
        :param language: The language tag of the message (RFC 3066), may be empty.
    """
    signal_name: str
    core_dumped: bool = False
    message: str = ""
    language: str = ""


def check_dimension(value: int) -> bool:
    """
        :returns: True if a terminal dimension from the client is within MAX_TERMINAL_DIMENSION.
    """
    rtnval = 0 <= value <= MAX_TERMINAL_DIMENSION
    return rtnval


def parse_terminal_modes(encoded: bytes) -> Optional[Dict[int, int]]:
    """
        Parses the encoded terminal modes of a pty-req (RFC 4254 section 8).

        :param encoded: The modes string as sent by the client.

        :returns: The modes, opcode to value, or ``None`` when the encoding is malformed: longer than
                  MAX_TERMINAL_MODES_LENGTH or an argument cut short.  An opcode of 160 or more ends the parsing
                  (its size is unknown), as does TTY_OP_END; a missing TTY_OP_END is accepted, as OpenSSH does.
    """
    if len(encoded) > MAX_TERMINAL_MODES_LENGTH:
        return None

    modes = {}
    position = 0
    while position < len(encoded):
        opcode = encoded[position]
        position += 1
        if opcode == sshconstants.TTY_OP_END or opcode > TTY_OP_LAST_WITH_ARGUMENT:
            break
        if position + 4 > len(encoded):
            return None
        modes[opcode] = int.from_bytes(encoded[position:position + 4], "big")
        position += 4

    return modes


def parse_pty_request(packet: SshPacket) -> Optional[SshPtyRequest]:
    """
        Reads the fields of a "pty-req" request.

        :param packet: The request, positioned after want_reply.

        :returns: The request, or ``None`` when a field is out of bounds (the request is then refused).
        :raises: ProtocolError, IndexError for a truncated message or trailing bytes (the connection ends).
    """
    term_bytes = packet.get_string()
    width = packet.get_uint32()
    height = packet.get_uint32()
    pixel_width = packet.get_uint32()
    pixel_height = packet.get_uint32()
    encoded_modes = packet.get_string()
    if len(packet.remaining) != 0:
        raise ProtocolError("The SSH client's pty-req request has trailing bytes.")

    rtnval = None
    term = _decode_bounded(term_bytes, MAX_TERMINAL_NAME_LENGTH)
    modes = parse_terminal_modes(encoded_modes)
    sizes_valid = all(check_dimension(value) for value in (width, height, pixel_width, pixel_height))
    if term is not None and _TERMINAL_NAME_PATTERN.match(term) and modes is not None and sizes_valid:
        rtnval = SshPtyRequest(term=term, width=width, height=height, pixel_width=pixel_width,
                               pixel_height=pixel_height, modes=modes)
    return rtnval


def parse_window_change(packet: SshPacket) -> Optional[tuple]:
    """
        Reads the fields of a "window-change" request (RFC 4254 section 6.7).

        :returns: ``(width, height, pixel_width, pixel_height)``, or ``None`` when a value is out of bounds.
        :raises: ProtocolError, IndexError for a truncated message or trailing bytes.
    """
    values = (packet.get_uint32(), packet.get_uint32(), packet.get_uint32(), packet.get_uint32())
    if len(packet.remaining) != 0:
        raise ProtocolError("The SSH client's window-change request has trailing bytes.")

    rtnval = None
    if all(check_dimension(value) for value in values):
        rtnval = values
    return rtnval


def parse_env_request(packet: SshPacket) -> Optional[tuple]:
    """
        Reads the fields of an "env" request (RFC 4254 section 6.4).

        :returns: ``(name, value)`` as strings, or ``None`` when the name is not a portable variable name
                  (letters, digits and underscores, not starting with a digit), either part is too long, the
                  value holds a NUL or is not UTF-8.
        :raises: ProtocolError, IndexError for a truncated message or trailing bytes.
    """
    name_bytes = packet.get_string()
    value_bytes = packet.get_string()
    if len(packet.remaining) != 0:
        raise ProtocolError("The SSH client's env request has trailing bytes.")

    rtnval = None
    name = _decode_bounded(name_bytes, MAX_ENV_NAME_LENGTH)
    value = _decode_bounded(value_bytes, MAX_ENV_VALUE_LENGTH)
    if name is not None and value is not None and _ENV_NAME_PATTERN.match(name) and "\x00" not in value:
        rtnval = (name, value)
    return rtnval


def parse_signal_request(packet: SshPacket) -> Optional[str]:
    """
        Reads the signal name of a "signal" request (RFC 4254 section 6.9).

        :returns: The name if it is a standard name (SSH_SIGNAL_NAMES) or a "name@domain" extension, otherwise
                  ``None`` (for example "SIGTERM" with its prefix, or lower case names).
        :raises: ProtocolError, IndexError for a truncated message or trailing bytes.
    """
    name_bytes = packet.get_string()
    if len(packet.remaining) != 0:
        raise ProtocolError("The SSH client's signal request has trailing bytes.")

    rtnval = None
    name = _decode_bounded(name_bytes, MAX_SIGNAL_NAME_LENGTH)
    if name is not None and (name in SSH_SIGNAL_NAMES or _SIGNAL_NAME_PATTERN.match(name)):
        rtnval = name
    return rtnval


def parse_break_request(packet: SshPacket) -> int:
    """
        Reads the break length of a "break" request (RFC 4335 section 3), clamped to MAX_BREAK_LENGTH.

        :returns: The break length in milliseconds.
        :raises: ProtocolError, IndexError for a truncated message or trailing bytes.
    """
    length = packet.get_uint32()
    if len(packet.remaining) != 0:
        raise ProtocolError("The SSH client's break request has trailing bytes.")
    rtnval = min(length, MAX_BREAK_LENGTH)
    return rtnval


def _decode_bounded(data: bytes, maximum: int) -> Optional[str]:
    """
        :returns: ``data`` as UTF-8 text if it is at most ``maximum`` bytes and valid UTF-8, otherwise ``None``.
    """
    rtnval = None
    if len(data) <= maximum:
        try:
            rtnval = data.decode("utf-8")
        except UnicodeDecodeError:
            rtnval = None
    return rtnval


__all__ = [
    "MAX_BREAK_LENGTH",
    "MAX_ENV_NAME_LENGTH",
    "MAX_ENV_VALUE_LENGTH",
    "MAX_SIGNAL_NAME_LENGTH",
    "MAX_TERMINAL_DIMENSION",
    "MAX_TERMINAL_MODES_LENGTH",
    "MAX_TERMINAL_NAME_LENGTH",
    "SSH_SIGNAL_NAMES",
    "SSH_UNKNOWN_SIGNAL_NAME",
    "SshExitSignal",
    "SshPtyRequest",
    "parse_break_request",
    "parse_env_request",
    "parse_pty_request",
    "parse_signal_request",
    "parse_terminal_modes",
    "parse_window_change",
]
