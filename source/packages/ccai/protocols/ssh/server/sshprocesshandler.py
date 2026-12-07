"""
    .. module:: sshprocesshandler
        :platform: Darwin, Linux, Unix, Windows
        :synopsis: An opt-in handler that serves exec and shell requests with real processes, run as the server's
                   own OS user: pseudo-terminals on POSIX, window changes, signals and exit signals, and an
                   explicit allow-list for the client's environment variables.

    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import errno
import fnmatch
import logging
import os
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading

from typing import Dict, Mapping, Optional, Sequence, Union

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.server.sshserverhandler import SshServerHandler
from ccai.protocols.ssh.server.sshserversession import (
    SSH_SIGNAL_NAMES,
    SSH_UNKNOWN_SIGNAL_NAME,
    SshExitSignal,
    SshPtyRequest,
)

try:
    import fcntl
    import pty
    import termios
except ImportError:
    # Windows: no POSIX pseudo-terminals; exec runs without one and pty-req is refused.
    fcntl = None
    pty = None
    termios = None

logger = logging.getLogger(__name__)

#: True where the handler can give a program a real pseudo-terminal (POSIX).
PTY_SUPPORTED = pty is not None and termios is not None and fcntl is not None and os.name == "posix"

# The variables a program inherits from the server's own environment by default; everything else comes from the
# handler's base environment or the client's allowed "env" requests.
DEFAULT_INHERITED_VARIABLES = ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE", "TZ",
                               "TMPDIR")
WINDOWS_INHERITED_VARIABLES = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP",
                               "USERPROFILE", "USERNAME", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
                               "PROGRAMDATA", "PROGRAMFILES")

# How long a program may take to exit after SIGHUP (sent when its channel closes before it ends) before SIGKILL.
DEFAULT_KILL_GRACE = 2.0

# After a PTY program exits, how long the output reader waits for more of its output before it stops (another
# process may hold the terminal open, so the end of the terminal cannot be relied on).
TERMINAL_DRAIN_WAIT = 0.2

# The bytes read from a program's output per channel write.
OUTPUT_CHUNK_SIZE = 32 * 1024

# Runs in the child of every POSIX session, then executes the program (``sys.argv[2]`` with ``sys.argv[3:]``).
# - Signal dispositions and the signal mask are reset to their defaults, as sshd does for its sessions: a signal
#   the server process ignores (for example SIGINT when it was started with SIGINT ignored) would otherwise stay
#   ignored across exec, and ^C or a client's "signal" request would do nothing.
# - With ``sys.argv[1] == "tty"`` the terminal on fd 0 becomes the controlling terminal of a new session, so the line
#   discipline delivers ^C as SIGINT and the window size as SIGWINCH.
# Python's subprocess cannot do either without preexec_fn, which is unsafe in a threaded server.
_CHILD_PROGRAM = (
    "import os, signal, sys\n"
    "for name in ('SIGINT', 'SIGQUIT', 'SIGTERM', 'SIGHUP', 'SIGTSTP', 'SIGTTIN', 'SIGTTOU', 'SIGPIPE', 'SIGCHLD',\n"
    "             'SIGALRM', 'SIGUSR1', 'SIGUSR2', 'SIGWINCH', 'SIGXFSZ'):\n"
    "    number = getattr(signal, name, None)\n"
    "    if number is not None:\n"
    "        signal.signal(number, signal.SIG_DFL)\n"
    "if hasattr(signal, 'pthread_sigmask'):\n"
    "    signal.pthread_sigmask(signal.SIG_SETMASK, [])\n"
    "if sys.argv[1] == 'tty':\n"
    "    if hasattr(os, 'login_tty'):\n"
    "        os.login_tty(0)\n"
    "    else:\n"
    "        import fcntl, termios\n"
    "        os.setsid()\n"
    "        fcntl.ioctl(0, termios.TIOCSCTTY, 0)\n"
    "os.execv(sys.argv[2], sys.argv[3:])\n"
)

# RFC 4254 section 8 opcodes and the termios attribute they set.  The constant names are the same in both.
_TTY_CC_OPCODES = ("VINTR", "VQUIT", "VERASE", "VKILL", "VEOF", "VEOL", "VEOL2", "VSTART", "VSTOP", "VSUSP",
                   "VDSUSP", "VREPRINT", "VWERASE", "VLNEXT", "VFLUSH", "VSWTCH", "VSTATUS", "VDISCARD")
_TTY_IFLAG_OPCODES = ("IGNPAR", "PARMRK", "INPCK", "ISTRIP", "INLCR", "IGNCR", "ICRNL", "IUCLC", "IXON", "IXANY",
                      "IXOFF", "IMAXBEL")
_TTY_LFLAG_OPCODES = ("ISIG", "ICANON", "XCASE", "ECHO", "ECHOE", "ECHOK", "ECHONL", "NOFLSH", "TOSTOP", "IEXTEN",
                      "ECHOCTL", "ECHOKE", "PENDIN")
_TTY_OFLAG_OPCODES = ("OPOST", "OLCUC", "ONLCR", "OCRNL", "ONOCR", "ONLRET")
_TTY_CFLAG_OPCODES = ("PARENB", "PARODD")
# The termios attribute list: [iflag, oflag, cflag, lflag, ispeed, ospeed, cc].
_ATTR_IFLAG, _ATTR_OFLAG, _ATTR_CFLAG, _ATTR_LFLAG, _ATTR_CC = 0, 1, 2, 3, 6
# RFC 4254 section 8 (as OpenSSH): a control character of 255 disables it.
_SSH_VDISABLE = 255


def ssh_signal_number(signal_name: str) -> Optional[int]:
    """
        :param signal_name: An RFC 4254 signal name without "SIG", for example "TERM".

        :returns: The local signal number, or ``None`` if the name is not standard or the platform lacks it.
    """
    rtnval = None
    if signal_name in SSH_SIGNAL_NAMES:
        rtnval = getattr(signal, "SIG" + signal_name, None)
        if rtnval is not None:
            rtnval = int(rtnval)
    return rtnval


def ssh_signal_name(signal_number: int) -> str:
    """
        :param signal_number: A local signal number.

        :returns: Its RFC 4254 name, or "SIG@openssh.com" (as sshd reports) for a signal without one.
    """
    rtnval = SSH_UNKNOWN_SIGNAL_NAME
    for name in SSH_SIGNAL_NAMES:
        if getattr(signal, "SIG" + name, None) == signal_number:
            rtnval = name
            break
    return rtnval


def apply_terminal_modes(fd: int, modes: Mapping[int, int]):
    """
        Applies RFC 4254 section 8 terminal modes to a terminal (POSIX).  Modes the platform does not have are
        skipped; the speeds are not applied (a pseudo-terminal has none).

        :param fd: The terminal's file descriptor (the PTY's slave side).
        :param modes: The modes, opcode to value.
    """
    if len(modes) == 0 or termios is None:
        return

    attributes = termios.tcgetattr(fd)
    flag_groups = ((_TTY_IFLAG_OPCODES, _ATTR_IFLAG), (_TTY_LFLAG_OPCODES, _ATTR_LFLAG),
                   (_TTY_OFLAG_OPCODES, _ATTR_OFLAG), (_TTY_CFLAG_OPCODES, _ATTR_CFLAG))
    disabled_char = 0 if sys.platform.startswith("linux") else 0xFF

    for opcode, value in modes.items():
        name = _opcode_name(opcode)
        if name is None:
            continue
        if name in _TTY_CC_OPCODES:
            index = getattr(termios, name, None)
            if index is not None and index < len(attributes[_ATTR_CC]):
                char = disabled_char if value == _SSH_VDISABLE else value & 0xFF
                if isinstance(attributes[_ATTR_CC][index], bytes):
                    attributes[_ATTR_CC][index] = bytes([char])
                else:
                    attributes[_ATTR_CC][index] = char
            continue
        if name in ("CS7", "CS8"):
            bits = getattr(termios, name, None)
            if bits is not None and value != 0:
                attributes[_ATTR_CFLAG] = (attributes[_ATTR_CFLAG] & ~termios.CSIZE) | bits
            continue
        for names, attribute_index in flag_groups:
            if name in names:
                bit = getattr(termios, name, None)
                if bit is not None:
                    if value != 0:
                        attributes[attribute_index] |= bit
                    else:
                        attributes[attribute_index] &= ~bit
                break

    termios.tcsetattr(fd, termios.TCSANOW, attributes)
    return


def _opcode_name(opcode: int) -> Optional[str]:
    """
        :returns: The sshconstants name of a terminal mode opcode, or ``None``.
    """
    rtnval = _OPCODE_NAMES.get(opcode)
    return rtnval


_OPCODE_NAMES = {getattr(sshconstants, name): name for name in
                 _TTY_CC_OPCODES + _TTY_IFLAG_OPCODES + _TTY_LFLAG_OPCODES + _TTY_OFLAG_OPCODES + _TTY_CFLAG_OPCODES +
                 ("CS7", "CS8") if hasattr(sshconstants, name)}


def set_window_size(fd: int, pty_request: SshPtyRequest):
    """
        Sets a terminal's window size (TIOCSWINSZ); the kernel then signals SIGWINCH to its foreground process
        group.
    """
    size = struct.pack("HHHH", pty_request.height, pty_request.width, pty_request.pixel_width,
                       pty_request.pixel_height)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, size)
    return


class _ProcessSession:
    """
        One running program of a channel: the process, the threads that move its data, and the watcher that
        ends it when the channel closes first.
    """

    def __init__(self, handler: "SshProcessHandler", channel, process: subprocess.Popen,
                 master_fd: Optional[int]):
        self.handler = handler
        self.channel = channel
        self.process = process
        self.master_fd = master_fd
        # Set once the process has been reaped; 'lock' keeps signals from reaching a reaped (reusable) pid.
        self.exited = threading.Event()
        self.lock = threading.Lock()
        self.core_dumped = False
        self.result = 255
        # The PTY master is used by the output reader (the worker) and the input pump; the last one to finish
        # closes it, so neither ever writes to a descriptor number that was closed and reused.
        self._master_users = 2 if master_fd is not None else 0
        return

    def release_master(self):
        """
            Called by each user of the PTY master when it is done; the last one closes it.
        """
        with self.lock:
            self._master_users -= 1
            close_fd = None
            if self._master_users <= 0 and self.master_fd is not None:
                close_fd = self.master_fd
                self.master_fd = None
            if close_fd is not None:
                os.close(close_fd)
        return

    def resize(self, pty_request: SshPtyRequest) -> bool:
        """
            Resizes the PTY (the kernel signals SIGWINCH to the foreground process group).

            :returns: True if resized.
        """
        rtnval = False
        with self.lock:
            if self.master_fd is not None:
                try:
                    set_window_size(self.master_fd, pty_request)
                    rtnval = True
                except OSError as resize_err:
                    logger.debug("Could not resize the terminal of channel %s: %s", self.channel.local_id,
                                 resize_err)
        return rtnval

    def send_break(self) -> bool:
        """
            Sends a BREAK on the PTY (RFC 4335).

            :returns: True if sent.
        """
        rtnval = False
        with self.lock:
            if self.master_fd is not None:
                try:
                    termios.tcsendbreak(self.master_fd, 0)
                    rtnval = True
                except termios.error as break_err:
                    logger.debug("Could not send a break on channel %s: %s", self.channel.local_id, break_err)
        return rtnval

    # Signals --------------------------------------------------------------------------------------------------

    def deliver_signal(self, signal_number: int) -> bool:
        """
            Sends a signal to the program: with a PTY to the terminal's foreground process group (what a
            keyboard signal reaches), otherwise to the program's process group.  On Windows every signal the
            platform defines (TERM, INT, ABRT, ...) terminates the process.

            :returns: True if the signal was sent.
        """
        delivered = False
        with self.lock:
            if self.exited.is_set() is False:
                try:
                    if os.name == "nt":
                        self.process.terminate()
                    else:
                        process_group = self.process.pid
                        if self.master_fd is not None:
                            try:
                                process_group = os.tcgetpgrp(self.master_fd)
                            except OSError:
                                process_group = self.process.pid
                        os.killpg(process_group, signal_number)
                    delivered = True
                except (ProcessLookupError, PermissionError, OSError) as signal_err:
                    logger.debug("Could not signal the program of channel %s: %s", self.channel.local_id,
                                 signal_err)
        return delivered

    def _signal_process_group(self, signal_number: int):
        with self.lock:
            if self.exited.is_set() is False:
                try:
                    if os.name == "nt":
                        self.process.kill()
                    else:
                        os.killpg(self.process.pid, signal_number)
                except OSError:
                    # Already gone.
                    pass
        return

    def watch(self):
        """
            The watcher thread: when the channel closes (the client closed it or the connection ended) while the
            program still runs, it is sent SIGHUP (as a terminal hang-up) and, after the handler's grace period,
            SIGKILL.
        """
        self.channel.closed_event.wait()
        if self.exited.is_set() is False:
            logger.info("Ending the program of channel %s: the channel closed.", self.channel.local_id)
            hangup = getattr(signal, "SIGHUP", signal.SIGTERM)
            self._signal_process_group(hangup)
            if self.exited.wait(self.handler.kill_grace) is False:
                self._signal_process_group(getattr(signal, "SIGKILL", signal.SIGTERM))
        return

    # Data -------------------------------------------------------------------------------------------------------

    def pump_input(self):
        """
            Copies the client's data to the program's stdin (or the PTY).  At the client's EOF a pipe is closed;
            a PTY has no end-of-input, so it is left alone.
        """
        writer = self.process.stdin
        # Held until release_master(), so it cannot be closed under this thread.
        master_fd = self.master_fd
        try:
            while True:
                data = self.channel.recv(OUTPUT_CHUNK_SIZE)
                if len(data) == 0:
                    break
                if master_fd is not None:
                    _write_all(master_fd, data)
                else:
                    writer.write(data)
                    writer.flush()
        except OSError as input_err:
            # The program exited or closed its input (EPIPE, EIO): the rest of the input has nowhere to go.
            logger.debug("Input to the program of channel %s ended: %s", self.channel.local_id, input_err)
        finally:
            if writer is not None:
                try:
                    writer.close()
                except OSError:
                    # The pipe is already broken.
                    pass
            if master_fd is not None:
                self.release_master()
        return

    def pump_output(self, reader, stderr: bool = False):
        """
            Copies a pipe of the program to the channel until it ends.
        """
        output = self.channel.stderr if stderr else self.channel.stdout
        client_gone = False
        try:
            while True:
                data = os.read(reader.fileno(), OUTPUT_CHUNK_SIZE)
                if len(data) == 0:
                    break
                if client_gone is False:
                    try:
                        output.write(data)
                    except OSError as write_err:
                        # The channel closed: keep draining so the program is not blocked before the watcher
                        # ends it.
                        logger.debug("Output of channel %s dropped: %s", self.channel.local_id, write_err)
                        client_gone = True
        except OSError as read_err:
            logger.debug("Output of the program of channel %s ended: %s", self.channel.local_id, read_err)
        finally:
            reader.close()
        return

    def pump_terminal_output(self, wake_fd: int):
        """
            Copies the PTY's output to the channel until the terminal is closed by every process, or the program
            has exited (``wake_fd`` becomes readable) and the output it left is drained, so a background process
            holding the terminal open does not keep the session alive.
        """
        master_fd = self.master_fd
        os.set_blocking(master_fd, False)
        selector = selectors.DefaultSelector()
        selector.register(master_fd, selectors.EVENT_READ)
        selector.register(wake_fd, selectors.EVENT_READ)
        client_gone = False
        exited = False
        try:
            while True:
                # Once the program has exited, what it wrote may still be on its way through the terminal
                # layer: wait briefly for more before deciding the output is complete.
                timeout = TERMINAL_DRAIN_WAIT if exited is True else None
                ready = [key.fd for key, _ in selector.select(timeout)]
                if len(ready) == 0:
                    break
                if wake_fd in ready and exited is False:
                    exited = True
                    selector.unregister(wake_fd)
                    continue
                try:
                    data = os.read(master_fd, OUTPUT_CHUNK_SIZE)
                except BlockingIOError:
                    continue
                except OSError as read_err:
                    # EIO: every process closed the terminal.
                    if read_err.errno != errno.EIO:
                        logger.debug("Terminal of channel %s: %s", self.channel.local_id, read_err)
                    break
                if len(data) == 0:
                    break
                if client_gone is False:
                    try:
                        self.channel.stdout.write(data)
                    except OSError as write_err:
                        logger.debug("Output of channel %s dropped: %s", self.channel.local_id, write_err)
                        client_gone = True
        finally:
            selector.close()
        return

    def wait_for_exit(self, wake_fd: Optional[int] = None) -> Union[int, SshExitSignal]:
        """
            Waits for the program to exit and reaps it.

            :param wake_fd: Written to once the program has exited, if given.

            :returns: The exit status, or an :class:`SshExitSignal` when a signal killed it.
        """
        if hasattr(os, "waitid") and os.name == "posix":
            try:
                # Peek without reaping, to learn whether a core was dumped (subprocess does not tell).
                info = os.waitid(os.P_PID, self.process.pid, os.WEXITED | os.WNOWAIT)
                if info is not None:
                    self.core_dumped = info.si_code == getattr(os, "CLD_DUMPED", -1)
            except ChildProcessError:
                # Already reaped.
                pass
        else:
            self.process.wait()

        if wake_fd is not None:
            try:
                os.write(wake_fd, b"x")
            except OSError:
                # The reader has already finished.
                pass

        with self.lock:
            returncode = self.process.wait()
            self.exited.set()

        if returncode < 0 and os.name == "posix":
            rtnval = SshExitSignal(ssh_signal_name(-returncode), core_dumped=self.core_dumped)
        else:
            rtnval = returncode
        return rtnval


def _write_all(fd: int, data: bytes):
    """
        Writes all of ``data`` to a (blocking or non-blocking) descriptor, waiting while it is full.
    """
    view = memoryview(data)
    while len(view) > 0:
        try:
            written = os.write(fd, view)
        except BlockingIOError:
            selectors_wait = selectors.DefaultSelector()
            try:
                selectors_wait.register(fd, selectors.EVENT_WRITE)
                selectors_wait.select()
            finally:
                selectors_wait.close()
            continue
        view = view[written:]
    return


class SshProcessHandler(SshServerHandler):
    """
        An opt-in handler (D2: never the default) that serves session channels with real processes, run as the
        server's own OS user with its privileges.  Combine it with authentication: subclass it and override the
        ``check_auth_*`` methods (they still deny by default).

        - exec runs ``<shell> -c <command>``; shell runs the shell (a login shell by default).
        - With an accepted pty-req (POSIX only) the program gets a real pseudo-terminal: the terminal modes are
          applied, window-change resizes it (SIGWINCH), and ^C from the client becomes SIGINT.  Without one it
          gets pipes; stderr is separate.
        - "signal" requests are delivered (to the terminal's foreground process group, or the program's process
          group); a program killed by a signal is reported with "exit-signal".
        - Environment: the variables in ``base_environment`` (by default a few inherited from the server, see
          DEFAULT_INHERITED_VARIABLES), SSH_CONNECTION, TERM with a PTY, and only those client "env" variables
          whose names match ``environment_allowlist`` (fnmatch patterns such as ``"LC_*"``).
        - When the channel closes before the program ends, the program's process group gets SIGHUP, then
          SIGKILL after ``kill_grace`` seconds, so no thread waits on an orphaned process.

        On Windows, exec runs through ``cmd.exe /c`` with pipes; pty-req and shell are refused (there is no POSIX
        pseudo-terminal), and every signal Windows defines (TERM, INT, ABRT, ...) terminates the process.
    """

    def __init__(self, *, shell: Optional[str] = None, login_shell: bool = True, allow_exec: bool = True,
                 allow_shell: bool = True, allow_pty: bool = True, environment_allowlist: Sequence[str] = (),
                 base_environment: Optional[Mapping[str, str]] = None, cwd: Optional[str] = None,
                 kill_grace: float = DEFAULT_KILL_GRACE):
        """
            :param shell: The shell for exec and shell requests; the user's login shell (or /bin/sh) by default.
            :param login_shell: Whether shell requests start a login shell (argv[0] "-sh"), as sshd does.
            :param allow_exec: Whether exec requests are accepted.
            :param allow_shell: Whether shell requests are accepted (POSIX only).
            :param allow_pty: Whether pty-req is accepted (POSIX only).
            :param environment_allowlist: The fnmatch patterns of the client variables to accept; none by default.
            :param base_environment: The environment every program starts with; ``None`` inherits
                                     DEFAULT_INHERITED_VARIABLES from the server's own environment.
            :param cwd: The working directory; the user's home directory by default.
            :param kill_grace: Seconds between SIGHUP and SIGKILL for a program whose channel closed.
        """
        super().__init__()
        self.shell = shell if shell is not None else self._default_shell()
        self.login_shell = login_shell
        self.allow_exec = allow_exec
        self.allow_shell = allow_shell and os.name == "posix"
        self.allow_pty = allow_pty and PTY_SUPPORTED
        self.environment_allowlist = tuple(environment_allowlist)
        if base_environment is None:
            names = DEFAULT_INHERITED_VARIABLES
            if os.name == "nt":
                names = names + WINDOWS_INHERITED_VARIABLES
            base_environment = {name: os.environ[name] for name in names if name in os.environ}
        self.base_environment = dict(base_environment)
        self.base_environment.setdefault("PATH", os.defpath)
        self.cwd = cwd
        self.kill_grace = kill_grace
        self._sessions = {}
        self._sessions_lock = threading.Lock()
        return

    @staticmethod
    def _default_shell() -> str:
        rtnval = os.environ.get("COMSPEC", "cmd.exe") if os.name == "nt" else "/bin/sh"
        if os.name == "posix":
            try:
                import pwd
                login_shell = pwd.getpwuid(os.getuid()).pw_shell
                if login_shell and os.path.isfile(login_shell):
                    rtnval = login_shell
            except (ImportError, KeyError):
                # No passwd entry (containers): /bin/sh.
                pass
        return rtnval

    # Decisions ------------------------------------------------------------------------------------------------

    def check_channel_open(self, kind, channel) -> bool:
        return kind == "session"

    def check_channel_exec_request(self, channel, command: bytes) -> bool:
        return self.allow_exec

    def check_channel_shell_request(self, channel) -> bool:
        return self.allow_shell

    def check_channel_pty_request(self, channel, pty: SshPtyRequest) -> bool:
        return self.allow_pty

    def check_channel_env_request(self, channel, name: str, value: str) -> bool:
        rtnval = any(fnmatch.fnmatchcase(name, pattern) for pattern in self.environment_allowlist)
        return rtnval

    def check_channel_window_change_request(self, channel, width: int, height: int, pixel_width: int,
                                            pixel_height: int) -> bool:
        if channel.pty is None or PTY_SUPPORTED is False:
            return False
        rtnval = True
        session = self._session(channel)
        if session is not None:
            # Before the program starts the new size is only recorded (the server updates channel.pty).
            rtnval = session.resize(SshPtyRequest(width=width, height=height, pixel_width=pixel_width,
                                                  pixel_height=pixel_height))
        return rtnval

    def check_channel_signal_request(self, channel, signal_name: str) -> bool:
        session = self._session(channel)
        signal_number = ssh_signal_number(signal_name)
        rtnval = False
        if session is not None and signal_number is not None:
            rtnval = session.deliver_signal(signal_number)
        return rtnval

    def check_channel_break_request(self, channel, break_length: int) -> bool:
        session = self._session(channel)
        rtnval = False
        if session is not None:
            rtnval = session.send_break()
        return rtnval

    # Programs -------------------------------------------------------------------------------------------------

    def run_exec_request(self, channel, command: bytes) -> Union[int, SshExitSignal]:
        rtnval = self._run(channel, command)
        return rtnval

    def run_shell_request(self, channel) -> Union[int, SshExitSignal]:
        rtnval = self._run(channel, None)
        return rtnval

    def program_environment(self, channel) -> Dict[str, str]:
        """
            :returns: The environment of the channel's program: the base environment, SSH_CONNECTION, TERM when
                      it has a PTY, and the client's accepted variables.
        """
        env = dict(self.base_environment)
        connection = self.connection
        if connection is not None:
            try:
                local_address = connection.sock.getsockname()
                remote_address = connection.remote_address
                env["SSH_CONNECTION"] = "{} {} {} {}".format(remote_address[0], remote_address[1],
                                                              local_address[0], local_address[1])
            except (OSError, IndexError, TypeError):
                # The socket is already closed or not a TCP socket.
                pass
        if channel.pty is not None:
            env["TERM"] = channel.pty.term or "dumb"
        env.update(channel.environment)
        return env

    def _working_directory(self) -> Optional[str]:
        rtnval = self.cwd
        if rtnval is None:
            home = os.path.expanduser("~")
            rtnval = home if os.path.isdir(home) else None
        return rtnval

    def _session(self, channel) -> Optional[_ProcessSession]:
        with self._sessions_lock:
            rtnval = self._sessions.get(id(channel))
        return rtnval

    def _run(self, channel, command: Optional[bytes]) -> Union[int, SshExitSignal]:
        """
            Runs a program for the channel and returns how it ended.
        """
        env = self.program_environment(channel)
        cwd = self._working_directory()
        use_pty = channel.pty is not None and PTY_SUPPORTED

        if os.name == "nt":
            arguments = command.decode("utf-8", errors="replace") if command is not None else self.shell
            process = subprocess.Popen(arguments, shell=command is not None, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=cwd,
                                       creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            session = _ProcessSession(self, channel, process, None)
            rtnval = self._serve_pipes(session)
            return rtnval

        shell_name = os.path.basename(self.shell)
        if command is None:
            argv = ["-" + shell_name if self.login_shell else shell_name]
        else:
            argv = [shell_name, "-c", command]

        if use_pty is True:
            rtnval = self._run_with_pty(channel, argv, env, cwd)
        else:
            wrapper = [sys.executable, "-I", "-c", _CHILD_PROGRAM, "pipe", self.shell] + argv
            process = subprocess.Popen(wrapper, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       env=env, cwd=cwd, start_new_session=True)
            session = _ProcessSession(self, channel, process, None)
            rtnval = self._serve_pipes(session)
        return rtnval

    def _register(self, session: _ProcessSession):
        with self._sessions_lock:
            self._sessions[id(session.channel)] = session
        return

    def _unregister(self, session: _ProcessSession):
        with self._sessions_lock:
            self._sessions.pop(id(session.channel), None)
        return

    def _start_thread(self, session: _ProcessSession, target, suffix: str, args: tuple = ()) -> threading.Thread:
        name = "ccai-ssh-server-process-{}-{}".format(session.channel.local_id, suffix)
        rtnval = session.channel.connection.start_thread(target, name, args=args)
        return rtnval

    def _serve_pipes(self, session: _ProcessSession) -> Union[int, SshExitSignal]:
        self._register(session)
        try:
            self._start_thread(session, session.watch, "watch")
            self._start_thread(session, session.pump_input, "stdin")
            stderr_thread = self._start_thread(session, session.pump_output, "stderr",
                                               args=(session.process.stderr, True))
            session.pump_output(session.process.stdout)
            stderr_thread.join()
            rtnval = session.wait_for_exit()
            # The input pump ends at the client's EOF or when the channel closes (right after this returns).
        finally:
            self._unregister(session)
        return rtnval

    def _run_with_pty(self, channel, argv: list, env: Dict[str, str], cwd: Optional[str]) -> Union[int, SshExitSignal]:
        master_fd, slave_fd = pty.openpty()
        wake_receive = None
        wake_send = None
        try:
            set_window_size(slave_fd, channel.pty)
            try:
                apply_terminal_modes(slave_fd, channel.pty.modes)
            except termios.error as modes_err:
                # The modes are advice from the client's terminal; the session works without them.
                logger.debug("Could not apply the terminal modes of channel %s: %s", channel.local_id, modes_err)
            wrapper = [sys.executable, "-I", "-c", _CHILD_PROGRAM, "tty", self.shell] + argv
            process = subprocess.Popen(wrapper, stdin=slave_fd, stdout=slave_fd, stderr=slave_fd, env=env, cwd=cwd,
                                       close_fds=True)
        except BaseException:
            os.close(master_fd)
            os.close(slave_fd)
            raise
        os.close(slave_fd)

        session = _ProcessSession(self, channel, process, master_fd)
        self._register(session)
        input_started = False
        try:
            wake_receive, wake_send = socket.socketpair()
            self._start_thread(session, session.watch, "watch")
            self._start_thread(session, session.pump_input, "stdin")
            input_started = True
            waiter = self._start_thread(session, self._wait_and_wake, "wait", args=(session, wake_send.fileno()))
            session.pump_terminal_output(wake_receive.fileno())
            waiter.join()
            rtnval = session.result
        finally:
            self._unregister(session)
            for closable in (wake_receive, wake_send):
                if closable is not None:
                    closable.close()
            session.release_master()
            if input_started is False:
                session.release_master()
        return rtnval

    @staticmethod
    def _wait_and_wake(session: _ProcessSession, wake_fd: int):
        session.result = session.wait_for_exit(wake_fd)
        return


__all__ = [
    "DEFAULT_INHERITED_VARIABLES",
    "PTY_SUPPORTED",
    "SshProcessHandler",
    "apply_terminal_modes",
    "ssh_signal_name",
    "ssh_signal_number",
]
