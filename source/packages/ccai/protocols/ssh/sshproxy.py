"""
    .. module:: sshproxy
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: An explicit ProxyCommand transport: an SSH connection over the standard input and output of a command.

    This is ``paramiko.ProxyCommand`` for :class:`SshClient`: the command (for example ``nc host 22`` or
    ``ssh -W %h:%p jump``) is started without a shell and the SSH connection runs over its pipes.  It is only ever
    used when the caller passes one explicitly (``SshClient.connect(sock=SshProxyCommand(...))`` or the ``jump``
    command line of :class:`SshAgent` / :class:`SshSession`); nothing reads a ProxyCommand from ``~/.ssh/config``.
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


import collections
import os
import shlex
import socket
import subprocess
import threading

from typing import Optional, Sequence, Union

from ccai.errors.exceptions import SemanticError

# The seconds close() waits for the command to exit after its input was closed and it was asked to terminate.
PROXY_COMMAND_EXIT_TIMEOUT = 5.0

# The largest read the output reader makes, and the most output it holds before it waits for recv() to take some:
# the command is flow-controlled through its pipe, as it is when the transport reads the pipe directly.
PROXY_READ_SIZE = 65536
MAX_PROXY_BUFFERED = 4 * PROXY_READ_SIZE


class SshProxyCommand:
    """
        A command whose standard input and output carry an SSH connection, with the socket methods
        :class:`SshTransport` uses: ``recv(n)`` (``b""`` once the command's output ends), ``sendall()``,
        ``settimeout()``, ``shutdown()``, ``close()`` and ``getpeername()``.  The command's stderr goes to this
        process's stderr, as OpenSSH lets it through.

        A timeout set with :meth:`settimeout` bounds :meth:`recv` as it bounds a socket read: socket.timeout when
        no output arrives in time (paramiko's ProxyCommand does the same on POSIX).  So that this works on Windows
        too, where pipes cannot be waited on with select, the output is read by a named daemon thread
        ("ccai-ssh-proxy-reader") into a bounded buffer; it ends when the command's output ends, which close()
        brings about by ending the command.  Writes are not bounded: a pipe write only waits while the command is
        not reading, and close() ends that wait.

        :param command: The command line (split like a POSIX shell would, but run without a shell) or the list of
                        arguments.
        :param peer_name: What :meth:`getpeername` returns, for error messages; by default ``("proxy", 0)``.

        :raises: SemanticError for an empty command; OSError if it cannot be started.
    """

    def __init__(self, command: Union[str, Sequence[str]], peer_name: Optional[tuple] = None):
        popen_args = None
        if isinstance(command, str):
            if os.name == "nt":
                # Windows programs parse their own command line: it is passed to CreateProcess unchanged (split
                # here only to check that it is not empty and for the repr).
                arguments = shlex.split(command, posix=False)
                popen_args = command
            else:
                arguments = shlex.split(command)
        else:
            arguments = [str(argument) for argument in command]
        if len(arguments) == 0:
            raise SemanticError("The ProxyCommand must not be empty.")
        if popen_args is None:
            popen_args = arguments

        self.command = arguments
        self.peer_name = peer_name if peer_name is not None else ("proxy", 0)
        self._timeout = None
        self._closed = False
        self._lock = threading.Lock()
        # The command's output read so far and not yet returned by recv(), and whether the output has ended.
        self._buffer = collections.deque()
        self._buffered = 0
        self._output_ended = False
        self._output_condition = threading.Condition(threading.Lock())
        self.process = subprocess.Popen(popen_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
        self._reader = threading.Thread(target=self._read_output, name="ccai-ssh-proxy-reader", daemon=True)
        self._reader.start()
        return

    def _read_output(self):
        """
            The reader thread: moves the command's output into the buffer until it ends.
        """
        stdout = self.process.stdout
        try:
            while True:
                with self._output_condition:
                    while self._buffered >= MAX_PROXY_BUFFERED and self._closed is False:
                        self._output_condition.wait()
                    if self._closed is True:
                        break
                try:
                    data = os.read(stdout.fileno(), PROXY_READ_SIZE)
                except (OSError, ValueError):
                    # The pipe was closed under the read (close() ran): the end of the output.
                    data = b""
                if len(data) == 0:
                    break
                with self._output_condition:
                    self._buffer.append(data)
                    self._buffered += len(data)
                    self._output_condition.notify_all()
        finally:
            with self._output_condition:
                self._output_ended = True
                self._output_condition.notify_all()
        return

    def recv(self, size: int) -> bytes:
        """
            :returns: Up to ``size`` bytes of the command's output; ``b""`` once it ended or the proxy was closed.
            :raises: socket.timeout when a timeout set with :meth:`settimeout` expires before any output arrives.
        """
        timeout = self._timeout
        with self._output_condition:
            if timeout is None:
                while len(self._buffer) == 0 and self._output_ended is False and self._closed is False:
                    self._output_condition.wait()
            else:
                waited = self._output_condition.wait_for(
                    lambda: len(self._buffer) > 0 or self._output_ended is True or self._closed is True,
                    timeout=timeout)
                if waited is False:
                    raise socket.timeout("The ProxyCommand sent no output within {} seconds.".format(timeout))

            if self._closed is True or len(self._buffer) == 0:
                rtnval = b""
            else:
                chunk = self._buffer.popleft()
                rtnval = chunk[:size]
                if len(chunk) > size:
                    self._buffer.appendleft(chunk[size:])
                self._buffered -= len(rtnval)
                self._output_condition.notify_all()
        return rtnval

    def sendall(self, data: bytes):
        """
            Writes ``data`` to the command's input.

            :raises: ConnectionError (BrokenPipeError) once the command stopped reading or exited.
        """
        stdin = self.process.stdin
        if self._closed is True or stdin is None:
            raise BrokenPipeError("The ProxyCommand has been closed.")
        # The pipe is unbuffered, so a write may take only part of the data.
        view = memoryview(bytes(data))
        while len(view) > 0:
            written = stdin.write(view)
            if written is None or written <= 0:
                raise BrokenPipeError("The ProxyCommand stopped reading its input.")
            view = view[written:]
        return

    def send(self, data: bytes) -> int:
        """
            :returns: The number of bytes written: all of them.
        """
        self.sendall(data)
        rtnval = len(data)
        return rtnval

    def settimeout(self, timeout: Optional[float]):
        """
            Sets the longest wait of :meth:`recv` for output, as ``socket.settimeout``: ``None`` waits until output
            arrives or ends.  Writes are not bounded by it.

            :raises: SemanticError for a negative timeout or one that is not a number.
        """
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout < 0:
                raise SemanticError("The ProxyCommand timeout must be None or a number of seconds >= 0, not "
                                    "{!r}.".format(timeout))
        self._timeout = timeout
        return

    def gettimeout(self) -> Optional[float]:
        return self._timeout

    def getpeername(self) -> tuple:
        return self.peer_name

    def shutdown(self, how: int):
        """
            ``SHUT_WR`` closes the command's input; ``SHUT_RD`` / ``SHUT_RDWR`` close the proxy, which also ends a
            read that is waiting.
        """
        if how == socket.SHUT_WR:
            stdin = self.process.stdin
            if stdin is not None:
                try:
                    stdin.close()
                except OSError:
                    # The command already exited; its input is closed either way.
                    pass
        else:
            self.close()
        return

    def close(self):
        """
            Closes the pipes and ends the command (terminate, then kill if it does not exit in time).  Safe to call
            more than once and from any thread.
        """
        with self._lock:
            if self._closed is True:
                return
            self._closed = True

        with self._output_condition:
            # Wakes a recv() that is waiting, and the reader if it waits for room in the buffer.
            self._output_condition.notify_all()

        process = self.process
        # Close the command's input first (it sees end-of-file), then end it, and only then close its output: the
        # reader blocked on the output wakes when the command exits, and its descriptor is not reused under it.
        self._close_pipe(process.stdin)
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=PROXY_COMMAND_EXIT_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=PROXY_COMMAND_EXIT_TIMEOUT)
        # The command has exited, so its output has ended and the reader ends with it; its pipe is closed only then,
        # so the descriptor is never closed (and perhaps reused) under a read that is still running.
        self._reader.join(PROXY_COMMAND_EXIT_TIMEOUT)
        self._close_pipe(process.stdout)
        return

    @staticmethod
    def _close_pipe(pipe):
        if pipe is not None:
            try:
                pipe.close()
            except OSError:
                # A pipe the command already closed; nothing is lost.
                pass
        return

    @property
    def closed(self) -> bool:
        return self._closed

    def __repr__(self) -> str:
        rtnval = "SshProxyCommand(command={!r}, closed={})".format(self.command[0], self._closed)
        return rtnval
