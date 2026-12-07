.. _03-00-embedded-ssh-server:

*******************
Embedded SSH Server
*******************

``ccai.protocols.ssh.server`` is an SSH server library to embed in an application.  It shares the client's
transport, key and algorithm-policy code, listens on ``127.0.0.1`` unless told otherwise, and denies everything
the application's handler does not allow.  It serves authentication (publickey, password, keyboard-interactive),
session channels (``exec``, ``shell``, ``pty-req``, ``window-change``, ``env``, ``signal``, ``break``, with
``exit-status`` and ``exit-signal``) and port forwarding (``direct-tcpip``, ``tcpip-forward`` /
``cancel-tcpip-forward``) and the ``sftp`` subsystem (SFTP version 3), each only when the handler allows it.  X11
and agent forwarding are always refused.  ``SshProcessHandler`` is an opt-in handler that runs real programs, and
``SshConfinedSftpHandler`` an opt-in SFTP filesystem confined to one directory.

Public API
==========

``SshServer(handler_factory, host_keys, *, host="127.0.0.1", port=0, config=..., aspects=...)``
    The listener.  ``handler_factory()`` makes one :class:`SshServerHandler` per connection.  ``host_keys`` are
    private key objects (``SshEd25519Key``, ``SshECDSAKey``, ``SshRSAKey``), one per type; load them with
    ``load_server_host_key_file(path, password=None)``.  ``start()`` returns ``(host, port)`` (port 0 picks a free
    port); ``close()`` disconnects every client, joins every server thread and returns the threads still running
    (an empty list unless a handler ignores the end of its channel).  It is also a context manager.
    ``connections`` lists the :class:`SshServerConnection` objects being served (``remote_address``,
    ``username``, ``auth_method``, ``rekey()``, ``close()``).

``SshServerConfig(...)`` (frozen)
    ``max_connections`` (10; clients beyond it get ``SSH_DISCONNECT_TOO_MANY_CONNECTIONS``),
    ``max_channels_per_connection`` (10; ``SSH_OPEN_RESOURCE_SHORTAGE``), ``max_packet_size`` (32768),
    ``window_size`` (2 MiB), ``max_auth_attempts`` (6), ``listen_backlog`` (``socket.SOMAXCONN``), ``max_environment_variables``
    (128 ``env`` requests per session; later ones are refused without asking the handler), ``max_remote_forwards``
    (10 listeners per connection), ``allow_legacy_algorithms`` (``False``: the SHA-1 algorithms are offered only
    with this opt-in) and ``disabled_algorithms`` (``{"kex"|"keys"|"ciphers"|"macs"|"pubkeys": [names]}``).
    SFTP: ``sftp_max_handles`` (64 open files and directories per session; more are refused with
    ``SSH_FX_FAILURE``), ``sftp_max_packet_length`` (256 KiB, OpenSSH's; 34000 to 16 MiB: a longer message ends
    the session) and ``sftp_max_read_length`` (256 KiB - 1024; a longer READ is answered short, as OpenSSH does).

``SshServerAspects(auth_timeout=120, send_timeout=300, shutdown_timeout=10, connect_timeout=10, channel_open_timeout=30)`` (seconds)
    A client that has not authenticated within ``auth_timeout`` is disconnected; a write to a client that does
    not open its window fails after ``send_timeout``; ``close()`` waits ``shutdown_timeout`` for each thread.
    ``connect_timeout`` bounds the server's TCP connect for a ``direct-tcpip`` channel, ``channel_open_timeout``
    the client's answer to a ``forwarded-tcpip`` channel the server opens.

``SshServerHandler``
    Subclass it; every method denies by default.  ``self.connection`` is the connection being served.

    - ``get_banner()`` -> text sent before authentication, or ``None``.
    - ``get_allowed_auths(username)`` -> the methods to offer (``"publickey"``, ``"password"``,
      ``"keyboard-interactive"``).  The ``"none"`` method is always denied and lists these.
    - ``check_auth_publickey(username, key)`` -> ``SshAuthResult``.  Called for the query and for the signed
      request; the server verifies the signature over the session identifier itself.
    - ``check_auth_password(username, password)`` -> ``SshAuthResult``; return ``PASSWORD_CHANGE_REQUIRED`` to send
      ``SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`` (prompt from ``get_password_change_prompt``), then
      ``check_auth_password_change(username, old, new)`` decides.
    - ``start_auth_keyboard_interactive(username, submethods)`` -> ``SshKeyboardInteractiveQuery(name,
      instruction, [(prompt, echo), ...])``; ``check_auth_keyboard_interactive(username, responses)`` ->
      ``SshAuthResult`` or another query for a further round.
    - ``check_channel_open(kind, channel)`` -> ``bool`` (only ``"session"`` reaches it; ``"direct-tcpip"`` has its
      own method below; other channel types are refused with ``SSH_OPEN_ADMINISTRATIVELY_PROHIBITED``).
    - ``check_channel_exec_request(channel, command: bytes)`` -> ``bool``.
    - ``run_exec_request(channel, command: bytes)`` -> exit status (``None`` means 0) or ``SshExitSignal``.  It
      runs on its own thread per channel; ``channel.stdin.read()``, ``channel.stdout.write()`` and
      ``channel.stderr.write()`` (or ``recv`` / ``send`` / ``send_stderr``) move the data with flow control.  If it
      raises, the client gets exit status 255 and the connection goes on.  It should return when
      ``channel.closed`` becomes true (``channel.closed_event`` can be waited on).
    - ``check_channel_shell_request(channel)`` and ``run_shell_request(channel)``: the same for ``shell``.
    - ``check_channel_pty_request(channel, pty: SshPtyRequest)``: ``pty.term``, ``width``, ``height``,
      ``pixel_width``, ``pixel_height`` and ``modes`` (RFC 4254 section 8 opcode -> value).  An accepted request
      is kept as ``channel.pty``.  The server refuses it without asking when a size is above 65535, the terminal
      name is not printable ASCII or longer than 256 bytes, or the modes are malformed or longer than 4096
      bytes; it is refused after the program started and when a PTY was already accepted.
    - ``check_channel_window_change_request(channel, width, height, pixel_width, pixel_height)``: only with a PTY;
      the server updates ``channel.pty`` when it returns True.
    - ``check_channel_env_request(channel, name, value)``: asked for each variable before the program starts
      (names must be ``[A-Za-z_][A-Za-z0-9_]*``, values UTF-8 without NUL, at most 32 KiB); accepted ones are in
      ``channel.environment``.
    - ``check_channel_signal_request(channel, signal_name)``: only while a program runs; the name is an RFC 4254
      name without ``SIG`` (``SSH_SIGNAL_NAMES``) or ``name@domain``.
    - ``check_channel_break_request(channel, break_length)``: RFC 4335, the length clamped to 3000 ms.
    - ``check_channel_direct_tcpip_request(channel, destination, originator)``: ``(host, port)`` pairs.  When it
      returns True the server connects to the destination itself and relays the data with flow control both ways
      (half-closes included).  A failed connect is reported as ``SSH_OPEN_CONNECT_FAILED`` (or
      ``SSH_OPEN_RESOURCE_SHORTAGE`` when the server is out of file descriptors or memory).
    - ``check_port_forward_request(address, port)`` and ``get_port_forward_bind_address(address)``: a remote
      forward (``ssh -R``).  Port 0 asks for a free port; the reply carries it.  The default bind policy listens
      on loopback only: ``""``, ``"0.0.0.0"``, ``"::"``, ``"*"`` and ``"localhost"`` bind 127.0.0.1, a loopback
      address binds itself, anything else is refused (like sshd's ``GatewayPorts no``).  Return another address
      from ``get_port_forward_bind_address`` to allow it explicitly.  Each accepted connection is sent to the
      client as a ``forwarded-tcpip`` channel naming the address as the client sent it and the port bound.  The
      listener closes on ``cancel-tcpip-forward`` (address and bound port) and when the connection ends;
      ``connection.port_forwards()`` lists ``(bind address, port)`` pairs.
    - ``check_channel_subsystem_request(channel, name)`` -> ``bool`` (``False`` by default).  Names that are not
      1 to 64 printable ASCII characters are refused without asking; so is a subsystem after a program started.
      ``run_subsystem_request(channel, name)`` runs it on the channel's own thread: by default it serves
      ``"sftp"`` with the handler from ``create_sftp_handler(channel)`` and ends any other name with status 255.
    - ``create_sftp_handler(channel)`` -> the :class:`SshSftpHandler` for one SFTP session.  The default is the
      base ``SshSftpHandler``, which denies every operation; return an ``SshConfinedSftpHandler`` (or a subclass of
      ``SshSftpHandler``) to serve files.

``SshExitSignal(signal_name, core_dumped=False, message="", language="")``
    Returned from ``run_exec_request`` / ``run_shell_request`` (or passed to ``channel.finish``) to report
    ``exit-signal`` instead of ``exit-status``.

``SshProcessHandler(*, shell=None, login_shell=True, allow_exec=True, allow_shell=True, allow_pty=True, environment_allowlist=(), base_environment=None, cwd=None, kill_grace=2.0)``
    An opt-in handler that runs real programs **as the server's own OS user** (never the default; it still
    denies every authentication, so subclass it and override the ``check_auth_*`` methods).

    - ``exec`` runs ``<shell> -c <command>``, ``shell`` runs the shell (a login shell by default).
    - With an accepted ``pty-req`` (POSIX, ``PTY_SUPPORTED``) the program gets a real pseudo-terminal with the
      client's terminal modes applied; ``window-change`` resizes it (the program gets SIGWINCH) and ^C becomes
      SIGINT.  Without one it gets pipes with stderr separate.
    - ``signal`` requests are delivered to the terminal's foreground process group (or the program's process
      group); a program killed by a signal is reported with ``exit-signal`` and its core-dumped flag (where
      ``os.waitid`` exists).
    - The environment is ``base_environment`` (by default PATH, HOME, USER, LOGNAME, SHELL, LANG, LC_ALL,
      LC_CTYPE, TZ and TMPDIR from the server), ``SSH_CONNECTION``, ``TERM`` with a PTY, and only the client
      variables whose names match ``environment_allowlist`` (fnmatch patterns, empty by default).
    - When the channel or connection closes before the program ends, its process group gets SIGHUP and, after
      ``kill_grace`` seconds, SIGKILL; no thread outlives the channel.
    - Windows: ``exec`` runs through ``cmd.exe /c`` without a PTY; ``pty-req`` and ``shell`` are refused, and the
      signals Windows defines (TERM, INT, ABRT, ...) terminate the process.

``SshSftpHandler``
    The filesystem behind an SFTP session: every request goes through it, and every method denies
    (``SshSftpError(SSH_FX_PERMISSION_DENIED)``) unless a subclass implements it.  Paths are ``str`` as the client
    sent them (UTF-8, other bytes as surrogate escapes; a NUL is refused before the handler is asked).

    - ``realpath``, ``stat``, ``lstat``, ``setstat(path, attributes)``, ``remove``, ``mkdir(path, attributes)``,
      ``rmdir``, ``rename``, ``readlink``, ``symlink(target, link_path)``; ``open(path, flags, attributes)``
      returns an ``SshSftpFile`` (``read``, ``write``, ``stat``, ``setstat``, ``fsync``, ``statvfs``, ``close``),
      ``opendir(path)`` an ``SshSftpDirectory`` (``read_names(max_count)``, ``close``).  Returning anything else
      is a ``SemanticError``.
    - ``extensions`` lists the OpenSSH extensions it implements (``posix-rename@openssh.com`` ->
      ``posix_rename``, ``statvfs@openssh.com`` -> ``statvfs``, ``hardlink@openssh.com`` -> ``hardlink``,
      ``fstatvfs@openssh.com`` and ``fsync@openssh.com`` on the file); only those are offered and served.
      ``limits@openssh.com`` is always offered (the server answers it from the configuration).
    - ``session_started(channel)`` / ``session_ended()`` bracket the session; the server closes every handle still
      open before ``session_ended``, also when the channel or connection ends.
    - Raise ``SshSftpError(code, message)`` or let an ``OSError`` through (mapped as OpenSSH's sftp-server maps
      errno; the message is the error's standard text, never the file name).  Any other exception answers
      ``SSH_FX_FAILURE`` and is logged; ``SemanticError`` and ``ConfigurationError`` are never caught.
    - Values: ``SshSftpAttributes(size, uid, gid, permissions, atime, mtime, extended)`` (``None`` = not sent / not
      changed; ``from_stat(os.stat_result)``), ``SshSftpName(filename, longname, attributes)``,
      ``SshSftpVfsStats``, ``format_longname(...)`` (``ls -l`` lines as OpenSSH writes them).

``SshConfinedSftpHandler(root, *, read_only=False, use_dir_fd=None)``
    An opt-in filesystem (never the default) that shows the directory ``root`` as ``/``, with the server's own OS
    user and permissions.  Paths resolve with chroot semantics: ``..`` stops at the root, absolute paths and
    absolute symbolic link targets start at the root, and a link that points outside (there before, or created by
    a client) resolves to a path inside.  SYMLINK stores the target relative and normalized inside the root, so
    the link stays inside for every reader; RENAME, posix-rename and hard links resolve both paths the same way
    and a hard link is made to the entry itself, never to a link's target.  Only regular files are opened (a FIFO
    or device cannot block or reach hardware).  ``read_only=True`` refuses every change with
    ``SSH_FX_PERMISSION_DENIED``.  Offers posix-rename, statvfs, fstatvfs, hardlink and fsync.

    Race safety: on POSIX (``DIR_FD_SUPPORTED``) every component is opened relative to the directory before it
    with ``O_NOFOLLOW`` and each operation uses that directory's descriptor, so a symbolic link swapped in during
    a request is detected or not followed.  Residual risks: a local process that can write inside and outside the
    root and moves a directory out of the root while a request walks through it can make that one request work
    in the moved directory; a hard link that a local user made inside the root to a file outside is the same
    file (no filesystem can tell it apart).  SFTP clients can do neither.  Without directory descriptors (Windows,
    or ``use_dir_fd=False``) each component is checked with ``lstat`` and opened files are compared with the check
    afterwards, which leaves a race window for path operations other than open.  On Windows, junctions and
    other non-link reparse points are refused, and so are names Windows would reinterpret (``:``, ``\``,
    ``CON``, trailing dots or spaces).

``SshAuthResult``
    ``DENIED``, ``SUCCESS``, ``PARTIAL_SUCCESS`` (more methods required: change what ``get_allowed_auths``
    returns), ``PASSWORD_CHANGE_REQUIRED``.

``secrets_equal(expected, offered)``
    Constant-time comparison for passwords and keyboard-interactive answers.

``SshAuthorizedKeys``
    Reads OpenSSH ``authorized_keys`` files (``load``, ``add_text``, ``add_line``) for ``check_auth_publickey``:
    ``check(key, remote_address, connection=self.connection)`` returns ``SUCCESS`` or ``DENIED``.  It understands
    the ``from`` and ``expiry-time`` options and the restrictions ``restrict``, ``no-pty``,
    ``no-port-forwarding``, ``no-agent-forwarding``, ``no-x11-forwarding`` and ``no-user-rc``.  Pass
    ``connection=`` so the server enforces the matching line's restrictions after the signed login
    (``connection.restrictions``): ``no-pty`` refuses ``pty-req`` and ``no-port-forwarding`` refuses
    ``direct-tcpip`` and ``tcpip-forward`` before the handler is asked; ``restrict`` implies both.  Without it the
    restrictions could not be enforced, so a restricted line is refused (with a warning).  A line with any other option (``command=``, ``environment=``, ``permitopen=``, ...), a marker, a
    malformed key or a key type the server cannot verify is refused, listed in ``refused`` and logged; it is never
    used with its options ignored.

Protocol
========

- Key exchange: ``curve25519-sha256`` (and ``@libssh.org``), ``ecdh-sha2-nistp256/384/521``,
  ``diffie-hellman-group16-sha512``, ``diffie-hellman-group14-sha256``; ``diffie-hellman-group14-sha1`` only
  with ``allow_legacy_algorithms``.  Strict key exchange (``kex-strict-s-v00@openssh.com``) when the client
  offers it, ``SSH_MSG_EXT_INFO`` with ``server-sig-algs`` when the client asks, and re-keying started by either
  side.
- Host keys: Ed25519, ECDSA P-256/384/521, RSA with ``rsa-sha2-512`` / ``rsa-sha2-256``.
- Ciphers and MACs: ``aes128/192/256-ctr`` with ``hmac-sha2-256`` / ``hmac-sha2-512``.
- Global requests: ``keepalive@openssh.com`` is answered (with ``SSH_MSG_REQUEST_FAILURE``, as OpenSSH does),
  ``no-more-sessions@openssh.com`` is honoured, ``tcpip-forward`` / ``cancel-tcpip-forward`` go to the handler,
  others are refused.
- Channel data after the client's EOF is discarded and its window returned (as sshd does); a packet larger than
  the advertised maximum or beyond the window ends the connection.
- Malformed messages end the connection with ``SSH_MSG_DISCONNECT``; unexpected ones are answered with
  ``SSH_MSG_UNIMPLEMENTED``.  Passwords, answers and keys are never logged.
- Nothing reaches authentication before the first key exchange has finished: a ``SERVICE_REQUEST`` or
  ``USERAUTH_REQUEST`` sent in the clear is answered with ``SSH_MSG_UNIMPLEMENTED`` and never shown to the
  handler.  Packets with an empty payload or less than 4 bytes of padding end the connection (RFC 4253 section 6),
  and the MAC is checked before the padding, so a corrupted packet is always a MAC error.
- A failing ``accept()`` (a client that resets before it is accepted, or running out of file descriptors) does
  not stop the server: it is logged, and when the process is out of descriptors the server waits briefly before it
  accepts again.
- SFTP is version 3 (draft-ietf-secsh-filexfer-02) with OpenSSH's behaviour where they differ: the server
  answers version 3 to any client version; SYMLINK takes the target first and the link second; RENAME refuses an
  existing target (posix-rename replaces it); REALPATH of ``""`` is ``"."``; READDIR does not list ``.`` and
  ``..``.  Every length and count is checked before anything is allocated.  A message before INIT, a second
  INIT, or a message longer than ``sftp_max_packet_length`` (answered with ``SSH_FX_BAD_MESSAGE`` first) ends the
  session, as with OpenSSH; a malformed request is answered ``SSH_FX_BAD_MESSAGE``, an unknown type or extension
  ``SSH_FX_OP_UNSUPPORTED``, a bogus or closed handle ``SSH_FX_FAILURE``, and the session goes on.  Handles are
  never reused.  Not implemented: ``lsetstat``, ``expand-path``, ``copy-data``, ``home-directory``,
  ``users-groups-by-id`` and ``check-file`` extensions, SFTP versions 4-6.
- ``scp``: OpenSSH 9.0 and later copy over the ``sftp`` subsystem.  Legacy ``scp -O`` runs ``scp -t`` /
  ``scp -f`` through an ``exec`` request, which only a handler that runs programs (``SshProcessHandler``) serves,
  unconfined, as the server's OS user.

Example
=======

A complete program: an ``operator`` account that may log in with an authorized key or a password and run
``echo TEXT`` or ``wc`` (which counts the bytes of its stdin).  Run it with an optional host key file and
authorized_keys file, then ``ssh -p 2222 operator@127.0.0.1 'echo hello'``.

.. code-block:: python

   import logging
   import os
   import sys
   import time

   from ccai.protocols.ssh.server import (
       SshAuthorizedKeys,
       SshAuthResult,
       SshServer,
       SshServerAspects,
       SshServerConfig,
       SshServerHandler,
       secrets_equal,
   )
   from ccai.protocols.ssh.sshkeys import SshEd25519Key, load_server_host_key_file


   class EchoHandler(SshServerHandler):
       """
           Lets 'operator' log in with an authorized key or a password and answers two commands.
       """

       def __init__(self, authorized_keys: SshAuthorizedKeys, password: str):
           super().__init__()
           self.authorized_keys = authorized_keys
           self.password = password
           return

       def get_allowed_auths(self, username):
           rtnval = ["publickey", "password"] if username == "operator" else []
           return rtnval

       def check_auth_publickey(self, username, key):
           rtnval = self.authorized_keys.check(key, self.connection.remote_ip, connection=self.connection)
           return rtnval

       def check_auth_password(self, username, password):
           rtnval = SshAuthResult.SUCCESS if secrets_equal(self.password, password) else SshAuthResult.DENIED
           return rtnval

       def check_channel_open(self, kind, channel):
           return kind == "session"

       def check_channel_exec_request(self, channel, command):
           return command.split(b" ", 1)[0] in (b"echo", b"wc")

       def run_exec_request(self, channel, command):
           verb, _, argument = command.partition(b" ")
           if verb == b"echo":
               channel.stdout.write(argument + b"\n")
           else:
               data = channel.stdin.read()
               channel.stdout.write("{}\n".format(len(data)))
           return 0


   def main(host_key_path=None, authorized_keys_path=None):
       logging.basicConfig(level=logging.INFO)

       if host_key_path is not None:
           host_key = load_server_host_key_file(host_key_path)
       else:
           host_key = SshEd25519Key()  # a throwaway key: clients will not recognise it next time

       authorized_keys = SshAuthorizedKeys()
       if authorized_keys_path is not None:
           authorized_keys.load(authorized_keys_path)

       password = os.environ.get("EXAMPLE_SSH_PASSWORD", "change-me")
       config = SshServerConfig(max_connections=4, max_auth_attempts=3)
       aspects = SshServerAspects(auth_timeout=30)

       with SshServer(lambda: EchoHandler(authorized_keys, password), [host_key], port=2222,
                      config=config, aspects=aspects) as server:
           print("Listening on {}:{}; Ctrl-C to stop".format(*server.address))
           try:
               while True:
                   time.sleep(3600)
           except KeyboardInterrupt:
               pass
       return


   if __name__ == "__main__":
       main(*sys.argv[1:3])

SFTP example
============

An SFTP-only server for the ``transfer`` account, confined to one directory (``read_only=True`` for a download
server); ``sftp -P 2222 transfer@127.0.0.1`` and ``scp -P 2222 file transfer@127.0.0.1:`` work against it:

.. code-block:: python

   from ccai.protocols.ssh.server import (
       SshAuthorizedKeys,
       SshConfinedSftpHandler,
       SshServer,
       SshServerConfig,
       SshServerHandler,
   )
   from ccai.protocols.ssh.sshkeys import load_server_host_key_file


   class TransferHandler(SshServerHandler):

       def __init__(self, authorized_keys, root):
           super().__init__()
           self.authorized_keys = authorized_keys
           self.root = root
           return

       def get_allowed_auths(self, username):
           return ["publickey"] if username == "transfer" else []

       def check_auth_publickey(self, username, key):
           return self.authorized_keys.check(key, self.connection.remote_ip, connection=self.connection)

       def check_channel_open(self, kind, channel):
           return kind == "session"

       def check_channel_subsystem_request(self, channel, name):
           return name == "sftp"

       def create_sftp_handler(self, channel):
           return SshConfinedSftpHandler(self.root)


   keys = SshAuthorizedKeys()
   keys.load("authorized_keys")
   config = SshServerConfig(sftp_max_handles=16)
   with SshServer(lambda: TransferHandler(keys, "/srv/transfer"), [load_server_host_key_file("host_key")],
                  port=2222, config=config) as server:
       input("Serving /srv/transfer over SFTP; Enter to stop\n")

Process handler and forwarding example
======================================

A shell server for the current OS user with key logins, PTYs, ``LANG`` / ``LC_*`` from the client, local
forwards to one approved service and remote forwards on loopback:

.. code-block:: python

   from ccai.protocols.ssh.server import SshAuthorizedKeys, SshProcessHandler, SshServer
   from ccai.protocols.ssh.sshkeys import load_server_host_key_file


   class ShellHandler(SshProcessHandler):

       def __init__(self, authorized_keys):
           super().__init__(environment_allowlist=("LANG", "LC_*"))
           self.authorized_keys = authorized_keys
           return

       def get_allowed_auths(self, username):
           return ["publickey"]

       def check_auth_publickey(self, username, key):
           return self.authorized_keys.check(key, self.connection.remote_ip, connection=self.connection)

       def check_channel_direct_tcpip_request(self, channel, destination, originator):
           return destination == ("127.0.0.1", 5432)

       def check_port_forward_request(self, address, port):
           return port == 0 or port >= 1024


   keys = SshAuthorizedKeys()
   keys.load("authorized_keys")
   with SshServer(lambda: ShellHandler(keys), [load_server_host_key_file("host_key")], port=2222) as server:
       input("ssh -p 2222 -L 5433:127.0.0.1:5432 -R 0:127.0.0.1:8080 $USER@127.0.0.1; Enter to stop\n")
