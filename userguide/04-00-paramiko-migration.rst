.. _04-00-paramiko-migration:

**************************************
Migrating from paramiko to this client
**************************************

``codecraftai-protocol-ssh`` does what the Code Craft AI suite used ``paramiko`` for, without ``paramiko``.  The
package has no dependency on it, not even for its tests.  This page maps each ``paramiko`` name the suite uses
(``codecraftai-interop``, ``codecraftai-sysman-linux-redhat``) to its counterpart here.  Code moves over by
changing names, not structure: ``SshClient``, ``SshTransport``, ``SshChannel`` and ``SshSFTPClient`` use
paramiko's method names, arguments and blocking behaviour unless the table says otherwise.

What is different on purpose
============================

The client is secure by default and needs an explicit opt-in for anything weaker (decision D2):

- ``allow_agent`` is ``False`` by default.  paramiko tries the ssh-agent's keys unless told not to; pass
  ``allow_agent=True`` to use the agent at ``SSH_AUTH_SOCK`` (on Windows the OpenSSH agent's named pipe
  ``\\.\pipe\openssh-ssh-agent`` when the variable is not set).
- The SHA-1 algorithms (``diffie-hellman-group14-sha1``, ``ssh-rsa`` signatures, ``hmac-sha1``) are offered only
  with ``allow_legacy_algorithms=True``.  ``disabled_algorithms`` removes algorithms, as in paramiko, and wins over
  the opt-in.
- Keyboard-interactive answers come only from the caller: ``keyboard_interactive_handler`` (paramiko's
  ``auth_interactive`` handler signature, ``handler(title, instructions, prompts) -> [responses]``) or the
  ``password``.  The client never prompts on the console.  As with paramiko's ``auth_password``, a ``password``
  the server does not accept as a method is tried through keyboard-interactive when the server allows that
  method (``password_fallback=True``); unlike paramiko, the fallback answers only a single prompt that does not
  echo and refuses anything else.
- ``banner_timeout=None`` waits as long as the key exchange may take (``auth_timeout``, or 30 seconds), not
  without limit.
- Every SFTP failure is an ``OSError``, as paramiko's ``IOError`` is (D66): "no such file" raises
  ``SshSFTPFileNotFoundError`` (``FileNotFoundError``), "permission denied" ``SshSFTPPermissionError``
  (``PermissionError``), and any other status ``SshSFTPError`` with the SSH_FX_* code in ``sftp_status``.
- There is no single ``SSHException`` base class.  Catch the specific errors (table below).

The table
=========

.. list-table::
   :header-rows: 1
   :widths: 30 35 20 15

   * - paramiko
     - codecraftai-protocol-ssh
     - used by
     - status
   * - ``paramiko.SSHClient()``
     - ccai.protocols.ssh.sshclient.SshClient()
     - interop:sshbase, interop:sshhelpers, interop:sshsession, interop:sshagent (type hints)
     - equivalent
   * - ``SSHClient.connect(hostname, port, username, password, pkey, timeout, allow_agent, look_for_keys, sock)``
     - SshClient.connect(...) with the same names; allow_agent defaults to False (D2)
     - interop:sshbase
     - equivalent
   * - ``SSHClient.connect(banner_timeout=...)``
     - SshClient.connect(banner_timeout=...); None now means the key exchange timeout (auth_timeout or 30 s)
     - interop:sshbase (via SshAspects)
     - implemented
   * - ``SSHClient.connect(password=...) falling back to keyboard-interactive (auth_password fallback)``
     - SshClient.connect(password=..., password_fallback=True): one non-echo prompt answered with the password when the server allows keyboard-interactive but not password
     - interop:sshbase (password logins to PAM servers)
     - implemented
   * - ``Transport.auth_interactive(username, handler)``
     - SshClient.connect(keyboard_interactive_handler=handler); answers only from the handler or the password, never the console
     - D65
     - implemented
   * - ``SSHClient.load_system_host_keys() / load_host_keys(path) / set_missing_host_key_policy(RejectPolicy()|AutoAddPolicy())``
     - SshClient.load_system_host_keys() / load_host_keys(path) / set_missing_host_key_policy(sshclient.RejectPolicy()|AutoAddPolicy())
     - interop:sshbase
     - equivalent
   * - ``SSHClient.get_transport()``
     - SshClient.get_transport() -> SshTransport
     - interop:sshbase, interop:sshhelpers, interop:sshsession, interop:sshtunnel
     - equivalent
   * - ``Transport.open_session(timeout=)``
     - SshTransport.open_session(timeout=)
     - interop:sshhelpers, interop:sshsession
     - equivalent
   * - ``Transport.open_channel('direct-tcpip', dest, src[, timeout])``
     - SshTransport.open_channel('direct-tcpip', dest, src, timeout=)
     - interop:sshbase, interop:sshtunnel
     - equivalent
   * - ``ChannelException (.code, .text)``
     - sshconnection.SshChannelOpenError(ConnectionError) with .code and .text
     - sysman-linux-redhat:runners/ssh.py (_classify_error)
     - implemented
   * - ``Transport.sock.getpeername() / Transport.getpeername()``
     - SshTransport.sock.getpeername() / SshTransport.getpeername()
     - interop:sshhelpers
     - equivalent
   * - ``Transport.get_banner()``
     - SshTransport.get_banner() (text, or None)
     - D66 (paramiko test)
     - implemented
   * - ``Transport.is_active() / set_keepalive() / global_request()``
     - SshTransport.is_active() / set_keepalive() / global_request()
     - interop:sshtunnel, interop:sshbase
     - equivalent
   * - ``Transport.request_port_forward() / accept() / cancel_port_forward()``
     - SshTransport.request_port_forward() / accept() / cancel_port_forward()
     - interop:sshtunnel
     - equivalent
   * - ``ProxyCommand(command) as connect(sock=...)``
     - sshproxy.SshProxyCommand(command)
     - interop:sshbase
     - equivalent
   * - ``ProxyCommand.settimeout() bounding recv (socket.timeout)``
     - SshProxyCommand.settimeout(): recv raises socket.timeout; a named reader thread makes it work on Windows too
     - D65
     - implemented
   * - ``class SshJumpedClient(paramiko.SSHClient) + connect(sock=jump_channel)``
     - sshclient.SshJumpedClient(jump_client) / SshClient.connect(sock=SshChannel)
     - interop:sshbase
     - equivalent
   * - ``Channel.get_pty(**pty_params) / invoke_shell() / exec_command() / resize_pty()``
     - SshChannel.get_pty() / invoke_shell() / exec_command() / resize_pty(); SshClient.invoke_shell()
     - interop:sshhelpers, interop:sshsession
     - equivalent
   * - ``Channel.exit_status_ready() / recv_exit_status() / eof_received / closed / recv_ready() / recv_stderr_ready() / recv() / recv_stderr() / send_ready() / send() / sendall() / shutdown_write() / close() / settimeout() / get_id()``
     - SshChannel, same names and semantics (socket.timeout after settimeout)
     - interop:sshhelpers, interop:sshsession, interop:sshtunnel, interop:testroots
     - equivalent
   * - ``Channel.in_buffer.read(n, timeout) / in_stderr_buffer.read(n, 0.0) + buffered_pipe.PipeTimeout``
     - SshChannel.recv(n, timeout=t) / recv_stderr(n, timeout=t): b'' when nothing arrived in time (eof_received / closed tell the end apart); or settimeout(t) + socket.timeout
     - interop:sshhelpers, interop:sshsession
     - equivalent
   * - ``buffered_pipe.BufferedPipe (patched in interop tests)``
     - not needed: interop's tests move to SshServer fixtures (P2)
     - interop:testroots
     - equivalent
   * - ``Channel.fileno() for select.select()``
     - SshChannel.fileno(): a socket-pair descriptor readable while recv()/recv_stderr() would not block
     - interop:sshtunnel
     - implemented
   * - ``SFTPClient.from_transport(transport)``
     - SshSFTPClient.from_transport(transport)
     - interop:sshbase (6 call sites)
     - implemented
   * - ``SSHClient.open_sftp()``
     - SshClient.open_sftp()
     - interop:sshhelpers
     - equivalent
   * - ``SFTPClient.stat() / lstat() / get() / put() / chdir() / listdir() / close()``
     - SshSFTPClient, same names
     - interop:sshbase, interop:sshhelpers
     - equivalent
   * - ``SFTPClient.listdir_attr()``
     - SshSFTPClient.listdir_attr(): SshSFTPAttributes with filename and longname
     - D66 (paramiko test)
     - implemented
   * - ``SFTPClient.truncate() / setstat() / chmod() / chown() / utime() / rename() / posix_rename() / remove() / unlink() / mkdir() / rmdir() / normalize() / getcwd()``
     - SshSFTPClient, same names
     - D66 (paramiko test)
     - equivalent
   * - ``SFTPAttributes st_mode / st_uid / st_gid / st_size / st_atime / st_mtime``
     - SshSFTPAttributes, same fields
     - interop:sshhelpers
     - equivalent
   * - ``IOError for every SFTP status (SSH_FX_NO_SUCH_FILE, PERMISSION_DENIED, FAILURE, ...)``
     - SshSFTPFileNotFoundError (FileNotFoundError) and SshSFTPPermissionError (PermissionError); other codes raise SshSFTPError, an OSError with .sftp_status (test_sftp_client_api.test_other_failures_stay_sftp_errors)
     - interop:sshbase (except (FileNotFoundError, IOError) around stat)
     - implemented
   * - ``RSAKey / ECDSAKey / Ed25519Key .from_private_key(_file)(password=)``
     - SshRSAKey / SshECDSAKey / SshEd25519Key .from_private_key(_file)(password=); sshkeys.load_private_key(_file)()
     - interop:sshbase
     - equivalent
   * - ``DSSKey (looked up with getattr)``
     - none: DSA is refused (paramiko 4 has no DSSKey either)
     - interop:sshbase
     - equivalent
   * - ``PKey.get_name() / get_base64() / RSAKey.generate(bits)``
     - HostKey.get_name() / get_base64() / SshRSAKey() (generates)
     - interop:testroots
     - implemented
   * - ``AuthenticationException``
     - sshauth.SshAuthError
     - interop:sshaspects, sysman-linux-redhat:runners/ssh.py
     - equivalent
   * - ``BadAuthenticationType (.allowed_types)``
     - SshAuthError.allowed_types (and .partial_success)
     - interop:sshaspects
     - implemented
   * - ``BadHostKeyException``
     - sshhostkeys.SshHostKeyError (unknown/changed key); sshtransport.SshUntrustedHostKeyError / SshHostKeySignatureError (ProtocolError) during the exchange
     - sysman-linux-redhat:runners/ssh.py
     - equivalent
   * - ``NoValidConnectionsError``
     - the socket's own OSError (ConnectionRefusedError, ...) from the TCP connect
     - interop:sshaspects
     - equivalent
   * - ``SSHException (catch-all)``
     - no single base: catch (ProtocolError, ConnectionError, TimeoutError, SshAuthError, SshHostKeyError); SshChannelOpenError is a ConnectionError
     - interop:sshsession, interop:sshagent, sysman-linux-redhat:runners/ssh.py
     - equivalent
   * - ``allow_agent=True with SSH_AUTH_SOCK, Windows \\.\pipe\openssh-ssh-agent``
     - sshagentclient.SshAgentClient (AF_UNIX socket or Windows named pipe; partial pipe writes completed)
     - interop:sshbase, D65
     - implemented
   * - ``connect(disabled_algorithms=...)``
     - SshClient.connect(disabled_algorithms=..., allow_legacy_algorithms=False)
     - interop:sshbase
     - equivalent
   * - ``ServerInterface.get_allowed_auths / check_auth_password / check_channel_request / check_channel_direct_tcpip_request / check_channel_pty_request / check_channel_shell_request / check_channel_exec_request``
     - server.SshServerHandler.get_allowed_auths / check_auth_password / check_channel_open / check_channel_direct_tcpip_request / check_channel_pty_request / check_channel_shell_request / check_channel_exec_request + run_exec_request
     - interop:testroots (loopback_sshd, fake_ssh_exec)
     - equivalent
   * - ``AUTH_SUCCESSFUL / AUTH_FAILED; OPEN_SUCCEEDED / OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED``
     - SshAuthResult.SUCCESS / DENIED; check_channel_open() True / False (refused with SSH_OPEN_ADMINISTRATIVELY_PROHIBITED)
     - interop:testroots
     - equivalent
   * - ``Transport(sock).add_server_key() / start_server(server=) / accept(timeout)``
     - server.SshServer(handler_factory, host_keys).start() / .connections; load_server_host_key_file()
     - interop:testroots
     - equivalent

"equivalent" means the name existed before W12 P1c with the same behaviour; "implemented" means W12 P1c added
it; "gap" means the behaviour differs and the difference is described above.

Errors
======

.. list-table::
   :header-rows: 1

   * - paramiko
     - codecraftai-protocol-ssh
   * - ``AuthenticationException``
     - ``ccai.protocols.ssh.sshauth.SshAuthError``
   * - ``BadAuthenticationType`` (``allowed_types``)
     - ``SshAuthError`` (``allowed_types``, ``partial_success``)
   * - ``BadHostKeyException``
     - ``ccai.protocols.ssh.sshhostkeys.SshHostKeyError``; ``SshUntrustedHostKeyError`` /
       ``SshHostKeySignatureError`` (``ProtocolError``) during the key exchange
   * - ``ChannelException`` (``code``, ``text``)
     - ``ccai.protocols.ssh.sshconnection.SshChannelOpenError`` (a ``ConnectionError``; ``code``, ``text``)
   * - ``NoValidConnectionsError``
     - the socket's ``OSError`` (``ConnectionRefusedError``, ``socket.timeout``, ...)
   * - ``buffered_pipe.PipeTimeout``
     - ``socket.timeout`` after ``SshChannel.settimeout()``, or ``b""`` from ``recv(n, timeout=...)``
   * - ``SSHException``
     - ``ccai.errors.exceptions.ProtocolError``, ``ConnectionError``, ``TimeoutError``, ``SshAuthError``,
       ``SshHostKeyError``
   * - ``IOError`` from ``SFTPClient``
     - ``SshSFTPFileNotFoundError`` (``FileNotFoundError``), ``SshSFTPPermissionError`` (``PermissionError``),
       ``SshSFTPError`` (all ``OSError``)

``ConfigurationError`` and ``SemanticError`` (a wrong argument, for example a ``keyboard_interactive_handler``
that is not callable or one that returns a response that is not a string) derive from ``BaseException`` and are
never turned into an authentication failure: they end the call.

Servers in tests
================

Tests that used a ``paramiko.ServerInterface`` loopback server use ``ccai.protocols.ssh.server`` instead:
``SshServer(handler_factory, host_keys)`` with a ``SshServerHandler`` subclass (see
``userguide/03-00-embedded-ssh-server.rst``).  ``check_channel_request(kind, chanid)`` becomes ``check_channel_open(kind,
channel)``, ``AUTH_SUCCESSFUL`` / ``AUTH_FAILED`` become ``SshAuthResult.SUCCESS`` / ``DENIED``, and an exec
request is answered by ``run_exec_request(channel, command)`` on its own thread, after the server has replied to
the request.

How the equivalence is tested
=============================

This package's own suite proves each row against an independent implementation, OpenSSH, and between its own
client and server:

- our client against OpenSSH's ``sshd``, which offers one algorithm at a time: every key exchange method times
  every host key algorithm, every cipher times every MAC, a SHA-1-only server refused by default and reached after
  the opt-in, re-keying, the "none" method's list, the banner, and every SFTP operation against OpenSSH's SFTP
  server (``test_openssh_*.py``);
- OpenSSH's ``ssh``, ``sftp`` and ``scp`` against our server, including re-keying started by our server, ``ssh
  -v``'s view of the methods and ``server-sig-algs``, and concurrent OpenSSH clients under stress
  (``server/test_server_openssh.py``, ``server/test_server_stress.py``);
- our client's password and keyboard-interactive messages compared byte for byte with RFC 4252 / RFC 4256 and with
  what OpenSSH's ``ssh`` sends to the same server (``server/test_client_userauth.py``).
