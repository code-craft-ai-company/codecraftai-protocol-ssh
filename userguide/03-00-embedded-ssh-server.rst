.. _03-00-embedded-ssh-server:

*******************
Embedded SSH Server
*******************

``ccai.protocols.ssh.server`` is an SSH server library to embed in an application.  It shares the client's
transport, key and algorithm-policy code, listens on ``127.0.0.1`` unless told otherwise, and denies everything
the application's handler does not allow.  Stage S1 serves authentication (publickey, password,
keyboard-interactive) and ``exec`` on session channels; shells, PTYs, subsystems (SFTP) and port forwarding are
refused.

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
    ``window_size`` (2 MiB), ``max_auth_attempts`` (6), ``listen_backlog`` (16), ``allow_legacy_algorithms``
    (``False``: the SHA-1 algorithms are offered only with this opt-in) and ``disabled_algorithms``
    (``{"kex"|"keys"|"ciphers"|"macs"|"pubkeys": [names]}``).

``SshServerAspects(auth_timeout=120, send_timeout=300, shutdown_timeout=10)`` (seconds)
    A client that has not authenticated within ``auth_timeout`` is disconnected; a write to a client that does
    not open its window fails after ``send_timeout``; ``close()`` waits ``shutdown_timeout`` for each thread.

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
    - ``check_channel_open(kind, channel)`` -> ``bool`` (only ``"session"`` reaches it; other channel types are
      refused with ``SSH_OPEN_ADMINISTRATIVELY_PROHIBITED``).
    - ``check_channel_exec_request(channel, command: bytes)`` -> ``bool``.
    - ``run_exec_request(channel, command: bytes)`` -> exit status (``None`` means 0).  It runs on its own thread
      per channel; ``channel.stdin.read()``, ``channel.stdout.write()`` and ``channel.stderr.write()`` (or
      ``recv`` / ``send`` / ``send_stderr``) move the data with flow control.  If it raises, the client gets exit
      status 255 and the connection goes on.  It should return when ``channel.closed`` becomes true.

``SshAuthResult``
    ``DENIED``, ``SUCCESS``, ``PARTIAL_SUCCESS`` (more methods required: change what ``get_allowed_auths``
    returns), ``PASSWORD_CHANGE_REQUIRED``.

``secrets_equal(expected, offered)``
    Constant-time comparison for passwords and keyboard-interactive answers.

``SshAuthorizedKeys``
    Reads OpenSSH ``authorized_keys`` files (``load``, ``add_text``, ``add_line``) for ``check_auth_publickey``:
    ``check(key, remote_address)`` returns ``SUCCESS`` or ``DENIED``.  It understands the ``from`` and
    ``expiry-time`` options and the restrictions ``restrict``, ``no-pty``, ``no-port-forwarding``,
    ``no-agent-forwarding``, ``no-x11-forwarding`` and ``no-user-rc`` (which S1 enforces by serving none of those
    features).  A line with any other option (``command=``, ``environment=``, ``permitopen=``, ...), a marker, a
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
  ``no-more-sessions@openssh.com`` is honoured, others are refused.
- Malformed messages end the connection with ``SSH_MSG_DISCONNECT``; unexpected ones are answered with
  ``SSH_MSG_UNIMPLEMENTED``.  Passwords, answers and keys are never logged.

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
           rtnval = self.authorized_keys.check(key, self.connection.remote_ip)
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
