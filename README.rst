==============================
Code Craft AI Protocol SSH
==============================

The ``codecraftai-protocol-ssh`` package is the dedicated SSH-protocol implementation for the ccai suite. It provides the building blocks (transport, session, packet handling, SFTP, tunnels, key and authentication handling, and a client/agent facade) used by any higher-level ccai package that needs to manage remote systems over SSH. It is consumed by ``codecraftai-interop``, ``codecraftai-landscaping`` (SSH-based coordinators), and the sysman packages that reach hosts over SSH.

Highlights
==========

- Connection lifecycle classes: ``SshBase``, ``SshClient``, ``SshConnection``, ``SshSession``, ``SshTransport``, and ``SshAgent``.
- ``SshAspects`` for packaging behaviour parameters (retry, timeout, action pattern) on SSH calls in the aspects style.
- Key and authentication helpers in ``sshkeys.py`` and ``sshauth.py``.
- SFTP and tunnel support in ``sshsftp.py`` and ``sshtunnel.py``.
- RFC-aligned implementations of the SSH transport and user authentication layers.
- An embeddable SSH server, ``ccai.protocols.ssh.server`` (``SshServer`` plus an application ``SshServerHandler``):
  publickey, password and keyboard-interactive authentication; exec, shell, PTYs, environment, signals and exit
  signals on session channels; local (``direct-tcpip``) and remote (``tcpip-forward``) port forwarding with a
  loopback-only default bind policy; the ``sftp`` subsystem (SFTP v3 with OpenSSH's extensions) behind a
  filesystem handler interface, with an opt-in ``SshConfinedSftpHandler`` confined to one directory (optionally
  read-only); and an opt-in ``SshProcessHandler`` that runs real programs as the server's
  OS user.  It listens on 127.0.0.1 and denies everything by default.  See
  ``userguide/03-00-embedded-ssh-server.rst`` for the API and complete examples.
- No ``paramiko``: the client covers what the suite used ``paramiko`` for. ``userguide/04-00-paramiko-migration.rst``
  maps each ``paramiko`` name to its counterpart and lists the deliberate differences.

Security Defaults
=================

- Host keys are verified against ``~/.ssh/known_hosts`` (and ``known_hosts_path``); unknown host keys are
  rejected. Pass ``verify_host_keys=False`` to ``SshAgent`` / ``SshSession`` only for ephemeral lab devices.
- Only SHA-2 based algorithms are offered: ``curve25519-sha256`` (and ``@libssh.org``),
  ``ecdh-sha2-nistp256/384/521``, ``diffie-hellman-group16-sha512``, ``diffie-hellman-group14-sha256``,
  ``ssh-ed25519``, ``rsa-sha2-512`` / ``rsa-sha2-256``, ``aes*-ctr``, ``hmac-sha2-256`` / ``hmac-sha2-512``.
  ECDSA host key algorithms are requested only from a host already known by an ECDSA key.  Strict key exchange
  (``kex-strict-c-v00@openssh.com``, the Terrapin countermeasure) is offered and used when the server supports it.
  The legacy SHA-1 based algorithms (``diffie-hellman-group14-sha1``, ``ssh-rsa`` host key and user key
  signatures, ``hmac-sha1``) are not offered by default, and a server that supports nothing else is refused with
  a ``ProtocolError`` that says so. For an old server that cannot be upgraded, opt in explicitly with
  ``allow_legacy_algorithms=True`` on ``SshAgent`` / ``SshSession`` / ``SshClient.connect`` (or
  ``SshTransport.set_allow_legacy_algorithms(True)``); the legacy algorithms are then offered after every SHA-2
  one, so a server that supports SHA-2 is never downgraded. ``disabled_algorithms`` still applies on top.

Repository Structure
====================

- ``development/`` - Runtime environment scripts.
- ``repository-setup/`` - Repository homing and setup scripts.
- ``source/packages/`` - Package source code.
- ``source/tests/`` - ``unittest``-based tests.
- ``source/testroots/testbase/`` - TestBase test roots.
- ``specs/`` - Requirements, design, and reference RFC documents.
- ``userguide/`` - Standards, conventions, and documentation.

Environment Setup
=================

When working in a Codex container:

.. code-block:: bash

   ./development/setup-agent-container

For local development:

.. code-block:: bash

   ./repository-setup/rehome-repository
   ./development/setup-envrionment

Running Tests
=============

Activate the virtual environment:

.. code-block:: bash

   source .venv/bin/activate

Run ``unittest`` tests:

.. code-block:: bash

   python -m unittest discover -s source/tests -p "test_*.py"

OpenSSH test bed
----------------

The ``test_openssh_*.py`` modules in ``source/tests/ccai_tests/protocols/ssh/`` run the client against a real
OpenSSH server. The fixture in ``opensshfixture.py`` starts an unprivileged ``sshd -D -e -f <generated config>``
for each test class. It binds only to ``127.0.0.1`` on a free ephemeral port and generates its host keys
(Ed25519, ECDSA P-256, RSA 3072), client keys and ``authorized_keys`` in a private (0700) temporary directory. It
removes them all when the class ends, and it checks that no ``sshd`` process is left behind. It needs no root
and no network, and it does not use or change ``~/.ssh`` or the system's sshd. The tests log in as the current
OS user with public keys only. Password and keyboard-interactive login are tested against the package's own
server instead, byte for byte against what OpenSSH's ``ssh`` sends (``server/test_client_userauth.py``). The
fixture can restart sshd with one key exchange, host key, cipher or MAC algorithm at a time
(``OpenSshServer.reconfigure``), which ``test_openssh_algorithms.py`` uses for the full algorithm matrix and the
SHA-1-only legacy server.

- Linux and macOS: ``sshd`` is found on ``PATH`` or in the usual ``sbin`` directories. The tests also need
  ``ssh-keygen`` (and ``ssh-agent`` / ``ssh-add`` for the agent tests).
- Windows: the tests are skipped with the reason unless an OpenSSH server (``sshd.exe``) is installed, starts
  unprivileged and has a POSIX login shell.
- When ``sshd`` is missing or does not start, the tests are skipped. The skip reason includes sshd's log, with
  any key material removed.

Features the client does not have yet are pinned as expected failures. Each one's docstring names the parity
item that will close it: jump, stdin, pty/shell, sftp-write, ecdsa, agent-auth, keepalive or other. Each test
runs with a time limit, and it fails if it leaves client threads running.

Run TestBase tests (when test roots are populated):

.. code-block:: bash

   testbase testing run --root source/testroots/testbase --includes=ccai --output=./.output

Standards and Conventions
=========================

- Naming conventions: ``userguide/10-02-naming-conventions.rst``
- Code organization: ``userguide/10-01-code-organization.rst``
- Coding standards: ``userguide/10-00-coding-standards.rst``

Additional Resources
====================

- Design documentation: ``specs/design.md``
- Requirements: ``specs/requirements.md``
- SSH protocol RFCs: ``specs/rfc4251.txt``, ``specs/rfc4252.txt``, ``specs/rfc4254.txt``
