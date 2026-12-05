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

Security Defaults
=================

- Host keys are verified against ``~/.ssh/known_hosts`` (and ``known_hosts_path``); unknown host keys are
  rejected. Pass ``verify_host_keys=False`` to ``SshAgent`` / ``SshSession`` only for ephemeral lab devices.
- Only SHA-2 based algorithms are offered: ``curve25519-sha256``, ``diffie-hellman-group14-sha256``,
  ``ssh-ed25519``, ``rsa-sha2-512`` / ``rsa-sha2-256``, ``aes*-ctr``, ``hmac-sha2-256`` / ``hmac-sha2-512``.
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
