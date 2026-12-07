"""
    A reusable OpenSSH test bed (W12 P0, decision D58): an unprivileged ``sshd -D -e -f <generated config>`` bound
    to ``127.0.0.1`` on a free ephemeral port, with host keys, client keys and an ``authorized_keys`` file that are
    generated in a private temporary directory (mode 0700) and removed again when the server stops.

    The server can only authenticate the user it runs as, so the tests log in as the current OS user, with
    public keys only.  Password and keyboard-interactive authentication need PAM or the shadow file, and so root;
    our client's password and keyboard-interactive requests are tested against our own server instead, byte for
    byte against what OpenSSH's ``ssh`` sends (``server/test_client_userauth.py``).

    The algorithms sshd offers (key exchange, host key, cipher, MAC) can be set per class or changed between tests
    with :meth:`OpenSshServer.reconfigure`, which restarts sshd with the same keys, so the client can be tested
    against an sshd that offers exactly one algorithm of each kind.

    Nothing listens on anything but ``127.0.0.1`` and nothing contacts the network.  When ``sshd`` is missing, on
    Windows without a working OpenSSH server, or when ``sshd`` does not start, the tests are skipped with the reason
    (and the server's log, with any key material removed).

    This module holds no tests; the ``test_openssh_*.py`` modules use it.
"""
import base64
import functools
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest

from typing import Callable, Dict, List, Optional, Sequence
from unittest import mock

from ccai.credentials.sshcredential import SshCredential
from ccai.aspects.aspectscmd import AspectsCmd

from ccai.protocols.ssh.sshagent import SshAgent
from ccai.protocols.ssh.sshclient import AutoAddPolicy, SshClient
from ccai.protocols.ssh.sshhelpers import ssh_execute_command

# Where sshd is looked for when it is not on PATH (sbin directories usually are not).
SSHD_CANDIDATE_PATHS = (
    "/usr/sbin/sshd",
    "/usr/local/sbin/sshd",
    "/opt/homebrew/sbin/sshd",
    "/opt/local/sbin/sshd",
    r"C:\Windows\System32\OpenSSH\sshd.exe",
    r"C:\Program Files\OpenSSH\sshd.exe",
)

LOOPBACK_ADDRESS = "127.0.0.1"

# The key types generated for the server and for the client: label -> (ssh-keygen arguments, public key type).
KEY_TYPES = {
    "ed25519": (("-t", "ed25519"), "ssh-ed25519"),
    "ecdsa": (("-t", "ecdsa", "-b", "256"), "ecdsa-sha2-nistp256"),
    "rsa": (("-t", "rsa", "-b", "3072"), "ssh-rsa"),
}

# Host key types generated only for a server that asks for them ('extra_host_keys'): the larger ECDSA curves.
EXTRA_HOST_KEY_TYPES = {
    "ecdsa384": (("-t", "ecdsa", "-b", "384"), "ecdsa-sha2-nistp384"),
    "ecdsa521": (("-t", "ecdsa", "-b", "521"), "ecdsa-sha2-nistp521"),
}

# The host key signature algorithms sshd offers for each host key type.  "ssh-rsa" (SHA-1) is never offered.
HOST_KEY_ALGORITHMS = {
    "ed25519": ("ssh-ed25519",),
    "ecdsa": ("ecdsa-sha2-nistp256",),
    "rsa": ("rsa-sha2-512", "rsa-sha2-256"),
    "ecdsa384": ("ecdsa-sha2-nistp384",),
    "ecdsa521": ("ecdsa-sha2-nistp521",),
}

# The client key signature algorithms sshd accepts.  "ssh-rsa" (SHA-1) is left out, so an RSA login proves that
# the client signed with an RFC 8332 SHA-2 algorithm.
PUBKEY_ACCEPTED_ALGORITHMS = ("ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256")

# The prefix of the environment variables sshd accepts from the client ('AcceptEnv').
ACCEPTED_ENV_PREFIX = "CCAI_TEST_"

# How long the server gets to start, to stop, and how long its leftover children get to exit.
START_TIMEOUT = 20.0
STOP_TIMEOUT = 10.0
POLL_INTERVAL = 0.05

# The longest AF_UNIX socket path (104 bytes on macOS, 108 on Linux), less a margin for the socket name.
MAX_PRIVATE_DIR_LENGTH = 80

# The number of seconds a test may run before it is reported as hung, unless the class or test says otherwise.
DEFAULT_TEST_TIMEOUT = 60.0

# How long the threads a test started get to end after its clients are closed.
THREAD_EXIT_GRACE = 5.0

# SIGKILL where there is one (POSIX); Windows only has SIGTERM.
KILL_SIGNAL = getattr(signal, "SIGKILL", signal.SIGTERM)


class OpenSshUnavailable(Exception):
    """
        Raised when no usable OpenSSH server can be started; the message is the skip reason.
    """


def find_sshd() -> Optional[str]:
    """
        Finds the OpenSSH server binary.

        :returns: The absolute path of ``sshd`` (sshd re-executes itself and needs an absolute path), or ``None``.
    """
    found = shutil.which("sshd")
    if found is None:
        for candidate in SSHD_CANDIDATE_PATHS:
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                found = candidate
                break

    rtnval = None
    if found is not None:
        rtnval = os.path.abspath(found)
    return rtnval


def find_openssh_tool(name: str, sshd_path: Optional[str]) -> Optional[str]:
    """
        Finds an OpenSSH client tool (``ssh-keygen``, ``ssh-agent``, ``ssh-add``) on PATH or next to sshd.

        :param name: The tool name.
        :param sshd_path: The path of sshd, whose directory and sibling 'bin' directory are searched too.

        :returns: The path of the tool, or ``None``.
    """
    rtnval = shutil.which(name)
    if rtnval is None and sshd_path is not None:
        sshd_dir = os.path.dirname(sshd_path)
        search = os.pathsep.join([sshd_dir, os.path.join(os.path.dirname(sshd_dir), "bin"), "/usr/bin", "/bin"])
        rtnval = shutil.which(name, path=search)
    return rtnval


def current_username() -> str:
    """
        The name of the OS user this process runs as: the only user an unprivileged sshd can authenticate.

        :returns: The user name.
    """
    try:
        import pwd
        rtnval = pwd.getpwuid(os.getuid()).pw_name
    except ImportError:
        # Windows has no 'pwd' module.
        import getpass
        rtnval = getpass.getuser()
    return rtnval


def current_home() -> Optional[str]:
    """
        The home directory sshd gives the current user (from the password database, not $HOME).

        :returns: The home directory, or ``None`` when it cannot be looked up.
    """
    try:
        import pwd
        rtnval = pwd.getpwuid(os.getuid()).pw_dir
    except ImportError:
        rtnval = None
    return rtnval


def make_private_dir(prefix: str) -> str:
    """
        Creates a private (mode 0700) temporary directory with a short path, so AF_UNIX sockets (an ssh-agent's)
        fit in it.  The usual temporary directory is used unless its path is too long, as on macOS
        (``/var/folders/...``); then ``/tmp`` is used.

        :param prefix: The directory name prefix.

        :returns: The directory path.
    """
    base = tempfile.gettempdir()
    if len(base) > MAX_PRIVATE_DIR_LENGTH - 16 and os.path.isdir("/tmp"):
        base = "/tmp"

    rtnval = tempfile.mkdtemp(prefix=prefix, dir=base)
    if os.name != "nt":
        os.chmod(rtnval, 0o700)
    return rtnval


def redact_key_material(text: str) -> str:
    """
        Removes anything that looks like key material from text that goes into a skip reason or a failure
        message: private key blocks, long base64 runs and key fingerprints.

        :param text: The text, for example the server's log.

        :returns: The redacted text.
    """
    kept_lines = []
    in_key_block = False
    for line in text.splitlines():
        if "PRIVATE KEY" in line:
            in_key_block = "BEGIN" in line
            kept_lines.append("<private key redacted>")
            continue
        if in_key_block:
            continue
        line = re.sub(r"SHA256:[A-Za-z0-9+/=]+", "SHA256:<redacted>", line)
        line = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "<redacted>", line)
        kept_lines.append(line)

    rtnval = os.linesep.join(kept_lines)
    return rtnval


def sshd_version(sshd_path: str) -> tuple:
    """
        The version of an OpenSSH server binary, for the options that depend on it.

        :param sshd_path: The path of sshd.

        :returns: ``(major, minor)``, or ``(0, 0)`` when it cannot be told.
    """
    rtnval = (0, 0)
    try:
        # 'sshd -V' prints the version on OpenSSH 9.x and later; older versions print it in their usage text.
        completed = subprocess.run([sshd_path, "-V"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=10, check=False)
        output = completed.stdout.decode("utf-8", errors="replace")
        match = re.search(r"OpenSSH_for_Windows_(\d+)\.(\d+)|OpenSSH_(\d+)\.(\d+)", output)
        if match is not None:
            groups = [group for group in match.groups() if group is not None]
            rtnval = (int(groups[0]), int(groups[1]))
    except (OSError, subprocess.SubprocessError):
        # Not fatal: only the version dependent options are affected.
        pass
    return rtnval


def child_pids(pid: int) -> List[int]:
    """
        The direct children of a process.

        :param pid: The parent process id.

        :returns: The child process ids (empty when they cannot be listed, for example on Windows).
    """
    rtnval = []
    if os.path.isdir("/proc/self"):
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open(os.path.join("/proc", entry, "stat"), "r", encoding="utf-8", errors="replace") as stat_file:
                    stat_text = stat_file.read()
            except OSError:
                # The process ended while the table was read.
                continue
            # The command name is in parentheses and may contain spaces; the parent id follows the state.
            fields = stat_text[stat_text.rfind(")") + 2:].split()
            if len(fields) > 1 and int(fields[1]) == pid:
                rtnval.append(int(entry))
    elif shutil.which("pgrep") is not None:
        completed = subprocess.run(["pgrep", "-P", str(pid)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=10, check=False)
        for line in completed.stdout.decode("ascii", errors="replace").split():
            if line.isdigit():
                rtnval.append(int(line))
    return rtnval


def descendant_pids(pid: int) -> List[int]:
    """
        Every descendant of a process, children first.

        :param pid: The ancestor process id.

        :returns: The descendant process ids.
    """
    rtnval = []
    pending = [pid]
    while len(pending) > 0:
        parent = pending.pop(0)
        for child in child_pids(parent):
            if child not in rtnval:
                rtnval.append(child)
                pending.append(child)
    return rtnval


def pid_is_alive(pid: int) -> bool:
    """
        Tells whether a process (that is not our child, or has been reaped) still runs.

        :param pid: The process id.

        :returns: True if it runs.  A zombie counts as ended.
    """
    alive = False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            alive = True
        except ProcessLookupError:
            alive = False
        except PermissionError:
            alive = True

        if alive is True and os.path.isdir("/proc/self"):
            try:
                with open("/proc/{}/stat".format(pid), "r", encoding="utf-8", errors="replace") as stat_file:
                    stat_text = stat_file.read()
                state = stat_text[stat_text.rfind(")") + 2:].split()[0]
                if state == "Z":
                    alive = False
            except OSError:
                alive = False
    return alive


def signal_pid(pid: int, signal_number: int):
    """
        Sends a signal to a process that may already have ended.

        :param pid: The process id.
        :param signal_number: The signal.
    """
    try:
        os.kill(pid, signal_number)
    except (ProcessLookupError, PermissionError):
        # Already gone (or reused by a process that is not ours): nothing to stop.
        pass
    return


def wait_until(predicate: Callable[[], bool], timeout: float, interval: float = POLL_INTERVAL) -> bool:
    """
        Polls a condition until it holds or the timeout expires.

        :param predicate: The condition.
        :param timeout: The maximum number of seconds to wait.
        :param interval: The number of seconds between checks.

        :returns: True if the condition held in time.
    """
    deadline = time.monotonic() + timeout
    holds = predicate()
    while holds is False and time.monotonic() < deadline:
        time.sleep(interval)
        holds = predicate()
    return holds


def run_tool(arguments: Sequence[str], env: Optional[Dict[str, str]] = None, timeout: float = 60) -> str:
    """
        Runs an OpenSSH tool and returns its output.

        :param arguments: The command line.
        :param env: The environment, or ``None`` for this process's.
        :param timeout: The maximum number of seconds the tool may run.

        :returns: The combined output.
        :raises: OpenSshUnavailable when the tool fails.
    """
    try:
        completed = subprocess.run(list(arguments), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, env=env, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError) as run_err:
        raise OpenSshUnavailable("'{}' could not be run: {}".format(os.path.basename(arguments[0]), run_err)) from None

    output = completed.stdout.decode("utf-8", errors="replace")
    if completed.returncode != 0:
        err_msg = "'{}' failed with status {}: {}".format(os.path.basename(arguments[0]), completed.returncode,
                                                         redact_key_material(output))
        raise OpenSshUnavailable(err_msg)
    return output


def read_public_key_blob(public_key_path: str) -> bytes:
    """
        Reads the SSH wire-format blob of an OpenSSH public key file ('<type> <base64> <comment>').

        :param public_key_path: The '.pub' file.

        :returns: The key blob.
    """
    with open(public_key_path, "r", encoding="ascii") as key_file:
        fields = key_file.read().split()
    rtnval = base64.b64decode(fields[1])
    return rtnval


class OpenSshServer:
    """
        An unprivileged OpenSSH server on 127.0.0.1, for one test class.

        :param host_key_algorithms: The host key labels ('ed25519', 'ecdsa', 'rsa') whose algorithms sshd offers,
                                    in order; ``None`` offers all three.
        :param rekey_limit: sshd's 'RekeyLimit' data amount (for example '64K'), or ``None`` for the default.
        :param client_alive_interval: sshd's 'ClientAliveInterval' in seconds, or ``None`` for none.
        :param client_alive_count_max: sshd's 'ClientAliveCountMax'.
        :param log_level: sshd's 'LogLevel'.
        :param extra_host_keys: Labels of EXTRA_HOST_KEY_TYPES to generate as further host keys.
        :param host_key_algorithm_names: The exact 'HostKeyAlgorithms' names (for example ``["ssh-rsa"]``); when
                                         given they replace the algorithms of ``host_key_algorithms``.
        :param kex_algorithms: sshd's 'KexAlgorithms', or ``None`` for sshd's default.
        :param ciphers: sshd's 'Ciphers', or ``None`` for sshd's default.
        :param macs: sshd's 'MACs', or ``None`` for sshd's default.
        :param banner: The text of sshd's 'Banner' (sent before authentication), or ``None`` for none.
    """

    # The settings reconfigure() may change.
    RECONFIGURABLE = ("host_key_algorithm_names", "kex_algorithms", "ciphers", "macs", "banner", "rekey_limit")

    def __init__(self, host_key_algorithms: Optional[Sequence[str]] = None, rekey_limit: Optional[str] = None,
                 client_alive_interval: Optional[int] = None, client_alive_count_max: int = 3,
                 log_level: str = "VERBOSE", extra_host_keys: Sequence[str] = (),
                 host_key_algorithm_names: Optional[Sequence[str]] = None,
                 kex_algorithms: Optional[Sequence[str]] = None, ciphers: Optional[Sequence[str]] = None,
                 macs: Optional[Sequence[str]] = None, banner: Optional[str] = None):
        self.host_key_labels = tuple(host_key_algorithms) if host_key_algorithms is not None else tuple(KEY_TYPES)
        self.rekey_limit = rekey_limit
        self.client_alive_interval = client_alive_interval
        self.client_alive_count_max = client_alive_count_max
        self.log_level = log_level
        self.extra_host_keys = tuple(extra_host_keys)
        self.host_key_algorithm_names = host_key_algorithm_names
        self.kex_algorithms = kex_algorithms
        self.ciphers = ciphers
        self.macs = macs
        self.banner = banner

        self.username = current_username()
        self.home = current_home()
        self.sshd_path = None
        self.sshd_version = (0, 0)
        self.keygen_path = None
        self.workdir = None
        self.port = None
        self.process = None
        self.log_path = None
        self.config_path = None
        self.pid_path = None
        # The children of sshd that were still running when it stopped, after they were given time to exit.
        self.leftover_pids = []
        # False if the private directory could not be removed.
        self.workdir_removed = True
        self._log_file = None
        self._lock = threading.Lock()
        return

    # ------------------------------------------------------------------------------------------------------------
    # Paths and keys

    def path(self, *parts: str) -> str:
        """
            A path in the server's private directory.
        """
        rtnval = os.path.join(self.workdir, *parts)
        return rtnval

    def client_key_path(self, label: str) -> str:
        """
            The private key file of a generated client key ('ed25519', 'ecdsa', 'rsa').  All three are in the
            server's authorized_keys.
        """
        rtnval = self.path("keys", "client_{}".format(label))
        return rtnval

    def client_public_blob(self, label: str) -> bytes:
        """
            The public blob of a generated client key: a key of a given type that is NOT the server's host key.
        """
        rtnval = read_public_key_blob(self.client_key_path(label) + ".pub")
        return rtnval

    def host_key_blob(self, label: str) -> bytes:
        """
            The public blob of one of the server's host keys.
        """
        rtnval = read_public_key_blob(self.path("keys", "host_{}.pub".format(label)))
        return rtnval

    def generate_key(self, path: str, label: str):
        """
            Generates an unencrypted OpenSSH key pair with ssh-keygen.

            :param path: The private key file; the public key is written next to it with '.pub'.
            :param label: The key type label ('ed25519', 'ecdsa', 'rsa', or one of EXTRA_HOST_KEY_TYPES).
        """
        keygen_args, _ = KEY_TYPES[label] if label in KEY_TYPES else EXTRA_HOST_KEY_TYPES[label]
        arguments = [self.keygen_path, "-q"] + list(keygen_args) + ["-N", "", "-C", "ccai-test-" + label, "-f", path]
        run_tool(arguments)
        return

    @property
    def known_hosts_name(self) -> str:
        """
            The name the server is recorded under in known_hosts: '[127.0.0.1]:<port>'.
        """
        rtnval = "[{}]:{}".format(LOOPBACK_ADDRESS, self.port)
        return rtnval

    def write_known_hosts(self, labels: Sequence[str]) -> str:
        """
            Writes a known_hosts file in the private directory with the server's host keys of the given types.

            :param labels: The host key labels to record.

            :returns: The file path.
        """
        rtnval = self.path("known_hosts")
        lines = []
        for label in labels:
            with open(self.path("keys", "host_{}.pub".format(label)), "r", encoding="ascii") as key_file:
                fields = key_file.read().split()
            lines.append("{} {} {}".format(self.known_hosts_name, fields[0], fields[1]))
        with open(rtnval, "w", encoding="ascii") as known_hosts_file:
            known_hosts_file.write("\n".join(lines) + "\n")
        return rtnval

    def read_log(self) -> str:
        """
            The server's log so far ('sshd -e' writes it to stderr, which goes to a file).
        """
        rtnval = ""
        if self.log_path is not None and os.path.isfile(self.log_path):
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as log_file:
                rtnval = log_file.read()
        return rtnval

    def log_excerpt(self, max_lines: int = 30) -> str:
        """
            The last lines of the server's log, with key material removed, for skip reasons and failures.
        """
        lines = redact_key_material(self.read_log()).splitlines()
        rtnval = os.linesep.join(lines[-max_lines:])
        return rtnval

    # ------------------------------------------------------------------------------------------------------------
    # Start and stop

    def start(self):
        """
            Generates the keys and the configuration, starts sshd and waits until it answers with its SSH
            identification.

            :raises: OpenSshUnavailable, with the reason (and sshd's redacted log), when no server can be started.
        """
        self.sshd_path = find_sshd()
        if self.sshd_path is None:
            if os.name == "nt":
                raise OpenSshUnavailable("Windows: no OpenSSH server (sshd.exe) found; install the OpenSSH Server "
                                         "feature to run the OpenSSH test bed.")
            raise OpenSshUnavailable("sshd was not found on PATH or in {}.".format(", ".join(SSHD_CANDIDATE_PATHS)))

        self.keygen_path = find_openssh_tool("ssh-keygen", self.sshd_path)
        if self.keygen_path is None:
            raise OpenSshUnavailable("ssh-keygen was not found; it is needed to generate the test keys.")

        self.sshd_version = sshd_version(self.sshd_path)

        try:
            self.workdir = make_private_dir("ccs")
            os.mkdir(self.path("keys"), 0o700)
            os.mkdir(self.path("files"), 0o700)

            for label in KEY_TYPES:
                self.generate_key(self.path("keys", "host_{}".format(label)), label)
                self.generate_key(self.client_key_path(label), label)
            for label in self.extra_host_keys:
                self.generate_key(self.path("keys", "host_{}".format(label)), label)

            authorized_lines = []
            for label in KEY_TYPES:
                with open(self.client_key_path(label) + ".pub", "r", encoding="ascii") as key_file:
                    authorized_lines.append(key_file.read().strip())
            with open(self.path("authorized_keys"), "w", encoding="ascii") as authorized_file:
                authorized_file.write("\n".join(authorized_lines) + "\n")

            self.log_path = self.path("sshd.log")
            self.config_path = self.path("sshd_config")
            self.pid_path = self.path("sshd.pid")

            self._launch_on_a_free_port()

            if os.name == "nt":
                self._check_posix_shell()

        except BaseException:
            self.stop()
            raise
        return

    def _launch_on_a_free_port(self):
        """
            Writes the configuration for a free port, checks it and starts sshd, trying another port when the one
            picked was taken in the meantime.

            :raises: OpenSshUnavailable when sshd refuses the configuration or does not start.
        """
        last_error = None
        for _ in range(3):
            # The port is picked, released and handed to sshd; another process could take it in between, in which
            # case sshd fails to bind and a new port is tried.
            self.port = self._pick_free_port()
            self._write_config()
            self._check_config()
            try:
                self._launch()
                last_error = None
                break
            except OpenSshUnavailable as start_err:
                last_error = start_err
                address_in_use = "Address already in use" in self.read_log()
                self._stop_process()
                if address_in_use is False:
                    break

        if last_error is not None:
            raise last_error
        return

    def reconfigure(self, **settings):
        """
            Restarts sshd with changed settings (any of RECONFIGURABLE) and the same keys and files.  The port
            changes; clients connect to ``port`` afterwards.  Connections still open to the old sshd keep running
            until they end.

            :param settings: The settings to change, as keyword arguments of the constructor.

            :raises: OpenSshUnavailable when sshd refuses the new configuration or does not start; ValueError for a
                     setting that cannot be changed.
        """
        unknown = sorted(set(settings) - set(self.RECONFIGURABLE))
        if len(unknown) > 0:
            raise ValueError("These settings cannot be changed by reconfigure(): {}".format(unknown))
        with self._lock:
            self._stop_process()
            for name, value in settings.items():
                setattr(self, name, value)
            self._launch_on_a_free_port()
        return

    def offered_algorithms(self, query: str) -> List[str]:
        """
            :returns: The algorithms of a kind (``ssh -Q`` names: 'kex', 'HostKeyAlgorithms', 'cipher', 'mac') that
                      this OpenSSH build implements, from the ``ssh`` next to sshd; empty if it cannot be asked.
        """
        ssh_path = find_openssh_tool("ssh", self.sshd_path)
        rtnval = []
        if ssh_path is not None:
            completed = subprocess.run([ssh_path, "-Q", query], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, timeout=20, check=False)
            rtnval = completed.stdout.decode("ascii", errors="replace").split()
        return rtnval

    @staticmethod
    def _pick_free_port() -> int:
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((LOOPBACK_ADDRESS, 0))
            rtnval = probe.getsockname()[1]
        finally:
            probe.close()
        return rtnval

    def _write_config(self):
        """
            Writes sshd_config: loopback only, public keys only, our own keys and files only.
        """
        lines = [
            "# Generated by opensshfixture.py for one test class; removed when the class ends.",
            "ListenAddress {}:{}".format(LOOPBACK_ADDRESS, self.port),
            "AddressFamily inet",
        ]
        for label in tuple(KEY_TYPES) + self.extra_host_keys:
            lines.append("HostKey {}".format(self.path("keys", "host_{}".format(label))))

        host_key_algorithms = []
        for label in self.host_key_labels:
            host_key_algorithms.extend(HOST_KEY_ALGORITHMS[label])
        if self.host_key_algorithm_names is not None:
            host_key_algorithms = list(self.host_key_algorithm_names)

        accepted_option = "PubkeyAcceptedAlgorithms"
        if self.sshd_version < (8, 5):
            accepted_option = "PubkeyAcceptedKeyTypes"

        lines.extend([
            "HostKeyAlgorithms {}".format(",".join(host_key_algorithms)),
            "{} {}".format(accepted_option, ",".join(PUBKEY_ACCEPTED_ALGORITHMS)),
            "PidFile {}".format(self.pid_path),
            "AuthorizedKeysFile {}".format(self.path("authorized_keys")),
            "AuthenticationMethods publickey",
            "PubkeyAuthentication yes",
            "PasswordAuthentication no",
            "PermitEmptyPasswords no",
            "HostbasedAuthentication no",
            "UsePAM no",
            "StrictModes no",
            "PermitRootLogin no",
            "UseDNS no",
            "PrintMotd no",
            "PrintLastLog no",
            "PermitUserRC no",
            "PermitUserEnvironment no",
            "AcceptEnv {}*".format(ACCEPTED_ENV_PREFIX),
            "Subsystem sftp internal-sftp",
            "AllowTcpForwarding yes",
            "GatewayPorts no",
            "PermitTTY yes",
            "X11Forwarding no",
            "AllowAgentForwarding no",
            "AllowStreamLocalForwarding no",
            "PermitTunnel no",
            "MaxStartups 50:30:100",
            "LoginGraceTime 30",
            "LogLevel {}".format(self.log_level),
        ])

        if self.sshd_version >= (8, 7) or self.sshd_version == (0, 0):
            lines.append("KbdInteractiveAuthentication no")
        else:
            lines.append("ChallengeResponseAuthentication no")

        if self.sshd_version >= (9, 8):
            # The failed logins some tests make on purpose must not lock 127.0.0.1 out of the later tests.
            lines.append("PerSourcePenalties no")

        if self.rekey_limit is not None:
            lines.append("RekeyLimit {}".format(self.rekey_limit))

        if self.kex_algorithms is not None:
            lines.append("KexAlgorithms {}".format(",".join(self.kex_algorithms)))
        if self.ciphers is not None:
            lines.append("Ciphers {}".format(",".join(self.ciphers)))
        if self.macs is not None:
            lines.append("MACs {}".format(",".join(self.macs)))
        if self.banner is not None:
            banner_path = self.path("banner.txt")
            with open(banner_path, "w", encoding="utf-8", newline="") as banner_file:
                banner_file.write(self.banner)
            lines.append("Banner {}".format(banner_path))

        if self.client_alive_interval is not None:
            lines.append("ClientAliveInterval {}".format(self.client_alive_interval))
            lines.append("ClientAliveCountMax {}".format(self.client_alive_count_max))

        with open(self.config_path, "w", encoding="ascii") as config_file:
            config_file.write("\n".join(lines) + "\n")
        return

    def _check_config(self):
        """
            Runs 'sshd -t' so a configuration sshd refuses is reported as such.
        """
        try:
            completed = subprocess.run([self.sshd_path, "-t", "-f", self.config_path], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError) as run_err:
            raise OpenSshUnavailable("sshd could not be run: {}".format(run_err)) from None

        if completed.returncode != 0:
            output = redact_key_material(completed.stdout.decode("utf-8", errors="replace"))
            raise OpenSshUnavailable("sshd refused the generated configuration (sshd -t, status {}): {}".format(
                completed.returncode, output))
        return

    def _launch(self):
        """
            Starts sshd in the foreground and waits until it answers with an SSH identification string.
        """
        self._log_file = open(self.log_path, "ab")
        try:
            self.process = subprocess.Popen([self.sshd_path, "-D", "-e", "-f", self.config_path],
                                            stdin=subprocess.DEVNULL, stdout=self._log_file,
                                            stderr=subprocess.STDOUT, cwd=self.workdir)
        except OSError as start_err:
            raise OpenSshUnavailable("sshd could not be started: {}".format(start_err)) from None

        deadline = time.monotonic() + START_TIMEOUT
        ready = False
        while ready is False and time.monotonic() < deadline:
            if self.process.poll() is not None:
                break
            ready = self._answers_ssh()
            if ready is False:
                try:
                    # Waits on the process rather than sleeping blindly: an sshd that exits is seen at once.
                    self.process.wait(timeout=POLL_INTERVAL)
                except subprocess.TimeoutExpired:
                    pass

        if ready is False:
            status = self.process.poll()
            if status is None:
                headline = "sshd did not answer on {}:{} within {} seconds.".format(LOOPBACK_ADDRESS, self.port,
                                                                                    START_TIMEOUT)
            else:
                headline = "sshd exited with status {} while starting.".format(status)
            raise OpenSshUnavailable("{} sshd log:{}{}".format(headline, os.linesep, self.log_excerpt()))
        return

    def _answers_ssh(self) -> bool:
        """
            Tells whether sshd accepts a connection and sends its identification string.
        """
        rtnval = False
        try:
            with socket.create_connection((LOOPBACK_ADDRESS, self.port), timeout=2) as probe:
                probe.settimeout(2)
                banner = probe.recv(256)
                rtnval = banner.startswith(b"SSH-2.0-")
        except OSError:
            rtnval = False
        return rtnval

    def _check_posix_shell(self):
        """
            On Windows the tests need a POSIX login shell on the server; skip unless there is one.
        """
        client = SshClient()
        try:
            client.set_missing_host_key_policy(AutoAddPolicy())
            client.connect(LOOPBACK_ADDRESS, port=self.port, username=self.username,
                           key_filename=self.client_key_path("ed25519"), look_for_keys=False, allow_agent=False,
                           timeout=10, auth_timeout=20, channel_timeout=20)
            _, stdout, _ = ssh_execute_command(client, "echo $((40+2))", inactivity_timeout=20,
                                               inactivity_interval=0.05)
        except Exception as probe_err:
            raise OpenSshUnavailable("Windows: the OpenSSH server was found but could not be used: {}".format(
                probe_err)) from None
        finally:
            client.close()

        if stdout.strip() != "42":
            raise OpenSshUnavailable("Windows: the OpenSSH server's login shell is not a POSIX shell.")
        return

    def _stop_process(self):
        """
            Stops sshd and every process it started, and records the children that would not exit.
        """
        process = self.process
        self.process = None

        if process is not None:
            children = []
            if process.poll() is None:
                children = descendant_pids(process.pid)
                process.terminate()
                try:
                    process.wait(timeout=STOP_TIMEOUT)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=STOP_TIMEOUT)

            # The per-connection processes are not killed with the listener.  The tests close their clients
            # first, so these should end by themselves; any that does not is recorded and then killed.
            if len(children) > 0:
                still_running = []
                if wait_until(lambda: all(pid_is_alive(pid) is False for pid in children), STOP_TIMEOUT) is False:
                    still_running = [pid for pid in children if pid_is_alive(pid)]
                    for pid in still_running:
                        signal_pid(pid, KILL_SIGNAL)
                self.leftover_pids.extend(still_running)

        if self._log_file is not None:
            self._log_file.close()
            self._log_file = None
        return

    def stop(self):
        """
            Stops sshd and removes the private directory.  Safe to call more than once.
        """
        with self._lock:
            self._stop_process()

            # The pid file names the listener; it must be gone.
            if self.pid_path is not None and os.path.isfile(self.pid_path):
                try:
                    with open(self.pid_path, "r", encoding="ascii") as pid_file:
                        listener_pid = int(pid_file.read().strip() or "0")
                except (OSError, ValueError):
                    listener_pid = 0
                if listener_pid > 0 and pid_is_alive(listener_pid):
                    self.leftover_pids.append(listener_pid)
                    signal_pid(listener_pid, KILL_SIGNAL)

            if self.workdir is not None:
                shutil.rmtree(self.workdir, ignore_errors=True)
                if os.path.exists(self.workdir):
                    # A file sshd or a test left read-only; make it writable and try once more.
                    for root, dirs, _ in os.walk(self.workdir):
                        for name in dirs:
                            os.chmod(os.path.join(root, name), 0o700)
                    shutil.rmtree(self.workdir, ignore_errors=True)
                self.workdir_removed = not os.path.exists(self.workdir)
                self.workdir = None
        return


class SshAgentProcess:
    """
        A private ssh-agent on a short AF_UNIX socket in a private directory, holding one key.  It runs in the
        foreground ('-D') as our child, so stopping it cannot leave a daemon behind.

        :param sshd_path: The path of sshd, used to find the OpenSSH tools.
        :param key_path: The private key to add.
    """

    def __init__(self, sshd_path: Optional[str], key_path: str):
        self.sshd_path = sshd_path
        self.key_path = key_path
        self.workdir = None
        self.socket_path = None
        self.process = None
        return

    def start(self):
        """
            Starts the agent and adds the key.

            :raises: OpenSshUnavailable when ssh-agent / ssh-add are missing or fail.
        """
        agent_path = find_openssh_tool("ssh-agent", self.sshd_path)
        add_path = find_openssh_tool("ssh-add", self.sshd_path)
        if agent_path is None or add_path is None:
            raise OpenSshUnavailable("ssh-agent and ssh-add are needed for the agent test.")

        try:
            self.workdir = make_private_dir("cca")
            self.socket_path = os.path.join(self.workdir, "a.sock")
            if len(self.socket_path) > 100:
                raise OpenSshUnavailable("No temporary directory is short enough for an AF_UNIX socket.")

            self.process = subprocess.Popen([agent_path, "-D", "-a", self.socket_path], stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if wait_until(lambda: os.path.exists(self.socket_path) or self.process.poll() is not None,
                          START_TIMEOUT) is False or self.process.poll() is not None:
                raise OpenSshUnavailable("ssh-agent did not create its socket.")

            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "SSH_AUTH_SOCK": self.socket_path}
            run_tool([add_path, "-q", self.key_path], env=env)
        except BaseException:
            self.stop()
            raise
        return

    def stop(self):
        """
            Kills the agent and removes its directory.  Safe to call more than once.
        """
        process = self.process
        self.process = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=STOP_TIMEOUT)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=STOP_TIMEOUT)

        if self.workdir is not None:
            shutil.rmtree(self.workdir, ignore_errors=True)
            self.workdir = None
        return


class LoopbackEchoServer:
    """
        A TCP echo service on 127.0.0.1 and an ephemeral port, the far end of the port forwarding tests.
    """

    def __init__(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind((LOOPBACK_ADDRESS, 0))
        self.listener.listen(8)
        self.listener.settimeout(POLL_INTERVAL * 4)
        self.port = self.listener.getsockname()[1]
        self.running = True
        self.connections = []
        self.workers = []
        self.accept_thread = threading.Thread(target=self._accept_loop, name="echo-accept", daemon=True)
        self.accept_thread.start()
        return

    def _accept_loop(self):
        while self.running:
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            connection.settimeout(None)
            self.connections.append(connection)
            worker = threading.Thread(target=self._echo, args=(connection,), name="echo-worker", daemon=True)
            self.workers.append(worker)
            worker.start()
        return

    @staticmethod
    def _echo(connection: socket.socket):
        try:
            while True:
                data = connection.recv(65536)
                if len(data) == 0:
                    break
                connection.sendall(data)
        except OSError:
            # The test closed the connection, or the echo server is stopping.
            pass
        finally:
            connection.close()
        return

    def close(self):
        self.running = False
        try:
            self.listener.close()
        except OSError:
            pass
        for connection in list(self.connections):
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                connection.close()
            except OSError:
                pass
        self.accept_thread.join(timeout=5)
        for worker in self.workers:
            worker.join(timeout=5)
        return


def bounded_by(seconds: float):
    """
        Sets the number of seconds a test may run before it is reported as hung.
    """
    def decorate(test_method):
        test_method.ccai_test_timeout = seconds
        return test_method
    return decorate


def is_scope_monitor_timer(thread: threading.Thread) -> bool:
    """
        True for the timer of ccai.xmodules' process-wide ScopeMonitor.  SshBase.run_cmd enters a MonitoredScope,
        and the monitor's daemon timer (an unnamed threading.Timer) ends at its next tick after the last scope
        exits: up to SCOPE_MONITOR_INTERVAL (5 s) later, the same as THREAD_EXIT_GRACE, so on a slow runner it
        outlived the grace period (seen on the macOS gate).  It is shared by the process, not started by the test's
        clients, so it is not a leak of theirs.
    """
    function = getattr(thread, "function", None)
    owner = getattr(function, "__self__", None)
    rtnval = isinstance(thread, threading.Timer) and type(owner).__name__ == "ScopeMonitor"
    return rtnval


def _bounded(test_method):
    """
        Runs a test method in a worker thread, bounded by its timeout.  Afterwards the clients the test opened
        are closed and the threads it started must have ended.  A test that hangs, or that leaves threads
        running, fails inside the test method, so an expected failure (a P1 gap) still counts as one.
    """
    @functools.wraps(test_method)
    def run_bounded(self):
        timeout = getattr(test_method, "ccai_test_timeout", getattr(self, "TEST_TIMEOUT", DEFAULT_TEST_TIMEOUT))
        outcome = {}

        def body():
            try:
                test_method(self)
            except BaseException as test_err:
                outcome["error"] = test_err
            return

        runner = threading.Thread(target=body, name="ccai-test-" + test_method.__name__, daemon=True)
        runner.start()
        runner.join(timeout)

        hung = runner.is_alive()
        self.close_tracked()

        if hung is True:
            runner.join(THREAD_EXIT_GRACE * 2)
            still = "it ended once its clients were closed" if not runner.is_alive() else \
                "it was still blocked after its clients were closed"
            raise AssertionError("HUNG: {} did not finish within {} seconds; {}.".format(
                test_method.__name__, timeout, still))

        if "error" in outcome:
            # A failing test is checked for leftover threads too, so a gap that leaks is recorded as such.
            try:
                self.assert_no_threads_left(exclude=[runner])
            except AssertionError as leak:
                raise AssertionError("{} (after the test failed with {!r})".format(leak, outcome["error"])) \
                    from outcome["error"]
            raise outcome["error"]

        self.assert_no_threads_left(exclude=[runner])
        return

    return run_bounded


class OpenSshTestCase(unittest.TestCase):
    """
        The base class of the OpenSSH test bed tests: one sshd per class, a bounded run per test, and the clients
        a test opens closed (and checked for leftover threads) at its end.
    """

    # Keyword arguments for OpenSshServer.
    SERVER_OPTIONS = {}
    TEST_TIMEOUT = DEFAULT_TEST_TIMEOUT

    server = None

    def __init_subclass__(cls, **kwargs):
        # Every test method, including those a class takes from a mixin, runs bounded.
        super().__init_subclass__(**kwargs)
        for name in dir(cls):
            member = getattr(cls, name)
            if name.startswith("test") and callable(member) and not getattr(member, "ccai_bounded", False):
                wrapped = _bounded(member)
                wrapped.ccai_bounded = True
                setattr(cls, name, wrapped)
        return

    @classmethod
    def setUpClass(cls):
        server = OpenSshServer(**cls.SERVER_OPTIONS)
        # Runs even when setUpClass fails half way; stop() is safe to call twice.
        cls.addClassCleanup(server.stop)
        try:
            server.start()
        except OpenSshUnavailable as unavailable:
            raise unittest.SkipTest("OpenSSH test bed unavailable: {}".format(unavailable)) from None
        cls.server = server
        return

    @classmethod
    def tearDownClass(cls):
        server = cls.server
        cls.server = None
        if server is not None:
            server.stop()
            if len(server.leftover_pids) > 0:
                raise AssertionError("sshd processes were left running after the class ended (killed): {}".format(
                    server.leftover_pids))
            if getattr(server, "workdir_removed", True) is False:
                raise AssertionError("The test bed directory {} could not be removed.".format(server.workdir))
        return

    def setUp(self):
        self._threads_before = set(threading.enumerate())
        self._closers = []
        self.addCleanup(self.close_tracked)
        return

    # ------------------------------------------------------------------------------------------------------------
    # Resources

    def track(self, closer: Callable[[], object]):
        """
            Registers a callable that releases something the test opened; called at the end of the test.
        """
        self._closers.append(closer)
        return

    def close_tracked(self):
        """
            Calls the registered closers, newest first.  Errors are ignored: a close must not hide the result.
        """
        closers = self._closers
        self._closers = []
        for closer in reversed(closers):
            try:
                closer()
            except Exception:
                # The resource may already be closed or broken; the test's own result is what matters.
                pass
        return

    def assert_no_threads_left(self, exclude: Sequence[threading.Thread] = ()):
        """
            Fails if threads the test started are still running after its clients were closed.
        """
        def leftovers():
            return [thread for thread in threading.enumerate()
                    if thread not in self._threads_before and thread not in exclude and thread.is_alive()
                    and not is_scope_monitor_timer(thread)]

        wait_until(lambda: len(leftovers()) == 0, THREAD_EXIT_GRACE)
        remaining = leftovers()
        if len(remaining) > 0:
            names = ", ".join(sorted(thread.name for thread in remaining))
            raise AssertionError("LEAK: threads still running {} seconds after the clients were closed: {}".format(
                THREAD_EXIT_GRACE, names))
        return

    def new_client(self, policy=None) -> SshClient:
        """
            A new SshClient, closed at the end of the test.  The default host key policy trusts the server's key on
            first use; pass RejectPolicy() to test verification.
        """
        client = SshClient()
        client.set_missing_host_key_policy(policy if policy is not None else AutoAddPolicy())
        self.track(client.close)
        return client

    def connect(self, client: Optional[SshClient] = None, key_label: str = "ed25519", **kwargs) -> SshClient:
        """
            Connects a client to the test server as the current user with a generated client key.

            :param client: The client, or ``None`` for a new one with the trust-on-first-use policy.
            :param key_label: The client key to use ('ed25519', 'rsa', 'ecdsa'), or ``None`` for none.
            :param kwargs: More SshClient.connect() arguments.
        """
        if client is None:
            client = self.new_client()

        options = {
            "port": self.server.port,
            "username": self.server.username,
            "look_for_keys": False,
            "allow_agent": False,
            "timeout": 10,
            "auth_timeout": 20,
            "channel_timeout": 20,
        }
        if key_label is not None:
            options["key_filename"] = self.server.client_key_path(key_label)
        options.update(kwargs)
        client.connect(LOOPBACK_ADDRESS, **options)
        return client

    def execute(self, client: SshClient, command: str, **kwargs):
        """
            Runs a command with :func:`ssh_execute_command`, bounded and polling quickly.

            :returns: ``(status, stdout, stderr)``.
        """
        options = {"inactivity_timeout": 30, "inactivity_interval": 0.01, "chunk_size": 65536}
        options.update(kwargs)
        rtnval = ssh_execute_command(client, command, **options)
        return rtnval

    def use_private_home(self):
        """
            Points $HOME at an empty private directory for the rest of the test, so the high-level APIs that read
            ~/.ssh (known_hosts, default keys) see nothing of the real user's files.
        """
        home = self.server.path("home")
        if not os.path.isdir(home):
            os.mkdir(home, 0o700)
        patcher = mock.patch.dict(os.environ, {"HOME": home})
        patcher.start()
        self.track(patcher.stop)
        return

    def new_credential(self, key_label: Optional[str] = "ed25519", **kwargs) -> SshCredential:
        """
            An SshCredential for the current user with a generated client key file.
        """
        options = {"identifier": "openssh-test-bed", "categories": ["ssh"], "username": self.server.username}
        if key_label is not None:
            options["keyfile"] = self.server.client_key_path(key_label)
        options.update(kwargs)
        rtnval = SshCredential(**options)
        return rtnval

    def new_agent(self, credential: Optional[SshCredential] = None, **kwargs) -> SshAgent:
        """
            An :class:`SshAgent` for the test server that verifies its host key against a generated known_hosts
            file, with short timeouts.  $HOME is pointed at a private directory first.
        """
        self.use_private_home()
        if credential is None:
            credential = self.new_credential()
        options = {
            "port": self.server.port,
            "verify_host_keys": True,
            "known_hosts_path": self.server.write_known_hosts(self.server.host_key_labels),
            "aspects": AspectsCmd(connection_timeout=20, inactivity_timeout=30, inactivity_interval=0.05,
                                  completion_timeout=60, completion_interval=1, monitor_delay=60),
        }
        options.update(kwargs)
        rtnval = SshAgent(LOOPBACK_ADDRESS, credential, **options)
        return rtnval

    @staticmethod
    def read_channel(channel, timeout: float = 30, stderr: bool = False) -> bytes:
        """
            Reads one stream of a channel to its end.

            :raises: TimeoutError if the stream does not end in time.
        """
        data = bytearray()
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("The channel's {} did not end within {} seconds ({} bytes read).".format(
                    "stderr" if stderr else "stdout", timeout, len(data)))
            if stderr:
                chunk = channel.recv_stderr(65536, timeout=min(remaining, 1.0))
            else:
                chunk = channel.recv(65536, timeout=min(remaining, 1.0))
            if len(chunk) > 0:
                data.extend(chunk)
            elif channel.eof_received is True or channel.closed is True:
                # Drain anything that arrived together with the end of the stream.
                ready = channel.recv_stderr_ready() if stderr else channel.recv_ready()
                if not ready:
                    break
        rtnval = bytes(data)
        return rtnval

    @staticmethod
    def wait_for_exit(channel, timeout: float = 30):
        """
            Waits until the peer reported the command's exit status or signal, or closed the channel.

            :raises: TimeoutError if neither happens in time.
        """
        if wait_until(channel.exit_status_ready, timeout) is False:
            raise TimeoutError("No exit status within {} seconds.".format(timeout))
        return


__all__ = [
    "ACCEPTED_ENV_PREFIX",
    "LOOPBACK_ADDRESS",
    "LoopbackEchoServer",
    "OpenSshServer",
    "OpenSshTestCase",
    "OpenSshUnavailable",
    "SshAgentProcess",
    "current_home",
    "find_sshd",
    "make_private_dir",
    "redact_key_material",
    "bounded_by",
    "wait_until",
]
