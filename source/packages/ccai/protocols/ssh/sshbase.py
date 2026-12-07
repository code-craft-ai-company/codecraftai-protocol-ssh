"""
    .. module:: sshbase
    :platform: Darwin, Linux, Unix, Windows
    :synopsis: Module containing the :class:`SshBase` class.
    
    .. moduleauthor:: Myron Walker <myron.walker@gmail.com>
    
"""

__author__ = "Myron Walker"
__copyright__ = "Copyright 2025, Code Craft AI LLC"
__credits__ = []


from typing import Dict, Optional, Sequence, Union, Tuple

from ccai.xmodules.xlogging.enhancedloggers import getEnhancedLogger
import os
import socket
import stat
import threading
import time

from datetime import datetime, timedelta
from io import StringIO

from ccai.protocols.ssh.sshclient import SshClient, SshJumpedClient, AutoAddPolicy, RejectPolicy
from ccai.protocols.ssh.sshkeys import SshECDSAKey, SshRSAKey, SshEd25519Key
from ccai.protocols.ssh.sshconnection import SshChannel
from ccai.protocols.ssh.sshproxy import SshProxyCommand

from ccai.waiting.waitmodel import TimeoutContext

from ccai.errors.exceptions import ConfigurationError, AbstractMethodError, SemanticError

from ccai.aspects.aspectscmd import ActionPattern, AspectsCmd, LoggingPattern, DEFAULT_CMD_ASPECTS
from ccai.credentials.sshcredential import SshCredential
from ccai.interfaces.isystemcontext import ISystemContext
from ccai.xmodules.xformatting import indent_lines
from ccai.xmodules.xlogging.monitoredscope import MonitoredScope

from ccai.protocols.ssh.sshconst import (
    SshJumpParams,
    DEFAULT_SSH_TIMEOUT,
    DEFAULT_SSH_RETRY_INTERVAL,
    TEMPLATE_COMMAND_FAILURE,
    TEMPLATE_COMMAND_SUCCESS
)
from ccai.protocols.ssh.sshhelpers import (
    DEFAULT_OUTPUT_DECODE_ERRORS,
    primitive_directory_exists,
    primitive_file_exists,
    primitive_file_pull,
    primitive_file_push,
    primitive_list_directory,
    primitive_list_tree,
    redecode_output,
    sftp_list_directory,
    sftp_list_tree,
    create_redacted_input,
    ssh_execute_command
)

logger = getEnhancedLogger()


class SshBase(ISystemContext):
    """
        The :class:`SshBase` object provides for the sharing of state and fuctional patterns
        for APIs between the :class:`SshSession` object and the :class:`SshAgent`.
    """
    def __init__(self, host: str, primary_credential: SshCredential, users: Optional[Dict[str, SshCredential]] = None,
                 port: int = 22, jump: Union[str, SshJumpParams, None] = None, pty_params: Optional[dict] = None,
                 called_id: Optional[str]=None, look_for_keys: bool = False,
                 verify_host_keys: bool = True, known_hosts_path: Optional[str] = None,
                 allow_legacy_algorithms: bool = False, aspects: AspectsCmd = DEFAULT_CMD_ASPECTS):
        """
            Initialize the base SSH helper class.

            :param host: Target host to connect to.
            :param primary_credential: Primary credential for authentication.
            :param users: Optional dictionary of additional users.
            :param port: SSH port number.
            :param jump: Optional jump host: an :class:`SshJumpParams` (the connection to the target runs over
                         a "direct-tcpip" channel of an SSH connection to the jump host, whose host key is
                         verified with the same policy as the target's) or a 'ProxyCommand' command line (the
                         connection runs over the command's standard input and output; see
                         :class:`SshProxyCommand`).  ``None`` connects directly.
            :param pty_params: Optional PTY parameters for interactive sessions.
            :param called_id: Identifier used in logs.
            :param look_for_keys: If ``True`` search for SSH keys automatically.
            :param verify_host_keys: If ``True`` (default) the user's known_hosts file (and
                                     ``known_hosts_path`` when given) is loaded and an unknown
                                     host key is REJECTED (RejectPolicy). Pass ``False`` to
                                     auto-accept unknown host keys (AutoAddPolicy) for ephemeral
                                     lab devices; that does not protect against MITM.
            :param known_hosts_path: Optional known_hosts file to load in addition to the user's
                                     known_hosts when ``verify_host_keys`` is ``True``.
            :param allow_legacy_algorithms: If ``False`` (default) the legacy SHA-1 based SSH algorithms
                                            (diffie-hellman-group14-sha1, "ssh-rsa" host key and user key
                                            signatures, hmac-sha1) are not offered, and a server that
                                            supports nothing else is refused with a ProtocolError.  Pass
                                            ``True`` to offer them, after every SHA-2 algorithm, for an old
                                            server that cannot be upgraded.
            :param aspects: Default command aspects for operations.
        """
        if jump is not None and not isinstance(jump, (str, SshJumpParams)):
            errmsg = "The 'jump' for host '{}' must be an SshJumpParams or a ProxyCommand string, not '{}'.".format(
                host, type(jump).__name__)
            raise ConfigurationError(errmsg) from None
        if isinstance(jump, str) and len(jump.strip()) == 0:
            raise ConfigurationError("The ProxyCommand 'jump' for host '{}' is empty.".format(host)) from None
        if isinstance(jump, SshJumpParams):
            jump_cred = jump.credential
            if jump_cred is None or getattr(jump_cred, "username", None) is None:
                raise ConfigurationError("The jump host '{}' needs a credential with a username.".format(
                    jump.host)) from None

        self._host = host

        self._primary_credential = primary_credential
        self._username = primary_credential.username
        self._password = primary_credential.password
        self._keyfile = None
        if hasattr(primary_credential, "keyfile"):
            self._keyfile = primary_credential.keyfile
        self._keyraw = None
        if hasattr(primary_credential, "keyraw"):
            self._keyraw = primary_credential.keyraw
        self._keypasswd = None
        if hasattr(primary_credential, "keypasswd"):
            self._keypasswd = primary_credential.keypasswd
        self._allow_agent = None
        if hasattr(primary_credential, "allow_agent"):
            self._allow_agent = primary_credential.allow_agent
        self._primitive = None
        if hasattr(primary_credential, "primitive"):
            self._primitive = primary_credential.primitive

        self._users = users
        self._port = port
        self._jump = jump
        self._pty_params = pty_params
        self._called_id = called_id

        self._target_tag = host
        if self._called_id is not None:
            self._target_tag = "[{}]".format(called_id)
        
        self._look_for_keys = look_for_keys
        self._verify_host_keys = verify_host_keys
        self._known_hosts_path = None
        if known_hosts_path is not None:
            self._known_hosts_path = os.path.expanduser(os.path.expandvars(known_hosts_path))
            if not os.path.isfile(self._known_hosts_path):
                errmsg = "The known_hosts file '{}' passed as 'known_hosts_path' does not exist.".format(known_hosts_path)
                raise ConfigurationError(errmsg) from None
        self._allow_legacy_algorithms = allow_legacy_algorithms
        self._aspects = aspects

        self._ipaddr = socket.gethostbyname(self._host)

        self._user_lookup_table = {}
        self._group_lookup_table = {}

        if self._password is None and self._keyfile is None and self._keyraw is None and self._allow_agent is not True:
            raise ConfigurationError("SshAgent requires either a 'password', an identity 'keyfile', 'keyraw' or allow_agent=True be specified.") from None
        return

    @property
    def allow_legacy_algorithms(self) -> bool:
        """
            A value indicating if the legacy SHA-1 based SSH algorithms are offered (``True``) or not (``False``).
        """
        return self._allow_legacy_algorithms

    @property
    def aspects(self) -> AspectsCmd:
        """
            The logging, iteration and other aspects that have been assigned to be used with interacting with the remote SSH service.
        """
        return self._aspects

    @property
    def host(self) -> str:
        """
            The target SSH host machine.
        """
        return self._host

    @property
    def ipaddr(self) -> str:
        """
            The IP address that was found to be associated with the specified host machine.
        """
        return self._ipaddr

    @property
    def jump(self) -> Union[str, SshJumpParams, None]:
        """
            The jump host: an :class:`SshJumpParams`, a 'ProxyCommand' command line or ``None``.
        """
        return self._jump
    
    @property
    def known_hosts_path(self) -> Optional[str]:
        """
            The additional known_hosts file loaded when host keys are verified.
        """
        return self._known_hosts_path

    @property
    def look_for_keys(self):
        """
            A value indicating if paramiko should search for keys.
        """
        return self._look_for_keys

    @property
    def port(self) -> int:
        """
            The port to use for SSH communications.  The default is 22.
        """
        return self._port

    @property
    def primary_credential(self):
        """
            Returns the 'primary' user credential provided for this ssh client object.
        """
        return self._primary_credential

    @property
    def pty_params(self) -> dict:
        """
            A dictionary of parameters that are to be passed when getting a PTY when interacting with the remote SSH server.
        """
        return self._pty_params

    @property
    def users(self) -> Dict[str, SshCredential]:
        """
            A dictionary of roles and user credentials that can be used for interaction with the remote SSH server.
        """
        return self._users

    @property
    def verify_host_keys(self) -> bool:
        """
            A value indicating if unknown host keys are rejected (``True``) or auto-accepted (``False``).
        """
        return self._verify_host_keys

    def lookup_user_by_uid(self, uid: int, update: bool = True) -> Union[str, None]:
        """
            A helper method used to lookup cached user information by uid.

            :param uid: The uid of a user.
            :param update: A boolean indicating that the table should be updated if the uid is not found.

            :returns: The username associated with ``uid`` or ``None`` if not found.
        """
        username = None

        if uid in self._user_lookup_table:
            username = self._user_lookup_table[uid]
        elif update:
            status, stdout, _ = self.run_cmd("id -n -u %d" % uid)
            if status == 0:
                username = stdout.strip()
                self._user_lookup_table[uid] = username

        return username

    def lookup_group_by_gid(self, gid: int, update: bool = True) -> Union[str, None]:
        """
            A helper method used to lookup cached group information by gid.

            :param gid: The gid of a group.
            :param update: A boolean indicating that the table should be updated if the gid is not found.

            :returns: The name of the group associated with the group id or None.
        """
        grpname = None

        if gid in self._group_lookup_table:
            grpname = self._group_lookup_table[gid]
        elif update:
            status, stdout, _ = self.run_cmd("id -n -g %d" % gid)
            if status == 0:
                grpname = stdout.strip()
                self._group_lookup_table[gid] = grpname

        return grpname

    def reboot(self, aspects: Optional[AspectsCmd] = None):
        """
            Reboots the designated host by running the 'reboot' command on the host.
            
            ..note: This method is not a typical SSH functionality, but it was added so that
                    automatic reconnects can be implemented as required on session objects.

        """
        raise AbstractMethodError("SshBase.reboot must be overloaded by derived class '%s'." % type(self).__name__) from None

    def run_cmd(self, command: str, exp_status: Union[int, Sequence]=0, user: str = None, pty_params: dict = None, aspects: Optional[AspectsCmd] = None,
                *, stdin: Optional[str] = None) -> Tuple[int, str, str]:
        """
            Runs a command on the designated host using the specified parameters.

            :param command: The command to run.
            :param exp_status: An integer or sequence of integers that specify the set of expected status codes from the command.
            :param user: The registered name of the user role to use to lookup the credentials for running the command.
            :param pty_params: The pty parameters to use to request a PTY when running the command.
            :param aspects: The run aspects to use when running the command.
            :param stdin: Optional text written to the standard input of the command (UTF-8, exactly as given, so
                          add the trailing newline a program such as ``sudo -S`` expects); the write side of the
                          channel is then shut down so the command sees end-of-file.  Use it to pass a secret off
                          the command line.  It is never logged or shown in an error.  It needs an exec channel
                          without a PTY.

            :returns: The status, stderr and stdout from the command that was run.

            :raises SemanticError: When ``stdin`` is given for a command that runs with a PTY or in an interactive session.
        """
        raise AbstractMethodError("SshBase.run_cmd must be overloaded by derived class '%s'." % type(self).__name__) from None

    def verify_connectivity(self) -> bool:
        """
            Method that can be used to verify connectivity to the target computer.

            :returns: A boolean value indicating whether connectivity with the remote machine was successful.
        """
        vok = False

        hello_cmd = "echo Hello"
        status, stdout, _ = self.run_cmd(hello_cmd)
        if status == 0 and stdout.strip() == "Hello":
            vok = True

        return vok

    def _create_client(self, session_user: Optional[str] = None) -> SshClient:
        """
            Create an SSHClient to use for running commands and performing FTP operations.

            :param session_user: The user role and associated credentials to use when creating the SSHClient.

            :returns: An SSHClient object connected to the remote machine under the default or specified user credential.
        """
        cl_username = self._username
        cl_password = self._password
        cl_keyfile = self._keyfile
        cl_keyraw = self._keyraw
        cl_keypasswd = self._keypasswd
        cl_allow_agent = self._allow_agent

        now_time = datetime.now()
        begin_time = now_time
        end_time = begin_time + timedelta(seconds=self._aspects.connection_timeout)

        connection_interval = self._aspects.connection_interval
        allowed_connection_exceptions = self._aspects.allowed_connection_exceptions

        ssh_client = None
        while now_time < end_time:

            try:

                if session_user is not None:
                    if session_user not in self._users:
                        errmsg_list = [
                            "No credentials found for the specified user '%s'." % session_user
                        ]
                        errmsg = os.linesep.join(errmsg_list)
                        raise ConfigurationError(errmsg) from None

                    user_creds = self._users[session_user]

                    cl_username = user_creds.username
                    cl_password = user_creds.password
                    cl_keyfile = user_creds.keyfile
                    cl_keyraw = user_creds.keyraw
                    cl_keypasswd = user_creds.keypasswd
                    cl_allow_agent = user_creds.allow_agent

                    # Validate that required credentials are present
                    if cl_username is None:
                        raise ConfigurationError(f"Username is required for session user '{session_user}' but was not provided in user credentials.") from None
                    
                    # Ensure at least one authentication method is available
                    if cl_password is None and cl_keyfile is None and cl_keyraw is None and not cl_allow_agent:
                        raise ConfigurationError(f"Session user '{session_user}' requires either a 'password', an identity 'keyfile', 'keyraw' or allow_agent=True be specified.") from None

                pkey = None
                if cl_keyfile is not None:
                    pkey = self._load_key_file(cl_keyfile, cl_keypasswd)
                elif cl_keyraw is not None:
                    pkey = self._load_key(cl_keyraw, cl_keypasswd)

                # The host key is looked up under the address connected to and under the configured host name,
                # which is the name a known_hosts file normally records.
                connect_options = {
                    "port": self._port, "username": cl_username, "password": cl_password, "pkey": pkey,
                    "allow_agent": cl_allow_agent, "look_for_keys": self._look_for_keys,
                    "host_key_aliases": [self._host], "allow_legacy_algorithms": self._allow_legacy_algorithms,
                }

                if isinstance(self._jump, SshJumpParams):
                    # Connect to the jump host first (its host key verified with the same policy) and run the
                    # connection to the target over a 'direct-tcpip' channel; the returned client owns the jump
                    # client and closes it.
                    jump_client = self._create_jump_client(self._jump)
                    try:
                        jump_channel = jump_client.get_transport().open_channel(
                            "direct-tcpip", (self._host, self._port), ("127.0.0.1", 0),
                            timeout=self._aspects.connection_timeout)
                    except BaseException:
                        jump_client.close()
                        raise
                    ssh_client = SshJumpedClient(jump_client)
                    self._apply_host_key_policy(ssh_client)
                    ssh_client.connect(self._ipaddr, sock=jump_channel, **connect_options)
                elif self._jump is not None:
                    # An explicit ProxyCommand: the connection runs over the command's stdin / stdout.
                    ssh_client = SshClient()
                    self._apply_host_key_policy(ssh_client)
                    proxy = SshProxyCommand(self._jump, peer_name=(self._host, self._port))
                    try:
                        ssh_client.connect(self._ipaddr, sock=proxy, **connect_options)
                    except BaseException:
                        proxy.close()
                        raise
                else:
                    ssh_client = SshClient()
                    self._apply_host_key_policy(ssh_client)
                    ssh_client.connect(self._ipaddr, **connect_options)

                break

            except BaseException as cerr:
                # Clean up the failed ssh_client before handling the exception
                if ssh_client is not None:
                    try:
                        ssh_client.close()
                    except Exception:
                        pass  # Ignore errors when closing failed client
                    ssh_client = None
                    
                extype = type(cerr)

                if len(allowed_connection_exceptions) > 0 and extype in allowed_connection_exceptions:
                    errmsg = f"SSH connection attempt failed for host={self._ipaddr} begin={begin_time} end={end_time} now={now_time}."
                    logger.error(errmsg)

                    now_time = datetime.now()
                    if now_time > end_time:
                        raise ConnectionError(errmsg) from cerr
                    else:
                        time.sleep(connection_interval)
                else:
                    raise # If the exception we got is not an allowed type, re-raise it

        # Ensure we have a valid connection before returning
        if ssh_client is None:
            errmsg = f"Failed to establish SSH connection to {self._ipaddr} within {self._aspects.connection_timeout} seconds."
            raise ConnectionError(errmsg)

        return ssh_client

    def _create_jump_client(self, jump: SshJumpParams) -> SshClient:
        """
            Creates an :class:`SshClient` connected to the jump host described by ``jump``, with the same host key
            policy (known_hosts files, reject or explicit auto-add) as the connection to the target.

            :param jump: The jump host and its credential.

            :returns: The connected client.
            :raises: Whatever :meth:`SshClient.connect` raises; ConfigurationError for an unusable credential.
        """
        jump_cred = jump.credential

        jump_password = getattr(jump_cred, "password", None)
        jump_keyfile = getattr(jump_cred, "keyfile", None)
        jump_keyraw = getattr(jump_cred, "keyraw", None)
        jump_keypasswd = getattr(jump_cred, "keypasswd", None)
        jump_allow_agent = getattr(jump_cred, "allow_agent", None)

        if jump_password is None and jump_keyfile is None and jump_keyraw is None and jump_allow_agent is not True:
            raise ConfigurationError("The jump host '{}' credential needs a 'password', a 'keyfile', 'keyraw' or "
                                     "allow_agent=True.".format(jump.host)) from None

        pkey = None
        if jump_keyfile is not None:
            pkey = self._load_key_file(jump_keyfile, jump_keypasswd)
        elif jump_keyraw is not None:
            pkey = self._load_key(jump_keyraw, jump_keypasswd)

        jump_client = SshClient()
        self._apply_host_key_policy(jump_client)
        try:
            jump_client.connect(socket.gethostbyname(jump.host), port=jump.port, username=jump_cred.username,
                                password=jump_password, pkey=pkey, allow_agent=jump_allow_agent,
                                look_for_keys=self._look_for_keys, host_key_aliases=[jump.host],
                                timeout=self._aspects.connection_timeout,
                                allow_legacy_algorithms=self._allow_legacy_algorithms)
        except BaseException:
            jump_client.close()
            raise

        return jump_client

    def _apply_host_key_policy(self, ssh_client: SshClient):
        """
            Applies the host key verification settings of this object to an SshClient.

            :param ssh_client: The :class:`SshClient` to configure before it connects.
        """
        if self._verify_host_keys:
            # Verify against the known_hosts files and reject unknown keys.
            ssh_client.load_system_host_keys()
            if self._known_hosts_path is not None:
                ssh_client.load_host_keys(self._known_hosts_path)
            ssh_client.set_missing_host_key_policy(RejectPolicy())
        else:
            # Explicit opt-out: auto-accept unknown host keys (convenient for ephemeral
            # lab devices; does NOT protect against MITM).
            ssh_client.set_missing_host_key_policy(AutoAddPolicy())
        return

    def _apply_decode_errors(self, stdout: str, stderr: str, aspects: AspectsCmd) -> Tuple[str, str]:
        """
            Applies the output decode error handler selected by the aspects.  The SSH helpers decode
            with 'surrogateescape', which keeps undecodable bytes, so the conversion is lossless.

            :param stdout: The standard output of the command.
            :param stderr: The error output of the command.
            :param aspects: The aspects of the call; ``aspects.decode_errors`` selects the handler.  Aspects
                            from an interop release without that setting use the default.

            :returns: The standard output and error output decoded with the selected handler.
        """
        decode_errors = getattr(aspects, "decode_errors", DEFAULT_OUTPUT_DECODE_ERRORS)
        stdout = redecode_output(stdout, decode_errors)
        stderr = redecode_output(stderr, decode_errors)
        return stdout, stderr

    def _directory(self, ssh_client: SshClient, root_dir: str) -> dict:
        """
            Private method that creates a directory listing for the folder.

            :param ssh_client: The SSHClient to use to for geting a list tree.
            :param root_dir: The directory to scan when creating the tree.

            :returns: A dictionary that contains information about the items in the target directory.
        """
        dir_info = {}

        if not self._primitive:
            # transport = ssh_client.get_transport()
    
            sftp = ssh_client.open_sftp()
            try:
                dir_info = sftp_list_directory(sftp, root_dir, self.lookup_user_by_uid, self.lookup_group_by_gid)
            finally:
                sftp.close()
            
        else:
            dir_info = primitive_list_directory(ssh_client, root_dir)

        return dir_info

    def _directory_exists(self, ssh_client: SshClient, remotedir: str) -> bool:
        """
            Private helper method used to check if the remote directory exists.
        """
        exists = False

        if not self._primitive:
            # transport = ssh_client.get_transport()
        
            sftp = ssh_client.open_sftp()
            try:
                fsresult = sftp.stat(remotedir)
                if stat.S_ISDIR(fsresult.st_mode):
                    exists = True
            except (FileNotFoundError, IOError):
                exists = False
            finally:
                sftp.close()

        else:
            exists = primitive_directory_exists(ssh_client, remotedir)

        return exists

    def _directory_tree(self, ssh_client: SshClient, root_dir: str, depth: int = 1) -> dict:
        """
            Private method that creates a directory tree for the folder.

            :param ssh_client: The SSHClient to use to for geting a list tree.
            :param root_dir: The root directory to scan when creating the tree.
            :param depth: The depth to scan to

            :returns: A dictionary with a tree of information about the directory tree found on the remote system.
        """
        dir_info = {}

        if not self._primitive:
            # transport = ssh_client.get_transport()

            sftp = ssh_client.open_sftp()
            try:
                dir_info = sftp_list_tree(sftp, root_dir, self.lookup_user_by_uid, self.lookup_group_by_gid, max_depth=depth)
            finally:
                sftp.close()

        else:
            dir_info = primitive_list_tree(ssh_client, root_dir, max_depth=depth)

        return dir_info

    def _get_home_directory(self, aspects: Optional[AspectsCmd] = None) -> str:
        """
            Private method that handles the getting of the home directory for the credential account from a remote machine.

            :param aspects: The run aspects to use when running the command.

            :returns: The remote home directory
        """
        home_dir = None

        home_cmd = 'echo "$HOME"'
        status, stdout, stderr = self.run_cmd(home_cmd, aspects=aspects)
        if status == 0:
            home_dir = stdout.strip()
        
        return home_dir

    def _log_command_result(self, command: str, status: int, stdout: str, stderr: str, exp_status: Union[int, Sequence[int]], logging_pattern: LoggingPattern):
        """
            Private method that handles the logging of command results based on the expected status and logging pattern
            specified.

            :param command: The command that was run.
            :param status: The status code returned from running the command.
            :param stdout: The contents of the standard output from running the command.
            :param stderr: The contents of the error output from running the command.
            :param exp_status: The status code or possible status codes that was expected to be returned from running the command.
            :param logging_pattern: The result logging pattern (LoggingPattern) to use when logging.
        """
        # pylint: disable=no-self-use

        tgt_tag = ""
        if self._target_tag is not None:
            tgt_tag = self._target_tag

        if isinstance(exp_status, int):
            if status == exp_status:
                if logging_pattern == LoggingPattern.ALL_RESULTS or logging_pattern == LoggingPattern.SUCCESS_ONLY:
                    logger.info(TEMPLATE_COMMAND_SUCCESS % (tgt_tag, command, stdout, stderr) )
        else:
            if status in exp_status:
                if logging_pattern == LoggingPattern.ALL_RESULTS or logging_pattern == LoggingPattern.SUCCESS_ONLY:
                    logger.info(TEMPLATE_COMMAND_SUCCESS % (tgt_tag, command, stdout, stderr))
            else:
                if logging_pattern == LoggingPattern.ALL_RESULTS or logging_pattern == LoggingPattern.FAILURE_ONLY:
                    logger.error(TEMPLATE_COMMAND_FAILURE % (tgt_tag, command, stdout, stderr))

        return

    def _run_cmd(self, ssh_runner: Union[SshClient, SshChannel], command: str, exp_status: Union[int, Sequence]=0, user: str = None, pty_params: dict = None, aspects: Optional[AspectsCmd] = None,
                 *, stdin: Optional[str] = None) -> Tuple[int, str, str]:
        """
            Private method that handles the running commands in a generic way so the logic and run pattern code can be shared between agent and session objects.

            :param ssh_runner: A :class:`paramiko.SSHClient` or :class:`paramiko.Channel` object that can be used to run a command on a remote machine.
            :param command: The command that is to be run.
            :param exp_status: The status code or a sequence of possible status codes that are expected to be returned from running the command.
            :param user: The role name of the user account to utilize when looking up the credentials used to connect to the remote host.
            :param pty_params: A dictionary of parameters that are passed to paramiko to get a pty when running commands.
            :param aspects: The run aspects to use when running the command.
            :param stdin: Optional text written to the standard input of the command, then end-of-file.  It is written
                          again on every attempt of a repeating action pattern and is never logged.

            :returns: The status, stderr and stdout from the command that was run.

            :raises SemanticError: When ``stdin`` is given for a command that runs with a PTY or in an interactive session.
        """
        # Go through the overrides and if they are not passed use the agent defaults.
        if pty_params is None:
            pty_params = self._pty_params

        if aspects is None:
            aspects = self._aspects

        # Refuse stdin before anything is sent where it cannot reach the command's standard input.
        self._check_stdin_usable(stdin, pty_params)

        if user is not None:
            if self._users is None:
                errmsg = "In order to pass a 'user' parameter, you must create the SSHAgent with a 'users' parameter with a dictionary of user credentials."
                raise ConfigurationError(errmsg) from None
            if user not in self._users:
                errmsg = "The specified 'user=%s' was not found in the users credentials provided to SSHAgent." % user
                raise ConfigurationError(errmsg) from None

        completion_toctx = TimeoutContext(aspects.completion_timeout, aspects.completion_interval)
        
        inactivity_timeout = aspects.inactivity_timeout
        inactivity_interval = aspects.inactivity_interval
        monitor_delay = aspects.monitor_delay
        logging_pattern = aspects.logging_pattern

        # The stdin argument is only passed when it is given, so overrides of '_ssh_execute_command' written
        # before it existed keep working for every call that does not use it.
        exec_kwargs = {
            "pty_params": pty_params,
            "inactivity_timeout": inactivity_timeout,
            "inactivity_interval": inactivity_interval
        }
        if stdin is not None:
            exec_kwargs["stdin"] = stdin

        status, stdout, stderr = None, None, None

        this_thr = threading.current_thread()
        monmsg= "Thread failed to exit monitored scope. thid=%s thname=%s cmd=%s" % (this_thr.ident, this_thr.name, command)

        # Run the command using the SINGULAR pattern, we run it once and then return the result
        if aspects.action_pattern == ActionPattern.SINGLE_CALL:

            # Setup a monitored scope for the call to the remote device in case of timeout failure
            with MonitoredScope("RUNCMD-SINGULAR", monmsg, completion_toctx, notify_delay=monitor_delay) as _:

                status, stdout, stderr = self._ssh_execute_command(ssh_runner, command, **exec_kwargs)

            stdout, stderr = self._apply_decode_errors(stdout, stderr, aspects)
            self._log_command_result(command, status, stdout, stderr, exp_status, logging_pattern)

        # DO_UNTIL_SUCCESS, run the command until we get a successful expected result or a completion timeout has occured
        elif aspects.action_pattern == ActionPattern.DO_UNTIL_SUCCESS:

            completion_toctx.mark_begin()

            while True:

                # Setup a monitored scope for the call to the remote device in case of timeout failure
                with MonitoredScope("RUNCMD-DO_UNTIL_SUCCESS", monmsg, completion_toctx, notify_delay=monitor_delay) as _:
                    status, stdout, stderr = self._ssh_execute_command(ssh_runner, command, **exec_kwargs)

                stdout, stderr = self._apply_decode_errors(stdout, stderr, aspects)
                self._log_command_result(command, status, stdout, stderr, exp_status, logging_pattern)

                if isinstance(exp_status, int):
                    if status == exp_status:
                        break
                elif status in exp_status:
                    break

                if completion_toctx.final_attempt:
                    what_for="command success"
                    details = [
                        "CMD: %s" % command,
                        "STDOUT:",
                        indent_lines(stdout, 1),
                        "STDERR:",
                        indent_lines(stderr, 1),
                    ]
                    toerr = completion_toctx.create_timeout(what_for=what_for, detail=details)
                    raise toerr

                elif not completion_toctx.should_continue():
                    completion_toctx.mark_final_attempt()

                time.sleep(completion_toctx.interval)

        # DO_WHILE_SUCCESS, run the command while it is succeeds or a completion timeout has occured
        elif aspects.action_pattern == ActionPattern.DO_WHILE_SUCCESS:

            completion_toctx.mark_begin()

            while True:

                with MonitoredScope("RUNCMD-DO_WHILE_SUCCESS", monmsg, completion_toctx, notify_delay=monitor_delay) as _:
                    status, stdout, stderr = self._ssh_execute_command(ssh_runner, command, **exec_kwargs)

                stdout, stderr = self._apply_decode_errors(stdout, stderr, aspects)
                self._log_command_result(command, status, stdout, stderr, exp_status, logging_pattern)

                if isinstance(exp_status, int):
                    if status != exp_status:
                        break
                elif status not in exp_status:
                    break

                if completion_toctx.final_attempt:
                    what_for="command continued to succeed"
                    details = [
                        "CMD: %s" % command,
                        "STDOUT:",
                        indent_lines(stdout, 1),
                        "STDERR:",
                        indent_lines(stderr, 1),
                    ]
                    toerr = completion_toctx.create_timeout(what_for=what_for, detail=details)
                    raise toerr

                elif not completion_toctx.should_continue():
                    completion_toctx.mark_final_attempt()

                time.sleep(completion_toctx.interval)

        elif aspects.action_pattern == ActionPattern.SINGLE_CONNECTED_CALL or aspects.action_pattern == ActionPattern.DO_UNTIL_CONNECTION_FAILURE:
            errmsg = "SshAgent and SshSession currently do not support the SINGLE_CONNECTED_CALL or DO_UNTIL_CONNECTION_FAILURE action patterns."
            raise SemanticError(errmsg) from None
        else:
            errmsg = "SshBase: Unknown ActionPattern encountered. action_pattern={}".format(aspects.action_pattern)
            raise SemanticError(errmsg) from None

        return status, stdout, stderr

    def _file_exists(self, ssh_client: SshClient, remotepath: str) -> bool:
        """
            Private helper method used to check if the remote file exists.
        """
        exists = False

        if not self._primitive:
            # transport = ssh_client.get_transport()

            sftp = ssh_client.open_sftp()
            try:
                fsresult = sftp.stat(remotepath)
                if stat.S_ISREG(fsresult.st_mode):
                    exists = True
            except (FileNotFoundError, IOError):
                exists = False
            finally:
                sftp.close()
        else:
            exists = primitive_file_exists(ssh_client, remotepath)

        return exists

    def _file_pull(self, ssh_client: SshClient, remotepath: str, localpath: str):
        """
            Private helper method used to pull a remote file to a local file path.
        """
        if not self._primitive:
            # transport = ssh_client.get_transport()
            
            sftp = ssh_client.open_sftp()
            try:
                sftp.get(remotepath, localpath)
            finally:
                sftp.close()

        else:
            primitive_file_pull(ssh_client, remotepath, localpath)

        return

    def _file_push(self, ssh_client: SshClient, localpath: str, remotepath: str):
        """
            Private helper method used to push a local file to a remote file path.
        """
        if not self._primitive:
            # transport = ssh_client.get_transport()
            
            sftp = ssh_client.open_sftp()
            try:
                sftp.put(localpath, remotepath)
            finally:
                sftp.close()
            
        else:
            primitive_file_push(ssh_client, localpath, remotepath)

        return

    def _get_supported_key_types(self) -> list[Tuple[str, type]]:
        """
            Build a list of supported SSH key types in preference order.

            :returns: A list of tuples containing key type labels and classes.
        """
        preferred_key_types = [
            ("RSA", SshRSAKey),
            ("Ed25519", SshEd25519Key),
            ("ECDSA", SshECDSAKey)
        ]

        key_types: list[Tuple[str, type]] = []
        for key_name, key_type in preferred_key_types:
            if key_type is not None:
                key_types.append((key_name, key_type))

        return key_types

    def _load_key(self, keyraw: str, keypasswd: str):
        """
            Load a private key from raw text.

            :param keyraw: Raw private key content.
            :param keypasswd: Password protecting the key.

            :returns: Loaded SSH key object.
        """
        keybuffer = StringIO(keyraw)

        # Try different key types in order of common usage
        key_types = self._get_supported_key_types()
        if not key_types:
            raise ConfigurationError("ERROR: No supported private key formats are available.")
        
        for _, key_type in key_types:
            try:
                keybuffer.seek(0)  # Reset buffer position for each attempt
                pkey = key_type.from_private_key(keybuffer, password=keypasswd)
                return pkey
            except Exception:
                continue
        
        attempted_formats = ", ".join(name for name, _ in key_types)
        errmsg = f"ERROR: Unable to load private key from raw content. Tried {attempted_formats} formats."
        raise ConfigurationError(errmsg)

    def _load_key_file(self, keyfile: str, keypasswd: str):
        """
            Load a private key from a file path.

            :param keyfile: Path to the key file.
            :param keypasswd: Password protecting the key.

            :returns: Loaded SSH key object.
        """
        keyfile = os.path.expanduser(os.path.expandvars(keyfile))

        # Try different key types in order of common usage
        key_types = self._get_supported_key_types()
        if not key_types:
            raise ConfigurationError("ERROR: No supported private key formats are available.")
        
        for _, key_type in key_types:
            try:
                pkey = key_type.from_private_key_file(keyfile, password=keypasswd)
                return pkey
            except Exception:
                continue
        
        attempted_formats = ", ".join(name for name, _ in key_types)
        errmsg = f"ERROR: Unable to load private keyfile={keyfile}. Tried {attempted_formats} formats."
        raise ConfigurationError(errmsg)

    def _ssh_execute_command(self, ssh_runner, command: str, pty_params=None, inactivity_timeout: float=DEFAULT_SSH_TIMEOUT, inactivity_interval: float=DEFAULT_SSH_RETRY_INTERVAL, chunk_size: int=1024,
                             *, stdin: Optional[str] = None) -> Tuple[int, str, str]: # pylint: disable=no-self-use
        """
            Private helper method used to route the command running parameters to the correct routine based on whether the command is being run interactively
            through a session or is a single run command from an SshAgent.

            :param ssh_runner: A :class:`SshClient` or :class:`SshChannel` object that can be used to run a command on a remote machine.
            :param command: The command that is to be run.
            :param pty_params: A dictionary of parameters that are passed to paramiko to get a pty when running commands.
            :param inactivity_timeout: A timeout for inactivity between the local machine and remote machine.
            :param inactivity_interval: The interval to wait between attempts to interact or read from the remote machine.
            :param chunk_size: The size of the buffer to use when reading results from the remote machine.
            :param stdin: Optional text written to the standard input of the command, followed by end-of-file.
        """
        exec_kwargs = {
            "pty_params": pty_params,
            "inactivity_timeout": inactivity_timeout,
            "inactivity_interval": inactivity_interval,
            "chunk_size": chunk_size
        }
        if stdin is not None:
            exec_kwargs["input"] = create_redacted_input(stdin)

        status, stdout, stderr = ssh_execute_command(ssh_runner, command, **exec_kwargs)
        return status, stdout, stderr

    def _check_stdin_usable(self, stdin: Optional[str], pty_params: Optional[dict]):
        """
            Checks that text for the standard input of a command can be delivered.  It is written to an exec channel
            and followed by end-of-file.  On a PTY the terminal echoes it back into the output and end-of-file never
            reaches the command, so that combination is refused instead of being ignored.

            :param stdin: The text for the standard input of the command, or ``None``.
            :param pty_params: The PTY parameters the command would run with, after the defaults were applied.

            :raises SemanticError: When ``stdin`` is not a ``str`` or the command would run with a PTY.
        """
        if stdin is not None:
            if not isinstance(stdin, str):
                errmsg = "The 'stdin' parameter of run_cmd must be a 'str', not '{}'.".format(type(stdin).__name__)
                raise SemanticError(errmsg) from None

            if pty_params is not None:
                errmsg_lines = [
                    "The 'stdin' parameter of run_cmd cannot be used with a PTY ('pty_params' given to the call or to the agent/session).",
                    "The terminal would echo the input into the output and the command would never see end-of-file.",
                    "Run the command without 'pty_params' to pass it 'stdin'."
                ]
                errmsg = os.linesep.join(errmsg_lines)
                raise SemanticError(errmsg) from None

        return
