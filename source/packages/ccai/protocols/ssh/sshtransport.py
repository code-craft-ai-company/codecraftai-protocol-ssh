import socket
import threading
import time
import logging
import struct
import os
import hashlib
from typing import Optional
from cryptography.hazmat.primitives import constant_time, hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import dh, ec, rsa, ed25519, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

from ccai.errors.exceptions import ConfigurationError, ProtocolError, SemanticError

from ccai.protocols.ssh import sshconstants
from ccai.protocols.ssh.sshpacket import SshPacket
from ccai.protocols.ssh.sshkeys import ECDSA_KEY_TYPES, SshRSAKey, SshEd25519Key, public_key_from_blob

# Setup logger
logger = logging.getLogger(__name__)

# The largest 'packet_length' accepted from the peer.  RFC 4253 section 6.1 only requires 35000 byte packets to be
# supported; OpenSSH uses this same 256 KiB limit.  The length field is read before the packet's MAC can be
# checked, so without a bound any peer (or anyone able to flip bits on the path) could make the client buffer
# up to 4 GiB.
MAX_PACKET_LENGTH = 256 * 1024

# RFC 4253 section 4.2: the identification string, including its CR LF, is at most 255 characters.
MAX_VERSION_LINE_LENGTH = 255

# The client role reads the lines a server may send before its identification string (RFC 4253 section 4.2).
# Like OpenSSH (SSH_MAX_BANNER_LEN, SSH_MAX_PRE_BANNER_LINES) each line and their number are bounded, so a peer
# that never sends a line end, or sends lines forever, cannot make the client buffer without limit.
MAX_PRE_VERSION_LINE_LENGTH = 8192
MAX_PRE_VERSION_LINES = 1024

# RFC 4253 section 6: every packet carries at least four bytes of random padding.
MIN_PADDING_LENGTH = 4

# The key exchange methods, most preferred first, and the hash each one uses for the exchange hash and the key
# derivation (RFC 8731 for curve25519-sha256, RFC 5656 for ecdh-sha2-nistp*, RFC 8268 for the
# diffie-hellman-group14/16 SHA-2 methods).
KEX_CURVE25519_SHA256 = "curve25519-sha256"
KEX_CURVE25519_SHA256_LIBSSH = "curve25519-sha256@libssh.org"
KEX_ECDH_NISTP256 = "ecdh-sha2-nistp256"
KEX_ECDH_NISTP384 = "ecdh-sha2-nistp384"
KEX_ECDH_NISTP521 = "ecdh-sha2-nistp521"
KEX_DH_GROUP16_SHA512 = "diffie-hellman-group16-sha512"
KEX_DH_GROUP14_SHA256 = "diffie-hellman-group14-sha256"
KEX_DH_GROUP14_SHA1 = "diffie-hellman-group14-sha1"

KEX_ALGORITHM_HASHES = {
    KEX_CURVE25519_SHA256: "sha256",
    KEX_CURVE25519_SHA256_LIBSSH: "sha256",
    KEX_ECDH_NISTP256: "sha256",
    KEX_ECDH_NISTP384: "sha384",
    KEX_ECDH_NISTP521: "sha512",
    KEX_DH_GROUP16_SHA512: "sha512",
    KEX_DH_GROUP14_SHA256: "sha256",
    KEX_DH_GROUP14_SHA1: "sha1",
}

# The elliptic curve methods.  All of them exchange the ephemeral public keys Q_C and Q_S as strings
# (SSH_MSG_KEX_ECDH_INIT / SSH_MSG_KEX_ECDH_REPLY, RFC 5656 section 4); curve25519 uses raw 32 byte keys
# (RFC 8731), the NIST curves SEC1 uncompressed points.
KEX_CURVE25519_ALGORITHMS = (KEX_CURVE25519_SHA256, KEX_CURVE25519_SHA256_LIBSSH)
KEX_NIST_ECDH_CURVES = {
    KEX_ECDH_NISTP256: ec.SECP256R1,
    KEX_ECDH_NISTP384: ec.SECP384R1,
    KEX_ECDH_NISTP521: ec.SECP521R1,
}
KEX_ECDH_ALGORITHMS = KEX_CURVE25519_ALGORITHMS + tuple(KEX_NIST_ECDH_CURVES.keys())

# The modular groups of the finite field Diffie-Hellman methods: the 2048-bit group 14 and the 4096-bit group 16
# of RFC 3526, both with generator 2.
DH_GROUP14_PRIME = int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1'
                       '29024E088A67CC74020BBEA63B139B22514A08798E3404DD'
                       'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245'
                       'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
                       'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D'
                       'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F'
                       '83655D23DCA3AD961C62F356208552BB9ED529077096966D'
                       '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B'
                       'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9'
                       'DE2BCBF6955817183995497CEA956AE515D2261898FA0510'
                       '15728E5A8AACAA68FFFFFFFFFFFFFFFF', 16)
DH_GROUP16_PRIME = int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1'
                       '29024E088A67CC74020BBEA63B139B22514A08798E3404DD'
                       'EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245'
                       'E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
                       'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D'
                       'C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F'
                       '83655D23DCA3AD961C62F356208552BB9ED529077096966D'
                       '670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B'
                       'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9'
                       'DE2BCBF6955817183995497CEA956AE515D2261898FA0510'
                       '15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64'
                       'ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7'
                       'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B'
                       'F12FFA06D98A0864D87602733EC86A64521F2B18177B200C'
                       'BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31'
                       '43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7'
                       '88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA'
                       '2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6'
                       '287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED'
                       '1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9'
                       '93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199'
                       'FFFFFFFFFFFFFFFF', 16)
DH_GENERATOR = 2
KEX_DH_GROUP_PRIMES = {
    KEX_DH_GROUP16_SHA512: DH_GROUP16_PRIME,
    KEX_DH_GROUP14_SHA256: DH_GROUP14_PRIME,
    KEX_DH_GROUP14_SHA1: DH_GROUP14_PRIME,
}

# The pseudo-algorithms that are only ever listed in the kex_algorithms name-list of the first SSH_MSG_KEXINIT
# and never negotiated: strict key exchange (OpenSSH PROTOCOL section 1.10, the Terrapin countermeasure) and the
# client's request for SSH_MSG_EXT_INFO (RFC 8308 section 2.1).
KEX_STRICT_CLIENT = "kex-strict-c-v00@openssh.com"
KEX_STRICT_SERVER = "kex-strict-s-v00@openssh.com"
EXT_INFO_CLIENT = "ext-info-c"

# The host key signature algorithms, most preferred first, and the type of the host key blob each one signs
# with (RFC 8709 for ssh-ed25519, RFC 5656 for ECDSA, RFC 8332 for the SHA-2 RSA signatures).
HOST_KEY_ALGORITHM_KEY_TYPES = {
    "ssh-ed25519": "ssh-ed25519",
    "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
    "rsa-sha2-512": "ssh-rsa",
    "rsa-sha2-256": "ssh-rsa",
    "ssh-rsa": "ssh-rsa",
}

# The ECDSA host key algorithms.  The server offers them for its ECDSA host keys; the client offers them to every
# host, after ssh-ed25519 and before the RSA signatures, as OpenSSH does (W12 P1, D60).
ECDSA_HOST_KEY_ALGORITHMS = tuple(ECDSA_KEY_TYPES.keys())

# The ciphers, most preferred first, and their key length in bytes.  All are AES in counter mode (RFC 4344),
# which has a 16 byte block and a 16 byte initial counter.
CIPHER_ALGORITHM_KEY_LENGTHS = {
    "aes128-ctr": 16,
    "aes192-ctr": 24,
    "aes256-ctr": 32,
}
CIPHER_BLOCK_SIZE = 16

# The MACs, most preferred first, with the hash and the key / tag length in bytes (RFC 6668 for SHA-2).
MAC_ALGORITHM_HASHES = {
    "hmac-sha2-256": (hashes.SHA256, 32),
    "hmac-sha2-512": (hashes.SHA512, 64),
    "hmac-sha1": (hashes.SHA1, 20),
}

# Every algorithm this transport supports, most preferred first.  The SHA-1 based ones are kept last.
PREFERRED_KEX_ALGORITHMS = tuple(KEX_ALGORITHM_HASHES.keys())
PREFERRED_HOST_KEY_ALGORITHMS = tuple(HOST_KEY_ALGORITHM_KEY_TYPES.keys())
PREFERRED_CIPHER_ALGORITHMS = tuple(CIPHER_ALGORITHM_KEY_LENGTHS.keys())
PREFERRED_MAC_ALGORITHMS = tuple(MAC_ALGORITHM_HASHES.keys())

# The categories accepted in 'disabled_algorithms' (the names paramiko uses) and the lists they filter.
ALGORITHM_CATEGORIES = {
    "kex": PREFERRED_KEX_ALGORITHMS,
    "keys": PREFERRED_HOST_KEY_ALGORITHMS,
    "ciphers": PREFERRED_CIPHER_ALGORITHMS,
    "macs": PREFERRED_MAC_ALGORITHMS,
}

# The legacy SHA-1 based algorithms (MYT-221): the diffie-hellman-group14-sha1 exchange hash, the SHA-1 "ssh-rsa"
# host key signature and hmac-sha1.  They are NOT offered by default (D2: secure default); a caller that must
# reach an old server opts in with allow_legacy_algorithms=True (SshTransport.set_allow_legacy_algorithms,
# SshClient.connect, SshAgent, SshSession).  OpenSSH 8.8 likewise stopped offering "ssh-rsa" signatures.
LEGACY_ALGORITHMS = {
    "kex": (KEX_DH_GROUP14_SHA1,),
    "keys": ("ssh-rsa",),
    "ciphers": (),
    "macs": ("hmac-sha1",),
}

# The algorithms offered when the caller changes nothing: every supported algorithm except the legacy ones.
DEFAULT_ALGORITHM_CATEGORIES = {
    category: tuple(name for name in supported if name not in LEGACY_ALGORITHMS[category])
    for category, supported in ALGORITHM_CATEGORIES.items()
}

# The algorithms in use before an exchange has negotiated anything.  They are placeholders: nothing is
# encrypted or authenticated until the first exchange has negotiated the real ones.
DEFAULT_KEX_ALGORITHM = KEX_DH_GROUP14_SHA256
DEFAULT_CIPHER_ALGORITHM = "aes128-ctr"
DEFAULT_MAC_ALGORITHM = "hmac-sha2-256"

# RFC 4344 section 3.1 recommends a key re-exchange after a gigabyte of data or 2^31 packets.
REKEY_BYTES = 1024 * 1024 * 1024
REKEY_PACKETS = 1 << 31

# How often, in seconds, a sender that is waiting for a key exchange to finish checks that the transport is
# still alive.  The end of the exchange wakes it immediately.
KEX_WAIT_POLL_INTERVAL = 1.0

# How long, in seconds, close() waits to put SSH_MSG_DISCONNECT on the wire and for the reader thread to exit.
CLOSE_SEND_TIMEOUT = 2.0
CLOSE_JOIN_TIMEOUT = 5.0
# Server role: after its SSH_MSG_DISCONNECT the server stops sending and discards what the client still sends, for at
# most this long and this many bytes, before closing.  Closing with unread data makes the TCP stack send a reset, and
# a reset makes Windows discard data the client has not read yet, including the DISCONNECT and its reason.
DISCONNECT_LINGER = 1.0
MAX_DISCONNECT_DISCARD = 64 * 1024

# The global request the client sends as a keepalive (OpenSSH's ServerAliveInterval sends the same name).  It is
# sent without asking for a reply, like paramiko's set_keepalive: its purpose is traffic on an idle connection.
GLOBAL_REQUEST_KEEPALIVE = "keepalive@openssh.com"

# The shortest keepalive interval accepted by set_keepalive(), in seconds.
MIN_KEEPALIVE_INTERVAL = 0.05


class SshNegotiationError(ProtocolError):
    """
        The two sides of a key exchange have no algorithm in common in some category (RFC 4253 section 7.1).
    """


class SshMacError(ProtocolError):
    """
        A received packet failed its MAC check (RFC 4253 section 6.4): it was corrupted or forged on the way.  The
        message keeps the words "MAC Verification Failed" of the plain Exception this used to be.
    """


class SshSignatureAlgorithmError(SshNegotiationError):
    """
        The server signed the exchange hash with another algorithm than the negotiated host key algorithm, or with a
        key of another type (RFC 4253 section 7.1).  The messages are those of the plain Exception this used to be
        ("Signature algorithm mismatch: ...", "Host key type mismatch: ...").
    """


class SshHostKeySignatureError(ProtocolError):
    """
        The server's signature over the exchange hash does not verify with the host key it presented (RFC 4253
        section 8), or its host key is of a type the client cannot read.  The message keeps the words "Host Key
        Verification Failed!" of the plain Exception this used to be.
    """


class SshUntrustedHostKeyError(ProtocolError):
    """
        The server's host key verifies, but the client's host key policy does not trust it for this host (or the
        transport has no policy at all).  The client's own policy (SshClient) raises SshHostKeyError with the details
        before this is reached; this is the transport's last line for a verifier that answers False.
    """


class SshTransport(threading.Thread):
    """
    SSH Transport Layer implementation.
    Handles encryption, decryption, compression, and key exchange.
    Run as a thread to handle incoming data.
    """

    def __init__(self, sock: socket.socket, *, server_mode: bool = False):
        """
            :param sock: The connected socket.
            :param server_mode: ``False`` (default) for the client role, ``True`` for the server role.  Both roles
                                share the packet framing, ciphers, MACs, keys and algorithm policy; the server
                                role answers the key exchange and signs it with its host keys
                                (``server_host_keys``) and is started with :meth:`start_server`.
        """
        # A daemon thread: a transport that was never closed must not keep the interpreter from exiting.
        super().__init__(daemon=True)
        self.sock = sock
        self.server_mode = server_mode
        # The server role's private host keys (sshkeys HostKey objects); one per key type is used.
        self.server_host_keys = []
        # The public key signature algorithms the server accepts for user authentication, announced to a client
        # that asks for SSH_MSG_EXT_INFO as 'server-sig-algs' (RFC 8308 section 3.1).
        self.server_sig_algs = []
        # Whether strict key exchange is offered in the first SSH_MSG_KEXINIT ('kex-strict-c-v00@openssh.com'
        # for the client, 'kex-strict-s-v00@openssh.com' for the server).  It is in effect when both sides offer
        # it (OpenSSH PROTOCOL section 1.10).
        self.offer_strict_kex = True
        # True once both sides offered strict key exchange in their first SSH_MSG_KEXINIT.
        self.strict_kex = False
        # The number of peer SSH_MSG_KEXINIT messages received, and the packets that arrived before the first one.
        self._peer_kexinit_count = 0
        self._packets_before_first_kexinit = 0
        # True from the peer's SSH_MSG_KEXINIT until its SSH_MSG_NEWKEYS.
        self._peer_kexinit_pending = False
        # The server role: True while waiting for the client's first key exchange method message.
        self._expecting_kex_method_init = False
        # The server role: whether the client asked for SSH_MSG_EXT_INFO, and whether it has been sent.
        self._peer_wants_ext_info = False
        self._ext_info_sent = False
        self.active = False
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        # Wraps 'lock': senders of non key exchange messages wait on it while a key exchange is in progress.
        self._send_condition = threading.Condition(self.lock)
        
        # Versions
        self.remote_version = None
        self.local_version = sshconstants.MSG_STR_VERSION
        # The client role: the text of the server's SSH_MSG_USERAUTH_BANNER, recorded by SshAuthAgent; None if the
        # server sent none.  See get_banner().
        self.banner = None
        
        # State
        self.session_id = None
        self.packet_queue = [] # Replace with Queue in prod
        
        # Cipher state (Initially None/Cleartext)
        self.encryptor = None
        self.decryptor = None
        self.hmac_out = None # Deprecated/unused field? Removed in previous step but let's keep clean.
        self.hmac_in = None
        self.hmac_out_key = None
        self.hmac_in_key = None
        self.mac_len_out = 0
        self.mac_len_in = 0
        # The hash classes of the MACs that are active in each direction, set when the direction is activated.
        self._mac_hash_out = MAC_ALGORITHM_HASHES[DEFAULT_MAC_ALGORITHM][0]
        self._mac_hash_in = MAC_ALGORITHM_HASHES[DEFAULT_MAC_ALGORITHM][0]
        
        # Sequence Numbers
        self.seqno_out = 0
        self.seqno_in = 0
        
        # KEX State
        self.kex_init_sent = False
        self.kex_init_rcvd = False
        # True from the moment our SSH_MSG_KEXINIT is sent until our SSH_MSG_NEWKEYS is sent.  While it is set
        # only key exchange messages may be sent (RFC 4253 section 7.1).  Guarded by 'lock'.
        self._kex_in_progress = False
        # True from our SSH_MSG_NEWKEYS until the peer's SSH_MSG_NEWKEYS arrives.
        self._awaiting_peer_newkeys = False
        # Set when the peer's guessed first key exchange packet must be discarded (RFC 4253 section 7.1).
        self._ignore_next_kex_packet = False
        # The non key exchange messages the reader thread produced while a key exchange was in progress.
        # They are sent as soon as the exchange finishes; the reader thread must never wait for it.
        self._deferred_payloads = []
        # The traffic since the last key exchange, used to start a key re-exchange (RFC 4253 section 9).
        self._bytes_out_since_kex = 0
        self._bytes_in_since_kex = 0
        self._packets_out_since_kex = 0
        self._packets_in_since_kex = 0

        # The algorithms of the current key exchange.  Until the first negotiation they are the single suite
        # this transport used before it negotiated algorithms.
        self.kex_algorithm = DEFAULT_KEX_ALGORITHM
        self.host_key_algorithm = None
        self.cipher_out_algorithm = DEFAULT_CIPHER_ALGORITHM
        self.cipher_in_algorithm = DEFAULT_CIPHER_ALGORITHM
        self.mac_out_algorithm = DEFAULT_MAC_ALGORITHM
        self.mac_in_algorithm = DEFAULT_MAC_ALGORITHM

        # Algorithm names the caller does not want offered, by category ('kex', 'keys', 'ciphers', 'macs').
        self.disabled_algorithms = {}
        # True when the caller opted in to the legacy SHA-1 based algorithms (LEGACY_ALGORITHMS) for an old
        # server.  Set with set_allow_legacy_algorithms().
        self.allow_legacy_algorithms = False
        # The host key types already trusted for this host (from known_hosts).  Their signature algorithms are
        # offered first so the server presents a key that can be checked against the recorded one.
        self.preferred_host_key_types = []
        # The name-lists of the peer's SSH_MSG_KEXINIT, in wire order.
        self._peer_proposals = None
        
        # Diffie-Hellman State
        self.dh_private_key = None
        self.dh_public_key = None
        self.shared_secret_K = None
        self.exchange_hash_H = None
        self.host_key = None # The server's host key

        # Curve25519 State
        self.ecdh_private_key = None
        self.ecdh_public_bytes = None
        
        # Exchange values
        self.client_kex_init_payload = None
        self.server_kex_init_payload = None
        
        # Buffer for incoming data
        self._buffer = bytearray()

        # Set once both traffic directions are encrypted (server NEWKEYS
        # received), or when key exchange fails. Callers wait on this before
        # starting authentication and then inspect kex_error.
        self.kex_complete = threading.Event()
        # Records the exception that aborted key exchange (e.g. an untrusted
        # host key) so the connecting caller can surface the real reason instead
        # of a generic timeout.
        self.kex_error = None
        # Records the exception that ended the transport (a read error, the peer closing the connection or
        # the peer's SSH_MSG_DISCONNECT), for callers that find the transport closed under them.
        self.close_error = None

        # Handler for non-transport messages (auth, then connection). When set,
        # received application packets are delivered to it directly instead of
        # being queued.
        self._message_handler = None

        # Callables run once when the transport closes, so the layers above can wake their waiters.
        self._close_handlers = []
        self._close_lock = threading.Lock()
        self._close_notified = False

        # Host-key trust. hostname is the connection target; host_key_verifier is
        # a callable (hostname, key_type, key_blob) -> bool. If it returns False
        # or is not configured, the server's host key is rejected (no blind trust).
        self.hostname = None
        self.host_key_verifier = None

        # The connection layer (SshConnection) once the client has authenticated; the paramiko-shaped methods of
        # this class that open channels or send global requests (open_session, open_channel, request_port_forward,
        # accept, global_request) delegate to it.
        self.connection = None
        # True once the user has authenticated (set by SshClient): keepalives are only sent from then on, because
        # connection protocol messages are not allowed before (RFC 4252 section 5).
        self.authenticated = False
        # When the last packet was written and read (time.monotonic()), for the keepalive and the server's
        # client-alive probe.
        self.last_send_time = time.monotonic()
        self.last_receive_time = time.monotonic()
        # The client keepalive (set_keepalive): the interval in seconds (0 for off), the thread that sends it and
        # the condition that wakes the thread when the interval changes or the transport closes.
        self.keepalive_interval = 0
        self._keepalive_thread = None
        self._keepalive_condition = threading.Condition(threading.Lock())

    def connect(self, banner_timeout: Optional[float] = None):
        """
            Performs the client role's start of the connection: sends our identification string, reads the
            server's, sends our SSH_MSG_KEXINIT and starts the reader thread.

            :param banner_timeout: The maximum number of seconds to wait for the server's identification string
                                   (paramiko's ``banner_timeout``); ``None`` waits without limit.  The socket's
                                   own timeout is restored afterwards.

            :raises: TimeoutError if the identification string does not arrive in time; ConnectionError,
                     ProtocolError as :meth:`_receive_version` raises them.
        """
        self.active = True
        
        # 1. Send Version String
        self._send_version()
        
        # 2. Receive Version String
        if banner_timeout is None:
            self._receive_version()
        else:
            self._receive_version_within(banner_timeout)
        
        # 3. Start Key Exchange (KEXINIT)
        # Sent before the reader thread starts, so the reader always finds our SSH_MSG_KEXINIT payload when
        # the server's arrives and never answers the server with a second one.
        self.send_kex_init()
        
        # 4. Start processing thread
        self.start()

    def start_server(self):
        """
            Starts the server role: the reader thread exchanges the identification strings, sends our
            SSH_MSG_KEXINIT and then answers the client's key exchange.  The caller waits on ``kex_complete`` (or
            simply handles the messages that follow it) and checks ``kex_error``.

            :raises: SemanticError if the transport is not in the server role or has no host key.
        """
        if self.server_mode is not True:
            raise SemanticError("start_server() needs a transport created with server_mode=True.")
        if len(self.server_host_keys) == 0:
            raise SemanticError("start_server() needs at least one host key in 'server_host_keys'.")

        self.active = True
        self.start()
        return

    def run(self):
        """
        Main loop for reading packets from the socket.
        """
        logger.info("Transport thread started")
        handshake_pending = self.server_mode
        while self.active and not self.stop_event.is_set():
            try:
                if handshake_pending is True:
                    # The server role does its handshake on this thread, so a slow client never holds up the
                    # thread that accepts connections.
                    handshake_pending = False
                    self._server_handshake()
                    continue

                packet = self._read_packet()
                if packet:
                    self._process_packet(packet)

                if self._rekey_needed() is True:
                    self.send_kex_init()
            except Exception as e:
                # A read error during intentional shutdown (socket closed by
                # close()) is expected; exit quietly.
                if self.stop_event.is_set():
                    break
                if self.server_mode is True and isinstance(e, ConnectionError):
                    # A client that disconnects or drops the connection is routine for a server.
                    logger.info(f"SSH client connection ended: {e}")
                else:
                    logger.error(f"Error in transport loop: {e}")
                self.close_error = e
                # If the failure happened before key exchange finished, record it
                # and release any caller waiting on kex_complete so it can raise
                # the real reason (e.g. an untrusted host key) rather than a timeout.
                if not self.kex_complete.is_set():
                    self.kex_error = e
                    self.kex_complete.set()
                reason, description = self._disconnect_reason_for(e)
                if self.server_mode is True:
                    self.close(reason=reason, description=description)
                    if isinstance(e, (SemanticError, ConfigurationError)):
                        # An application handler (they run on this thread) misused the API or is misconfigured:
                        # the connection is closed, and the error is not downgraded; it propagates to the thread's
                        # excepthook.
                        logger.info("Transport thread stopped")
                        raise
                elif isinstance(e, ProtocolError):
                    # The client role tells a misbehaving server why it disconnects, as OpenSSH does (for example
                    # PROTOCOL_ERROR for data beyond a channel window); the description never carries server data.
                    self.close(reason=reason, description=description)
                else:
                    self.close()
                break
        logger.info("Transport thread stopped")

    @staticmethod
    def _disconnect_reason_for(error: Exception) -> tuple:
        """
            Chooses the SSH_MSG_DISCONNECT reason sent when the reader loop fails (RFC 4253 section 11.1): by the
            server role for any error, by the client role for a ProtocolError.  The description never carries
            data from the peer.

            :param error: The exception that ended the loop.

            :returns: A tuple of the reason code and the description.
        """
        if isinstance(error, (SshHostKeySignatureError, SshUntrustedHostKeyError)):
            # Client role: the server's host key could not be verified or is not trusted.
            rtnval = (sshconstants.SSH_DISCONNECT_HOST_KEY_NOT_VERIFIABLE, "Host key not verifiable")
        elif isinstance(error, SshSignatureAlgorithmError):
            rtnval = (sshconstants.SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "Host key signature mismatch")
        elif isinstance(error, SshNegotiationError):
            rtnval = (sshconstants.SSH_DISCONNECT_KEY_EXCHANGE_FAILED, "No matching algorithm")
        elif isinstance(error, SshMacError):
            rtnval = (sshconstants.SSH_DISCONNECT_MAC_ERROR, "Corrupted MAC on input")
        elif isinstance(error, (ProtocolError, IndexError, ValueError, struct.error)):
            rtnval = (sshconstants.SSH_DISCONNECT_PROTOCOL_ERROR, "Protocol error")
        else:
            rtnval = (sshconstants.SSH_DISCONNECT_BY_APPLICATION, "Closed by server")
        return rtnval

    def _server_handshake(self):
        """
            The server role's start of the connection: send our identification string, read the client's and send
            our SSH_MSG_KEXINIT (RFC 4253 sections 4.2 and 7.1).
        """
        self._send_version()
        self._receive_client_version()
        self.send_kex_init()
        return

    def _receive_client_version(self):
        """
            Reads the client's identification string (RFC 4253 section 4.2).  Only the server may send other
            lines first, so the client's first line must be its identification: "SSH-2.0-..." (or "SSH-1.99-...",
            which announces SSH 2 compatibility).  The line is bounded to 255 bytes including CR LF; like OpenSSH,
            a bare LF is accepted as the line end.

            :raises: ProtocolError if the line is too long, not an SSH 2 identification or contains a NUL;
                     ConnectionError if the client closes the connection first.
        """
        line = bytearray()
        while True:
            recv = self.sock.recv(1)
            if not recv:
                raise ConnectionError("The client closed the connection before sending its identification string.")
            line.extend(recv)
            if line.endswith(b"\n"):
                break
            if len(line) >= MAX_VERSION_LINE_LENGTH:
                raise ProtocolError("The client's identification string is longer than {} bytes.".format(
                    MAX_VERSION_LINE_LENGTH))

        text = bytes(line).rstrip(b"\r\n")
        valid = (text.startswith(b"SSH-2.0-") or text.startswith(b"SSH-1.99-")) and b"\x00" not in text
        if valid is not True:
            # The peer's line is not quoted: it is untrusted data.
            raise ProtocolError("The client did not send an SSH 2.0 identification string.")

        self.remote_version = text.decode("utf-8", errors="replace")
        return

    def is_active(self) -> bool:
        """
            Returns True while the transport is connected and its reader thread is processing packets.  Mirrors
            ``paramiko.Transport.is_active``, which :class:`SshTunnel` uses to stop forwarding on a dead transport.

            :returns: True if the transport is active, otherwise False.
        """
        active = self.active
        return active

    # ----------------------------------------------------------------------------------------------------------
    # The paramiko.Transport shaped API (W12 P1).  The connection layer does the work; these methods exist so code
    # written for paramiko (``client.get_transport().open_session()``) runs unchanged.

    def _require_connection(self, method_name: str):
        """
            :returns: The connection layer of an authenticated client.
            :raises: SemanticError before the client has authenticated (there is no connection layer yet).
        """
        connection = self.connection
        if connection is None:
            raise SemanticError("SshTransport.{}() needs an authenticated client connection (SshClient.connect() "
                                "attaches it).".format(method_name))
        return connection

    def open_session(self, window_size: Optional[int] = None, max_packet_size: Optional[int] = None,
                     timeout: Optional[float] = None):
        """
            Opens a "session" channel, as ``paramiko.Transport.open_session``.

            :param window_size: Not used; the channel's window is the client's default (paramiko compatibility).
            :param max_packet_size: Not used (paramiko compatibility).
            :param timeout: The seconds to wait for the server to confirm the channel, ``None`` for the
                            connection's ``channel_timeout``.

            :returns: The open :class:`SshChannel`.
            :raises: ConnectionError, TimeoutError, SemanticError
        """
        connection = self._require_connection("open_session")
        rtnval = connection.open_channel("session", timeout=timeout)
        return rtnval

    def open_channel(self, kind: str, dest_addr: Optional[tuple] = None, src_addr: Optional[tuple] = None,
                     window_size: Optional[int] = None, max_packet_size: Optional[int] = None,
                     timeout: Optional[float] = None):
        """
            Opens a channel of any kind, as ``paramiko.Transport.open_channel``; for "direct-tcpip" pass
            ``dest_addr`` and ``src_addr``.

            :returns: The open :class:`SshChannel`.
            :raises: ConnectionError, TimeoutError, SemanticError
        """
        connection = self._require_connection("open_channel")
        rtnval = connection.open_channel(kind, dest_addr, src_addr, timeout=timeout)
        return rtnval

    def request_port_forward(self, address: str, port: int, handler=None) -> int:
        """
            Asks the server for a remote port forward, as ``paramiko.Transport.request_port_forward``; see
            :meth:`SshConnection.request_port_forward`.

            :returns: The port the server listens on.
        """
        connection = self._require_connection("request_port_forward")
        rtnval = connection.request_port_forward(address, port, handler)
        return rtnval

    def cancel_port_forward(self, address: str, port: int):
        """
            Stops a remote port forward, as ``paramiko.Transport.cancel_port_forward``.
        """
        connection = self._require_connection("cancel_port_forward")
        connection.cancel_port_forward(address, port)
        return

    def accept(self, timeout: Optional[float] = None):
        """
            Takes the next channel of a remote forward, as ``paramiko.Transport.accept``.

            :returns: The channel, or ``None`` if none arrived within ``timeout`` seconds.
        """
        connection = self._require_connection("accept")
        rtnval = connection.accept(timeout)
        return rtnval

    def global_request(self, kind: str, data: Optional[bytes] = None, wait: bool = True):
        """
            Sends a global request, as ``paramiko.Transport.global_request`` (``data`` is SSH-encoded bytes).

            :returns: The success reply's data as an :class:`SshPacket`, or ``None``.
        """
        connection = self._require_connection("global_request")
        rtnval = connection.global_request(kind, data, wait)
        return rtnval

    def getpeername(self) -> tuple:
        """
            :returns: The address of the peer, as ``paramiko.Transport.getpeername``.
        """
        rtnval = self.sock.getpeername()
        return rtnval

    def attach_connection(self, connection):
        """
            Called by :class:`SshClient` once the user has authenticated: attaches the connection layer the
            paramiko-shaped methods use and starts the keepalive if :meth:`set_keepalive` asked for one earlier.

            :param connection: The :class:`SshConnection`.
        """
        self.connection = connection
        self.authenticated = True
        interval = self.keepalive_interval
        if interval > 0:
            self.set_keepalive(interval)
        return

    def set_keepalive(self, interval: float):
        """
            Sends a keepalive@openssh.com global request (without asking for a reply, like paramiko) whenever
            nothing was sent for ``interval`` seconds, as ``paramiko.Transport.set_keepalive``.  It keeps NAT and
            firewall state of an idle connection alive and makes a dead connection fail at the next write.
            Keepalives start once the client has authenticated; a named daemon thread sends them and stops when the
            transport closes.

            :param interval: The idle seconds between keepalives; 0 turns them off.

            :raises: SemanticError for a negative interval or one below MIN_KEEPALIVE_INTERVAL.
        """
        if isinstance(interval, bool) or not isinstance(interval, (int, float)) or interval < 0 or \
                (0 < interval < MIN_KEEPALIVE_INTERVAL):
            raise SemanticError("The keepalive interval must be 0 (off) or at least {} seconds, not {!r}.".format(
                MIN_KEEPALIVE_INTERVAL, interval))

        start_thread = False
        with self._keepalive_condition:
            self.keepalive_interval = interval
            if interval > 0 and self._keepalive_thread is None and self.active is True:
                self._keepalive_thread = threading.Thread(target=self._keepalive_loop, daemon=True,
                                                          name="ccai-ssh-keepalive-{}".format(self.hostname))
                start_thread = True
            self._keepalive_condition.notify_all()

        if start_thread is True:
            self._keepalive_thread.start()
        return

    def _keepalive_loop(self):
        """
            The keepalive thread: waits until the connection has been idle (nothing sent) for the interval, then
            sends keepalive@openssh.com.  Ends when the transport closes or the interval is set to 0.
        """
        while True:
            with self._keepalive_condition:
                interval = self.keepalive_interval
                if interval <= 0 or self.active is not True:
                    self._keepalive_thread = None
                    break
                idle = time.monotonic() - self.last_send_time
                if idle < interval or self.authenticated is not True:
                    wait_time = interval - idle if idle < interval else interval
                    self._keepalive_condition.wait(timeout=max(wait_time, MIN_KEEPALIVE_INTERVAL))
                    continue

            try:
                pkt = SshPacket(sshconstants.SSH_MSG_GLOBAL_REQUEST)
                pkt.add_string(GLOBAL_REQUEST_KEEPALIVE)
                pkt.add_boolean(False)
                self.send_packet(pkt)
            except Exception as keepalive_err:
                # A write that fails means the connection is gone; the reader loop reports it.
                logger.debug("SSH keepalive could not be sent: %s", keepalive_err)
                with self._keepalive_condition:
                    self._keepalive_thread = None
                break
        return

    def _stop_keepalive(self):
        """
            Stops the keepalive thread (called by :meth:`close`) and waits briefly for it.
        """
        with self._keepalive_condition:
            thread = self._keepalive_thread
            self._keepalive_condition.notify_all()

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=CLOSE_JOIN_TIMEOUT)
        return

    def register_close_handler(self, handler):
        """
            Registers a callable that is run once, with no arguments, when the transport closes for any reason:
            :meth:`close`, a read error, the peer closing the connection or the peer's SSH_MSG_DISCONNECT.
            The connection layer uses it to end the streams of its channels so no reader waits forever.

            :param handler: The callable to run.
        """
        with self._close_lock:
            already_closed = self._close_notified
            if already_closed is False:
                self._close_handlers.append(handler)

        if already_closed is True:
            # The transport closed before the handler could be registered; the caller still has to be told.
            handler()
        return

    def _linger_after_disconnect(self):
        """
            Server role, after SSH_MSG_DISCONNECT: ends our sending side (the client sees the DISCONNECT, then the
            end of the stream) and discards what the client still sends until it closes, for at most
            DISCONNECT_LINGER seconds and MAX_DISCONNECT_DISCARD bytes, so the close that follows does not reset
            the connection before the client has read the reason.
        """
        try:
            self.sock.shutdown(socket.SHUT_WR)
            self.sock.settimeout(DISCONNECT_LINGER)
            deadline = time.monotonic() + DISCONNECT_LINGER
            discarded = 0
            while time.monotonic() < deadline and discarded < MAX_DISCONNECT_DISCARD:
                chunk = self.sock.recv(4096)
                if len(chunk) == 0:
                    break
                discarded += len(chunk)
        except OSError as linger_err:
            # The client closed or reset first, or did not close in time; the connection ends either way.
            logger.debug("SSH server disconnect linger ended: %s", linger_err)
        return

    def close(self, *, reason: int = sshconstants.SSH_DISCONNECT_BY_APPLICATION,
              description: str = "Closed by application"):
        """
            Closes the transport: tells the peer with SSH_MSG_DISCONNECT, shuts the socket down so the reader
            thread blocked in ``recv`` wakes up and the peer sees the end of the connection, runs the close
            handlers and waits for the reader thread to exit.  It may be called more than once and from any
            thread, including the reader thread.

            :param reason: The SSH_MSG_DISCONNECT reason code (RFC 4253 section 11.1).
            :param description: The human readable description sent with it.
        """
        was_active = self.active
        self.active = False
        self.stop_event.set()
        self._stop_keepalive()

        if was_active is True:
            self._send_disconnect(reason, description)
            if self.server_mode is True and threading.current_thread() is self:
                # Only the reader thread itself may drain: no other thread is reading the socket then.
                self._linger_after_disconnect()

        try:
            # Closing a socket does not interrupt a recv() that another thread is blocked in, and while that
            # call holds the socket no FIN is sent; shutdown() does both.
            self.sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            # Best-effort shutdown; the socket may never have been connected, or may already be closed or
            # broken because close() is also called from the error path of the transport loop.
            pass

        try:
            self.sock.close()
        except Exception:
            # Best-effort close; the socket may already be closed or broken because close() is also called
            # from the error path of the transport loop.
            pass

        # Senders that are waiting for a key exchange poll 'active'; wake them now rather than at their next
        # poll.  Nothing holds the lock for long once the socket is shut down.
        acquired = self.lock.acquire(timeout=CLOSE_SEND_TIMEOUT)
        if acquired is True:
            try:
                self._send_condition.notify_all()
            finally:
                self.lock.release()

        self._notify_close_handlers()

        if self.is_alive() and threading.current_thread() is not self:
            self.join(timeout=CLOSE_JOIN_TIMEOUT)
            if self.is_alive():
                logger.warning("The SSH transport thread did not exit within %s seconds of close().",
                               CLOSE_JOIN_TIMEOUT)
        return

    def _send_disconnect(self, reason: int = sshconstants.SSH_DISCONNECT_BY_APPLICATION,
                         description: str = "Closed by application"):
        """
            Sends SSH_MSG_DISCONNECT (RFC 4253 section 11.1) without waiting long for a peer that has stopped
            reading or for another sender.

            :param reason: The reason code.
            :param description: The description.
        """
        pkt = SshPacket.create_disconnect(reason, description)

        acquired = self.lock.acquire(timeout=CLOSE_SEND_TIMEOUT)
        if acquired is True:
            try:
                # Bound the write.  The reader thread shares the socket, but it is exiting: stop_event is set.
                self.sock.settimeout(CLOSE_SEND_TIMEOUT)
                self._write_payload_locked(pkt.to_bytes())
            except Exception:
                # Best-effort notification; the connection may already be broken, which is often why the
                # transport is being closed.
                pass
            finally:
                self.lock.release()
        return

    def _notify_close_handlers(self):
        """
            Runs the registered close handlers, once.
        """
        with self._close_lock:
            handlers = []
            if self._close_notified is False:
                self._close_notified = True
                handlers = list(self._close_handlers)

        for handler in handlers:
            handler()
        return

    def _send_version(self):
        v_str = f"{self.local_version}\r\n".encode('utf-8')
        self.sock.sendall(v_str)

    def _receive_version_within(self, banner_timeout: float):
        """
            Reads the server's identification string with the socket's timeout set to ``banner_timeout``, then
            restores the timeout the socket had.

            :raises: TimeoutError when the identification string does not arrive within ``banner_timeout``.
        """
        previous_timeout = self.sock.gettimeout()
        self.sock.settimeout(banner_timeout)
        try:
            self._receive_version()
        except socket.timeout as timeout_err:
            self.active = False
            err_msg = "The SSH server sent no identification string ('SSH-2.0-...') within {} seconds " \
                      "(banner_timeout).".format(banner_timeout)
            raise TimeoutError(err_msg) from timeout_err
        finally:
            self.sock.settimeout(previous_timeout)
        return

    def get_banner(self) -> Optional[str]:
        """
            :returns: The text of the server's SSH_MSG_USERAUTH_BANNER (RFC 4252 section 5.4), as
                      ``paramiko.Transport.get_banner`` returns it, or ``None`` if the server sent none.
        """
        rtnval = self.banner
        return rtnval

    def _receive_version(self):
        """
            The client role's read of the server's identification string (RFC 4253 section 4.2).  The server may
            send other lines first; they are discarded.  Each line is bounded to MAX_PRE_VERSION_LINE_LENGTH
            bytes and at most MAX_PRE_VERSION_LINES lines are read, as OpenSSH bounds them, so a server that never
            ends a line, or never stops sending lines, cannot make the client buffer or wait without limit.

            :raises: ConnectionError if the server closes the connection first; ProtocolError if a line or the
                     number of lines exceeds its bound.
        """
        buf = bytearray()
        lines_seen = 0
        while True:
            recv = self.sock.recv(1)
            if not recv:
                raise ConnectionError("Connection closed while waiting for version")
            buf.extend(recv)
            if buf.endswith(b"\n"):
                line = bytes(buf).strip()
                if line.startswith(b"SSH-"):
                    self.remote_version = line.decode('utf-8')
                    break
                buf = bytearray() # Discard non-version lines
                lines_seen += 1
                if lines_seen >= MAX_PRE_VERSION_LINES:
                    raise ProtocolError("The SSH server sent {} lines without an identification string.".format(
                        lines_seen))
            elif len(buf) >= MAX_PRE_VERSION_LINE_LENGTH:
                raise ProtocolError("The SSH server sent a line longer than {} bytes before its identification "
                                    "string.".format(MAX_PRE_VERSION_LINE_LENGTH))
        return

    def send_packet(self, packet: SshPacket):
        """
        Encapsulate and send a packet.
        Format:
        uint32    packet_length
        byte      padding_length
        byte[n1]  payload; n1 = packet_length - padding_length - 1
        byte[n2]  random padding; n2 = padding_length
        byte[m]   mac (Message Authentication Code - MAC); m = mac_length

        While a key exchange is in progress only key exchange messages may be sent (RFC 4253 section 7.1):
        any other message waits here until the exchange has finished, or, when the caller is the reader thread
        (which is the thread that finishes the exchange), is queued and sent when it has.
        """
        payload = packet.to_bytes()
        
        kex_message = self._is_kex_message(payload)

        with self._send_condition:
            if kex_message is False and self._kex_in_progress is True:
                if threading.current_thread() is self:
                    self._deferred_payloads.append(payload)
                    return

                while self._kex_in_progress is True:
                    if self.active is False:
                        err_msg = "The SSH transport closed while a key exchange was in progress."
                        raise ConnectionError(err_msg)
                    self._send_condition.wait(timeout=KEX_WAIT_POLL_INTERVAL)

            self._write_payload_locked(payload)

        if kex_message is False and self._rekey_needed() is True:
            self.send_kex_init()
        return

    @staticmethod
    def _is_kex_message(payload: bytes) -> bool:
        """
            Tells whether a message may be sent while a key exchange is in progress (RFC 4253 section 7.1).

            :param payload: The message, starting with its message number.

            :returns: True for the transport layer generic, algorithm negotiation and key exchange method
                      messages, False for the service and every higher layer message.
        """
        kex_message = False
        if len(payload) > 0:
            message_id = payload[0]
            if message_id <= sshconstants.SSH_MSG_KEX_RANGE_LAST:
                if message_id != sshconstants.SSH_MSG_SERVICE_REQUEST and \
                        message_id != sshconstants.SSH_MSG_SERVICE_ACCEPT:
                    kex_message = True
        return kex_message

    def _write_payload_locked(self, payload: bytes):
        """
            Frames, authenticates, encrypts and writes one message.  The caller holds ``lock``.

            :param payload: The message, starting with its message number.
        """
        # Calculate padding
        # Block size (encryptor block size or 8)
        block_size = 8 
        if self.encryptor:
            # AES block size is 128 bit = 16 bytes.
            # But CTR mode is stream-like.
            # SSH protocol: "The length of the packet payload... length field... etc."
            # "The packet length ... must be a multiple of the cipher block size or 8, whichever is larger."
            # For AES (block cipher), block size is 16.
            # Even in CTR mode, SSH framing might respect block size for padding alignment?
            # RFC 4344: "The 'block size' for ... aes128-ctr ... is 16 octets."
            block_size = CIPHER_BLOCK_SIZE
            
        # len(packet_length) + len(padding_length) + len(payload) + len(padding)
        # 4 + 1 + len(payload) + pad_len must be multiple of block_size
        # Minimum padding is 4 bytes.
        
        current_len = 4 + 1 + len(payload)
        pad_len = block_size - (current_len % block_size)
        if pad_len < 4:
            pad_len += block_size
            
        padding = os.urandom(pad_len)
        
        packet_len = 1 + len(payload) + len(padding) # Excluding 'packet_length' field itself (4 bytes)
        
        out = struct.pack('>I', packet_len)
        out += struct.pack('B', pad_len)
        out += payload
        out += padding
        
        # Encrypt 'out' (excluding packet_len field if not etm? SSH default is encrypt payload+padding+len?)
        # RFC 4253:
        # The ciphertext is produced by correctly encrypting the plaintext packet.
        # Plaintext packet: packet_length || padding_length || payload || padding
        # So we encrypt the WHOLE thing except the mac.
        # Wait, some ciphers (stream) encrypt length too?
        # RFC 4253 Section 6:
        # "The packet length, padding length, payload, and padding are encrypted."
        
        # MAC is computed over seqno || unencrypted_packet; the ciphertext is a
        # single encryption of that same unencrypted packet. The caller holds the lock across
        # MAC + encrypt + send + sequence increment so concurrent senders cannot
        # desync the CTR keystream or the sequence number.
        mac = b''
        if self.hmac_out_key is not None:
            seqno_bytes = struct.pack('>I', self.seqno_out)
            h = hmac.HMAC(self.hmac_out_key, self._mac_hash_out(), backend=default_backend())
            h.update(seqno_bytes)
            h.update(out)
            mac = h.finalize()

        final_data = out
        if self.encryptor is not None:
            final_data = self.encryptor.update(out)

        self.sock.sendall(final_data + mac)
        self.last_send_time = time.monotonic()

        # The packet sequence number increments for every packet sent,
        # encrypted or not, and is never reset.
        self.seqno_out = (self.seqno_out + 1) & 0xffffffff

        self._bytes_out_since_kex += len(final_data)
        self._packets_out_since_kex += 1
        return

    def set_allow_legacy_algorithms(self, allow_legacy_algorithms: bool):
        """
            Opts in to (or back out of) the legacy SHA-1 based algorithms: diffie-hellman-group14-sha1, the
            SHA-1 "ssh-rsa" host key signature and hmac-sha1 (LEGACY_ALGORITHMS).  They are not offered by
            default.  When allowed they are offered after every SHA-2 algorithm, so they are only used with a
            server that supports nothing better.  Use it only for old servers that cannot be upgraded.

            :param allow_legacy_algorithms: ``True`` to offer the legacy algorithms, ``False`` (the default) to
                                            leave them out.

            :raises: SemanticError if, with the disabled algorithms, a category would be left with no algorithm
                     to offer.
        """
        self._check_offer_is_not_empty(self.disabled_algorithms, allow_legacy_algorithms)
        self.allow_legacy_algorithms = allow_legacy_algorithms
        return

    def set_disabled_algorithms(self, disabled_algorithms):
        """
            Sets the algorithms that must not be offered to the peer.

            :param disabled_algorithms: A dictionary of category ('kex', 'keys', 'ciphers', 'macs') to a
                                        sequence of algorithm names, or ``None``.  Other categories (paramiko's
                                        'pubkeys') are not used by the transport and are ignored here.

            :raises: SemanticError if a category would be left with no algorithm to offer.
        """
        if disabled_algorithms is None:
            disabled_algorithms = {}

        self._check_offer_is_not_empty(disabled_algorithms, self.allow_legacy_algorithms)
        self.disabled_algorithms = dict(disabled_algorithms)
        return

    @staticmethod
    def _check_offer_is_not_empty(disabled_algorithms: dict, allow_legacy_algorithms: bool):
        """
            Checks that every category keeps at least one algorithm to offer.

            :param disabled_algorithms: The algorithms that must not be offered, by category.
            :param allow_legacy_algorithms: Whether the legacy SHA-1 based algorithms are offered.

            :raises: SemanticError if a category would be left with no algorithm to offer.
        """
        for category in ALGORITHM_CATEGORIES:
            disabled = disabled_algorithms.get(category)
            if disabled is None:
                disabled = ()

            available = SshTransport._available_algorithms(category, allow_legacy_algorithms)
            remaining = [name for name in available if name not in disabled]
            if len(remaining) == 0:
                err_msg_lines = [
                    "'disabled_algorithms' disables every '{}' algorithm this SSH client offers.".format(category),
                    "OFFERED: {}".format(", ".join(available)),
                    "DISABLED: {}".format(", ".join(disabled)),
                ]
                err_msg = os.linesep.join(err_msg_lines)
                raise SemanticError(err_msg)
        return

    @staticmethod
    def _available_algorithms(category: str, allow_legacy_algorithms: bool) -> tuple:
        """
            The algorithms of a category that may be offered before any is disabled, most preferred first.

            :param category: 'kex', 'keys', 'ciphers' or 'macs'.
            :param allow_legacy_algorithms: Whether the legacy SHA-1 based algorithms are included.

            :returns: The tuple of algorithm names.
        """
        rtnval = DEFAULT_ALGORITHM_CATEGORIES[category]
        if allow_legacy_algorithms is True:
            rtnval = ALGORITHM_CATEGORIES[category]
        return rtnval

    def _offered_algorithms(self, category: str) -> list:
        """
            The algorithms of a category that are offered to the peer, most preferred first.

            :param category: 'kex', 'keys', 'ciphers' or 'macs'.

            :returns: The list of algorithm names.
        """
        disabled = self.disabled_algorithms.get(category)
        if disabled is None:
            disabled = ()

        available = self._available_algorithms(category, self.allow_legacy_algorithms)
        offered = [name for name in available if name not in disabled]

        if category == "keys" and self.server_mode is True:
            # The server offers the signature algorithms of the host keys it holds.
            held_key_types = [key.get_name() for key in self.server_host_keys]
            offered = [name for name in offered if HOST_KEY_ALGORITHM_KEY_TYPES[name] in held_key_types]

        if category == "keys" and self.server_mode is not True and len(self.preferred_host_key_types) > 0:
            # Ask first for a key of a type that is already recorded for this host, so a host that is known
            # by its RSA key is not rejected because it also has an Ed25519 key.
            known = [name for name in offered
                     if HOST_KEY_ALGORITHM_KEY_TYPES[name] in self.preferred_host_key_types]
            others = [name for name in offered if name not in known]
            offered = known + others

        return offered

    def send_kex_init(self):
        """
            Sends our SSH_MSG_KEXINIT, which starts a key exchange or answers the peer's SSH_MSG_KEXINIT.  It
            does nothing when our SSH_MSG_KEXINIT for the exchange in progress has already been sent, so the
            connecting thread, a sender that reached the re-exchange limit and the reader thread answering the
            peer can all call it.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_KEXINIT)
        cookie = os.urandom(16)
        pkt.add_bytes(cookie) # 16-byte cookie: raw bytes, NOT a length-prefixed string
        pkt.add_name_list(self._kex_name_list()) # kex_algorithms
        pkt.add_name_list(self._offered_algorithms("keys")) # server_host_key_algorithms
        pkt.add_name_list(self._offered_algorithms("ciphers")) # encryption_algorithms_client_to_server
        pkt.add_name_list(self._offered_algorithms("ciphers")) # encryption_algorithms_server_to_client
        pkt.add_name_list(self._offered_algorithms("macs")) # mac_algorithms_client_to_server
        pkt.add_name_list(self._offered_algorithms("macs")) # mac_algorithms_server_to_client
        pkt.add_name_list(["none"]) # compression_algorithms_client_to_server
        pkt.add_name_list(["none"]) # compression_algorithms_server_to_client
        pkt.add_name_list([""]) # languages_client_to_server
        pkt.add_name_list([""]) # languages_server_to_client
        pkt.add_boolean(False) # kex_first_packet_follows
        pkt.add_uint32(0) # reserved
        
        # RFC 4253 Section 7. Key Exchange:
        # H = hash(V_C || V_S || I_C || I_S || K_S || e || f || K)
        # I_C: "The payload of the client's SSH_MSG_KEXINIT packet."
        # That is everything starting from the SSH_MSG_KEXINIT byte, so the FULL packet bytes are stored
        # for the hash calculation.
        payload = pkt.to_bytes()
        
        with self._send_condition:
            if self._kex_in_progress is True:
                # Our SSH_MSG_KEXINIT for this exchange is already on the wire.
                return

            # Set before the write, under the lock: from here on only key exchange messages go out, and the
            # reader thread must find the payload when the peer's reply arrives.
            self._kex_in_progress = True
            self.kex_init_sent = True
            if self.server_mode is True:
                self.server_kex_init_payload = payload
            else:
                self.client_kex_init_payload = payload
            self._write_payload_locked(payload)
        return

    def _kex_name_list(self) -> list:
        """
            The kex_algorithms name-list of our SSH_MSG_KEXINIT.  The first SSH_MSG_KEXINIT of the connection also
            carries the strict key exchange pseudo-algorithm of our role (OpenSSH PROTOCOL section 1.10); later
            ones never do.  The pseudo-algorithm is placed before the legacy SHA-1 algorithms, which stay last
            (MYT-221); it is never negotiated, so its position does not matter to the peer.

            :returns: The list of names.
        """
        offered = self._offered_algorithms("kex")

        pseudo_algorithms = []
        if self.session_id is None and self.offer_strict_kex is True:
            if self.server_mode is True:
                pseudo_algorithms.append(KEX_STRICT_SERVER)
            else:
                pseudo_algorithms.append(KEX_STRICT_CLIENT)

        legacy = [name for name in offered if name in LEGACY_ALGORITHMS["kex"]]
        modern = [name for name in offered if name not in LEGACY_ALGORITHMS["kex"]]
        rtnval = modern + pseudo_algorithms + legacy
        return rtnval

    def _rekey_needed(self) -> bool:
        """
            Tells whether enough traffic has passed since the last key exchange to start a new one (RFC 4253
            section 9, RFC 4344 section 3.1).

            :returns: True if a key re-exchange should be started now.
        """
        needed = False
        if self.kex_complete.is_set() and self._kex_in_progress is False and self.active is True:
            if self._awaiting_peer_newkeys is False:
                traffic = self._bytes_out_since_kex + self._bytes_in_since_kex
                packets = self._packets_out_since_kex + self._packets_in_since_kex
                if traffic >= REKEY_BYTES or packets >= REKEY_PACKETS:
                    needed = True
        return needed

    def _read_packet(self):
        """
        Read a single SSH packet from the socket.
        """
        # 1. Read first block (or 4 bytes for length if no encryption)
        # Block size is 8 for unencrypted
        # 1. Read first block (or 4 bytes for length if no encryption)
        # Block size is 8 for unencrypted
        block_size = 8
        if self.decryptor:
            block_size = CIPHER_BLOCK_SIZE

        try:
             # We need to read enough to get packet length.
             # packet_len is 4 bytes.
             # If encrypted, we must read a full block to decrypt the first block which contains length.
             
             first_block = self._read_bytes(block_size)
                 
             if self.decryptor:
                 first_block = self.decryptor.update(first_block)
                 
             # Extract packet length (uint32)
             packet_len = struct.unpack('>I', first_block[:4])[0]

             # The length comes from the peer and has not been authenticated yet: bound it before anything is
             # read or buffered for it.
             self._check_packet_length(packet_len, block_size)
             
             # Calculate remaining bytes to read
             # We already read 'block_size' bytes.
             # Total encrypted part is 'packet_len' + 4 (size field itself is not included in packet_len usually? Wait)
             # RFC 4253: "packet_length: The length of the packet in bytes, not including 'mac' or 'packet_length' field itself."
             # So total data AFTER the 4-byte length field is 'packet_len'.
             # We read 'block_size' bytes. 4 bytes were length. So we read 'block_size - 4' bytes of the rest.
             
             bytes_read_so_far = block_size - 4
             bytes_remaining = packet_len - bytes_read_so_far
             
             if bytes_remaining < 0:
                 raise ValueError("Invalid packet length")
                 
             data = self._read_bytes(bytes_remaining)
             if len(data) < bytes_remaining:
                 raise ConnectionError("Connection closed during packet read")
                 
             if self.decryptor:
                 data = self.decryptor.update(data)
                 
             # Full decrypted payload (including padding_len and padding) is:
             # first_block[4:] + data
             
             full_data = first_block[4:] + data

             # The MAC is checked before anything in the packet is interpreted (as OpenSSH does): a forged or
             # corrupted padding length must fail as a MAC error, not as a distinguishable padding error that
             # would tell an attacker something about the decrypted bytes.
             if self.hmac_in_key and self.mac_len_in > 0:
                 mac = self._read_bytes(self.mac_len_in)
                 if not mac or len(mac) < self.mac_len_in:
                     raise ConnectionError("Connection closed during MAC read")
                     
                 # Verify MAC
                 # mac = HMAC(key, seqno || unencrypted_packet)
                 # unencrypted_packet is what we decrypted (full_data) PLUS the length field (which was in first_block[:4])
                 # Wait, 'full_data' is first_block[4:] + data. 
                 # So we need to reconstruct the "unencrypted packet" as it was sent.
                 # It includes packet_length field.
                 
                 packet_len_bytes = struct.pack('>I', packet_len)
                 unencrypted_packet = packet_len_bytes + full_data
                 
                 seqno_bytes = struct.pack('>I', self.seqno_in)
                 
                 h = hmac.HMAC(self.hmac_in_key, self._mac_hash_in(), backend=default_backend())
                 h.update(seqno_bytes)
                 h.update(unencrypted_packet)
                 expected_mac = h.finalize()
                 
                 # A constant time comparison: how long a mismatch takes must not tell a forger how many
                 # leading bytes of its MAC were right.
                 if constant_time.bytes_eq(mac, expected_mac) is not True:
                     raise SshMacError("MAC Verification Failed!")

             payload = self._payload_from_packet(full_data)

             # The sequence number of this packet, for an SSH_MSG_UNIMPLEMENTED answer (RFC 4253 section 11.4).
             received_seqno = self.seqno_in

             # The inbound sequence number increments for every packet received,
             # encrypted or not, and is only reset by strict key exchange (at each SSH_MSG_NEWKEYS).
             self.seqno_in = (self.seqno_in + 1) & 0xffffffff

             self._bytes_in_since_kex += 4 + packet_len
             self._packets_in_since_kex += 1

             received = SshPacket(payload=payload)
             received.sequence_number = received_seqno
             return received
             
        except (ConnectionError, struct.error) as e:
            logger.warning(f"Read error: {e}")
            raise e

    def _payload_from_packet(self, packet_body: bytes) -> bytes:
        """
            Takes the payload out of a decrypted (and authenticated) packet body: padding_length || payload ||
            padding (RFC 4253 section 6).

            :param packet_body: The packet after its length field.

            :returns: The payload.
            :raises: ProtocolError if the padding length does not fit the packet or is shorter than the four bytes
                     RFC 4253 section 6 requires.  Both roles refuse short padding, as OpenSSH does (W12 P1, D63).
        """
        pad_len = packet_body[0]
        problem = None
        if pad_len > len(packet_body) - 1:
            problem = "is longer than the packet"
        elif pad_len < MIN_PADDING_LENGTH:
            problem = "is shorter than the minimum of {} bytes".format(MIN_PADDING_LENGTH)

        if problem is not None:
            err_msg_lines = [
                "The SSH peer sent a packet whose padding length {}.".format(problem),
                "PADDING LENGTH: {}".format(pad_len),
                "PACKET LENGTH: {}".format(len(packet_body)),
            ]
            raise ProtocolError(os.linesep.join(err_msg_lines))

        payload = packet_body[1:len(packet_body) - pad_len]
        return payload

    @staticmethod
    def _check_packet_length(packet_len: int, block_size: int):
        """
            Validates the 'packet_length' field of a packet before the rest of the packet is read (RFC 4253
            section 6).

            :param packet_len: The length taken from the first block of the packet.
            :param block_size: The cipher block size in effect, 8 when the packet is not encrypted.

            :raises: ProtocolError if the length is too small to hold a packet, larger than
                     ``MAX_PACKET_LENGTH`` or does not end on a block boundary.
        """
        # The smallest packet is one block that holds the length, the padding length and four bytes of
        # padding, so it is never shorter than 5 bytes after the length field.
        minimum_len = block_size - 4
        if minimum_len < 5:
            minimum_len = 5

        problem = None
        if packet_len < minimum_len:
            problem = "is smaller than the minimum of {} bytes".format(minimum_len)
        elif packet_len > MAX_PACKET_LENGTH:
            problem = "is larger than the maximum of {} bytes".format(MAX_PACKET_LENGTH)
        elif (packet_len + 4) % block_size != 0:
            problem = "does not end on a {} byte block boundary".format(block_size)

        if problem is not None:
            err_msg_lines = [
                "The SSH peer sent a packet whose length field {}.".format(problem),
                "PACKET LENGTH: {}".format(packet_len),
                "",
                "The length is read before the packet can be authenticated, so the packet was refused without",
                "reading it.  Either the peer does not speak the SSH protocol or the stream has been corrupted.",
            ]
            err_msg = os.linesep.join(err_msg_lines)
            raise ProtocolError(err_msg)
        return

    def _read_bytes(self, n):
        """Helper to read exactly n bytes"""
        data = bytearray()
        while len(data) < n:
            chunk = self.sock.recv(n - len(data))
            if not chunk:
                # recv() returns nothing only at the end of the stream.  Returning as if there were simply
                # no packet would make the reader loop spin on a socket that stays at end-of-file.
                raise ConnectionError("Connection closed by peer")
            data.extend(chunk)
        return bytes(data)

    def _process_packet(self, packet: SshPacket):
        # Extract message ID
        if not packet.payload:
            # A packet without a message number is malformed (RFC 4253 section 6: the payload starts with it), and
            # skipping it silently would also let it slip past the strict key exchange rule that the peer's
            # SSH_MSG_KEXINIT is its first packet.  OpenSSH disconnects too; both roles do (W12 P1, D63).
            raise ProtocolError("The SSH peer sent a packet with an empty payload.")
        self.last_receive_time = time.monotonic()

        msg_id = packet.payload[0]
        logger.debug(f"Received packet {msg_id}")

        self._check_strict_kex_order(msg_id)

        if msg_id == sshconstants.SSH_MSG_KEXINIT:
            self._handle_kex_init(packet)
        elif self.server_mode is True and msg_id == sshconstants.SSH_MSG_KEXDH_INIT:
            # SSH_MSG_KEXDH_INIT and SSH_MSG_KEX_ECDH_INIT share the number 30.
            if self._ignore_next_kex_packet is True:
                # The client guessed the key exchange method wrong and sent its first packet anyway.
                self._ignore_next_kex_packet = False
            elif self._expecting_kex_method_init is not True:
                raise ProtocolError("The SSH client sent a key exchange message while none was expected.")
            elif self.kex_algorithm in KEX_ECDH_ALGORITHMS:
                self._expecting_kex_method_init = False
                self._handle_kex_ecdh_init(packet)
            else:
                self._expecting_kex_method_init = False
                self._handle_kexdh_init(packet)
        elif self.server_mode is True and \
                sshconstants.SSH_MSG_KEX_METHOD_FIRST <= msg_id <= sshconstants.SSH_MSG_KEX_RANGE_LAST:
            # Group exchange (RFC 4419) and every other method specific message: this server does not use them.
            raise ProtocolError("The SSH client sent key exchange message {}, which this server does not use.".format(
                msg_id))
        elif msg_id == sshconstants.SSH_MSG_KEXDH_REPLY:
            if self._ignore_next_kex_packet is True:
                # The peer guessed the key exchange method wrong and sent its first packet anyway.
                self._ignore_next_kex_packet = False
            elif self._kex_in_progress is not True:
                raise ProtocolError("The SSH peer sent a key exchange reply while no key exchange is in progress.")
            elif self.kex_algorithm in KEX_ECDH_ALGORITHMS:
                self._handle_kex_ecdh_reply(packet)
            else:
                self._handle_kexdh_reply(packet)
        elif msg_id == sshconstants.SSH_MSG_NEWKEYS:
            logger.info("Received SSH_MSG_NEWKEYS")
            if self._awaiting_peer_newkeys is not True:
                raise ProtocolError("The SSH peer sent SSH_MSG_NEWKEYS before the key exchange was finished.")
            self._awaiting_peer_newkeys = False
            self._peer_kexinit_pending = False
            if self.strict_kex is True:
                # Strict key exchange: the inbound sequence number restarts at zero after every NEWKEYS.
                self.seqno_in = 0
            # The peer's NEWKEYS is its last message under the old keys; activate the inbound
            # cipher/MAC now so subsequent traffic decrypts, then signal
            # that key exchange is complete.
            self._activate_incoming()
            self.kex_complete.set()
        elif msg_id == sshconstants.SSH_MSG_DISCONNECT:
            # Raised so the transport loop records the peer's reason for whoever is waiting on the
            # transport, instead of the waiter timing out without a hint of the cause.
            err_msg = self._describe_disconnect(packet, "client" if self.server_mode is True else "server")
            raise ConnectionError(err_msg)
        elif msg_id == sshconstants.SSH_MSG_IGNORE:
            pass
        elif msg_id == sshconstants.SSH_MSG_DEBUG:
            pass
        else:
            # Deliver application packets (auth, then the connection layer) to
            # the registered handler; fall back to the queue if none is set.
            handler = self._message_handler
            if handler is not None:
                handler(packet)
            else:
                with self.lock:
                    self.packet_queue.append(packet)
        return

    def _check_strict_kex_order(self, msg_id: int):
        """
            Enforces strict key exchange (OpenSSH PROTOCOL section 1.10, the Terrapin countermeasure): during the
            initial key exchange only the key exchange messages (and SSH_MSG_DISCONNECT) may arrive, and the
            peer's SSH_MSG_KEXINIT must be its first message.  Messages that are valid at any other time, such as
            SSH_MSG_IGNORE and SSH_MSG_DEBUG, are refused too.

            :param msg_id: The number of the message just received.

            :raises: ProtocolError when strict key exchange is in effect and the message is out of order.
        """
        if self._peer_kexinit_count == 0 and msg_id != sshconstants.SSH_MSG_KEXINIT:
            # Counted before strict key exchange is known: it is decided by the peer's first SSH_MSG_KEXINIT.
            self._packets_before_first_kexinit += 1

        if self.strict_kex is True and self.kex_complete.is_set() is False:
            allowed = msg_id in (sshconstants.SSH_MSG_KEXINIT, sshconstants.SSH_MSG_NEWKEYS,
                                 sshconstants.SSH_MSG_DISCONNECT) or \
                sshconstants.SSH_MSG_KEX_METHOD_FIRST <= msg_id <= sshconstants.SSH_MSG_KEX_RANGE_LAST
            if allowed is not True:
                raise ProtocolError("The SSH peer sent message {} during the initial key exchange, which strict key "
                                    "exchange does not allow.".format(msg_id))
        return

    def send_unimplemented(self, packet: SshPacket):
        """
            Answers a message this side does not implement with SSH_MSG_UNIMPLEMENTED, which carries the
            message's sequence number (RFC 4253 section 11.4).

            :param packet: The message, as read from the wire.
        """
        sequence_number = packet.sequence_number
        if sequence_number is None:
            sequence_number = 0

        reply = SshPacket(sshconstants.SSH_MSG_UNIMPLEMENTED)
        reply.add_uint32(sequence_number)
        self.send_packet(reply)
        return

    @staticmethod
    def _describe_disconnect(packet: SshPacket, peer_role: str = "server") -> str:
        """
            Builds the error message for an SSH_MSG_DISCONNECT from the peer (RFC 4253 section 11.1).

            :param packet: The received message, starting with its message number.
            :param peer_role: "server" or "client", the peer's role for the message.

            :returns: The message, with the peer's reason code and description when they can be read.
        """
        payload = bytes(packet.payload)

        reason_text = "unknown"
        description = ""
        if len(payload) >= 5:
            reason_code = struct.unpack('>I', payload[1:5])[0]
            reason_name = sshconstants.SSH_DISCONNECT_REASON_NAMES.get(reason_code, "UNKNOWN")
            reason_text = "{} ({})".format(reason_name, reason_code)
        if len(payload) >= 9:
            description_len = struct.unpack('>I', payload[5:9])[0]
            description = payload[9:9 + description_len].decode('utf-8', errors='replace')

        err_msg_lines = [
            "The SSH {} closed the connection (SSH_MSG_DISCONNECT).".format(peer_role),
            "REASON: {}".format(reason_text),
            "DESCRIPTION: {}".format(description),
        ]
        err_msg = os.linesep.join(err_msg_lines)
        return err_msg

    def register_handler(self, handler):
        """
        Register a callable(packet) to receive non-transport (application)
        messages. Replaces any previously registered handler.
        """
        self._message_handler = handler
        return

    def _handle_kex_init(self, packet):
        if self.server_mode is True and self._peer_kexinit_pending is True:
            raise ProtocolError("The SSH client sent a second SSH_MSG_KEXINIT before it finished the key exchange.")

        self.kex_init_rcvd = True
        logger.info("Received KEXINIT")

        # Store for hash H.  The payload starts with the message number (I_C / I_S of RFC 4253 section 8).
        if self.server_mode is True:
            self.client_kex_init_payload = packet.payload
        else:
            self.server_kex_init_payload = packet.payload

        # Parse the peer's proposals.  to_bytes() starts with the message number whether the packet came
        # off the wire (the number is the first payload byte) or was built with a message number.
        proposal = SshPacket(payload=packet.to_bytes())
        proposal.get_byte() # SSH_MSG_KEXINIT
        proposal.get_bytes(16) # cookie
        name_lists = []
        for _ in range(10):
            name_lists.append(proposal.get_name_list())
        first_kex_packet_follows = proposal.get_boolean()
        proposal.get_uint32() # reserved
        self._peer_proposals = name_lists

        first_peer_kexinit = self._peer_kexinit_count == 0
        self._peer_kexinit_count += 1
        self._peer_kexinit_pending = True
        if first_peer_kexinit is True:
            self._note_first_peer_kexinit(name_lists[0])

        if self._kex_in_progress is not True:
            # The peer started a key re-exchange.  RFC 4253 section 9: it must be answered with our own
            # SSH_MSG_KEXINIT, and the exchange hash is computed over this new pair of payloads.
            self.send_kex_init()

        self._negotiate_algorithms(first_kex_packet_follows)

    def _note_first_peer_kexinit(self, peer_kex_algorithms: list):
        """
            Reads the pseudo-algorithms of the peer's first SSH_MSG_KEXINIT: strict key exchange (both roles) and
            the client's request for SSH_MSG_EXT_INFO (server role).  Later SSH_MSG_KEXINIT messages never change
            them (OpenSSH PROTOCOL section 1.10, RFC 8308 section 2.1).

            :param peer_kex_algorithms: The peer's kex_algorithms name-list.

            :raises: ProtocolError if strict key exchange is in effect and the peer sent something before its
                     SSH_MSG_KEXINIT.
        """
        peer_strict_marker = KEX_STRICT_SERVER
        if self.server_mode is True:
            peer_strict_marker = KEX_STRICT_CLIENT
            self._peer_wants_ext_info = EXT_INFO_CLIENT in peer_kex_algorithms

        if self.offer_strict_kex is True and peer_strict_marker in peer_kex_algorithms:
            self.strict_kex = True
            logger.info("Strict key exchange is in effect")
            if self._packets_before_first_kexinit > 0:
                raise ProtocolError("The SSH peer sent {} message(s) before its SSH_MSG_KEXINIT, which strict key "
                                    "exchange does not allow.".format(self._packets_before_first_kexinit))
        return

    def _negotiate_algorithms(self, first_kex_packet_follows: bool = False):
        """
            Chooses the algorithms of the key exchange from our proposal and the peer's (RFC 4253 section
            7.1: the first algorithm on the client's list that the server also supports).  The client then sends
            the first message of the chosen key exchange method; the server waits for it.

            :param first_kex_packet_follows: The flag from the peer's SSH_MSG_KEXINIT.

            :raises: ProtocolError if the two sides have no algorithm in common in some category.
        """
        peer = self._peer_proposals

        # The name-lists in wire order: kex, host key, then cipher, MAC and compression client to server
        # followed by server to client.  'out' and 'in' are this side's sending and receiving directions.
        c2s_index, s2c_index = 0, 1
        if self.server_mode is True:
            out_index, in_index = s2c_index, c2s_index
        else:
            out_index, in_index = c2s_index, s2c_index
        direction_names = ("client to server", "server to client")

        kex_algorithm = self._choose_algorithm("key exchange", self._offered_algorithms("kex"), peer[0])
        host_key_algorithm = self._choose_algorithm("host key", self._offered_algorithms("keys"), peer[1])
        cipher_out = self._choose_algorithm("{} cipher".format(direction_names[out_index]),
                                            self._offered_algorithms("ciphers"), peer[2 + out_index])
        cipher_in = self._choose_algorithm("{} cipher".format(direction_names[in_index]),
                                           self._offered_algorithms("ciphers"), peer[2 + in_index])
        mac_out = self._choose_algorithm("{} MAC".format(direction_names[out_index]),
                                         self._offered_algorithms("macs"), peer[4 + out_index])
        mac_in = self._choose_algorithm("{} MAC".format(direction_names[in_index]),
                                        self._offered_algorithms("macs"), peer[4 + in_index])
        self._choose_algorithm("client to server compression", ["none"], peer[6])
        self._choose_algorithm("server to client compression", ["none"], peer[7])

        self.kex_algorithm = kex_algorithm
        self.host_key_algorithm = host_key_algorithm
        self.cipher_out_algorithm = cipher_out
        self.cipher_in_algorithm = cipher_in
        self.mac_out_algorithm = mac_out
        self.mac_in_algorithm = mac_in

        logger.info("Negotiated kex=%s hostkey=%s cipher=%s/%s mac=%s/%s", kex_algorithm, host_key_algorithm,
                    cipher_out, cipher_in, mac_out, mac_in)

        self._ignore_next_kex_packet = False
        if first_kex_packet_follows is True:
            # RFC 4253 section 7.1: the peer already sent the first packet of the method it guessed.  Both roles
            # follow RFC 4253 section 7 as OpenSSH reads it (W12 P1, D60): the guess is right only when both sides
            # prefer the same kex and host key algorithms (the first entries of both lists match).  A peer that
            # guessed its own first choice resends after a wrong guess, so a side that judged the guess by the
            # negotiated algorithm alone would misread the next packet.
            our_kex = self._offered_algorithms("kex")
            our_keys = self._offered_algorithms("keys")
            guessed_right = len(peer[0]) > 0 and len(our_kex) > 0 and peer[0][0] == our_kex[0] and \
                len(peer[1]) > 0 and len(our_keys) > 0 and peer[1][0] == our_keys[0]
            if guessed_right is False:
                self._ignore_next_kex_packet = True

        if self.server_mode is True:
            # The client speaks first in every method this server implements.
            self._expecting_kex_method_init = True
        elif kex_algorithm in KEX_ECDH_ALGORITHMS:
            self._send_kex_ecdh_init()
        else:
            self._send_kexdh_init()
        return

    def _choose_algorithm(self, category: str, ours: list, theirs: list) -> str:
        """
            Picks the first algorithm on the client's list that the server also supports (RFC 4253 section 7.1).
            In the client role that is the first of ours the peer supports, in the server role the first of the
            peer's that we support.

            :param category: What is being negotiated, for the error message.
            :param ours: Our algorithms, most preferred first.
            :param theirs: The peer's algorithms.

            :returns: The chosen algorithm name.
            :raises: ProtocolError if there is none in common.
        """
        client_list, server_list = ours, theirs
        if self.server_mode is True:
            client_list, server_list = theirs, ours

        chosen = None
        for name in client_list:
            if name in server_list:
                chosen = name
                break

        if chosen is None:
            peer_name = self.hostname
            if self.server_mode is True:
                peer_name = self.remote_version
            err_msg_lines = [
                "The SSH client and the server '{}' have no {} algorithm in common.".format(peer_name, category),
                "CLIENT OFFERS: {}".format(", ".join(client_list)),
                "SERVER OFFERS: {}".format(", ".join(server_list)),
            ]
            legacy_names = [name for names in LEGACY_ALGORITHMS.values() for name in names]
            peer_legacy = [name for name in theirs if name in legacy_names]
            if self.allow_legacy_algorithms is not True and len(peer_legacy) > 0:
                if self.server_mode is True:
                    err_msg_lines.extend([
                        "",
                        "The client offers legacy SHA-1 based algorithms ({}), which this server does not".format(
                            ", ".join(peer_legacy)),
                        "offer by default.  Upgrade the client, or allow legacy algorithms on the server.",
                    ])
                else:
                    err_msg_lines.extend([
                        "",
                        "The server supports legacy SHA-1 based algorithms ({}), which this client does not offer".format(
                            ", ".join(peer_legacy)),
                        "by default.  Upgrade the server, or pass allow_legacy_algorithms=True to connect to it anyway.",
                    ])
            err_msg = os.linesep.join(err_msg_lines)
            raise SshNegotiationError(err_msg)

        return chosen

    def _new_dh_private_key(self):
        """
            Generates our ephemeral key for the negotiated finite field Diffie-Hellman group and records the
            group's parameters in ``dh_parameters``.
        """
        prime = KEX_DH_GROUP_PRIMES[self.kex_algorithm]
        params = dh.DHParameterNumbers(p=prime, g=DH_GENERATOR)
        self.dh_parameters = params.parameters(default_backend())
        self.dh_private_key = self.dh_parameters.generate_private_key()
        self.dh_public_key = self.dh_private_key.public_key()
        return

    def _send_kexdh_init(self):
        logger.info("Sending KEXDH_INIT")
        # Generate the DH key pair of the negotiated group (group 14: 2048-bit, group 16: 4096-bit MODP).
        self._new_dh_private_key()

        e = self.dh_public_key.public_numbers().y
        
        # Send packet
        pkt = SshPacket(sshconstants.SSH_MSG_KEXDH_INIT)
        pkt.add_mpint(e)
        self.send_packet(pkt)

    def _new_ecdh_private_key(self):
        """
            Generates our ephemeral key for the negotiated elliptic curve method and records its public part as
            the bytes sent on the wire (Q_C or Q_S): 32 raw bytes for curve25519 (RFC 8731), a SEC1 uncompressed
            point for the NIST curves (RFC 5656 section 4).
        """
        if self.kex_algorithm in KEX_CURVE25519_ALGORITHMS:
            self.ecdh_private_key = x25519.X25519PrivateKey.generate()
            self.ecdh_public_bytes = self.ecdh_private_key.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
        else:
            curve_class = KEX_NIST_ECDH_CURVES[self.kex_algorithm]
            self.ecdh_private_key = ec.generate_private_key(curve_class())
            self.ecdh_public_bytes = self.ecdh_private_key.public_key().public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint
            )
        return

    def _compute_ecdh_shared_secret(self, peer_public_bytes: bytes) -> int:
        """
            Computes the shared secret K of an elliptic curve exchange from the peer's ephemeral public key.

            :param peer_public_bytes: Q_S (client role) or Q_C (server role) as received.

            :returns: K as an integer: the X25519 output read as an unsigned big-endian number (RFC 8731 section
                      3.1), or the x-coordinate of the shared point for the NIST curves (RFC 5656 section 4).
            :raises: ProtocolError if the peer's key is not a valid key for the curve.
        """
        peer_public_bytes = bytes(peer_public_bytes)
        if self.kex_algorithm in KEX_CURVE25519_ALGORITHMS:
            if len(peer_public_bytes) != 32:
                raise ProtocolError("The SSH peer sent a Curve25519 public key that is not 32 bytes long.")
            peer_public_key = x25519.X25519PublicKey.from_public_bytes(peer_public_bytes)
            try:
                # exchange() refuses a peer key that yields the all-zero shared secret, as RFC 8731 section 3
                # requires.
                shared_key = self.ecdh_private_key.exchange(peer_public_key)
            except ValueError as exchange_err:
                raise ProtocolError("The SSH peer's Curve25519 public key is not acceptable.") from exchange_err
        else:
            curve_class = KEX_NIST_ECDH_CURVES[self.kex_algorithm]
            # RFC 5656 section 4: Q is an uncompressed point; from_encoded_point checks that it is on the curve
            # (section 4 requires the receiver to validate it, see also section 3.1.1).
            if len(peer_public_bytes) == 0 or peer_public_bytes[0] != 0x04:
                raise ProtocolError("The SSH peer's ECDH public key is not an uncompressed point.")
            try:
                peer_public_key = ec.EllipticCurvePublicKey.from_encoded_point(curve_class(), peer_public_bytes)
                shared_key = self.ecdh_private_key.exchange(ec.ECDH(), peer_public_key)
            except ValueError as point_err:
                raise ProtocolError("The SSH peer's ECDH public key is not a valid point on the curve.") \
                    from point_err

        rtnval = int.from_bytes(shared_key, byteorder='big')
        return rtnval

    def _send_kex_ecdh_init(self):
        """
            Starts an elliptic curve key exchange (RFC 8731, RFC 5656 section 4): sends our ephemeral public key.
        """
        logger.info("Sending KEX_ECDH_INIT")
        self._new_ecdh_private_key()

        pkt = SshPacket(sshconstants.SSH_MSG_KEX_ECDH_INIT)
        pkt.add_string(self.ecdh_public_bytes) # Q_C
        self.send_packet(pkt)
        return

    def _handle_kexdh_reply(self, packet: SshPacket):
        logger.info("Received KEXDH_REPLY")

        # Consume the message-id byte (payload[0]) before parsing the fields.
        packet.get_byte()

        # 1. Parse packet
        # K_S: server public host key and certificates (K_S)
        host_key_bytes = packet.get_string()
        # f: server public host key (f)
        server_f = packet.get_mpint()
        # s: signature of H
        signature_blob = packet.get_string()
        
        # 2. Parse Host Key
        self.host_key = self._parse_host_key(host_key_bytes)
        if not self.host_key:
            raise SshHostKeySignatureError("Unsupported host key type")
             
        # 3. Compute Shared Secret K
        self.shared_secret_K = self._compute_shared_secret(server_f)
        
        # 4. Compute Exchange Hash H
        # Client e is needed.
        client_e = self.dh_public_key.public_numbers().y
        
        self.exchange_hash_H = self._compute_exchange_hash(
            host_key_bytes,
            client_e,
            server_f,
            self.shared_secret_K
        )
        
        self._finish_key_exchange(host_key_bytes, signature_blob)

    def _handle_kex_ecdh_reply(self, packet: SshPacket):
        """
            Handles SSH_MSG_KEX_ECDH_REPLY of an elliptic curve key exchange (RFC 8731, RFC 5656 section 4).

            :param packet: The received message, starting with its message number.
        """
        logger.info("Received KEX_ECDH_REPLY")

        # Consume the message-id byte (payload[0]) before parsing the fields.
        packet.get_byte()

        # K_S: server public host key
        host_key_bytes = packet.get_string()
        # Q_S: server ephemeral public key
        server_public_bytes = packet.get_string()
        # s: signature of H
        signature_blob = packet.get_string()

        self.host_key = self._parse_host_key(host_key_bytes)
        if not self.host_key:
            raise SshHostKeySignatureError("Unsupported host key type")

        self.shared_secret_K = self._compute_ecdh_shared_secret(server_public_bytes)
        self.exchange_hash_H = self._compute_ecdh_exchange_hash(host_key_bytes, self.ecdh_public_bytes,
                                                                server_public_bytes, self.shared_secret_K)

        self._finish_key_exchange(host_key_bytes, signature_blob)
        return

    def _compute_ecdh_exchange_hash(self, host_key_bytes: bytes, client_public: bytes, server_public: bytes,
                                    shared_secret_k: int) -> bytes:
        """
            H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K) (RFC 5656 section 4, RFC 8731 section 3).

            :returns: The exchange hash.
        """
        h_pkt = SshPacket()
        h_pkt.add_string(self._client_version())
        h_pkt.add_string(self._server_version())
        h_pkt.add_string(self.client_kex_init_payload) # I_C
        h_pkt.add_string(self.server_kex_init_payload) # I_S
        h_pkt.add_string(host_key_bytes) # K_S
        h_pkt.add_string(client_public) # Q_C
        h_pkt.add_string(server_public) # Q_S
        h_pkt.add_mpint(shared_secret_k) # K

        rtnval = self._kex_hash(h_pkt.payload)
        return rtnval

    def _client_version(self) -> str:
        """
            :returns: V_C, the client's identification string without CR LF.
        """
        rtnval = self.local_version
        if self.server_mode is True:
            rtnval = self.remote_version
        return rtnval

    def _server_version(self) -> str:
        """
            :returns: V_S, the server's identification string without CR LF.
        """
        rtnval = self.remote_version
        if self.server_mode is True:
            rtnval = self.local_version
        return rtnval

    @staticmethod
    def _check_message_end(packet: SshPacket, message_name: str):
        """
            :param packet: A message that has been parsed to its last field.
            :param message_name: The message, for the error.

            :raises: ProtocolError if bytes follow the last field.
        """
        if len(packet.remaining) != 0:
            raise ProtocolError("The SSH peer's {} has {} unexpected trailing bytes.".format(
                message_name, len(packet.remaining)))
        return

    def _handle_kexdh_init(self, packet: SshPacket):
        """
            The server role's answer to SSH_MSG_KEXDH_INIT of a finite field Diffie-Hellman exchange (RFC 4253
            section 8, RFC 8268): computes K and H, signs H with the host key and sends SSH_MSG_KEXDH_REPLY
            followed by SSH_MSG_NEWKEYS.

            :param packet: The received message, starting with its message number.

            :raises: ProtocolError if e is outside (1, p-1) or the message is malformed.
        """
        logger.info("Received KEXDH_INIT")
        packet.get_byte()
        client_e = packet.get_mpint()
        self._check_message_end(packet, "SSH_MSG_KEXDH_INIT")

        self._new_dh_private_key()
        prime = self.dh_parameters.parameter_numbers().p
        # RFC 4253 section 8: e must be in [1, p-1]; like OpenSSH the trivial values 1 and p-1 are refused too.
        if not (1 < client_e < prime - 1):
            raise ProtocolError("The SSH client's Diffie-Hellman public value e is out of range.")

        server_f = self.dh_public_key.public_numbers().y
        peer_public_key = dh.DHPublicNumbers(client_e, self.dh_parameters.parameter_numbers()).public_key(
            default_backend())
        shared_key = self.dh_private_key.exchange(peer_public_key)
        self.shared_secret_K = int.from_bytes(shared_key, byteorder='big')

        host_key = self._server_host_key_for(self.host_key_algorithm)
        host_key_bytes = bytes(host_key.as_bytes())
        self.exchange_hash_H = self._compute_exchange_hash(host_key_bytes, client_e, server_f, self.shared_secret_K)

        reply = SshPacket(sshconstants.SSH_MSG_KEXDH_REPLY)
        reply.add_string(host_key_bytes) # K_S
        reply.add_mpint(server_f) # f
        reply.add_string(self._sign_exchange_hash(host_key)) # signature of H
        self.send_packet(reply)

        self._send_newkeys()
        return

    def _handle_kex_ecdh_init(self, packet: SshPacket):
        """
            The server role's answer to SSH_MSG_KEX_ECDH_INIT of an elliptic curve exchange (RFC 5656 section 4,
            RFC 8731): computes K and H, signs H with the host key and sends SSH_MSG_KEX_ECDH_REPLY followed by
            SSH_MSG_NEWKEYS.

            :param packet: The received message, starting with its message number.

            :raises: ProtocolError if Q_C is not a valid public key or the message is malformed.
        """
        logger.info("Received KEX_ECDH_INIT")
        packet.get_byte()
        client_public_bytes = packet.get_string()
        self._check_message_end(packet, "SSH_MSG_KEX_ECDH_INIT")

        self._new_ecdh_private_key()
        self.shared_secret_K = self._compute_ecdh_shared_secret(client_public_bytes)

        host_key = self._server_host_key_for(self.host_key_algorithm)
        host_key_bytes = bytes(host_key.as_bytes())
        self.exchange_hash_H = self._compute_ecdh_exchange_hash(host_key_bytes, client_public_bytes,
                                                                self.ecdh_public_bytes, self.shared_secret_K)

        reply = SshPacket(sshconstants.SSH_MSG_KEX_ECDH_REPLY)
        reply.add_string(host_key_bytes) # K_S
        reply.add_string(self.ecdh_public_bytes) # Q_S
        reply.add_string(self._sign_exchange_hash(host_key)) # signature of H
        self.send_packet(reply)

        self._send_newkeys()
        return

    def _server_host_key_for(self, host_key_algorithm: str):
        """
            :param host_key_algorithm: The negotiated host key algorithm.

            :returns: The server's host key of the type that algorithm signs with.
            :raises: ProtocolError if no such key is held (the algorithm would not have been offered).
        """
        key_type = HOST_KEY_ALGORITHM_KEY_TYPES[host_key_algorithm]
        rtnval = None
        for key in self.server_host_keys:
            if key.get_name() == key_type:
                rtnval = key
                break

        if rtnval is None:
            raise ProtocolError("The SSH server holds no '{}' host key.".format(key_type))
        return rtnval

    def _sign_exchange_hash(self, host_key) -> bytes:
        """
            Signs the exchange hash H with the host key and the negotiated signature algorithm (RFC 4253 section
            6.6): string algorithm name, string signature.

            :param host_key: The server's private host key.

            :returns: The signature blob.
        """
        signature = host_key.sign(self.exchange_hash_H, algorithm=self.host_key_algorithm)

        blob = SshPacket()
        blob.add_string(self.host_key_algorithm)
        blob.add_string(signature)
        rtnval = bytes(blob.payload)
        return rtnval

    def _finish_key_exchange(self, host_key_bytes: bytes, signature_blob: bytes):
        """
            The steps every key exchange method ends with: verify the server's signature over the exchange
            hash, check that its host key is trusted and switch to the new keys.

            :param host_key_bytes: The server's public host key blob (K_S).
            :param signature_blob: The server's signature of the exchange hash.
        """
        # 5. Verify Signature
        # Signature blob structure: string algo, string sig
        # We need to parse it to get the raw signature bytes if needed, 
        # but our Keys class verify might expect raw bytes? 
        # RFC 4253: "The signature is produced using the private host key... 
        # The signature format is defined in section 6.6."
        # Section 6.6: string "ssh-rsa", string rsa_signature_blob.
        # So signature_blob IS the structure (algo, blob).
        
        # We need to extract the raw signature from the blob.
        # Let's peek at the algo.
        # Helper to parse signature blob
        sig_pkt = SshPacket(payload=signature_blob)
        sig_algo = sig_pkt.get_string().decode('utf-8')
        raw_sig = sig_pkt.get_string()
        
        # The signature must be made with the negotiated host key algorithm, by a key of the type that
        # algorithm belongs to.  An RSA key signs as "ssh-rsa", "rsa-sha2-256" or "rsa-sha2-512" (RFC 8332),
        # so the signature's name is compared with the negotiated algorithm and not with the key type.
        expected_algo = self.host_key_algorithm
        if expected_algo is None:
            expected_algo = self.host_key.get_name()
            
        if sig_algo != expected_algo:
            raise SshSignatureAlgorithmError(f"Signature algorithm mismatch: {sig_algo} vs {expected_algo}")

        expected_key_type = HOST_KEY_ALGORITHM_KEY_TYPES.get(expected_algo)
        if expected_key_type != self.host_key.get_name():
            raise SshSignatureAlgorithmError(
                f"Host key type mismatch: {self.host_key.get_name()} vs {expected_key_type}")

        if not self.host_key.verify(self.exchange_hash_H, raw_sig, algorithm=sig_algo):
            raise SshHostKeySignatureError("Host Key Verification Failed!")

        logger.info("Host key signature verified")

        # The signature only proves the peer holds the private key for the
        # presented host key; it does NOT prove the key is the one we expect.
        # Consult the trust verifier (known_hosts / policy) before proceeding,
        # otherwise a man-in-the-middle presenting its own key would be accepted.
        self._verify_host_key_trust(host_key_bytes)

        # 6. Send NEWKEYS
        self._send_newkeys()

    def _verify_host_key_trust(self, host_key_bytes: bytes):
        """
        Confirm the server's host key is trusted for this host. The signature
        check proves key ownership only; this establishes key identity and is
        the defense against a man-in-the-middle.
        """
        verifier = self.host_key_verifier
        if verifier is None:
            err_msg = ("No host-key trust verifier configured; refusing to trust the "
                       "server host key. Configure a host-key policy on the client.")
            raise SshUntrustedHostKeyError(err_msg)

        key_type = self.host_key.get_name()
        trusted = verifier(self.hostname, key_type, host_key_bytes)
        if trusted is not True:
            err_msg = "Server host key for '{}' ({}) is not trusted.".format(self.hostname, key_type)
            raise SshUntrustedHostKeyError(err_msg)

        logger.info("Server host key is trusted for %s", self.hostname)
        return

    def _parse_host_key(self, data: bytes):
        # Allow parsing of supported keys
        # Data is: string key_type, ...
        pkt = SshPacket(payload=data)
        key_type = pkt.get_string().decode('utf-8')
        
        if key_type == 'ssh-rsa':
            e = pkt.get_mpint()
            n = pkt.get_mpint()
            # Construct RSA Key
            pub_numbers = rsa.RSAPublicNumbers(e, n)
            pub_key = pub_numbers.public_key(default_backend())
            return SshRSAKey(pub_key=pub_key)
        elif key_type == 'ssh-ed25519':
            key_bytes = pkt.get_string()
            pub_key = ed25519.Ed25519PublicKey.from_public_bytes(key_bytes)
            return SshEd25519Key(pub_key=pub_key)
        elif key_type in ECDSA_KEY_TYPES:
            # RFC 5656 section 3.1; the blob is validated (curve identifier, point on the curve) by the parser.
            return public_key_from_blob(data)
        else:
            # The type name comes from the peer: %r keeps control bytes out of the log.
            logger.warning("Unknown host key type: %r", key_type)
            return None

    def _compute_shared_secret(self, server_f: int) -> int:
        # K = f^x mod p
        # cryptography DH object doing exchange
        
        # RFC 4253 section 8: f must be in [1, p-1]; 1 and p-1 are refused as well, as OpenSSH does (they force
        # the shared secret to 1 or +-1, which an attacker in the middle could predict) (W12 P1, D63).
        p = self.dh_parameters.parameter_numbers().p
        if not (1 < server_f < p - 1):
            raise ProtocolError("DH public value f out of range")
             
        # Compute shared key
        # cryptography requires the peer public key as object
        # but we only have the int y (f). 
        # We reconstruct DHPublicKey.
        
        # Note: parameter_numbers() returns full p/g/q if available?
        # Group 14 p and g are known.
        
        peer_public_numbers = dh.DHPublicNumbers(server_f, self.dh_parameters.parameter_numbers())
        peer_public_key = peer_public_numbers.public_key(default_backend())
        
        shared_key = self.dh_private_key.exchange(peer_public_key)
        
        # "K is stored as a mpint" -> The shared secret K IS the result of exchange,
        # but SSH treats it as mpint (signed). 
        # Cryptography returns bytes. We need to convert bytes to int.
        
        K_int = int.from_bytes(shared_key, byteorder='big')
        return K_int

    def _kex_hash(self, data: bytes) -> bytes:
        """
            Hashes data with the hash of the negotiated key exchange method.

            :param data: The data to hash.

            :returns: The digest.
        """
        hash_name = KEX_ALGORITHM_HASHES[self.kex_algorithm]
        digest = hashlib.new(hash_name, bytes(data)).digest()
        return digest

    def _compute_exchange_hash(self, host_key_bytes, client_e, server_f, shared_secret_K):
        # H = hash(V_C || V_S || I_C || I_S || K_S || e || f || K)
        # V_C: Client ID string (CR, LF excluded if present? No, raw string sent)
        # RFC 4253: V_C is the client's identification string (CR and LF excluded).
        # My self.local_version is "SSH-2.0-..."
        # self.remote_version is also stripped.
        
        # H calculation requires packing data into a buffer.
        h_pkt = SshPacket()
        h_pkt.add_string(self._client_version())
        h_pkt.add_string(self._server_version())
        h_pkt.add_string(self.client_kex_init_payload) # I_C
        h_pkt.add_string(self.server_kex_init_payload) # I_S
        h_pkt.add_string(host_key_bytes) # K_S
        h_pkt.add_mpint(client_e) # e
        h_pkt.add_mpint(server_f) # f
        h_pkt.add_mpint(shared_secret_K) # K
        
        # The hash of the negotiated method: SHA-256, or SHA-1 for diffie-hellman-group14-sha1.
        digest = self._kex_hash(h_pkt.payload)
        return digest

    def _ensure_session_id(self):
        # On the first key exchange the session id is the exchange hash H; it is
        # fixed for the life of the connection even across later rekeys.
        if self.session_id is None:
            self.session_id = self.exchange_hash_H
        return

    def _activate_outgoing(self):
        """
        Activate our outbound cipher and MAC. Called immediately after we send
        our NEWKEYS, so subsequent outbound packets are encrypted.
        Keys 'C'/'A'/'E' (client to server) per RFC 4253 section 7.2 for the client role,
        'D'/'B'/'F' (server to client) for the server role.
        """
        self._ensure_session_id()

        iv_letter, key_letter, mac_letter = b'A', b'C', b'E'
        if self.server_mode is True:
            iv_letter, key_letter, mac_letter = b'B', b'D', b'F'

        key_len = CIPHER_ALGORITHM_KEY_LENGTHS[self.cipher_out_algorithm]
        iv_len = CIPHER_BLOCK_SIZE
        mac_hash, mac_len = MAC_ALGORITHM_HASHES[self.mac_out_algorithm]
        c2s_iv = self._compute_key(iv_letter, iv_len)
        c2s_key = self._compute_key(key_letter, key_len)
        c2s_mac_key = self._compute_key(mac_letter, mac_len)

        cipher_enc = Cipher(algorithms.AES(c2s_key), modes.CTR(c2s_iv), backend=default_backend())
        self.encryptor = cipher_enc.encryptor()
        self.hmac_out_key = c2s_mac_key
        self.mac_len_out = mac_len
        self._mac_hash_out = mac_hash

        logger.info("Outbound encryption activated (%s + %s)", self.cipher_out_algorithm, self.mac_out_algorithm)
        return

    def _activate_incoming(self):
        """
        Activate our inbound cipher and MAC. Called after we
        receive the peer's NEWKEYS, so subsequent inbound packets decrypt.
        Keys 'D'/'B'/'F' (server to client) per RFC 4253 section 7.2 for the client role,
        'C'/'A'/'E' (client to server) for the server role.
        """
        self._ensure_session_id()

        iv_letter, key_letter, mac_letter = b'B', b'D', b'F'
        if self.server_mode is True:
            iv_letter, key_letter, mac_letter = b'A', b'C', b'E'

        key_len = CIPHER_ALGORITHM_KEY_LENGTHS[self.cipher_in_algorithm]
        iv_len = CIPHER_BLOCK_SIZE
        mac_hash, mac_len = MAC_ALGORITHM_HASHES[self.mac_in_algorithm]
        s2c_iv = self._compute_key(iv_letter, iv_len)
        s2c_key = self._compute_key(key_letter, key_len)
        s2c_mac_key = self._compute_key(mac_letter, mac_len)

        cipher_dec = Cipher(algorithms.AES(s2c_key), modes.CTR(s2c_iv), backend=default_backend())
        self.decryptor = cipher_dec.decryptor()
        self.hmac_in_key = s2c_mac_key
        self.mac_len_in = mac_len
        self._mac_hash_in = mac_hash

        logger.info("Inbound encryption activated (%s + %s)", self.cipher_in_algorithm, self.mac_in_algorithm)
        return

    def _compute_key(self, id_byte: bytes, key_len: int) -> bytes:
        """
        Derive key of length 'key_len' using id_byte.
        K = HASH(K || H || id_byte || session_id)
        Extend if needed.
        """
        # K is mpint. Need bytes.
        # Helper to encode mpint as bytes (including length field)? 
        # RFC 4253: "K is encoded as mpint". 
        # But for hash input, it is just the mpint bytes?
        # RFC 4253 Section 5: "Representation of mpints in the hash..."
        # It says: "The shared secret K is encoded as a mpint".
        # So it includes the 4-byte length.
        
        def to_mpint_bytes(n):
            # Same logic as Packet.add_mpint but return bytes
            l = n.bit_length()
            if l == 0:
                 return b'\x00\x00\x00\x00'
            byte_len = (l + 8) // 8
            val_bytes = n.to_bytes(byte_len, 'big', signed=True)
            return struct.pack('>I', len(val_bytes)) + val_bytes

        K_bytes = to_mpint_bytes(self.shared_secret_K)
        H_bytes = self.exchange_hash_H
        
        # The hash is the one of the key exchange method that produced K and H (RFC 4253 section 7.2).
        hash_name = KEX_ALGORITHM_HASHES[self.kex_algorithm]

        # Hash 1
        h = hashlib.new(hash_name)
        h.update(K_bytes)
        h.update(H_bytes)
        h.update(id_byte)
        h.update(self.session_id)
        digest = h.digest()
        
        result = digest
        
        # Extend if needed
        while len(result) < key_len:
            h = hashlib.new(hash_name)
            h.update(K_bytes)
            h.update(H_bytes)
            h.update(result)
            result += h.digest()
            
        return result[:key_len]

    def _send_newkeys(self):
        pkt = SshPacket(sshconstants.SSH_MSG_NEWKEYS)
        payload = pkt.to_bytes()

        # One hold of the lock for all of it, so nothing can be sent between our NEWKEYS and the switch to
        # the new keys.
        with self._send_condition:
            self._write_payload_locked(payload)
            logger.info("Sent NEWKEYS")
            if self.strict_kex is True:
                # Strict key exchange: the outbound sequence number restarts at zero after every NEWKEYS.
                self.seqno_out = 0
            # Everything we send after our NEWKEYS must be encrypted, so
            # activate the outbound direction now. The inbound direction is activated
            # only when the peer's NEWKEYS arrives (see _process_packet).
            self._activate_outgoing()
            self._awaiting_peer_newkeys = True

            if self.server_mode is True and self._peer_wants_ext_info is True and self._ext_info_sent is False:
                # RFC 8308 section 2.4: sent as the next packet after the server's first NEWKEYS.
                self._ext_info_sent = True
                self._write_payload_locked(self._build_ext_info())

            # Our side of the key exchange is finished: other messages may be sent again, starting with the
            # ones the reader thread had to hold back.
            self._kex_in_progress = False
            self._bytes_out_since_kex = 0
            self._bytes_in_since_kex = 0
            self._packets_out_since_kex = 0
            self._packets_in_since_kex = 0

            deferred_payloads = self._deferred_payloads
            self._deferred_payloads = []
            for deferred_payload in deferred_payloads:
                self._write_payload_locked(deferred_payload)

            self._send_condition.notify_all()
        return

    def _build_ext_info(self) -> bytes:
        """
            Builds the server's SSH_MSG_EXT_INFO (RFC 8308 section 2.3) with the 'server-sig-algs' extension
            (section 3.1): the public key algorithms this server accepts for user authentication.

            :returns: The message payload.
        """
        pkt = SshPacket(sshconstants.SSH_MSG_EXT_INFO)
        pkt.add_uint32(1) # nr-extensions
        pkt.add_string("server-sig-algs")
        pkt.add_string(",".join(self.server_sig_algs))
        rtnval = pkt.to_bytes()
        return rtnval
