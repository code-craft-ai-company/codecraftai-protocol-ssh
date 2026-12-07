"""
SSH Keys Interface
"""
import base64

from abc import ABC, abstractmethod
from typing import Optional

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.exceptions import InvalidSignature

# The signature algorithms of an RSA key.  The key blob is always of type "ssh-rsa"; the algorithm name selects
# the hash of the RSASSA-PKCS1-v1_5 signature (RFC 4253 section 6.6 for SHA-1, RFC 8332 for SHA-2).
RSA_SIGNATURE_ALGORITHM_SHA1 = "ssh-rsa"
RSA_SIGNATURE_ALGORITHM_SHA256 = "rsa-sha2-256"
RSA_SIGNATURE_ALGORITHM_SHA512 = "rsa-sha2-512"

# The ECDSA key types of RFC 5656 section 3.1 and, for each, the curve identifier carried in the key blob, the
# curve and the hash its signatures use (section 6.2.1: SHA-256 up to 256 bits, SHA-384 up to 384, else SHA-512).
ECDSA_KEY_TYPES = {
    "ecdsa-sha2-nistp256": ("nistp256", ec.SECP256R1, hashes.SHA256),
    "ecdsa-sha2-nistp384": ("nistp384", ec.SECP384R1, hashes.SHA384),
    "ecdsa-sha2-nistp521": ("nistp521", ec.SECP521R1, hashes.SHA512),
}

# The smallest RSA modulus accepted from a peer, in bits.  OpenSSH refuses smaller keys by default
# ('RequiredRSASize 1024').
MINIMUM_RSA_KEY_BITS = 1024

# The first line of a private key in the OpenSSH format, which is what ssh-keygen writes since OpenSSH 7.8.
OPENSSH_PRIVATE_KEY_MARKER = b"-----BEGIN OPENSSH PRIVATE KEY-----"


def load_private_key_material(data, password=None):
    """
        Loads a private key from its text form.  Both the OpenSSH format ('BEGIN OPENSSH PRIVATE KEY', the
        ssh-keygen default) and the PEM formats (PKCS#1, PKCS#8, SEC1) are read.

        :param data: The private key as ``bytes``, ``str`` or a file-like object.
        :param password: The passphrase that protects the key, as ``str`` or ``bytes``, or ``None``.

        :returns: The ``cryptography`` private key object.
        :raises: ValueError if the data is not a private key, TypeError if a passphrase is missing or was given
                 for a key that is not encrypted.
    """
    # Handle file-like object
    if hasattr(data, "read"):
        data = data.read()

    if isinstance(data, str):
        data = data.encode('utf-8')

    if isinstance(password, str):
        password = password.encode('utf-8')

    if password is not None and len(password) == 0:
        # An empty passphrase is the same as no passphrase.
        password = None

    if OPENSSH_PRIVATE_KEY_MARKER in data:
        p_key = serialization.load_ssh_private_key(data, password=password)
    else:
        p_key = serialization.load_pem_private_key(data, password=password)

    return p_key


class HostKey(ABC):
    """
    Abstract base class for Host Keys.
    """
    
    @abstractmethod
    def get_name(self) -> str:
        """
        Return algorithm name (e.g. ssh-rsa)
        """
        pass
        
    @abstractmethod
    def sign(self, data: bytes, algorithm: Optional[str] = None) -> bytes:
        """
        Sign data.
        """
        pass
        
    @abstractmethod
    def verify(self, data: bytes, signature: bytes, algorithm: Optional[str] = None) -> bool:
        """
        Verify signature.
        """
        pass
        
    @abstractmethod
    def as_bytes(self) -> bytes:
        """
        Return public key as bytes for transmission (OpenSSH format).
        """
        pass

    def get_base64(self) -> str:
        """
            :returns: The public key blob in base64, the second field of an ``authorized_keys`` or ``known_hosts``
                      line (``paramiko.PKey.get_base64``).
        """
        rtnval = base64.b64encode(bytes(self.as_bytes())).decode("ascii")
        return rtnval

class SshRSAKey(HostKey):
    """
    RSA Key Implementation using cryptography.
    """
    def __init__(self, key: rsa.RSAPrivateKey = None, pub_key: rsa.RSAPublicKey = None):
        if key:
            self.private_key = key
            self.public_key = key.public_key()
        elif pub_key:
            self.private_key = None
            self.public_key = pub_key
        else:
            # Generate a new key for testing if none provided? 
            # Or raise error? For now, let's generate 2048-bit key if nothing passed.
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            self.public_key = self.private_key.public_key()
            
    @classmethod
    def from_private_key_file(cls, filename, password=None):
        with open(filename, "rb") as f:
            data = f.read()
        return cls.from_private_key(data, password)

    @classmethod
    def from_private_key(cls, data, password=None):
        p_key = load_private_key_material(data, password)
        if not isinstance(p_key, rsa.RSAPrivateKey):
            raise ValueError("Not an RSA key")
            
        return cls(key=p_key)
        
    def get_name(self) -> str:
        return "ssh-rsa"
        
    def _signature_hash(self, algorithm: Optional[str]) -> hashes.HashAlgorithm:
        """
            Selects the hash of an RSA signature algorithm.

            :param algorithm: The signature algorithm name; ``None`` selects the original "ssh-rsa" (SHA-1).

            :returns: The hash algorithm object.
            :raises: ValueError for an algorithm that is not an RSA signature algorithm.
        """
        if algorithm is None or algorithm == RSA_SIGNATURE_ALGORITHM_SHA1:
            sig_hash = hashes.SHA1()
        elif algorithm == RSA_SIGNATURE_ALGORITHM_SHA256:
            sig_hash = hashes.SHA256()
        elif algorithm == RSA_SIGNATURE_ALGORITHM_SHA512:
            sig_hash = hashes.SHA512()
        else:
            raise ValueError("'{}' is not an RSA signature algorithm".format(algorithm))

        return sig_hash

    def sign(self, data: bytes, algorithm: Optional[str] = None) -> bytes:
        if not self.private_key:
            raise ValueError("Private key not available for signing")

        sig_hash = self._signature_hash(algorithm)
            
        return self.private_key.sign(
            data,
            padding.PKCS1v15(),
            sig_hash
        )

    def verify(self, data: bytes, signature: bytes, algorithm: Optional[str] = None) -> bool:
        sig_hash = self._signature_hash(algorithm)

        try:
            self.public_key.verify(
                signature,
                data,
                padding.PKCS1v15(),
                sig_hash
            )
            return True
        except InvalidSignature:
            return False

    def as_bytes(self) -> bytes:
        """
        Format: string "ssh-rsa", mpint e, mpint n
        """
        # We need to manually construct the blob because cryptography's PublicFormat.OpenSSH 
        # includes the header "ssh-rsa <b64> <comment>", but we just want the inner blob 
        # or we want the wire format components.
        # The wire format is: string algorithm, mpint e, mpint n.
        
        numbers = self.public_key.public_numbers()
        
        from ccai.protocols.ssh.sshpacket import SshPacket
        pkt = SshPacket()
        pkt.add_string(self.get_name())
        pkt.add_mpint(numbers.e)
        pkt.add_mpint(numbers.n)
        return pkt.payload

class SshEd25519Key(HostKey):
    """
    Ed25519 Key Implementation.
    """
    def __init__(self, key: ed25519.Ed25519PrivateKey = None, pub_key: ed25519.Ed25519PublicKey = None):
        if key:
            self.private_key = key
            self.public_key = key.public_key()
        elif pub_key:
            self.private_key = None
            self.public_key = pub_key
        else:
            self.private_key = ed25519.Ed25519PrivateKey.generate()
            self.public_key = self.private_key.public_key()

    @classmethod
    def from_private_key_file(cls, filename, password=None):
        with open(filename, "rb") as f:
            data = f.read()
        return cls.from_private_key(data, password)

    @classmethod
    def from_private_key(cls, data, password=None):
        p_key = load_private_key_material(data, password)
        if not isinstance(p_key, ed25519.Ed25519PrivateKey):
             raise ValueError("Not an Ed25519 key")

        return cls(key=p_key)

    def get_name(self) -> str:
        return "ssh-ed25519"

    def sign(self, data: bytes, algorithm: Optional[str] = None) -> bytes:
        if not self.private_key:
             raise ValueError("Private key not available for signing")
        if algorithm is not None and algorithm != self.get_name():
            raise ValueError("'{}' is not an Ed25519 signature algorithm".format(algorithm))
        return self.private_key.sign(data)

    def verify(self, data: bytes, signature: bytes, algorithm: Optional[str] = None) -> bool:
        if algorithm is not None and algorithm != self.get_name():
            raise ValueError("'{}' is not an Ed25519 signature algorithm".format(algorithm))
        try:
            self.public_key.verify(signature, data)
            return True
        except InvalidSignature:
            return False

    def as_bytes(self) -> bytes:
        """
        Format: string "ssh-ed25519", string key_bytes
        """
        # Get raw bytes
        pub_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw
        )
        
        from ccai.protocols.ssh.sshpacket import SshPacket
        pkt = SshPacket()
        pkt.add_string(self.get_name())
        pkt.add_string(pub_bytes)
        return pkt.payload


class SshECDSAKey(HostKey):
    """
        An ECDSA key on one of the NIST curves P-256, P-384 or P-521 (RFC 5656).  The key type, the signature
        algorithm name and the hash all follow from the curve: "ecdsa-sha2-nistp256" signs with SHA-256,
        "ecdsa-sha2-nistp384" with SHA-384 and "ecdsa-sha2-nistp521" with SHA-512.
    """

    def __init__(self, key: Optional[ec.EllipticCurvePrivateKey] = None,
                 pub_key: Optional[ec.EllipticCurvePublicKey] = None, key_type: str = "ecdsa-sha2-nistp256"):
        """
            :param key: The private key, or ``None``.
            :param pub_key: The public key, used when no private key is given.
            :param key_type: The key type of a key generated when neither key is given.

            :raises: ValueError if the key is not on a supported curve or ``key_type`` is not an ECDSA key type.
        """
        if key is not None:
            self.private_key = key
            self.public_key = key.public_key()
        elif pub_key is not None:
            self.private_key = None
            self.public_key = pub_key
        else:
            if key_type not in ECDSA_KEY_TYPES:
                raise ValueError("'{}' is not an ECDSA key type; use one of {}.".format(
                    key_type, ", ".join(ECDSA_KEY_TYPES)))
            curve_class = ECDSA_KEY_TYPES[key_type][1]
            self.private_key = ec.generate_private_key(curve_class())
            self.public_key = self.private_key.public_key()

        self._key_type = self._key_type_of_curve(self.public_key.curve)
        return

    @staticmethod
    def _key_type_of_curve(curve) -> str:
        """
            :param curve: The ``cryptography`` curve object of a key.

            :returns: The SSH key type of a key on that curve.
            :raises: ValueError if the curve is not one of P-256, P-384 and P-521.
        """
        key_type = None
        for name, (_, curve_class, _) in ECDSA_KEY_TYPES.items():
            if isinstance(curve, curve_class):
                key_type = name
                break

        if key_type is None:
            raise ValueError("Unsupported ECDSA curve '{}'; nistp256, nistp384 and nistp521 are supported.".format(
                curve.name))
        return key_type

    @classmethod
    def from_private_key_file(cls, filename, password=None):
        with open(filename, "rb") as f:
            data = f.read()
        return cls.from_private_key(data, password)

    @classmethod
    def from_private_key(cls, data, password=None):
        p_key = load_private_key_material(data, password)
        if not isinstance(p_key, ec.EllipticCurvePrivateKey):
            raise ValueError("Not an ECDSA key")
        rtnval = cls(key=p_key)
        return rtnval

    @classmethod
    def from_public_blob_fields(cls, key_type: str, curve_identifier: bytes, point: bytes) -> "SshECDSAKey":
        """
            Builds a public key from the fields of its blob (RFC 5656 section 3.1).

            :param key_type: The key type from the blob, for example "ecdsa-sha2-nistp256".
            :param curve_identifier: The curve identifier from the blob, for example b"nistp256".
            :param point: The public point Q, SEC1 encoded.

            :returns: The public key.
            :raises: ValueError if the key type is unknown, the identifier does not match it or Q is not a valid
                     point on the curve.
        """
        if key_type not in ECDSA_KEY_TYPES:
            raise ValueError("'{}' is not an ECDSA key type.".format(key_type))

        expected_identifier, curve_class, _ = ECDSA_KEY_TYPES[key_type]
        if curve_identifier != expected_identifier.encode("ascii"):
            raise ValueError("The curve identifier of an '{}' key must be '{}'.".format(key_type, expected_identifier))

        # from_encoded_point checks that Q is on the curve, which RFC 5656 section 3.1 requires of the receiver.
        pub_key = ec.EllipticCurvePublicKey.from_encoded_point(curve_class(), bytes(point))
        rtnval = cls(pub_key=pub_key)
        return rtnval

    def get_name(self) -> str:
        rtnval = self._key_type
        return rtnval

    def _signature_hash(self, algorithm: Optional[str]) -> hashes.HashAlgorithm:
        """
            :param algorithm: The signature algorithm, which for ECDSA must be the key type, or ``None``.

            :returns: The hash of the key's signatures.
            :raises: ValueError for any other algorithm.
        """
        if algorithm is not None and algorithm != self._key_type:
            raise ValueError("'{}' is not the signature algorithm of an '{}' key".format(algorithm, self._key_type))
        hash_class = ECDSA_KEY_TYPES[self._key_type][2]
        rtnval = hash_class()
        return rtnval

    def sign(self, data: bytes, algorithm: Optional[str] = None) -> bytes:
        """
            Signs data.  The result is the ECDSA signature blob of RFC 5656 section 3.1.2: mpint r followed by
            mpint s.

            :param data: The data to sign.
            :param algorithm: The signature algorithm, the key type or ``None``.

            :returns: The signature blob.
            :raises: ValueError without a private key or for another algorithm.
        """
        if self.private_key is None:
            raise ValueError("Private key not available for signing")

        sig_hash = self._signature_hash(algorithm)
        der_signature = self.private_key.sign(bytes(data), ec.ECDSA(sig_hash))
        r, s = decode_dss_signature(der_signature)

        from ccai.protocols.ssh.sshpacket import SshPacket
        blob = SshPacket()
        blob.add_mpint(r)
        blob.add_mpint(s)
        rtnval = bytes(blob.payload)
        return rtnval

    def verify(self, data: bytes, signature: bytes, algorithm: Optional[str] = None) -> bool:
        """
            Verifies an ECDSA signature blob (mpint r, mpint s).

            :param data: The signed data.
            :param signature: The signature blob.
            :param algorithm: The signature algorithm, the key type or ``None``.

            :returns: True if the signature is valid, False if it is not or the blob is malformed.
            :raises: ValueError for an algorithm that is not this key's.
        """
        sig_hash = self._signature_hash(algorithm)

        from ccai.protocols.ssh.sshpacket import SshPacket
        blob = SshPacket(payload=bytes(signature))
        valid = False
        try:
            r = blob.get_mpint()
            s = blob.get_mpint()
            well_formed = len(blob.remaining) == 0 and r > 0 and s > 0
        except IndexError:
            # The blob is truncated: it is not a valid signature.
            well_formed = False

        if well_formed is True:
            try:
                self.public_key.verify(encode_dss_signature(r, s), bytes(data), ec.ECDSA(sig_hash))
                valid = True
            except InvalidSignature:
                valid = False

        return valid

    def as_bytes(self) -> bytes:
        """
            Format (RFC 5656 section 3.1): string key type, string curve identifier, string Q (uncompressed point).
        """
        curve_identifier = ECDSA_KEY_TYPES[self._key_type][0]
        point = self.public_key.public_bytes(encoding=serialization.Encoding.X962,
                                             format=serialization.PublicFormat.UncompressedPoint)

        from ccai.protocols.ssh.sshpacket import SshPacket
        pkt = SshPacket()
        pkt.add_string(self._key_type)
        pkt.add_string(curve_identifier)
        pkt.add_string(point)
        return pkt.payload


def public_key_from_blob(key_blob: bytes) -> HostKey:
    """
        Builds a public key object from an SSH public key blob (RFC 4253 section 6.6, RFC 5656 section 3.1,
        RFC 8709 section 4).  Used for host keys the client receives and for the user keys the server is offered.

        :param key_blob: The public key blob.

        :returns: An :class:`SshRSAKey`, :class:`SshEd25519Key` or :class:`SshECDSAKey` without a private key.
        :raises: ValueError if the blob is malformed, has trailing bytes, is of an unsupported type, or holds an
                 RSA modulus smaller than ``MINIMUM_RSA_KEY_BITS``.
    """
    from ccai.protocols.ssh.sshpacket import SshPacket
    pkt = SshPacket(payload=bytes(key_blob))

    try:
        key_type = pkt.get_string().decode("ascii")
        if key_type == "ssh-rsa":
            e = pkt.get_mpint()
            n = pkt.get_mpint()
            fields = ("rsa", e, n)
        elif key_type == "ssh-ed25519":
            fields = ("ed25519", pkt.get_string())
        elif key_type in ECDSA_KEY_TYPES:
            fields = ("ecdsa", pkt.get_string(), pkt.get_string())
        else:
            raise ValueError("Unsupported public key type '{}'.".format(key_type))
    except (IndexError, UnicodeDecodeError) as parse_err:
        raise ValueError("The public key blob is malformed: {}".format(parse_err)) from parse_err

    if len(pkt.remaining) != 0:
        raise ValueError("The '{}' public key blob has {} unexpected trailing bytes.".format(
            key_type, len(pkt.remaining)))

    if fields[0] == "rsa":
        _, e, n = fields
        if e < 3 or n <= 0 or n.bit_length() < MINIMUM_RSA_KEY_BITS:
            raise ValueError("The RSA public key is invalid or smaller than {} bits.".format(MINIMUM_RSA_KEY_BITS))
        rtnval = SshRSAKey(pub_key=rsa.RSAPublicNumbers(e, n).public_key())
    elif fields[0] == "ed25519":
        rtnval = SshEd25519Key(pub_key=ed25519.Ed25519PublicKey.from_public_bytes(fields[1]))
    else:
        rtnval = SshECDSAKey.from_public_blob_fields(key_type, fields[1], fields[2])

    return rtnval


def load_server_host_key(data, password=None) -> HostKey:
    """
        Loads a private host key of any type the SSH server signs with: Ed25519, ECDSA (P-256, P-384, P-521) or
        RSA.  Both the OpenSSH and the PEM formats are read.

        :param data: The private key as ``bytes``, ``str`` or a file-like object.
        :param password: The passphrase that protects the key, or ``None``.

        :returns: An :class:`SshEd25519Key`, :class:`SshECDSAKey` or :class:`SshRSAKey`.
        :raises: ValueError if the data is not a private key of a supported type.
    """
    p_key = load_private_key_material(data, password)

    if isinstance(p_key, rsa.RSAPrivateKey):
        rtnval = SshRSAKey(key=p_key)
    elif isinstance(p_key, ed25519.Ed25519PrivateKey):
        rtnval = SshEd25519Key(key=p_key)
    elif isinstance(p_key, ec.EllipticCurvePrivateKey):
        rtnval = SshECDSAKey(key=p_key)
    else:
        errmsg = "Unsupported host key type '{}'; Ed25519, ECDSA and RSA keys are supported.".format(
            type(p_key).__name__)
        raise ValueError(errmsg)

    return rtnval


def load_server_host_key_file(filename: str, password=None) -> HostKey:
    """
        Loads a private host key file of any type the SSH server signs with (see :func:`load_server_host_key`).

        :param filename: The path of the private key file.
        :param password: The passphrase that protects the key, or ``None``.

        :returns: An :class:`SshEd25519Key`, :class:`SshECDSAKey` or :class:`SshRSAKey`.
        :raises: OSError if the file cannot be read, ValueError if it does not hold a supported private key.
    """
    with open(filename, "rb") as kfile:
        data = kfile.read()

    rtnval = load_server_host_key(data, password)
    return rtnval


def load_private_key(data, password=None) -> HostKey:
    """
        Loads a private key of any supported type (RSA, Ed25519 or ECDSA on P-256, P-384 or P-521) from its text
        form.

        :param data: The private key as ``bytes``, ``str`` or a file-like object.
        :param password: The passphrase that protects the key, or ``None``.

        :returns: An :class:`SshRSAKey`, :class:`SshEd25519Key` or :class:`SshECDSAKey`.
        :raises: ValueError if the data is not a private key of a supported type (an ECDSA key on another curve
                 included).
    """
    p_key = load_private_key_material(data, password)

    if isinstance(p_key, rsa.RSAPrivateKey):
        rtnval = SshRSAKey(key=p_key)
    elif isinstance(p_key, ed25519.Ed25519PrivateKey):
        rtnval = SshEd25519Key(key=p_key)
    elif isinstance(p_key, ec.EllipticCurvePrivateKey):
        # W12 P1 (D60): ECDSA user keys, as paramiko and OpenSSH accept them.
        rtnval = SshECDSAKey(key=p_key)
    else:
        errmsg = "Unsupported private key type '{}'; RSA, Ed25519 and ECDSA keys are supported.".format(
            type(p_key).__name__)
        raise ValueError(errmsg)

    return rtnval


def load_private_key_file(filename: str, password=None) -> HostKey:
    """
        Loads a private key of any supported type (RSA, Ed25519 or ECDSA) from a file.

        :param filename: The path of the private key file.
        :param password: The passphrase that protects the key, or ``None``.

        :returns: An :class:`SshRSAKey`, :class:`SshEd25519Key` or :class:`SshECDSAKey`.
        :raises: OSError if the file cannot be read, ValueError if it does not hold a supported private key.
    """
    with open(filename, "rb") as kfile:
        data = kfile.read()

    rtnval = load_private_key(data, password)
    return rtnval
