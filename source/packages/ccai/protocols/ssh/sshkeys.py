"""
SSH Keys Interface
"""
from abc import ABC, abstractmethod
from typing import Optional

from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519, padding
from cryptography.exceptions import InvalidSignature

# The signature algorithms of an RSA key.  The key blob is always of type "ssh-rsa"; the algorithm name selects
# the hash of the RSASSA-PKCS1-v1_5 signature (RFC 4253 section 6.6 for SHA-1, RFC 8332 for SHA-2).
RSA_SIGNATURE_ALGORITHM_SHA1 = "ssh-rsa"
RSA_SIGNATURE_ALGORITHM_SHA256 = "rsa-sha2-256"
RSA_SIGNATURE_ALGORITHM_SHA512 = "rsa-sha2-512"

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


def load_private_key(data, password=None) -> HostKey:
    """
        Loads a private key of any supported type (RSA or Ed25519) from its text form.

        :param data: The private key as ``bytes``, ``str`` or a file-like object.
        :param password: The passphrase that protects the key, or ``None``.

        :returns: An :class:`SshRSAKey` or :class:`SshEd25519Key`.
        :raises: ValueError if the data is not a private key of a supported type.
    """
    p_key = load_private_key_material(data, password)

    if isinstance(p_key, rsa.RSAPrivateKey):
        rtnval = SshRSAKey(key=p_key)
    elif isinstance(p_key, ed25519.Ed25519PrivateKey):
        rtnval = SshEd25519Key(key=p_key)
    else:
        errmsg = "Unsupported private key type '{}'; RSA and Ed25519 keys are supported.".format(type(p_key).__name__)
        raise ValueError(errmsg)

    return rtnval


def load_private_key_file(filename: str, password=None) -> HostKey:
    """
        Loads a private key of any supported type (RSA or Ed25519) from a file.

        :param filename: The path of the private key file.
        :param password: The passphrase that protects the key, or ``None``.

        :returns: An :class:`SshRSAKey` or :class:`SshEd25519Key`.
        :raises: OSError if the file cannot be read, ValueError if it does not hold a supported private key.
    """
    with open(filename, "rb") as kfile:
        data = kfile.read()

    rtnval = load_private_key(data, password)
    return rtnval
