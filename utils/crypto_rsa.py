"""
RSA cryptography module for key generation, encryption, decryption,
digital signing, and signature verification.
"""

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization


def generate_rsa_key_pair():
    """
    Generate a new 2048-bit RSA key pair.

    Returns:
        A tuple of (private_key, public_key).
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    return private_key, public_key


def serialize_private_key(private_key) -> bytes:
    """Serialize private key to PEM format (no password protection for demo)."""
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def serialize_public_key(public_key) -> bytes:
    """Serialize public key to PEM format."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_private_key(pem_data: bytes):
    """Load a private key from PEM bytes."""
    return serialization.load_pem_private_key(pem_data, password=None)


def load_public_key(pem_data: bytes):
    """Load a public key from PEM bytes."""
    return serialization.load_pem_public_key(pem_data)


def rsa_encrypt(aes_key: bytes, public_key) -> bytes:
    """
    Encrypt the AES key using the recipient's RSA public key (OAEP padding).

    Args:
        aes_key: The 32-byte AES key to encrypt.
        public_key: Recipient's RSA public key object.

    Returns:
        Encrypted AES key bytes.
    """
    return public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_decrypt(encrypted_aes_key: bytes, private_key) -> bytes:
    """
    Decrypt the AES key using the recipient's RSA private key.

    Args:
        encrypted_aes_key: The RSA-encrypted AES key bytes.
        private_key: Recipient's RSA private key object.

    Returns:
        Decrypted AES key bytes.
    """
    return private_key.decrypt(
        encrypted_aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_sign(file_hash: bytes, private_key) -> bytes:
    """
    Create a digital signature of a file hash using the sender's private key.

    Args:
        file_hash: SHA-256 digest of the file.
        private_key: Sender's RSA private key object.

    Returns:
        The digital signature bytes.
    """
    return private_key.sign(
        file_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def rsa_verify(file_hash: bytes, signature: bytes, public_key) -> bool:
    """
    Verify a digital signature using the sender's public key.

    Args:
        file_hash: SHA-256 digest of the file.
        signature: The digital signature to verify.
        public_key: Sender's RSA public key object.

    Returns:
        True if the signature is valid, False otherwise.
    """
    try:
        public_key.verify(
            signature,
            file_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False
