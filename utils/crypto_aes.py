"""
AES-GCM symmetric encryption module.
Provides AES key generation, file encryption, and decryption.
AES-GCM is authenticated encryption: it provides both confidentiality and integrity.
"""

import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_aes_key() -> bytes:
    """Generate a random 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_file(plaintext: bytes, aes_key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt file data using AES-256-GCM.

    Args:
        plaintext: Raw file bytes to encrypt.
        aes_key: 32-byte AES key.

    Returns:
        A tuple of (nonce, ciphertext_with_tag).
        The GCM authentication tag is appended to the ciphertext by the library.
    """
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)  # 96-bit nonce is recommended for GCM
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce, ciphertext


def decrypt_file(nonce: bytes, ciphertext: bytes, aes_key: bytes) -> bytes:
    """
    Decrypt file data using AES-256-GCM.

    Args:
        nonce: The 12-byte nonce used during encryption.
        ciphertext: Ciphertext with GCM authentication tag appended.
        aes_key: 32-byte AES key.

    Returns:
        The decrypted plaintext bytes.

    Raises:
        cryptography.exceptions.InvalidTag: If decryption fails (tampered data or wrong key).
    """
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext
