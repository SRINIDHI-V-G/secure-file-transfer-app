"""
SHA-256 hashing module for file integrity verification.
"""

import hashlib


def compute_sha256(data: bytes) -> bytes:
    """
    Compute the SHA-256 hash of given data.

    Args:
        data: Bytes to hash.

    Returns:
        32-byte SHA-256 digest.
    """
    return hashlib.sha256(data).digest()


def compute_sha256_hex(data: bytes) -> str:
    """
    Compute the SHA-256 hash of given data and return as a hex string.

    Args:
        data: Bytes to hash.

    Returns:
        64-character hex string of the SHA-256 digest.
    """
    return hashlib.sha256(data).hexdigest()
