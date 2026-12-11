"""Symmetric encryption: AES-256-GCM with a passphrase-derived key (scrypt).

Blob layout:  MAGIC(5) | salt(16) | nonce(12) | ciphertext+tag
The header (MAGIC + salt + nonce) is authenticated as associated data, so any
tampering with the blob makes decryption fail.
"""
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CKIT1"
SALT_LEN, NONCE_LEN = 16, 12
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit key from a passphrase using scrypt (memory-hard KDF)."""
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(passphrase.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, passphrase: str) -> bytes:
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    key = derive_key(passphrase, salt)
    header = MAGIC + salt + nonce
    return header + AESGCM(key).encrypt(nonce, plaintext, header)


def decrypt_bytes(blob: bytes, passphrase: str) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if the passphrase is wrong or data was modified."""
    if not blob.startswith(MAGIC) or len(blob) < len(MAGIC) + SALT_LEN + NONCE_LEN + 16:
        raise ValueError("Not a cryptokit blob")
    hlen = len(MAGIC) + SALT_LEN + NONCE_LEN
    header, body = blob[:hlen], blob[hlen:]
    salt = header[len(MAGIC):len(MAGIC) + SALT_LEN]
    nonce = header[len(MAGIC) + SALT_LEN:]
    key = derive_key(passphrase, salt)
    return AESGCM(key).decrypt(nonce, body, header)
