"""Asymmetric cryptography: RSA key generation, OAEP encryption and PSS signatures."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

_OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def generate_keypair(bits: int = 3072):
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return private, private.public_key()


def private_to_pem(private, passphrase: str | None = None) -> bytes:
    enc = (serialization.BestAvailableEncryption(passphrase.encode()) if passphrase
           else serialization.NoEncryption())
    return private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def public_to_pem(public) -> bytes:
    return public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_private(pem: bytes, passphrase: str | None = None):
    return serialization.load_pem_private_key(pem, passphrase.encode() if passphrase else None)


def load_public(pem: bytes):
    return serialization.load_pem_public_key(pem)


def encrypt(public, data: bytes) -> bytes:
    """RSA-OAEP(SHA-256). Limited to a small payload (e.g. a symmetric key); use hybrid encryption for files."""
    return public.encrypt(data, _OAEP)


def decrypt(private, ciphertext: bytes) -> bytes:
    return private.decrypt(ciphertext, _OAEP)


def sign(private, message: bytes) -> bytes:
    return private.sign(message, _PSS, hashes.SHA256())


def verify(public, message: bytes, signature: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    try:
        public.verify(signature, message, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False
