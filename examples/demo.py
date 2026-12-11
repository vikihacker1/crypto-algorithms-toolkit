"""Runs every feature once and prints the results (used for the sample output in the README)."""
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from cryptokit import symmetric, asymmetric, hashing

msg = b"Internship project: cryptography implementation"
print("== Hashing ==")
for alg in ("sha256", "sha3_256", "blake2b"):
    print(f"{alg:9s} {hashing.hash_bytes(msg, alg)[:48]}...")
print("HMAC-SHA256", hashing.hmac_sha256(b"shared-key", msg)[:48] + "...")

print("\n== AES-256-GCM (scrypt key) ==")
blob = symmetric.encrypt_bytes(msg, "correct horse battery staple")
print("blob size  :", len(blob), "bytes (5 magic + 16 salt + 12 nonce + data + 16 tag)")
print("decrypted  :", symmetric.decrypt_bytes(blob, "correct horse battery staple").decode())
tampered = bytearray(blob); tampered[-1] ^= 1
try:
    symmetric.decrypt_bytes(bytes(tampered), "correct horse battery staple")
except Exception as e:
    print("tampered   :", type(e).__name__, "-> modification detected")

print("\n== RSA-3072 OAEP + PSS ==")
priv, pub = asymmetric.generate_keypair(3072)
ct = asymmetric.encrypt(pub, b"32-byte-session-key-for-AES-256!!")
print("ciphertext :", len(ct), "bytes; decrypted:", asymmetric.decrypt(priv, ct).decode())
sig = asymmetric.sign(priv, msg)
print("signature  :", len(sig), "bytes; verify original:", asymmetric.verify(pub, msg, sig),
      "| verify altered:", asymmetric.verify(pub, msg + b"!", sig))

print("\n== Password hashing (PBKDF2-HMAC-SHA256) ==")
stored = hashing.hash_password("S3cure-Passphrase!")
print("stored     :", stored[:44] + "...")
print("correct pw :", hashing.verify_password("S3cure-Passphrase!", stored))
print("wrong pw   :", hashing.verify_password("guess123", stored))
