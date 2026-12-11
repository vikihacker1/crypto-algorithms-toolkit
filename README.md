# Cryptography Algorithms Implementation (cryptokit)

An educational Python toolkit that implements and demonstrates the core cryptographic building blocks
**AES**, **RSA** and **SHA** using a vetted library (`cryptography`, which wraps **OpenSSL**) instead of home-made algorithms.

> Built by **Vikas Shinde** (B.Tech CSE - Cybersecurity, Vivekananda Global University, Jaipur) as an
> internship project at **Codec Technologies Pvt. Ltd.** (Nov 2026). Educational use only.

## Features

| Module                    | What it does                                   | Algorithms                                                                                |
| ------------------------- | ---------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `cryptokit/symmetric.py`  | Encrypt / decrypt data with a passphrase       | AES-256-GCM, scrypt key derivation                                                        |
| `cryptokit/asymmetric.py` | Key generation, encryption, digital signatures | RSA-3072, OAEP (SHA-256), PSS (SHA-256)                                                   |
| `cryptokit/hashing.py`    | File digests, HMAC, password storage           | SHA-256, SHA-512, SHA3-256, BLAKE2b, HMAC-SHA256, PBKDF2-HMAC-SHA256 (600,000 iterations) |
| `cryptokit/cli.py`        | Command line interface                         | all of the above                                                                          |

### Design highlights

- **Authenticated encryption:** AES-GCM detects any modification of the ciphertext or header (tamper test included).
- **Unique salt and nonce** for every encryption, so identical inputs give different ciphertexts.
- **Memory-hard KDF (scrypt)** turns a passphrase into a 256-bit key.
- **Constant-time comparison** (`hmac.compare_digest`) when verifying password hashes.
- **No custom cryptography:** all primitives come from the `cryptography` library.

## Install and run (Python 3.10 or newer)

```bash
git clone https://github.com/vikihacker1/crypto-algorithms-toolkit.git
cd crypto-algorithms-toolkit
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python examples/demo.py                                  # run every feature once
python -m unittest discover -s tests -t . -v             # run the test-suite (11 tests)
```

### CLI examples

```bash
python -m cryptokit.cli hash report.pdf -a sha256
python -m cryptokit.cli encrypt notes.txt notes.enc      # prompts for a passphrase
python -m cryptokit.cli decrypt notes.enc notes.out
python -m cryptokit.cli rsa-keygen --bits 3072 --out mykey
python -m cryptokit.cli sign mykey_private.pem report.pdf report.sig
python -m cryptokit.cli verify mykey_public.pem report.pdf report.sig
python -m cryptokit.cli passhash
```

Cross-check a digest against OpenSSL (the test-suite does this automatically):

```bash
openssl dgst -sha256 report.pdf
```

## Sample output (`python examples/demo.py`)

```text
== Hashing ==
sha256    098f344b8152e8ef609a034c3634b000e53cac9f13d180fd...
sha3_256  26cc7180b3fc5a5b56db755965bf67d8b79057d1d226de18...
blake2b   3f321db65cd109732fe4fc841b43d5bc94c42fd752a5b5d5...
HMAC-SHA256 82cc54d63582d2125e604905aab4c7a3586c231d9ae98695...

== AES-256-GCM (scrypt key) ==
blob size  : 96 bytes (5 magic + 16 salt + 12 nonce + data + 16 tag)
decrypted  : Internship project: cryptography implementation
tampered   : InvalidTag -> modification detected

== RSA-3072 OAEP + PSS ==
ciphertext : 384 bytes; decrypted: 32-byte-session-key-for-AES-256!!
signature  : 384 bytes; verify original: True | verify altered: False

== Password hashing (PBKDF2-HMAC-SHA256) ==
stored     : pbkdf2_sha256$600000$qgWP8cVIE7TqgA0xRVUVtQ=...
correct pw : True
wrong pw   : False
```

## Test results

11 unit tests pass, covering: SHA-256 and HMAC known-answer vectors, agreement with the `openssl dgst` command,
AES round-trip, wrong-passphrase failure, tamper detection, RSA encrypt/decrypt, sign/verify and encrypted PEM keys.

## Security notes

- This is a learning project. For production use, rely on audited libraries and a managed key store.
- RSA-OAEP can only encrypt small payloads (such as a session key). For large files use hybrid encryption
  (encrypt the data with AES-GCM and the AES key with RSA).
- Never commit private keys or passphrases. `.gitignore` already excludes `*.pem`, `*.enc` and `*.sig`.

## Skills demonstrated

Cryptography fundamentals, secure communication concepts, applied Python, unit testing, secure key and password handling.

## License

MIT - see [LICENSE](LICENSE).
