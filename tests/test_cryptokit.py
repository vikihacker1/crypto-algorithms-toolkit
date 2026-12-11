import os, shutil, subprocess, tempfile, unittest
from cryptography.exceptions import InvalidTag
from cryptokit import symmetric, asymmetric, hashing


class TestHashing(unittest.TestCase):
    def test_sha256_known_vector(self):
        self.assertEqual(hashing.hash_bytes(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_hmac_known_vector(self):  # RFC 4231 test case 2
        self.assertEqual(hashing.hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
                         "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")

    def test_password_hash_verify(self):
        stored = hashing.hash_password("S3cure-Passphrase!", iterations=1000)
        self.assertTrue(hashing.verify_password("S3cure-Passphrase!", stored))
        self.assertFalse(hashing.verify_password("wrong", stored))
        self.assertNotEqual(stored, hashing.hash_password("S3cure-Passphrase!", iterations=1000))  # unique salt

    @unittest.skipUnless(shutil.which("openssl"), "openssl not installed")
    def test_matches_openssl_cli(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"cryptokit interoperability check"); name = f.name
        try:
            out = subprocess.run(["openssl", "dgst", "-sha256", name], capture_output=True, text=True).stdout
            self.assertEqual(out.strip().split()[-1], hashing.hash_file(name))
        finally:
            os.unlink(name)


class TestSymmetric(unittest.TestCase):
    def test_roundtrip(self):
        blob = symmetric.encrypt_bytes(b"top secret", "pw")
        self.assertEqual(symmetric.decrypt_bytes(blob, "pw"), b"top secret")

    def test_wrong_passphrase_fails(self):
        blob = symmetric.encrypt_bytes(b"data", "right")
        with self.assertRaises(InvalidTag):
            symmetric.decrypt_bytes(blob, "wrong")

    def test_tamper_detected(self):
        blob = bytearray(symmetric.encrypt_bytes(b"data", "pw")); blob[-1] ^= 1
        with self.assertRaises(InvalidTag):
            symmetric.decrypt_bytes(bytes(blob), "pw")

    def test_unique_ciphertext_each_time(self):
        self.assertNotEqual(symmetric.encrypt_bytes(b"same", "pw"), symmetric.encrypt_bytes(b"same", "pw"))


class TestAsymmetric(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = asymmetric.generate_keypair(2048)

    def test_encrypt_decrypt(self):
        self.assertEqual(asymmetric.decrypt(self.priv, asymmetric.encrypt(self.pub, b"session key")), b"session key")

    def test_sign_verify(self):
        sig = asymmetric.sign(self.priv, b"message")
        self.assertTrue(asymmetric.verify(self.pub, b"message", sig))
        self.assertFalse(asymmetric.verify(self.pub, b"message!", sig))

    def test_pem_roundtrip_with_passphrase(self):
        pem = asymmetric.private_to_pem(self.priv, "pw")
        self.assertIn(b"ENCRYPTED", pem)
        loaded = asymmetric.load_private(pem, "pw")
        self.assertEqual(asymmetric.decrypt(loaded, asymmetric.encrypt(self.pub, b"x")), b"x")


if __name__ == "__main__":
    unittest.main()
