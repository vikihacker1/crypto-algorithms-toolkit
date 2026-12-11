"""Command line interface:  python -m cryptokit.cli <command> ..."""
import argparse, getpass, os, sys
from cryptography.exceptions import InvalidTag
from . import symmetric, asymmetric, hashing


def _pass(prompt="Passphrase: ", env="CRYPTOKIT_PASSPHRASE"):
    return os.environ.get(env) or getpass.getpass(prompt)


def main(argv=None):
    p = argparse.ArgumentParser(prog="cryptokit", description="Educational AES / RSA / SHA toolkit")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("hash", help="file digest"); s.add_argument("file"); s.add_argument("-a", "--algorithm", default="sha256", choices=hashing.ALGORITHMS)
    s = sub.add_parser("encrypt", help="AES-256-GCM encrypt a file"); s.add_argument("infile"); s.add_argument("outfile")
    s = sub.add_parser("decrypt", help="AES-256-GCM decrypt a file"); s.add_argument("infile"); s.add_argument("outfile")
    s = sub.add_parser("rsa-keygen", help="generate RSA key pair"); s.add_argument("--bits", type=int, default=3072); s.add_argument("--out", default="rsa")
    s = sub.add_parser("sign", help="RSA-PSS sign a file"); s.add_argument("private_key"); s.add_argument("file"); s.add_argument("sigfile")
    s = sub.add_parser("verify", help="verify an RSA-PSS signature"); s.add_argument("public_key"); s.add_argument("file"); s.add_argument("sigfile")
    s = sub.add_parser("passhash", help="salted PBKDF2 password hash")
    s = sub.add_parser("passverify", help="verify a password against a stored hash"); s.add_argument("stored")
    a = p.parse_args(argv)

    if a.cmd == "hash":
        print(f"{a.algorithm}  {hashing.hash_file(a.file, a.algorithm)}  {a.file}")
    elif a.cmd in ("encrypt", "decrypt"):
        data = open(a.infile, "rb").read()
        try:
            out = (symmetric.encrypt_bytes(data, _pass()) if a.cmd == "encrypt" else symmetric.decrypt_bytes(data, _pass()))
        except InvalidTag:
            print("Decryption failed: wrong passphrase or the file was modified.", file=sys.stderr); return 1
        open(a.outfile, "wb").write(out); print(f"{a.cmd}ed -> {a.outfile}")
    elif a.cmd == "rsa-keygen":
        priv, pub = asymmetric.generate_keypair(a.bits)
        open(a.out + "_private.pem", "wb").write(asymmetric.private_to_pem(priv, _pass("Private key passphrase: ")))
        open(a.out + "_public.pem", "wb").write(asymmetric.public_to_pem(pub))
        print(f"wrote {a.out}_private.pem and {a.out}_public.pem")
    elif a.cmd == "sign":
        priv = asymmetric.load_private(open(a.private_key, "rb").read(), _pass("Private key passphrase: "))
        open(a.sigfile, "wb").write(asymmetric.sign(priv, open(a.file, "rb").read())); print("signature written")
    elif a.cmd == "verify":
        ok = asymmetric.verify(asymmetric.load_public(open(a.public_key, "rb").read()), open(a.file, "rb").read(), open(a.sigfile, "rb").read())
        print("VALID signature" if ok else "INVALID signature"); return 0 if ok else 2
    elif a.cmd == "passhash":
        print(hashing.hash_password(_pass("Password: ")))
    elif a.cmd == "passverify":
        ok = hashing.verify_password(_pass("Password: "), a.stored); print("MATCH" if ok else "NO MATCH"); return 0 if ok else 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
