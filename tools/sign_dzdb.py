#!/usr/bin/env python3
"""
Offline Threat Feed Signing Tool for DZ Mobile Shield (.dzdb)
Generates an ECDSA P-256 keypair (stored offline by the security operator, NEVER committed)
and signs a JSON threat payload into DZ-Threat-Database.dzdb.
"""
import argparse
import base64
import hashlib
import json
import os
import getpass
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def read_passphrase(env_name: str | None = None, confirm: bool = False) -> bytes:
    value = os.environ.get(env_name, "") if env_name else ""
    if not value:
        value = getpass.getpass("Private-key passphrase (min 12 characters): ")
        if confirm:
            again = getpass.getpass("Confirm passphrase: ")
            if value != again:
                raise SystemExit("Passphrases do not match.")
    if len(value) < 12:
        raise SystemExit("Use a passphrase of at least 12 characters.")
    return value.encode("utf-8")


def generate_keys(priv_out: str, pub_out: str, passphrase: bytes):
    priv = ec.generate_private_key(ec.SECP256R1())
    with open(priv_out, "wb") as f:
        f.write(
            priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
            )
        )
    pub_der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    pub_b64 = base64.b64encode(pub_der).decode("ascii")
    with open(pub_out, "w", encoding="utf-8") as f:
        f.write(pub_b64 + "\n")
    print(f"Generated private key -> {priv_out} (KEEP OFFLINE!)")
    print(f"Generated public key Base64 -> {pub_out}")


def sign_payload(priv_path: str, payload_json_path: str, out_dzdb: str, key_id: str, passphrase: bytes):
    with open(priv_path, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=passphrase)
    with open(payload_json_path, "r", encoding="utf-8") as f:
        payload_obj = json.load(f)

    canonical = json.dumps(payload_obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
    canonical_bytes = canonical.encode("utf-8")
    sha256_hex = hashlib.sha256(canonical_bytes).hexdigest()
    sig = priv.sign(canonical_bytes, ec.ECDSA(hashes.SHA256()))
    sig_b64 = base64.b64encode(sig).decode("ascii")

    container = {
        "format": "DZ-THREAT-DB-SIGNED-V1",
        "algorithm": "SHA256withECDSA-P256",
        "signerKeyId": key_id,
        "payloadSha256": sha256_hex,
        "signatureBase64": sig_b64,
        "canonicalPayloadJson": canonical,
    }
    with open(out_dzdb, "w", encoding="utf-8") as f:
        json.dump(container, f, indent=2, ensure_ascii=False)
    print(f"Signed {out_dzdb} (SHA-256: {sha256_hex})")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="DZ Mobile Shield .dzdb Offline Signer")
    sub = parser.add_subparsers(dest="cmd", required=True)
    gen = sub.add_parser("keygen")
    gen.add_argument("--priv", required=True)
    gen.add_argument("--pub", required=True)
    gen.add_argument("--passphrase-env", help="Read key passphrase from this environment variable; otherwise prompt securely")

    sgn = sub.add_parser("sign")
    sgn.add_argument("--priv", required=True)
    sgn.add_argument("--payload", required=True)
    sgn.add_argument("--out", default="DZ-Threat-Database.dzdb")
    sgn.add_argument("--key-id", default="dz-shield-feed-key-2026-01")
    sgn.add_argument("--passphrase-env", help="Read key passphrase from this environment variable; otherwise prompt securely")

    args = parser.parse_args()
    if args.cmd == "keygen":
        generate_keys(args.priv, args.pub, read_passphrase(args.passphrase_env, confirm=True))
    elif args.cmd == "sign":
        sign_payload(args.priv, args.payload, args.out, args.key_id, read_passphrase(args.passphrase_env))
