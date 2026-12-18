#!/usr/bin/env python3
"""Reference encoder for PhoneKey AUTH-V2 signed payload. Generates protocol/examples/auth-v2.json.
Run: python3 -I protocol/examples/gen_vector.py   (fixed inputs; signature is randomized so only
verification, not byte equality of the signature, is a conformance check)."""
import json, struct, hashlib
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DOMAIN = b"PHONEKEY-AUTH-V2"

def lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b

def encode(f: dict) -> bytes:
    return (DOMAIN
        + lp(bytes.fromhex(f["request_id"])) + lp(bytes.fromhex(f["nonce"]))
        + lp(bytes.fromhex(f["host_id"])) + lp(f["host_name"].encode())
        + lp(bytes.fromhex(f["device_id"])) + lp(f["purpose"].encode())
        + lp(f["target_user"].encode()) + lp(f["detail"].encode())
        + struct.pack(">Q", f["issued_at"]) + struct.pack(">Q", f["expires_at"]))

fields = dict(
    request_id="000102030405060708090a0b0c0d0e0f",
    nonce="a0" * 32,
    host_id="f0e1d2c3b4a5968778695a4b3c2d1e0f",
    host_name="bishal-laptop",
    device_id="11223344556677889900aabbccddeeff",
    purpose="sudo",
    target_user="bishal",
    detail="sudo apt update",
    issued_at=1766000000,
    expires_at=1766000030,
)
msg = encode(fields)
key = ec.generate_private_key(ec.SECP256R1())
sig = key.sign(msg, ec.ECDSA(hashes.SHA256()))  # DER, same as Android SHA256withECDSA
pub = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
key.public_key().verify(sig, msg, ec.ECDSA(hashes.SHA256()))
out = dict(fields=fields, signed_payload_hex=msg.hex(), signed_payload_sha256=hashlib.sha256(msg).hexdigest(),
           public_key_spki_der_hex=pub.hex(), signature_der_hex=sig.hex(), expected_verify=True)
open("protocol/examples/auth-v2.json", "w").write(json.dumps(out, indent=2) + "\n")
print("ok", len(msg), "bytes")
