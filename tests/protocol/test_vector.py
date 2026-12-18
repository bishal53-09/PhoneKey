import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "linux", "daemon"))
from phonekey import protocol as P

V = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "protocol", "examples", "auth-v2.json")))


class Vector(unittest.TestCase):
    def enc(self, f):
        return P.encode_auth_payload(bytes.fromhex(f["request_id"]), bytes.fromhex(f["nonce"]), bytes.fromhex(f["host_id"]),
                                     f["host_name"], bytes.fromhex(f["device_id"]), f["purpose"], f["target_user"], f["detail"],
                                     f["issued_at"], f["expires_at"])

    def test_bytes_match_reference(self):
        self.assertEqual(self.enc(V["fields"]).hex(), V["signed_payload_hex"])

    def test_reference_signature_verifies(self):
        self.assertTrue(P.verify_ecdsa(bytes.fromhex(V["public_key_spki_der_hex"]), bytes.fromhex(V["signed_payload_hex"]),
                                       bytes.fromhex(V["signature_der_hex"])))

    def test_every_field_is_bound(self):
        pub, sig = bytes.fromhex(V["public_key_spki_der_hex"]), bytes.fromhex(V["signature_der_hex"])
        for k, alt in [("request_id", "ff" * 16), ("nonce", "ff" * 32), ("host_id", "ff" * 16), ("device_id", "ff" * 16),
                       ("host_name", "other"), ("purpose", "login"), ("target_user", "root"),
                       ("issued_at", 1), ("expires_at", 2)]:
            f = dict(V["fields"], **{k: alt})
            self.assertFalse(P.verify_ecdsa(pub, self.enc(f), sig), k)

    def test_rejects_bad_inputs(self):
        for bad in (dict(purpose="rm -rf"), dict(nonce="00"), dict(host_name="x" * 65), dict(target_user="u" * 33)):
            with self.assertRaises(P.ProtocolError): self.enc(dict(V["fields"], **bad))

    def test_rejects_non_p256_key(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import serialization as s
        k = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
        self.assertFalse(P.verify_ecdsa(k, b"x", b"y"))


if __name__ == "__main__": unittest.main()
