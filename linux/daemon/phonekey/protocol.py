"""Wire formats and crypto helpers shared by daemon, CLI and the simulated phone (see protocol/specification.md)."""
import base64, hashlib, hmac, json, struct
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature

MAX_DETAIL = 160   # bytes of display-only text bound into the signature (e.g. the sudo command line)
AUTH_DOMAIN = b"PHONEKEY-AUTH-V2"
PAIR_DOMAIN = b"PHONEKEY-PAIR-V1"
SAS_DOMAIN = b"PHONEKEY-SAS-V1"
SESSION_DOMAIN = b"PHONEKEY-SESSION-V1"
PURPOSES = ("sudo", "login", "unlock", "polkit", "test")
MAX_FRAME = 16 * 1024


class ProtocolError(Exception):
    pass


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64d(s: str) -> bytes:
    if not isinstance(s, str) or len(s) > 8192:
        raise ProtocolError("bad base64 field")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except Exception as e:
        raise ProtocolError("bad base64 field") from e


def lp(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def encode_auth_payload(request_id: bytes, nonce: bytes, host_id: bytes, host_name: str, device_id: bytes,
                        purpose: str, target_user: str, detail: str, issued_at: int, expires_at: int) -> bytes:
    if len(request_id) != 16 or len(nonce) != 32 or len(host_id) != 16 or len(device_id) != 16:
        raise ProtocolError("bad fixed-field length")
    hn, tu, dt = host_name.encode(), target_user.encode(), detail.encode()
    if len(hn) > 64 or len(tu) > 32 or len(dt) > MAX_DETAIL or purpose not in PURPOSES:
        raise ProtocolError("bad variable field")
    return (AUTH_DOMAIN + lp(request_id) + lp(nonce) + lp(host_id) + lp(hn) + lp(device_id)
            + lp(purpose.encode()) + lp(tu) + lp(dt) + struct.pack(">QQ", issued_at, expires_at))


def load_public_key(spki_der: bytes) -> ec.EllipticCurvePublicKey:
    try:
        key = serialization.load_der_public_key(spki_der)
    except Exception as e:
        raise ProtocolError("bad public key") from e
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ProtocolError("public key must be ECDSA P-256")
    return key


def verify_ecdsa(spki_der: bytes, message: bytes, signature_der: bytes) -> bool:
    try:
        load_public_key(spki_der).verify(signature_der, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ProtocolError, ValueError):
        return False


def pair_proof(secret: bytes, server_nonce: bytes, host_fp: bytes, transport_pub: bytes, approval_pub: bytes) -> bytes:
    return hmac.new(secret, PAIR_DOMAIN + server_nonce + host_fp + lp(transport_pub) + lp(approval_pub),
                    hashlib.sha256).digest()


def sas_code(secret: bytes, server_nonce: bytes, transport_pub: bytes, approval_pub: bytes) -> str:
    d = hmac.new(secret, SAS_DOMAIN + server_nonce + lp(transport_pub) + lp(approval_pub), hashlib.sha256).digest()
    return "%06d" % (int.from_bytes(d[:4], "big") % 1_000_000)


def session_message(server_nonce: bytes, host_fp: bytes, device_id: bytes) -> bytes:
    return SESSION_DOMAIN + server_nonce + host_fp + device_id


def dumps(obj: dict) -> bytes:
    data = json.dumps(obj, separators=(",", ":")).encode()
    if len(data) > MAX_FRAME:
        raise ProtocolError("frame too large")
    return struct.pack(">I", len(data)) + data


async def read_frame(reader, max_len: int = MAX_FRAME) -> dict:
    """Read one length-prefixed JSON object; the length is checked BEFORE allocating."""
    hdr = await reader.readexactly(4)
    (n,) = struct.unpack(">I", hdr)
    if n == 0 or n > max_len:
        raise ProtocolError("bad frame length")
    try:
        obj = json.loads(await reader.readexactly(n))
    except ValueError as e:
        raise ProtocolError("bad json") from e
    if not isinstance(obj, dict):
        raise ProtocolError("frame must be an object")
    return obj
