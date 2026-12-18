"""Simulated Android client: same protocol as the app, with software keys and scriptable behaviour."""
import asyncio, hashlib, ssl, sys, os
from urllib.parse import urlparse, parse_qs
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "linux", "daemon"))
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from phonekey import protocol as P


def spki(k): return k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
def sign(k, m): return k.sign(m, ec.ECDSA(hashes.SHA256()))


class SimPhone:
    def __init__(self, name="Sim Phone", behavior="approve"):
        self.name, self.behavior = name, behavior
        self.transport = ec.generate_private_key(ec.SECP256R1())
        self.approval = ec.generate_private_key(ec.SECP256R1())
        self.device_id = None
        self.pin = None
        self.challenges = []; self.lock_results = []; self.lock_states = []      # every auth_challenge received (dict)
        self.sent = []            # signed payload bytes we produced
        self.sas = None
        self.reader = self.writer = None
        self.task = None

    async def _open(self, host, port, pin_fp, sock=None):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE; ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if sock is not None:   # e.g. a Bluetooth RFCOMM stream handed over instead of TCP
            self.reader, self.writer = await asyncio.open_connection(sock=sock, ssl=ctx, server_hostname="")
        else:
            self.reader, self.writer = await asyncio.open_connection(host, port, ssl=ctx)
        der = self.writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        fp = hashlib.sha256(der).digest()
        if fp != pin_fp:                       # the pinning check the app performs
            self.writer.close(); raise ConnectionError("pinned certificate mismatch")
        self.fp = fp
        hello = await P.read_frame(self.reader)
        self.server_nonce, self.host_id = P.b64d(hello["server_nonce"]), hello["host_id"]

    async def pair(self, uri, confirm=True, hardware_backed=True, tamper_secret=False, sock=None):
        q = parse_qs(urlparse(uri).query)
        host, port = q["host"][0].rsplit(":", 1)
        secret = P.b64d(q["sec"][0])
        if tamper_secret: secret = bytes(16)
        await self._open(host, int(port), bytes.fromhex(q["fp"][0]), sock)
        tp, ap = spki(self.transport), spki(self.approval)
        self.writer.write(P.dumps(dict(v=1, type="pair_request", sid=q["sid"][0], device_name=self.name,
                                       transport_pub=P.b64e(tp), approval_pub=P.b64e(ap), hardware_backed=hardware_backed,
                                       proof=P.b64e(P.pair_proof(secret, self.server_nonce, self.fp, tp, ap)))))
        self.pin = bytes.fromhex(q["fp"][0])
        self.addr = (host, int(port))
        self.sas = P.sas_code(secret, self.server_nonce, tp, ap)
        m = await P.read_frame(self.reader)
        if m["type"] != "pair_pending": return m
        self.writer.write(P.dumps(dict(v=1, type="pair_confirm", ok=confirm)))
        m = await P.read_frame(self.reader)
        if m["type"] == "pair_ok": self.device_id = m["device_id"]
        self.writer.close()
        return m

    async def connect(self, addr=None, pin=None, sock=None):
        host, port = addr or self.addr
        await self._open(host, port, pin or self.pin, sock)
        did = bytes.fromhex(self.device_id)
        self.writer.write(P.dumps(dict(v=1, type="session_proof", device_id=self.device_id,
                                       sig=P.b64e(sign(self.transport, P.session_message(self.server_nonce, self.fp, did))))))
        m = await P.read_frame(self.reader)
        if m["type"] != "session_ok": raise ConnectionError("session rejected")
        self.task = asyncio.ensure_future(self._loop())

    async def _loop(self):
        try:
            while True:
                m = await P.read_frame(self.reader)
                if m["type"] == "auth_challenge":
                    self.challenges.append(m)
                    await self._answer(m)
                elif m["type"] == "lock_state":
                    self.lock_states.append(m["state"])
                elif m["type"] == "lock_result":
                    self.lock_results.append(m)
        except (asyncio.IncompleteReadError, ConnectionError, P.ProtocolError, asyncio.CancelledError):
            pass

    def _payload(self, m):
        return P.encode_auth_payload(bytes.fromhex(m["request_id"]), P.b64d(m["nonce"]), bytes.fromhex(m["host_id"]),
                                     m["host_name"], bytes.fromhex(m["device_id"]), m["purpose"], m["target_user"], m.get("detail", ""),
                                     m["issued_at"], m["expires_at"])

    async def _answer(self, m):
        b = self.behavior
        rid = m["request_id"]
        if b == "ignore": return
        if b == "disconnect": self.writer.close(); return
        if b == "deny" or b == "cancel_biometric":
            self.writer.write(P.dumps(dict(v=1, type="auth_response", request_id=rid, result="denied"))); return
        payload = self._payload(m)
        if b == "badsig": sig = sign(ec.generate_private_key(ec.SECP256R1()), payload)
        elif b == "wrong_purpose":
            m2 = dict(m, purpose="login" if m["purpose"] != "login" else "sudo"); sig = sign(self.approval, self._payload(m2))
        elif b == "tamper_detail": sig = sign(self.approval, self._payload(dict(m, detail="sudo true")))
        elif b == "wrong_user": sig = sign(self.approval, self._payload(dict(m, target_user="root")))
        elif b == "transport_key": sig = sign(self.transport, payload)   # wrong key role
        else: sig = sign(self.approval, payload)
        self.sent.append(payload)
        resp = dict(v=1, type="auth_response", request_id=rid, result="approved", signature=P.b64e(sig))
        self.writer.write(P.dumps(resp))
        if b == "double":
            await asyncio.sleep(0.05); self.writer.write(P.dumps(resp))

    async def close(self):
        if self.task: self.task.cancel()
        if self.writer: self.writer.close()
