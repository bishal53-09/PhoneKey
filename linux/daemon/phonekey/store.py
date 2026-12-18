"""Persistent state: host identity (TLS cert), paired-device registry, audit log. All files root/phonekey-user only."""
import datetime, hashlib, json, os, secrets, tempfile, threading, time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise


class Store:
    def __init__(self, state_dir: str):
        self.dir = state_dir
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        self._lock = threading.Lock()
        self.cert_path = os.path.join(state_dir, "host-cert.pem")
        self.key_path = os.path.join(state_dir, "host-key.pem")
        self.dev_path = os.path.join(state_dir, "devices.json")
        self.audit_path = os.path.join(state_dir, "audit.log")
        self._ensure_identity()
        self._db = self._load()

    # ---- host identity
    def _ensure_identity(self):
        if os.path.exists(self.cert_path) and os.path.exists(self.key_path):
            return
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "phonekey-host")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=3650)).sign(key, hashes.SHA256()))
        atomic_write(self.key_path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()), 0o600)
        atomic_write(self.cert_path, cert.public_bytes(serialization.Encoding.PEM), 0o644)

    @property
    def cert_fingerprint(self) -> bytes:
        cert = x509.load_pem_x509_certificate(open(self.cert_path, "rb").read())
        return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()

    # ---- registry
    def _load(self) -> dict:
        try:
            db = json.load(open(self.dev_path))
        except FileNotFoundError:
            db = {}
        if "host_id" not in db:
            db["host_id"] = secrets.token_hex(16)
        db.setdefault("devices", {})
        self._save(db)
        return db

    def _save(self, db):
        atomic_write(self.dev_path, json.dumps(db, indent=1).encode())

    @property
    def host_id(self) -> bytes:
        return bytes.fromhex(self._db["host_id"])

    def devices(self) -> list:
        with self._lock:
            return [dict(v, device_id=k) for k, v in self._db["devices"].items()]

    def get_device(self, device_id_hex: str):
        with self._lock:
            d = self._db["devices"].get(device_id_hex)
            return dict(d, device_id=device_id_hex) if d else None

    def add_device(self, name, transport_pub_b64, approval_pub_b64, users, hardware_backed) -> str:
        with self._lock:
            did = secrets.token_hex(16)
            self._db["devices"][did] = dict(name=name, transport_pub=transport_pub_b64, approval_pub=approval_pub_b64,
                                            users=sorted(users), hardware_backed=hardware_backed,
                                            created_at=int(time.time()))
            self._save(self._db)
            return did

    def revoke(self, prefix: str):
        """Remove a device by unique id prefix. Returns removed device_id or None."""
        with self._lock:
            hits = [k for k in self._db["devices"] if prefix and k.startswith(prefix.lower())]
            if len(hits) != 1:
                return None
            del self._db["devices"][hits[0]]
            self._save(self._db)
            return hits[0]

    # ---- audit log (never contains nonces, signatures or secrets)
    def audit(self, event: str, **fields):
        rec = dict(ts=int(time.time()), event=event, **fields)
        line = (json.dumps(rec, separators=(",", ":")) + "\n").encode()
        with self._lock:
            fd = os.open(self.audit_path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try: os.write(fd, line)
            finally: os.close(fd)

    def tail_audit(self, n: int = 50) -> list:
        try:
            lines = open(self.audit_path).read().splitlines()[-n:]
        except FileNotFoundError:
            return []
        out = []
        for l in lines:
            try: out.append(json.loads(l))
            except ValueError: pass
        return out
