"""Challenge lifecycle and verification. Runs on one asyncio loop, so state transitions are atomic between awaits."""
import asyncio, os, secrets, time
from collections import defaultdict, deque
from . import protocol as P

CHALLENGE_TTL = 30
SESSION_SERVICES = {"gdm-password", "gdm-fingerprint"}   # same PAM service for the login screen AND the lock screen
DETAIL_SERVICES = {"sudo"}                                # only here is the client-supplied text meaningful
DETAIL_MAX = 120


def clean_detail(s) -> str:
    """Display-only text from the (root) PAM caller. Printable characters only, whitespace collapsed, truncated."""
    if not isinstance(s, str):
        return ""
    s = "".join(ch if ch.isprintable() else " " for ch in s)
    s = " ".join(s.split())
    b = s.encode()[:DETAIL_MAX]
    return b.decode(errors="ignore") + ("…" if len(s.encode()) > DETAIL_MAX else "")


SERVICE_PURPOSE = {"sudo": "sudo", "gdm-password": "login", "gdm-fingerprint": "login",
                   "gnome-screensaver": "unlock", "polkit-1": "polkit", "phonekey-test": "test"}


class Request:
    def __init__(self, device_id, user, purpose, ttl, host_id, host_name, detail=""):
        self.request_id = secrets.token_bytes(16)
        self.nonce = secrets.token_bytes(32)
        self.device_id = bytes.fromhex(device_id)
        self.user, self.purpose, self.detail = user, purpose, detail
        self.issued_at = int(time.time())
        self.expires_at = self.issued_at + ttl
        self.state = "pending"
        self.host_id, self.host_name = host_id, host_name

    def payload(self) -> bytes:
        return P.encode_auth_payload(self.request_id, self.nonce, self.host_id, self.host_name, self.device_id,
                                     self.purpose, self.user, self.detail, self.issued_at, self.expires_at)


class RateLimiter:
    def __init__(self, per_min=10, max_denials=3):
        self.per_min, self.max_denials = per_min, max_denials
        self.hits = defaultdict(deque)
        self.denials = defaultdict(int)
        self.blocked_until = {}

    def allow(self, key, now=None) -> bool:
        now = now or time.monotonic()
        if self.blocked_until.get(key, 0) > now:
            return False
        q = self.hits[key]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= self.per_min:
            return False
        q.append(now)
        return True

    def record(self, key, success: bool, now=None):
        now = now or time.monotonic()
        if success:
            self.denials[key] = 0
            return
        self.denials[key] += 1
        if self.denials[key] >= self.max_denials:  # exponential backoff: 2s,4s,... max 60s
            self.blocked_until[key] = now + min(60, 2 ** (self.denials[key] - self.max_denials + 1))


class AuthManager:
    def __init__(self, store, ttl=CHALLENGE_TTL, limiter=None, allow_login=False):
        self.store, self.ttl, self.allow_login = store, ttl, allow_login
        self.limiter = limiter or RateLimiter()
        self.sessions = {}      # device_id hex -> connection object with .send(dict) coroutine
        self.requests = {}      # request_id bytes -> (Request, future)

    @property
    def host_name(self):
        return os.uname().nodename[:64]

    def attach(self, device_id, conn):
        old = self.sessions.get(device_id)
        self.sessions[device_id] = conn
        return old

    def detach(self, device_id, conn):
        if self.sessions.get(device_id) is conn:
            del self.sessions[device_id]

    async def authenticate(self, user: str, service: str, detail: str = "", session: bool = False) -> str:
        """Returns ok | denied | timeout | unavailable | ratelimited | unsupported.
        `session`: the (root) PAM caller saw a live graphical session for `user` -> gdm-password means "unlock", not "login"."""
        purpose = SERVICE_PURPOSE.get(service)
        if purpose is None:
            return "unsupported"
        if service in SESSION_SERVICES and session:
            purpose = "unlock"
        if purpose == "login" and not self.allow_login:
            # A phone-approved login cannot unlock the GNOME keyring; keep the password there unless the admin opts in.
            return "unsupported"
        detail = clean_detail(detail) if service in DETAIL_SERVICES else ""
        if not self.limiter.allow(("user", user)):
            self.store.audit("rate_limited", user=user, purpose=purpose)
            return "ratelimited"
        cands = [d for d in self.store.devices() if user in d["users"] and d["device_id"] in self.sessions]
        if not cands:
            self.store.audit("auth_unavailable", user=user, purpose=purpose)
            return "unavailable"
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        mine = []
        for d in cands:
            if not self.limiter.allow(("dev", d["device_id"])):
                continue
            r = Request(d["device_id"], user, purpose, self.ttl, self.store.host_id, self.host_name, detail)
            self.requests[r.request_id] = (r, fut)
            mine.append((r, d))
        if not mine:
            return "ratelimited"
        for r, d in mine:
            self.store.audit("auth_requested", user=user, purpose=purpose, device=d["device_id"], request=r.request_id.hex())
            try:
                await self.sessions[d["device_id"]].send(dict(
                    v=1, type="auth_challenge", request_id=r.request_id.hex(), nonce=P.b64e(r.nonce),
                    host_id=r.host_id.hex(), host_name=r.host_name, device_id=d["device_id"], purpose=purpose,
                    target_user=user, detail=detail, issued_at=r.issued_at, expires_at=r.expires_at))
            except Exception:
                r.state = "failed"
        try:
            result = await asyncio.wait_for(asyncio.shield(fut), timeout=self.ttl + 1)
        except asyncio.TimeoutError:
            result = "timeout"
        # tear down: mark everything non-consumed as expired/cancelled and tell phones
        for r, d in mine:
            if r.state == "pending":
                r.state = "expired"
                self.store.audit("expired", user=user, purpose=purpose, device=d["device_id"], request=r.request_id.hex())
            conn = self.sessions.get(d["device_id"])
            if conn and r.state != "consumed":
                try: await conn.send(dict(v=1, type="auth_cancel", request_id=r.request_id.hex()))
                except Exception: pass
            self.requests.pop(r.request_id, None)
        self.limiter.record(("user", user), result == "ok")
        return result

    async def on_response(self, device_id: str, msg: dict):
        """Handle an auth_response arriving on the connection authenticated as device_id."""
        try:
            rid = bytes.fromhex(str(msg.get("request_id", "")))
        except ValueError:
            return self.store.audit("bad_response", device=device_id, reason="malformed_id")
        entry = self.requests.get(rid)
        if entry is None:
            return self.store.audit("replay_rejected", device=device_id, reason="unknown_or_finished_request")
        r, fut = entry
        if r.device_id.hex() != device_id:
            return self.store.audit("bad_response", device=device_id, reason="wrong_device")
        if r.state != "pending":
            return self.store.audit("replay_rejected", device=device_id, request=rid.hex(), reason="state_" + r.state)
        if int(time.time()) >= r.expires_at:
            r.state = "expired"
            return self.store.audit("expired", device=device_id, request=rid.hex(), user=r.user, purpose=r.purpose)
        dev = self.store.get_device(device_id)
        if dev is None:  # revoked meanwhile
            r.state = "revoked"
            return self.store.audit("bad_response", device=device_id, reason="revoked")
        result = msg.get("result")
        if result == "denied":
            r.state = "denied"
            self.store.audit("denied", device=device_id, user=r.user, purpose=r.purpose, request=rid.hex())
            return self._maybe_fail(fut)
        if result != "approved":
            return self.store.audit("bad_response", device=device_id, reason="bad_result")
        try:
            sig = P.b64d(msg.get("signature"))
            ok = P.verify_ecdsa(P.b64d(dev["approval_pub"]), r.payload(), sig)  # payload rebuilt from OUR state
        except P.ProtocolError:
            ok = False
        if not ok:
            r.state = "bad_signature"
            self.store.audit("bad_signature", device=device_id, user=r.user, purpose=r.purpose, request=rid.hex())
            return self._maybe_fail(fut)
        r.state = "consumed"      # single use: set before reporting success
        self.store.audit("approved", device=device_id, user=r.user, purpose=r.purpose, request=rid.hex(),
                         hardware_backed=dev.get("hardware_backed"))
        if not fut.done():
            fut.set_result("ok")

    def _maybe_fail(self, fut):
        """Resolve as denied once no request for this attempt is still pending."""
        if not fut.done() and not any(o.state == "pending" for o, f in self.requests.values() if f is fut):
            fut.set_result("denied")

    def revoke(self, prefix: str):
        did = self.store.revoke(prefix)
        if did:
            self.store.audit("revoked", device=did)
            for rid, (r, fut) in list(self.requests.items()):
                if r.device_id.hex() == did and r.state == "pending":
                    r.state = "revoked"
            conn = self.sessions.get(did)
            if conn:
                asyncio.ensure_future(conn.close_revoked())
        return did
