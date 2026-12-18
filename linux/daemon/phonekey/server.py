"""phonekeyd: TLS endpoint for phones, Unix sockets for PAM (auth) and CLI (admin)."""
import asyncio, hmac, json, logging, os, secrets, socket, ssl, struct, sys, time
from dataclasses import dataclass, field
from . import osinfo, protocol as P
from .core import AuthManager
from .store import Store

log = logging.getLogger("phonekeyd")
HANDSHAKE_TIMEOUT = 10
IDLE_TIMEOUT = 90
PAIR_TTL = 120


@dataclass
class Config:
    state_dir: str = osinfo.STATE_DIR
    run_dir: str = osinfo.RUN_DIR
    bind: str = "0.0.0.0"
    port: int = 47821
    auth_peer_uids: tuple = (0,)     # who may request authentication (PAM runs as root)
    admin_peer_uids: tuple = (0,)    # who may manage (CLI run via sudo)
    challenge_ttl: int = 30
    advertise_host: str = ""         # address shown in QR; autodetected if empty
    allow_login: bool = False        # phone approval on the login screen (cannot unlock the keyring); lock-screen unlock is always allowed
    allow_phone_lock: bool = True    # a paired phone may lock this computer (needs no fingerprint: locking is safe)
    # fixed argv, never built from phone data. Empty = this OS cannot lock from here (macOS: not supported yet).
    lock_command: tuple = ("/usr/bin/loginctl", "lock-sessions") if osinfo.IS_LINUX else ()
    lock_poll_seconds: float = 2.0
    bluetooth: bool = osinfo.IS_LINUX           # also accept phones over Bluetooth (RFCOMM), if BlueZ is available


def peer_uid(writer) -> int:
    s = writer.get_extra_info("socket")
    if sys.platform == "darwin":
        # struct xucred { u_int cr_version; uid_t cr_uid; short cr_ngroups; gid_t cr_groups[16]; }  (76 bytes)
        SOL_LOCAL, LOCAL_PEERCRED = 0, 1
        return struct.unpack_from("=II", s.getsockopt(SOL_LOCAL, LOCAL_PEERCRED, 76))[1]
    _pid, uid, _gid = struct.unpack("3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
    return uid


class PairSession:
    def __init__(self, users):
        self.sid = secrets.token_hex(8)
        self.secret = secrets.token_bytes(16)
        self.users = list(users)
        self.expires = time.monotonic() + PAIR_TTL
        self.attempts = 0
        self.used = False
        self.sas = None
        self.cli_decision = asyncio.get_event_loop().create_future()
        self.phone_decision = asyncio.get_event_loop().create_future()
        self.events = asyncio.Queue()

    @property
    def alive(self):
        return not self.used and time.monotonic() < self.expires and self.attempts < 3


class PhoneConn:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.lock = asyncio.Lock()
        sock = writer.get_extra_info("socket")
        fam = getattr(sock, "family", None)
        self.via = ("bluetooth" if fam == getattr(socket, "AF_BLUETOOTH", -1) else
                    "wifi" if fam in (socket.AF_INET, socket.AF_INET6) else "local")

    async def send(self, obj):
        async with self.lock:
            self.writer.write(P.dumps(obj))
            await self.writer.drain()

    async def close_revoked(self):
        try:
            await self.send(dict(v=1, type="revoked"))
        except Exception:
            pass
        self.writer.close()


async def probe_lock_state() -> str:
    """Ask systemd-logind (read-only): is any graphical user session locked? GNOME sets LockedHint when the screen locks.
    Other OSes: "unsupported" (the phone then hides its lock button and status line)."""
    if not osinfo.IS_LINUX:
        return "unsupported"
    async def run(*argv):
        p = await asyncio.create_subprocess_exec(*argv, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                 stderr=asyncio.subprocess.DEVNULL)
        out, _ = await asyncio.wait_for(p.communicate(), 4)
        return out.decode(errors="replace") if p.returncode == 0 else ""
    try:
        ids = [l.split()[0] for l in (await run("/usr/bin/loginctl", "list-sessions", "--no-legend")).splitlines() if l.split()]
        if not ids:
            return "none"
        txt = await run("/usr/bin/loginctl", "show-session", *ids, "-p", "Type", "-p", "Class", "-p", "LockedHint")
    except (OSError, asyncio.TimeoutError):
        return "unknown"
    sessions = [dict(kv.split("=", 1) for kv in block.splitlines() if "=" in kv) for block in txt.split("\n\n") if block.strip()]
    gui = [s for s in sessions if s.get("Class") == "user" and s.get("Type") in ("wayland", "x11", "mir")]
    if not gui:
        return "none"
    return "locked" if any(s.get("LockedHint") == "yes" for s in gui) else "unlocked"


class Daemon:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.store = Store(cfg.state_dir)
        self.mgr = AuthManager(self.store, ttl=cfg.challenge_ttl, allow_login=cfg.allow_login)
        self.pairing = {}
        self.servers = []
        self.bt_address = None
        self.bt_active = 0
        self.lock_state = "unknown"          # locked | unlocked | none (login screen / nobody logged in) | unknown
        self.lock_probe = probe_lock_state    # replaceable in tests
        self._lock_task = None

    # ------------------------------------------------------------ lifecycle
    async def start(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.store.cert_path, self.store.key_path)
        self.ssl_ctx = ctx
        self.tls = await asyncio.start_server(self._phone, self.cfg.bind, self.cfg.port, ssl=ctx)
        self.port = self.tls.sockets[0].getsockname()[1]
        os.makedirs(self.cfg.run_dir, mode=0o755, exist_ok=True)
        self.auth_path = os.path.join(self.cfg.run_dir, "auth.sock")
        self.admin_path = os.path.join(self.cfg.run_dir, "admin.sock")
        self.auth_srv = await self._unix(self.auth_path, self._auth, 0o666)
        self.admin_srv = await self._unix(self.admin_path, self._admin, 0o600)
        if self.cfg.bluetooth:
            from .bt import BluetoothListener
            self._bt = BluetoothListener(asyncio.get_running_loop(), lambda s, d: asyncio.ensure_future(self.accept_bt(s, d)))
            self.bt_address = await asyncio.get_running_loop().run_in_executor(None, self._bt.start)
        self._lock_task = asyncio.ensure_future(self._watch_lock_state())
        log.info("listening tls=%s bluetooth=%s auth=%s admin=%s", self.port, self.bt_address, self.auth_path, self.admin_path)

    async def _watch_lock_state(self):
        """While at least one phone is connected, poll logind and tell every phone when the lock state changes."""
        while True:
            try:
                if self.mgr.sessions:
                    st = await self.lock_probe()
                    if st != self.lock_state:
                        self.lock_state = st
                        await self._broadcast(dict(v=1, type="lock_state", state=st))
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.debug("lock probe failed: %r", e)
            await asyncio.sleep(self.cfg.lock_poll_seconds)

    async def _broadcast(self, msg):
        for c in list(self.mgr.sessions.values()):
            try: await c.send(msg)
            except Exception: pass

    async def accept_bt(self, sock, device):
        """A connection handed over by BlueZ (or any connected stream socket): run the normal pinned-TLS server on it."""
        if self.bt_active >= 8:
            sock.close(); return
        self.bt_active += 1
        try:
            reader = asyncio.StreamReader()
            proto = asyncio.StreamReaderProtocol(reader, self._phone)
            await asyncio.get_running_loop().connect_accepted_socket(lambda: proto, sock=sock, ssl=self.ssl_ctx,
                                                                      ssl_handshake_timeout=HANDSHAKE_TIMEOUT)
        except Exception as e:
            log.info("bluetooth connection from %s failed: %r", device, e)
            sock.close()
        finally:
            self.bt_active -= 1   # NB: counts handshake phase only; long-lived sessions are bounded by per-device attach()

    async def _unix(self, path, handler, mode):
        try: os.unlink(path)
        except FileNotFoundError: pass
        old = os.umask(0o777 ^ mode)   # create with the target mode, no window of wider access
        try:
            srv = await asyncio.start_unix_server(handler, path)
        finally:
            os.umask(old)
        os.chmod(path, mode)
        return srv

    async def stop(self):
        if self._lock_task: self._lock_task.cancel()
        for s in (self.tls, self.auth_srv, self.admin_srv):
            s.close()
        for c in list(self.mgr.sessions.values()):
            c.writer.close()

    # ------------------------------------------------------------ PAM socket
    async def _auth(self, reader, writer):
        try:
            if peer_uid(writer) not in self.cfg.auth_peer_uids:
                self.store.audit("ipc_rejected", socket="auth")
                return
            req = await asyncio.wait_for(P.read_frame(reader, 8192), 5)
            user, service = req.get("user"), req.get("service")
            if (req.get("op") != "auth" or not isinstance(user, str) or not isinstance(service, str)
                    or not (0 < len(user) <= 32) or not user.isprintable() or len(service) > 64):
                result = "unavailable"
            else:
                result = await self.mgr.authenticate(user, service, req.get("detail", ""), req.get("session") is True)
            writer.write(P.dumps(dict(result=result)))
            await writer.drain()
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, P.ProtocolError, ConnectionError):
            pass
        finally:
            writer.close()

    # ------------------------------------------------------------ phone socket
    async def _phone(self, reader, writer):
        conn, device_id = PhoneConn(reader, writer), None
        try:
            nonce = secrets.token_bytes(32)
            await conn.send(dict(v=1, type="hello", server_nonce=P.b64e(nonce), host_id=self.store.host_id.hex(),
                                 host_name=self.mgr.host_name))
            msg = await asyncio.wait_for(P.read_frame(reader), HANDSHAKE_TIMEOUT)
            t = msg.get("type")
            if t == "pair_request":
                await self._pair(conn, nonce, msg)
                return
            if t != "session_proof":
                raise P.ProtocolError("unexpected first message")
            device_id = await self._session(conn, nonce, msg)
            while True:
                msg = await asyncio.wait_for(P.read_frame(reader), IDLE_TIMEOUT)
                if self.store.get_device(device_id) is None:
                    break
                if msg.get("type") == "ping":
                    await conn.send(dict(v=1, type="pong"))
                elif msg.get("type") == "lock":
                    await conn.send(dict(v=1, type="lock_result", **await self.lock(device_id)))
                elif msg.get("type") == "auth_response":
                    await self.mgr.on_response(device_id, msg)
                else:
                    raise P.ProtocolError("unknown message type")
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, P.ProtocolError, ConnectionError, ssl.SSLError) as e:
            log.debug("phone connection closed: %r", e)
        finally:
            if device_id:
                self.mgr.detach(device_id, conn)
            writer.close()

    async def lock(self, device_id: str) -> dict:
        """Phone asked to lock the screen. Runs a FIXED command; nothing from the phone reaches it. Only an authenticated,
        enrolled device gets here (session proof), and it is rate limited like everything else."""
        if not self.cfg.lock_command:
            return dict(ok=False, reason="not supported on this computer")
        if not self.cfg.allow_phone_lock:
            self.store.audit("lock_refused", device=device_id, reason="disabled")
            return dict(ok=False, reason="disabled on the computer")
        if not self.mgr.limiter.allow(("lock", device_id)):
            self.store.audit("lock_refused", device=device_id, reason="rate_limited")
            return dict(ok=False, reason="too many requests")
        try:
            p = await asyncio.create_subprocess_exec(*self.cfg.lock_command, stdin=asyncio.subprocess.DEVNULL,
                                                     stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
            rc = await asyncio.wait_for(p.wait(), 5)
        except (OSError, asyncio.TimeoutError):
            rc = -1
        self.store.audit("lock_requested", device=device_id, ok=(rc == 0))
        self.lock_state = "unknown" if rc == 0 else self.lock_state   # forces the next poll to re-announce the real state
        return dict(ok=(rc == 0)) if rc == 0 else dict(ok=False, reason="the computer could not lock (see: phonekey logs)")

    async def _session(self, conn, nonce, msg) -> str:
        did = msg.get("device_id")
        dev = self.store.get_device(did) if isinstance(did, str) and len(did) == 32 else None
        ok = False
        if dev:
            try:
                ok = P.verify_ecdsa(P.b64d(dev["transport_pub"]),
                                    P.session_message(nonce, self.store.cert_fingerprint, bytes.fromhex(did)),
                                    P.b64d(msg.get("sig")))
            except (P.ProtocolError, ValueError):
                ok = False
        if not ok:
            self.store.audit("session_rejected", device=str(did)[:32])
            raise P.ProtocolError("session proof failed")
        old = self.mgr.attach(did, conn)
        if old:
            old.writer.close()
        await conn.send(dict(v=1, type="session_ok", **({"bt": self.bt_address} if self.bt_address else {})))
        try: await conn.send(dict(v=1, type="lock_state", state=self.lock_state))   # last known; refreshed within one poll
        except Exception: pass
        self.store.audit("device_connected", device=did)
        return did

    async def _pair(self, conn, nonce, msg):
        sess = self.pairing.get(msg.get("sid"))
        if sess is None or not sess.alive:
            self.store.audit("pair_rejected", reason="no_session")
            raise P.ProtocolError("no pairing session")
        sess.attempts += 1
        try:
            tp, ap = P.b64d(msg["transport_pub"]), P.b64d(msg["approval_pub"])
            P.load_public_key(tp); P.load_public_key(ap)
            proof = P.b64d(msg["proof"])
        except (KeyError, P.ProtocolError):
            raise P.ProtocolError("bad pair request")
        want = P.pair_proof(sess.secret, nonce, self.store.cert_fingerprint, tp, ap)
        if not hmac.compare_digest(want, proof):
            self.store.audit("pair_rejected", reason="bad_proof")
            raise P.ProtocolError("bad proof")
        sess.used = True   # burn on first valid proof
        sess.sas = P.sas_code(sess.secret, nonce, tp, ap)
        name = str(msg.get("device_name", "Android phone"))[:48]
        hw = bool(msg.get("hardware_backed", False))
        await sess.events.put(dict(event="sas", sas=sess.sas, device_name=name, hardware_backed=hw))
        await conn.send(dict(v=1, type="pair_pending"))
        try:
            pm = await asyncio.wait_for(P.read_frame(conn.reader), PAIR_TTL)
            phone_ok = pm.get("type") == "pair_confirm" and pm.get("ok") is True
            cli_ok = await asyncio.wait_for(sess.cli_decision, PAIR_TTL)
        except (asyncio.TimeoutError, P.ProtocolError, asyncio.IncompleteReadError):
            phone_ok = cli_ok = False
        if not (phone_ok and cli_ok):
            self.store.audit("pair_failed", reason="not_confirmed")
            await sess.events.put(dict(event="failed"))
            await conn.send(dict(v=1, type="pair_fail"))
            return
        did = self.store.add_device(name, msg["transport_pub"], msg["approval_pub"], sess.users, hw)
        self.store.audit("paired", device=did, name=name, hardware_backed=hw, users=sess.users)
        await conn.send(dict(v=1, type="pair_ok", device_id=did, host_id=self.store.host_id.hex(),
                             host_name=self.mgr.host_name))
        await sess.events.put(dict(event="paired", device_id=did))

    # ------------------------------------------------------------ admin socket (CLI)
    async def _admin(self, reader, writer):
        async def reply(obj):
            writer.write(P.dumps(obj)); await writer.drain()
        try:
            if peer_uid(writer) not in self.cfg.admin_peer_uids:
                self.store.audit("ipc_rejected", socket="admin")
                return
            req = await asyncio.wait_for(P.read_frame(reader, 4096), 5)
            op = req.get("op")
            if op == "status":
                await reply(dict(ok=True, host_id=self.store.host_id.hex(), host_name=self.mgr.host_name,
                                 port=self.port, bluetooth=self.bt_address, devices=len(self.store.devices()),
                                 connected=sorted(self.mgr.sessions), fingerprint=self.store.cert_fingerprint.hex()))
            elif op == "devices":
                devs = self.store.devices()
                for d in devs:
                    d.pop("transport_pub"); d.pop("approval_pub"); d["connected"] = d["device_id"] in self.mgr.sessions
                    d["via"] = self.mgr.sessions[d["device_id"]].via if d["connected"] else None
                await reply(dict(ok=True, devices=devs))
            elif op == "revoke":
                did = self.mgr.revoke(str(req.get("id", "")))
                await reply(dict(ok=did is not None, device_id=did, error=None if did else "no unique match"))
            elif op == "logs":
                await reply(dict(ok=True, entries=self.store.tail_audit(min(int(req.get("n", 50)), 500))))
            elif op == "test":
                user = str(req.get("user", ""))
                await reply(dict(ok=True, result=await self.mgr.authenticate(user, "phonekey-test")))
            elif op == "pair":
                await self._admin_pair(req, reader, reply)
            else:
                await reply(dict(ok=False, error="unknown op"))
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, P.ProtocolError, ConnectionError):
            pass
        finally:
            writer.close()

    async def _admin_pair(self, req, reader, reply):
        users = [u for u in req.get("users", []) if isinstance(u, str) and 0 < len(u) <= 32]
        if not users:
            return await reply(dict(ok=False, error="at least one local user required"))
        sess = PairSession(users)
        self.pairing = {k: v for k, v in self.pairing.items() if v.alive}
        self.pairing[sess.sid] = sess
        host = self.cfg.advertise_host or detect_ip()
        uri = "phonekey://pair?v=1&host=%s:%d&fp=%s&sid=%s&sec=%s&name=%s" % (
            host, self.port, self.store.cert_fingerprint.hex(), sess.sid, P.b64e(sess.secret), self.mgr.host_name)
        if self.bt_address:
            uri += "&bt=" + self.bt_address
        await reply(dict(ok=True, event="started", uri=uri, expires_in=PAIR_TTL))
        try:
            ev = await asyncio.wait_for(sess.events.get(), PAIR_TTL)
            await reply(dict(ok=True, **ev))
            if ev["event"] == "sas":
                dec = await asyncio.wait_for(P.read_frame(reader, 1024), PAIR_TTL)
                sess.cli_decision.set_result(dec.get("confirm") is True)
                ev = await asyncio.wait_for(sess.events.get(), PAIR_TTL)
                await reply(dict(ok=True, **ev))
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            if not sess.cli_decision.done():
                sess.cli_decision.set_result(False)
            await reply(dict(ok=False, event="timeout"))
        finally:
            self.pairing.pop(sess.sid, None)


def detect_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))   # no packet is sent; just selects the outbound interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def load_config(path=osinfo.CONFIG_PATH) -> Config:
    cfg = Config()
    try:
        st = os.stat(path)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise SystemExit("refusing config %s: must be root-owned and not group/world-writable" % path)
        for k, v in json.load(open(path)).items():
            if hasattr(cfg, k):
                setattr(cfg, k, tuple(v) if isinstance(getattr(cfg, k), tuple) else v)
    except FileNotFoundError:
        pass
    return cfg


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cfg = load_config()
    if os.environ.get("STATE_DIRECTORY"): cfg.state_dir = os.environ["STATE_DIRECTORY"].split(":")[0]
    if os.environ.get("RUNTIME_DIRECTORY"): cfg.run_dir = os.environ["RUNTIME_DIRECTORY"].split(":")[0]

    async def run():
        d = Daemon(cfg)
        await d.start()
        await asyncio.Event().wait()
    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
