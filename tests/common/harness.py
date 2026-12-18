import asyncio, os, shutil, struct, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "linux", "daemon"))
sys.path.insert(0, os.path.dirname(__file__))
from phonekey.server import Daemon, Config
from phonekey import protocol as P
from sim_phone import SimPhone


class DaemonCase(unittest.IsolatedAsyncioTestCase):
    ttl = 30

    async def _runTest(self, *a, **k):
        pass

    def _callTestMethod(self, method):
        async def guarded():
            return await asyncio.wait_for(method(), 25)   # no test may hang the suite
        return self._callMaybeAsync(guarded)

    async def asyncSetUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pk-test-", dir="/tmp")   # short path: unix socket paths are limited to ~104 bytes on macOS
        uid = os.getuid()
        self.cfg = Config(state_dir=self.tmp + "/state", run_dir=self.tmp + "/run", bind="127.0.0.1", port=0, advertise_host="127.0.0.1", bluetooth=False,
                          auth_peer_uids=(uid,), admin_peer_uids=(uid,), challenge_ttl=self.ttl, allow_login=getattr(self, "allow_login", False))
        self.d = Daemon(self.cfg)
        await self.d.start()
        self.phones = []

    async def asyncTearDown(self):
        for p in self.phones: await p.close()
        await self.d.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    async def admin(self, **req):
        r, w = await asyncio.open_unix_connection(self.d.admin_path)
        w.write(P.dumps(req)); await w.drain()
        return r, w

    async def pair_phone(self, behavior="approve", users=("alice",), **kw):
        """Run a full pairing through the admin socket like the CLI does."""
        r, w = await self.admin(op="pair", users=list(users))
        start = await P.read_frame(r)
        ph = SimPhone(behavior=behavior); self.phones.append(ph)
        pt = asyncio.ensure_future(ph.pair(start["uri"], **{k: v for k, v in kw.items() if k != "cli_ok"}))
        ev = await P.read_frame(r)
        if ev.get("event") == "sas":
            assert ev["sas"] == ph.sas or kw.get("tamper_secret")
            w.write(P.dumps(dict(confirm=kw.get("cli_ok", True))))
            ev = await P.read_frame(r)
        res = await pt
        w.close()
        return ph, res, ev

    async def paired_online(self, behavior="approve", users=("alice",)):
        ph, res, _ = await self.pair_phone(behavior, users)
        self.assertEqual(res["type"], "pair_ok")
        await ph.connect()
        for _ in range(50):
            if ph.device_id in self.d.mgr.sessions: break
            await asyncio.sleep(0.02)
        return ph

    async def pam_auth(self, user="alice", service="sudo", **extra):
        r, w = await asyncio.open_unix_connection(self.d.auth_path)
        w.write(P.dumps(dict(op="auth", user=user, service=service, **extra))); await w.drain()
        try: return (await P.read_frame(r))["result"]
        except (asyncio.IncompleteReadError, ConnectionResetError): return None
        finally: w.close()

    def events(self): return [e["event"] for e in self.d.store.tail_audit(200)]
