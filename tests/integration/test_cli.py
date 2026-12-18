"""The real `phonekey` CLI against a live daemon with a simulated phone."""
import asyncio, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
from harness import DaemonCase, SimPhone, P

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CLI = ROOT + "/linux/cli/phonekey"


class CliTests(DaemonCase):
    async def cli(self, *args, stdin=None, user="alice"):
        env = dict(os.environ, PHONEKEY_RUN_DIR=self.cfg.run_dir, PHONEKEY_LIB=ROOT + "/linux/daemon", SUDO_USER=user)
        p = await asyncio.create_subprocess_exec(sys.executable, "-I", CLI, *args, env=env, stdin=asyncio.subprocess.PIPE,
                                                 stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        out, _ = await p.communicate(stdin)
        return p.returncode, out.decode()

    async def test_status_devices_logs_revoke(self):
        rc, out = await self.cli("devices"); self.assertIn("No paired devices", out)
        ph = await self.paired_online()
        rc, out = await self.cli("status"); self.assertEqual(rc, 0); self.assertIn("1 device(s), 1 connected", out)
        rc, out = await self.cli("devices"); self.assertIn(ph.device_id, out); self.assertIn("online/wifi", out); self.assertIn("alice", out)
        rc, out = await self.cli("logs"); self.assertIn("paired", out)
        rc, out = await self.cli("revoke", ph.device_id[:10]); self.assertEqual(rc, 0, out)
        rc, out = await self.cli("devices"); self.assertIn("No paired devices", out)
        rc, out = await self.cli("revoke", "deadbeef"); self.assertNotEqual(rc, 0)

    async def test_test_command(self):
        await self.paired_online()
        rc, out = await self.cli("test"); self.assertEqual((rc, out.strip().splitlines()[-1]), (0, "Result: ok"))
        self.d.mgr.limiter.blocked_until.clear()

    async def test_test_command_denied_exit_code(self):
        await self.paired_online("deny")
        rc, out = await self.cli("test"); self.assertEqual(rc, 1); self.assertIn("denied", out)

    async def test_pair_command_interactive(self):
        ph = SimPhone(); self.phones.append(ph)
        task = asyncio.ensure_future(self.cli("pair", stdin=b"y\n"))
        # find the pairing URI via the session table once the CLI has opened it
        for _ in range(100):
            if self.d.pairing: break
            await asyncio.sleep(0.05)
        s = next(iter(self.d.pairing.values()))
        import base64
        uri = "phonekey://pair?v=1&host=127.0.0.1:%d&fp=%s&sid=%s&sec=%s" % (
            self.d.port, self.d.store.cert_fingerprint.hex(), s.sid, P.b64e(s.secret))
        res = await ph.pair(uri)
        rc, out = await task
        self.assertEqual(res["type"], "pair_ok"); self.assertEqual(rc, 0, out)
        self.assertIn("Confirmation code: " + ph.sas, out); self.assertIn("Paired.", out)
        self.assertEqual(self.d.store.devices()[0]["users"], ["alice"])


if __name__ == "__main__": unittest.main()
