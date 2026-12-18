"""Bluetooth path: BlueZ hands the daemon a connected stream socket; everything above it must behave exactly like Wi-Fi.
(A socketpair stands in for the RFCOMM fd; the real BlueZ registration is verified on hardware, see docs.)"""
import asyncio, os, socket, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
from harness import DaemonCase, P, SimPhone


class BluetoothTransport(DaemonCase):
    async def bt_pair(self, cli_ok=True, **kw):
        r, w = await self.admin(op="pair", users=["alice"])
        start = await P.read_frame(r)
        a, b = socket.socketpair()
        asyncio.ensure_future(self.d.accept_bt(a, "dev_test"))
        ph = SimPhone(); self.phones.append(ph)
        t = asyncio.ensure_future(ph.pair(start["uri"], sock=b, **kw))
        ev = await P.read_frame(r)
        w.write(P.dumps(dict(confirm=cli_ok))); await P.read_frame(r)
        return ph, await t

    async def bt_connect(self, ph):
        a, b = socket.socketpair()
        asyncio.ensure_future(self.d.accept_bt(a, "dev_test"))
        await ph.connect(sock=b)
        for _ in range(50):
            if ph.device_id in self.d.mgr.sessions: break
            await asyncio.sleep(0.02)

    async def test_pair_and_approve_entirely_over_bluetooth_stream(self):
        ph, res = await self.bt_pair()
        self.assertEqual(res["type"], "pair_ok")
        ph.addr = ("127.0.0.1", self.d.port)
        await self.bt_connect(ph)
        self.assertEqual(await self.pam_auth(), "ok")

    async def test_transport_is_reported_per_connection(self):
        ph, res = await self.bt_pair(); ph.addr = ("127.0.0.1", self.d.port)
        await ph.connect(); await asyncio.sleep(0.1)
        self.assertEqual(self.d.mgr.sessions[ph.device_id].via, "wifi")
        await self.bt_connect(ph); await asyncio.sleep(0.1)
        self.assertEqual(self.d.mgr.sessions[ph.device_id].via, "local")   # a unix socketpair stands in for RFCOMM here

    async def test_bad_signature_still_rejected_over_bluetooth(self):
        ph, res = await self.bt_pair(); ph.behavior = "badsig"; ph.addr = ("127.0.0.1", self.d.port)
        await self.bt_connect(ph)
        self.assertEqual(await self.pam_auth(), "denied")

    async def test_wifi_and_bluetooth_sessions_for_same_device_replace_each_other(self):
        ph, res = await self.bt_pair(); ph.addr = ("127.0.0.1", self.d.port)
        await ph.connect(); await asyncio.sleep(0.1)          # Wi-Fi
        await self.bt_connect(ph); await asyncio.sleep(0.1)   # then Bluetooth; old session dropped
        self.assertEqual(len(self.d.mgr.sessions), 1)
        self.assertEqual(await self.pam_auth(), "ok")

    async def test_non_tls_garbage_on_bluetooth_link_is_dropped(self):
        a, b = socket.socketpair()
        asyncio.ensure_future(self.d.accept_bt(a, "dev_evil"))
        b.sendall(b"AT+CLCC\r\n" * 10); await asyncio.sleep(0.3)
        self.assertEqual(await self.pam_auth(), "unavailable")   # daemon healthy, nobody connected

    async def test_wrong_pinned_certificate_over_bluetooth_aborts(self):
        r, w = await self.admin(op="pair", users=["alice"])
        uri = (await P.read_frame(r))["uri"]
        import re; uri = re.sub(r"fp=[0-9a-f]{2}", "fp=ab", uri, count=1)
        a, b = socket.socketpair(); asyncio.ensure_future(self.d.accept_bt(a, "x"))
        with self.assertRaises(ConnectionError): await SimPhone().pair(uri, sock=b)


if __name__ == "__main__": unittest.main()
