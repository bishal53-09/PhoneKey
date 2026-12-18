import asyncio, os, shutil, sys, time, unittest
TRUE, FALSE = shutil.which("true"), shutil.which("false")   # /bin/true does not exist on macOS
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
from harness import DaemonCase, P, SimPhone, Config, Daemon


class Pairing(DaemonCase):
    async def test_successful_pairing(self):
        ph, res, ev = await self.pair_phone()
        self.assertEqual(res["type"], "pair_ok"); self.assertEqual(ev["event"], "paired")
        dev = self.d.store.get_device(ph.device_id)
        self.assertEqual(dev["users"], ["alice"]); self.assertTrue(dev["hardware_backed"])
        self.assertIn("paired", self.events())

    async def test_wrong_secret_rejected(self):
        r, w = await self.admin(op="pair", users=["alice"])
        start = await P.read_frame(r)
        ph = SimPhone(); self.phones.append(ph)
        with self.assertRaises((asyncio.IncompleteReadError, ConnectionError)):
            await ph.pair(start["uri"], tamper_secret=True)
        self.assertEqual(self.d.store.devices(), [])
        self.assertIn("pair_rejected", self.events())

    async def test_sas_mismatch_user_declines_on_laptop(self):
        ph, res, ev = await self.pair_phone(cli_ok=False)
        self.assertEqual(res["type"], "pair_fail"); self.assertEqual(self.d.store.devices(), [])

    async def test_user_declines_on_phone(self):
        ph, res, ev = await self.pair_phone(confirm=False)
        self.assertEqual(res["type"], "pair_fail"); self.assertEqual(self.d.store.devices(), [])

    async def test_pairing_session_is_single_use(self):
        r, w = await self.admin(op="pair", users=["alice"])
        uri = (await P.read_frame(r))["uri"]
        p1 = SimPhone(); p2 = SimPhone(); self.phones += [p1, p2]
        t = asyncio.ensure_future(p1.pair(uri))
        await P.read_frame(r); w.write(P.dumps(dict(confirm=True))); await t
        with self.assertRaises((asyncio.IncompleteReadError, ConnectionError)):
            await p2.pair(uri)
        self.assertEqual(len(self.d.store.devices()), 1)

    async def test_pinned_cert_mismatch_aborts_before_secret_use(self):
        r, w = await self.admin(op="pair", users=["alice"])
        uri = (await P.read_frame(r))["uri"].replace("fp=", "fp=00")
        uri = uri.replace("fp=00", "fp=", 1)
        import re
        uri = re.sub(r"fp=[0-9a-f]{2}", "fp=" + "ab", uri, count=1)
        with self.assertRaises(ConnectionError): await SimPhone().pair(uri)


class Auth(DaemonCase):
    async def test_approved(self):
        ph = await self.paired_online()
        self.assertEqual(await self.pam_auth(), "ok")
        c = ph.challenges[0]
        self.assertEqual((c["purpose"], c["target_user"]), ("sudo", "alice"))
        self.assertEqual(len(P.b64d(c["nonce"])), 32)
        self.assertEqual(c["expires_at"] - c["issued_at"], 30)
        self.assertIn("approved", self.events())

    async def test_each_request_is_fresh(self):
        ph = await self.paired_online()
        self.assertEqual(await self.pam_auth(), "ok"); self.assertEqual(await self.pam_auth(), "ok")
        a, b = ph.challenges
        self.assertNotEqual((a["request_id"], a["nonce"]), (b["request_id"], b["nonce"]))

    async def test_invalid_signature(self):
        await self.paired_online("badsig")
        self.assertEqual(await self.pam_auth(), "denied"); self.assertIn("bad_signature", self.events())

    async def test_signature_by_transport_key_rejected(self):
        await self.paired_online("transport_key")
        self.assertEqual(await self.pam_auth(), "denied")

    async def test_wrong_purpose_signed(self):
        await self.paired_online("wrong_purpose")
        self.assertEqual(await self.pam_auth(), "denied")

    async def test_wrong_user_signed(self):
        await self.paired_online("wrong_user")
        self.assertEqual(await self.pam_auth(), "denied")

    async def test_biometric_cancel_fails(self):
        await self.paired_online("cancel_biometric")
        self.assertEqual(await self.pam_auth(), "denied"); self.assertIn("denied", self.events())

    async def test_phone_not_answering_times_out(self):
        self.d.mgr.ttl = 1
        await self.paired_online("ignore")
        t = time.monotonic()
        self.assertEqual(await self.pam_auth(), "timeout"); self.assertLess(time.monotonic() - t, 5)
        self.assertIn("expired", self.events())

    async def test_late_response_after_expiry_rejected(self):
        self.d.mgr.ttl = 1
        ph = await self.paired_online("ignore")
        task = asyncio.ensure_future(self.pam_auth())
        await asyncio.sleep(0.3)
        m = ph.challenges[0]; await asyncio.sleep(1.2)
        ph.behavior = "approve"; await ph._answer(m); await asyncio.sleep(0.2)
        self.assertEqual(await task, "timeout"); self.assertNotIn("approved", self.events())

    async def test_response_replay_rejected(self):
        ph = await self.paired_online("double")
        self.assertEqual(await self.pam_auth(), "ok"); await asyncio.sleep(0.3)
        self.assertIn("replay_rejected", self.events())
        # captured response replayed against a NEW request must fail: new request_id/nonce => signature does not verify
        ph.behavior = "ignore"
        old = ph.sent[0]
        task = asyncio.ensure_future(self.pam_auth()); await asyncio.sleep(0.3)
        new = ph.challenges[-1]
        import base64
        from sim_phone import sign
        ph.writer.write(P.dumps(dict(v=1, type="auth_response", request_id=new["request_id"], result="approved",
                                     signature=P.b64e(sign(ph.approval, old)))))
        self.d.mgr.ttl = 1
        self.assertIn(await task, ("denied", "timeout"))

    async def test_revoked_device(self):
        ph = await self.paired_online()
        self.assertEqual(await self.pam_auth(), "ok")
        r, w = await self.admin(op="revoke", id=ph.device_id[:8]); self.assertTrue((await P.read_frame(r))["ok"])
        await asyncio.sleep(0.2)
        self.assertEqual(await self.pam_auth(), "unavailable")
        with self.assertRaises((ConnectionError, asyncio.IncompleteReadError)): await ph.connect()

    async def test_revoke_during_pending_request(self):
        ph = await self.paired_online("ignore"); self.d.mgr.ttl = 1
        task = asyncio.ensure_future(self.pam_auth()); await asyncio.sleep(0.3)
        self.d.mgr.revoke(ph.device_id[:8]); ph.behavior = "approve"; await ph._answer(ph.challenges[0])
        self.assertNotEqual(await task, "ok")

    async def test_user_not_enrolled_for_phone(self):
        await self.paired_online(users=("alice",))
        self.assertEqual(await self.pam_auth(user="bob"), "unavailable")

    async def test_unsupported_service_never_prompts(self):
        ph = await self.paired_online()
        self.assertEqual(await self.pam_auth(service="cron"), "unsupported"); self.assertEqual(ph.challenges, [])

    async def test_network_disconnect_is_unavailable_then_recovers(self):
        ph = await self.paired_online()
        await ph.close(); await asyncio.sleep(0.2)
        self.assertEqual(await self.pam_auth(), "unavailable")
        await ph.connect(); await asyncio.sleep(0.1)
        self.assertEqual(await self.pam_auth(), "ok")

    async def test_disconnect_mid_request(self):
        await self.paired_online("disconnect"); self.d.mgr.ttl = 1
        self.assertIn(await self.pam_auth(), ("timeout", "unavailable", "denied"))

    async def test_multiple_devices_first_approval_wins(self):
        a = await self.paired_online("ignore"); b = await self.paired_online("approve")
        self.assertEqual(await self.pam_auth(), "ok")
        self.assertEqual(len(a.challenges), 1); self.assertEqual(len(b.challenges), 1)

    async def test_multiple_devices_one_revoked_other_still_works(self):
        a = await self.paired_online("approve"); b = await self.paired_online("approve")
        self.d.mgr.revoke(a.device_id); await asyncio.sleep(0.1)
        self.assertEqual(await self.pam_auth(), "ok"); self.assertEqual(len(a.challenges), 0)

    async def test_multiple_devices_all_deny(self):
        await self.paired_online("deny"); await self.paired_online("deny")
        self.assertEqual(await self.pam_auth(), "denied")

    async def test_session_rejected_with_wrong_transport_key(self):
        ph = await self.paired_online(); await ph.close(); await asyncio.sleep(0.1)
        from cryptography.hazmat.primitives.asymmetric import ec
        ph.transport = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises((ConnectionError, asyncio.IncompleteReadError)): await ph.connect()

    async def test_rate_limit_and_denial_backoff(self):
        await self.paired_online("deny")
        res = [await self.pam_auth() for _ in range(5)]
        self.assertEqual(res[:3], ["denied"] * 3); self.assertEqual(res[3], "ratelimited")

    async def test_daemon_restart_keeps_devices_and_phone_reconnects(self):
        ph = await self.paired_online(); await ph.close()
        port = self.d.port; await self.d.stop(); await asyncio.sleep(0.1)
        self.d = Daemon(Config(**{**self.cfg.__dict__, "port": port})); await self.d.start()
        await ph.connect(); await asyncio.sleep(0.1)
        self.assertEqual(await self.pam_auth(), "ok")


class Hardening(DaemonCase):
    async def test_unauthorized_peer_uid_gets_nothing(self):
        self.d.cfg.auth_peer_uids = (os.getuid() + 1,)
        await self.paired_online()
        self.assertIsNone(await self.pam_auth())
        self.assertIn("ipc_rejected", self.events())

    async def test_admin_rejects_other_uid(self):
        self.d.cfg.admin_peer_uids = (os.getuid() + 1,)
        r, w = await self.admin(op="devices")
        with self.assertRaises((asyncio.IncompleteReadError, ConnectionResetError)): await P.read_frame(r)

    async def test_socket_modes(self):
        self.assertEqual(os.stat(self.d.admin_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.d.auth_path).st_mode & 0o777, 0o666)
        self.assertEqual(os.stat(self.d.store.key_path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.d.store.dev_path).st_mode & 0o777, 0o600)

    async def test_oversized_and_garbage_frames_dropped(self):
        ph = await self.paired_online()
        for blob in (b"\xff\xff\xff\xff", b"\x00\x00\x00\x05notjs", b"\x00\x00\x00\x00"):
            r, w = await asyncio.open_unix_connection(self.d.auth_path)
            w.write(blob); await w.drain()
            self.assertEqual(await r.read(10), b"")
        self.assertEqual(await self.pam_auth(), "ok")   # daemon still healthy

    async def test_audit_log_has_no_secrets(self):
        ph = await self.paired_online(); await self.pam_auth()
        raw = open(self.d.store.audit_path).read()
        for c in ph.challenges:
            self.assertNotIn(c["nonce"], raw)
        self.assertNotIn("signature", raw); self.assertNotIn("proof", raw)


class RichPromptAndUnlockTests(DaemonCase):
    async def test_unlock_purpose_when_session_exists_and_never_login_by_default(self):
        ph = await self.paired_online()
        self.assertEqual(await self.pam_auth(service="gdm-password", session=True), "ok")
        self.assertEqual(ph.challenges[-1]["purpose"], "unlock")
        n = len(ph.challenges)
        self.assertEqual(await self.pam_auth(service="gdm-password", session=False), "unsupported")   # login screen: password
        self.assertEqual(len(ph.challenges), n)                                                      # and the phone is never asked

    async def test_login_only_when_admin_opts_in(self):
        self.d.mgr.allow_login = True
        ph = await self.paired_online()
        self.assertEqual(await self.pam_auth(service="gdm-password", session=False), "ok")
        self.assertEqual(ph.challenges[-1]["purpose"], "login")

    async def test_detail_is_sanitised_and_only_used_for_sudo(self):
        ph = await self.paired_online()
        await self.pam_auth(service="sudo", detail="apt \x1b[31mupdate\n  --x " + "a" * 500)
        d = ph.challenges[-1]["detail"]
        self.assertTrue(d.startswith("apt") and "\x1b" not in d and "\n" not in d)
        self.assertLessEqual(len(d.encode()), 124)
        await self.pam_auth(service="polkit-1", detail="rm -rf /")
        self.assertEqual(ph.challenges[-1]["detail"], "")

    async def test_tampered_detail_invalidates_signature(self):
        ph = await self.paired_online("tamper_detail")
        self.assertNotEqual(await self.pam_auth(detail="ls"), "ok")


class PhoneLockTests(DaemonCase):
    async def _lock(self, ph, n=1):
        ph.writer.write(P.dumps(dict(v=1, type="lock"))); await ph.writer.drain()
        for _ in range(100):
            if len(ph.lock_results) >= n: break
            await asyncio.sleep(0.02)
        return ph.lock_results[n - 1] if len(ph.lock_results) >= n else None

    async def test_lock_runs_fixed_command_for_enrolled_phone(self):
        marker = os.path.join(self.tmp, "locked")
        self.d.cfg.lock_command = ("/bin/sh", "-c", "echo $# > " + marker, "sh")   # records that it ran, with zero extra args
        ph = await self.paired_online()
        r = await self._lock(ph)
        self.assertTrue(r["ok"]); self.assertEqual(open(marker).read().strip(), "0")
        self.assertIn("lock_requested", self.events())

    async def test_unsupported_os_reports_it_and_runs_nothing(self):
        self.d.cfg.lock_command = ()            # what a macOS daemon has
        r = await self._lock(await self.paired_online())
        self.assertFalse(r["ok"]); self.assertIn("not supported", r["reason"])

    async def test_lock_failure_is_reported_not_hidden(self):
        self.d.cfg.lock_command = (FALSE,)
        r = await self._lock(await self.paired_online())
        self.assertFalse(r["ok"])

    async def test_lock_disabled_by_admin(self):
        self.d.cfg.allow_phone_lock = False; self.d.cfg.lock_command = (TRUE,)
        r = await self._lock(await self.paired_online())
        self.assertFalse(r["ok"]); self.assertIn("lock_refused", self.events())

    async def test_lock_is_rate_limited(self):
        self.d.cfg.lock_command = (TRUE,)
        ph = await self.paired_online()
        res = [await self._lock(ph, i) for i in range(1, 13)]
        self.assertTrue(res[0]["ok"]); self.assertFalse(res[-1]["ok"])

    async def test_phone_cannot_inject_a_command(self):
        marker = os.path.join(self.tmp, "pwned")
        self.d.cfg.lock_command = (TRUE,)
        ph = await self.paired_online()
        ph.writer.write(P.dumps(dict(v=1, type="lock", cmd="touch " + marker, argv=["touch", marker]))); await ph.writer.drain()
        await asyncio.sleep(0.3)
        self.assertFalse(os.path.exists(marker))


class LockStateTests(DaemonCase):
    def fast_probe(self, seq):
        async def probe(): return seq[0]
        self.d.lock_probe = probe
        self.d._lock_task.cancel(); self.d.cfg.lock_poll_seconds = 0.05
        self.d._lock_task = asyncio.ensure_future(self.d._watch_lock_state())

    async def until(self, cond):
        for _ in range(150):
            if cond(): return True
            await asyncio.sleep(0.02)
        return False

    async def test_phone_learns_state_on_connect_and_on_every_change(self):
        seq = ["unlocked"]; self.fast_probe(seq)
        ph = await self.paired_online()
        self.assertTrue(await self.until(lambda: ph.lock_states[-1:] == ["unlocked"]))
        seq[0] = "locked"
        self.assertTrue(await self.until(lambda: ph.lock_states[-1:] == ["locked"]))
        seq[0] = "unlocked"
        self.assertTrue(await self.until(lambda: ph.lock_states[-1:] == ["unlocked"]))
        self.assertEqual(ph.lock_states.count("locked"), 1)          # pushed on change, not repeatedly

    async def test_no_polling_without_a_connected_phone(self):
        calls = []
        async def probe(): calls.append(1); return "locked"
        self.d.lock_probe = probe
        self.d._lock_task.cancel(); self.d.cfg.lock_poll_seconds = 0.02
        self.d._lock_task = asyncio.ensure_future(self.d._watch_lock_state())
        await asyncio.sleep(0.3); self.assertEqual(calls, [])

    async def test_real_probe_returns_a_known_value(self):
        from phonekey.server import probe_lock_state
        self.assertIn(await probe_lock_state(), ("locked", "unlocked", "none", "unknown", "unsupported"))


if __name__ == "__main__": unittest.main()
