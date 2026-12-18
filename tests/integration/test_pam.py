"""End-to-end: real libpam -> pam_phonekey.so -> daemon -> simulated phone."""
import asyncio, glob, os, subprocess, sys, tempfile, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
from harness import DaemonCase, P

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SECDIR = os.path.dirname(glob.glob("/usr/lib/*/security/pam_permit.so")[0])
BUILD = tempfile.mkdtemp(prefix="pk-pam-build-")
SO = os.path.join(BUILD, "pam_phonekey.so"); HARNESS = os.path.join(BUILD, "pam_harness")


def setUpModule():
    subprocess.check_call(["gcc", "-std=gnu11", "-Wall", "-Werror", "-fPIC", "-shared", "-o", SO,
                           ROOT + "/linux/pam/pam_phonekey.c", "-l:libpam.so.0"])
    subprocess.check_call(["gcc", "-o", HARNESS, ROOT + "/tests/integration/pam_harness.c", "-l:libpam.so.0"])


class PamCase(DaemonCase):
    def conf(self, fallback, service="sudo", extra=""):
        d = os.path.join(self.tmp, "pamd" + fallback + service); os.makedirs(d, exist_ok=True)
        open(os.path.join(d, service), "w").write(
            "auth sufficient %s socket=%s server_uid=%d timeout=3 %s\nauth required %s/pam_%s.so\n"
            % (SO, self.d.auth_path, os.getuid(), extra, SECDIR, fallback))
        return d

    async def run_pam(self, fallback="deny", service="sudo", user="alice", extra=""):
        p = await asyncio.create_subprocess_exec(HARNESS, self.conf(fallback, service, extra), service, user,
                                                 stderr=asyncio.subprocess.PIPE)
        _, err = await p.communicate()
        return p.returncode, err.decode()


class PamTests(PamCase):
    async def test_approved_grants_even_if_fallback_would_deny(self):
        await self.paired_online()
        rc, _ = await self.run_pam("deny"); self.assertEqual(rc, 0)

    async def test_phone_denies_falls_back_to_password_stack(self):
        await self.paired_online("deny")
        self.assertEqual((await self.run_pam("deny"))[0], 7)      # password stack denies -> fail
        self.assertEqual((await self.run_pam("permit"))[0], 0)    # password stack accepts -> reached fallback

    async def test_bad_signature_never_grants(self):
        await self.paired_online("badsig")
        self.assertNotEqual((await self.run_pam("deny"))[0], 0)

    async def test_daemon_down_is_instant_fallback(self):
        await self.paired_online(); await self.d.stop()
        t = time.monotonic()
        self.assertEqual((await self.run_pam("permit"))[0], 0)
        self.assertNotEqual((await self.run_pam("deny"))[0], 0)
        self.assertLess(time.monotonic() - t, 3)

    async def test_no_daemon_socket_at_all(self):
        d = self.conf("permit"); os.unlink(self.d.auth_path)
        rc, _ = await self.run_pam("permit"); self.assertEqual(rc, 0)

    async def test_phone_silent_times_out_then_falls_back_and_hints_user(self):
        await self.paired_online("ignore")
        t = time.monotonic(); rc, err = await self.run_pam("permit")
        self.assertEqual(rc, 0); self.assertIn("approve this request on your phone", err)
        self.assertLess(time.monotonic() - t, 6)           # module timeout=3 < challenge ttl
        self.assertNotEqual((await self.run_pam("deny"))[0], 0)

    async def test_daemon_crash_mid_request_falls_back(self):
        await self.paired_online("ignore")
        task = asyncio.ensure_future(self.run_pam("permit")); await asyncio.sleep(0.5)
        await self.d.stop()
        self.assertEqual((await task)[0], 0)

    async def test_unsupported_service_ignored_without_prompting(self):
        ph = await self.paired_online()
        self.assertEqual((await self.run_pam("permit", service="cron"))[0], 0); self.assertEqual(ph.challenges, [])
        self.assertNotEqual((await self.run_pam("deny", service="cron"))[0], 0)

    async def test_wrong_server_uid_rejected_by_module(self):
        """A socket served by an unexpected uid must never be trusted."""
        await self.paired_online()
        d = os.path.join(self.tmp, "pamd-x"); os.makedirs(d)
        open(os.path.join(d, "sudo"), "w").write("auth sufficient %s socket=%s server_uid=%d timeout=3\nauth required %s/pam_deny.so\n"
                                                 % (SO, self.d.auth_path, os.getuid() + 1, SECDIR))
        p = await asyncio.create_subprocess_exec(HARNESS, d, "sudo", "alice", stderr=asyncio.subprocess.PIPE)
        await p.communicate(); self.assertNotEqual(p.returncode, 0)

    async def test_sudo_challenge_carries_the_command_line_and_is_signed_over_it(self):
        ph = await self.paired_online()
        rc, _ = await self.run_pam("deny"); self.assertEqual(rc, 0)       # success == daemon verified a signature over ITS copy of the detail
        d = ph.challenges[0]["detail"]
        self.assertIn("pam_harness", d); self.assertIn("alice", d)
        self.assertNotIn('"', d)

    async def test_login_screen_is_password_only_by_default(self):
        await self.paired_online()
        self.assertEqual((await self.run_pam("permit", service="gdm-password"))[0], 0)   # unsupported -> ignored -> password stack
        self.assertEqual((await self.run_pam("deny", service="gdm-password"))[0], 7)

    async def test_invalid_username_ignored(self):
        await self.paired_online()
        self.assertEqual((await self.run_pam("permit", user='a"b'))[0], 0)


if __name__ == "__main__": unittest.main()
