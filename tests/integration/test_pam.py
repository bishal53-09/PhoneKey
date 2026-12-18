"""End-to-end: real PAM library (Linux-PAM, or OpenPAM on macOS) -> pam_phonekey.so -> daemon -> simulated phone.
macOS needs root: OpenPAM only reads service files from /etc/pam.d, so the tests create (and remove) /etc/pam.d/phonekey-*."""
import asyncio, glob, os, subprocess, sys, tempfile, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "common"))
from harness import DaemonCase, P

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MAC = sys.platform == "darwin"
AUTH_ERR = 9 if MAC else 7           # OpenPAM and Linux-PAM number their return codes differently
SECDIR = None if MAC else os.path.dirname(glob.glob("/usr/lib/*/security/pam_permit.so")[0])
BUILD = tempfile.mkdtemp(prefix="pk-pam-build-")
SO = os.path.join(BUILD, "pam_phonekey.so"); HARNESS = os.path.join(BUILD, "pam_harness")
MAC_SERVICES = []


def setUpModule():
    if MAC and os.geteuid() != 0:
        raise unittest.SkipTest("macOS PAM tests need root (run: sudo python3 -m unittest ...)")
    if MAC:
        subprocess.check_call(["cc", "-std=gnu11", "-Wall", "-Werror", "-dynamiclib", "-o", SO, ROOT + "/linux/pam/pam_phonekey.c", "-lpam"])
        subprocess.check_call(["cc", "-o", HARNESS, ROOT + "/tests/integration/pam_harness.c", "-lpam"])
    else:
        subprocess.check_call(["gcc", "-std=gnu11", "-Wall", "-Werror", "-fPIC", "-shared", "-o", SO,
                               ROOT + "/linux/pam/pam_phonekey.c", "-l:libpam.so.0"])
        subprocess.check_call(["gcc", "-o", HARNESS, ROOT + "/tests/integration/pam_harness.c", "-l:libpam.so.0"])


def tearDownModule():
    for n in MAC_SERVICES:
        try: os.unlink("/etc/pam.d/" + n)
        except OSError: pass


class PamCase(DaemonCase):
    def service_name(self, service):
        """Linux: the real service name (private conf dir). macOS: only 'phonekey-*' files are ever written to /etc/pam.d;
        'sudo' becomes 'phonekey-test' (a supported purpose), anything else stays unsupported."""
        if not MAC: return service
        return "phonekey-test" if service == "sudo" else "phonekey-" + service + "-unsupported"

    def conf(self, fallback, service="sudo", extra=""):
        name = self.service_name(service)
        line = "auth sufficient %s socket=%s server_uid=%d timeout=3 %s\nauth required %s\n"
        if MAC:
            MAC_SERVICES.append(name)
            open("/etc/pam.d/" + name, "w").write(line % (SO, self.d.auth_path, os.getuid(), extra, "pam_%s.so" % fallback))
            return "/nonexistent"
        d = os.path.join(self.tmp, "pamd" + fallback + service); os.makedirs(d, exist_ok=True)
        open(os.path.join(d, service), "w").write(line % (SO, self.d.auth_path, os.getuid(), extra, "%s/pam_%s.so" % (SECDIR, fallback)))
        return d

    async def run_pam(self, fallback="deny", service="sudo", user="alice", extra=""):
        p = await asyncio.create_subprocess_exec(HARNESS, self.conf(fallback, service, extra), self.service_name(service), user,
                                                 stderr=asyncio.subprocess.PIPE)
        _, err = await p.communicate()
        return p.returncode, err.decode()


class PamTests(PamCase):
    async def test_approved_grants_even_if_fallback_would_deny(self):
        await self.paired_online()
        rc, _ = await self.run_pam("deny"); self.assertEqual(rc, 0)

    async def test_phone_denies_falls_back_to_password_stack(self):
        await self.paired_online("deny")
        self.assertEqual((await self.run_pam("deny"))[0], AUTH_ERR)   # password stack denies -> fail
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
        rc, _ = await self.run_pam("deny", extra="server_uid=%d" % (os.getuid() + 1))   # later server_uid= wins
        self.assertNotEqual(rc, 0)

    @unittest.skipIf(MAC, "needs the real 'sudo' service name; covered on Linux")
    async def test_sudo_challenge_carries_the_command_line_and_is_signed_over_it(self):
        ph = await self.paired_online()
        rc, _ = await self.run_pam("deny"); self.assertEqual(rc, 0)       # success == daemon verified a signature over ITS copy of the detail
        d = ph.challenges[0]["detail"]
        self.assertIn("pam_harness", d); self.assertIn("alice", d)
        self.assertNotIn('"', d)

    @unittest.skipIf(MAC, "gdm-password is Linux-only")
    async def test_login_screen_is_password_only_by_default(self):
        await self.paired_online()
        self.assertEqual((await self.run_pam("permit", service="gdm-password"))[0], 0)   # unsupported -> ignored -> password stack
        self.assertEqual((await self.run_pam("deny", service="gdm-password"))[0], AUTH_ERR)

    async def test_invalid_username_ignored(self):
        await self.paired_online()
        self.assertEqual((await self.run_pam("permit", user='a"b'))[0], 0)


if __name__ == "__main__": unittest.main()
