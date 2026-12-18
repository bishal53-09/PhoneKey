"""scripts/pam-config.sh: safe enable/disable on Linux layouts and (simulated) macOS layouts. Works on any OS: it only edits temp dirs."""
import os, shutil, subprocess, tempfile, unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPT = ROOT + "/scripts/pam-config.sh"
MAC_SUDO = "# sudo: auth account password session\nauth       include        sudo_local\nauth       sufficient     pam_smartcard.so\nauth       required       pam_opendirectory.so\naccount    required       pam_permit.so\n"
OLD_MAC_SUDO = MAC_SUDO.replace("auth       include        sudo_local\n", "")
LINUX_SUDO = "#%PAM-1.0\nsession    required   pam_env.so readenv=1\n@include common-auth\n@include common-account\n"
POLKIT = "#%PAM-1.0\n\n@include common-auth\n@include common-account\n"


class PamConfig(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="pk-pamcfg-")
        self.pam, self.vendor, self.bak = (os.path.join(self.t, d) for d in ("pam.d", "vendor", "bak"))
        for d in (self.pam, self.vendor): os.makedirs(d)

    def tearDown(self): shutil.rmtree(self.t, ignore_errors=True)

    def run_cfg(self, *args, os_name="Linux", check=True):
        env = dict(os.environ, PHONEKEY_TEST="1", PHONEKEY_OS=os_name, PAM_DIR=self.pam, BACKUP_DIR=self.bak, VENDOR_DIR=self.vendor)
        p = subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True)
        if check: self.assertEqual(p.returncode, 0, p.stderr)
        return p

    def w(self, name, text, d=None): open(os.path.join(d or self.pam, name), "w").write(text)
    def r(self, name, d=None): return open(os.path.join(d or self.pam, name)).read()

    # ---- Linux (unchanged behaviour)
    def test_linux_sudo_roundtrip_restores_file_exactly(self):
        self.w("sudo", LINUX_SUDO)
        self.run_cfg("enable", "sudo")
        t = self.r("sudo"); self.assertIn("auth sufficient pam_phonekey.so", t)
        self.assertLess(t.index("pam_phonekey.so"), t.index("@include common-auth"))
        self.assertIn("ENABLED", self.run_cfg("status", "sudo").stdout)
        self.run_cfg("disable", "sudo"); self.assertEqual(self.r("sudo"), LINUX_SUDO)
        self.assertTrue(any(n.startswith("sudo.") and n.endswith(".orig") for n in os.listdir(self.bak)))

    def test_linux_vendor_only_service_gets_override_then_clean_removal(self):
        self.w("polkit-1", POLKIT, self.vendor)
        self.run_cfg("enable", "polkit-1"); self.assertIn("pam_phonekey.so", self.r("polkit-1"))
        self.assertEqual(self.r("polkit-1", self.vendor), POLKIT)           # vendor file untouched
        self.run_cfg("disable", "polkit-1"); self.assertFalse(os.path.exists(os.path.join(self.pam, "polkit-1")))

    def test_enable_is_idempotent_and_refuses_files_without_auth(self):
        self.w("sudo", LINUX_SUDO); self.run_cfg("enable", "sudo"); first = self.r("sudo")
        self.run_cfg("enable", "sudo"); self.assertEqual(self.r("sudo"), first)
        self.w("weird", "session required pam_env.so\n")
        self.assertNotEqual(self.run_cfg("enable", "weird", check=False).returncode, 0)
        self.assertEqual(self.r("weird"), "session required pam_env.so\n")

    # ---- macOS layouts
    def test_mac_sudo_uses_sudo_local_and_leaves_system_sudo_alone(self):
        self.w("sudo", MAC_SUDO)
        self.run_cfg("enable", "sudo", os_name="Darwin")
        self.assertEqual(self.r("sudo"), MAC_SUDO)                           # Apple's file untouched (survives OS updates)
        loc = self.r("sudo_local"); self.assertIn("auth sufficient /usr/local/lib/pam/pam_phonekey.so", loc)
        self.assertIn("ENABLED", self.run_cfg("status", "sudo", os_name="Darwin").stdout)
        self.run_cfg("disable", "sudo", os_name="Darwin")
        self.assertFalse(os.path.exists(os.path.join(self.pam, "sudo_local")))   # the file we created is removed again
        self.assertEqual(self.r("sudo"), MAC_SUDO)

    def test_mac_existing_sudo_local_keeps_users_lines(self):
        self.w("sudo", MAC_SUDO); mine = "# my touch id\nauth       sufficient     pam_tid.so\n"
        self.w("sudo_local", mine)
        self.run_cfg("enable", "sudo", os_name="Darwin"); t = self.r("sudo_local")
        self.assertLess(t.index("pam_phonekey.so"), t.index("pam_tid.so")); self.assertIn("# my touch id", t)
        self.run_cfg("disable", "sudo", os_name="Darwin"); self.assertEqual(self.r("sudo_local"), mine)

    def test_old_mac_without_sudo_local_edits_sudo_directly_and_restores(self):
        self.w("sudo", OLD_MAC_SUDO)
        self.run_cfg("enable", "sudo", os_name="Darwin"); t = self.r("sudo")
        self.assertLess(t.index("pam_phonekey.so"), t.index("pam_smartcard.so"))
        self.run_cfg("disable", "sudo", os_name="Darwin"); self.assertEqual(self.r("sudo"), OLD_MAC_SUDO)

    def test_disable_all_finds_every_enabled_file(self):
        self.w("sudo", MAC_SUDO); self.w("other", "auth required pam_deny.so\n")
        self.run_cfg("enable", "sudo", os_name="Darwin"); self.run_cfg("enable", "other", os_name="Darwin")
        self.run_cfg("disable-all", os_name="Darwin")
        for n in os.listdir(self.pam): self.assertNotIn("PHONEKEY", self.r(n))


if __name__ == "__main__": unittest.main()
