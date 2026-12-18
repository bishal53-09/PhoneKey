"""Per-OS locations and capabilities. The daemon, CLI and installers agree on these (macOS values are mirrored in
scripts/install-macos.sh and macos/dev.phonekey.phonekeyd.plist)."""
import sys

IS_MAC = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")

LIB_DIR = "/usr/local/lib/phonekey" if IS_MAC else "/usr/lib/phonekey"
CONFIG_PATH = "/usr/local/etc/phonekey/config.json" if IS_MAC else "/etc/phonekey/config.json"
# macOS has no /run: everything lives in a private (0700, daemon-owned) directory. Root (PAM, CLI) can still reach the sockets.
STATE_DIR = "/var/db/phonekey" if IS_MAC else "/var/lib/phonekey"
RUN_DIR = "/var/db/phonekey/run" if IS_MAC else "/run/phonekey"
RESTART_HINT = ("sudo launchctl kickstart -k system/dev.phonekey.phonekeyd" if IS_MAC else "sudo systemctl start phonekeyd")
