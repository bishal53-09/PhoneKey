#!/bin/sh
# Run an UNPRIVILEGED dev daemon in a temp dir (no root, no PAM changes) on 127.0.0.1... or your LAN IP for a real phone.
#   scripts/development.sh            -> daemon on 0.0.0.0:47821, state in ./.dev-state
#   then in another shell:  PHONEKEY_RUN_DIR=$PWD/.dev-state/run python3 linux/cli/phonekey pair
set -eu
cd "$(dirname "$0")/.."
D="$PWD/.dev-state"; mkdir -p "$D"
U="$(id -u)"
cat > "$D/dev.py" <<PY
import asyncio, sys
sys.path.insert(0, "$PWD/linux/daemon")
from phonekey.server import Daemon, Config
async def main():
    d = Daemon(Config(state_dir="$D/state", run_dir="$D/run", port=int("${PORT:-47821}"), bluetooth=False, auth_peer_uids=($U,), admin_peer_uids=($U,)))
    await d.start(); print("dev daemon up; run dir $D/run"); await asyncio.Event().wait()
asyncio.run(main())
PY
echo "export PHONEKEY_RUN_DIR=$D/run PHONEKEY_LIB=$PWD/linux/daemon   # use in the other shell"
exec python3 -I "$D/dev.py"
