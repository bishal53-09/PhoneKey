#!/usr/bin/env bash
# PhoneKey bootstrap. Install with:
#     curl -fsSL https://raw.githubusercontent.com/bishal53-09/PhoneKey/main/get.sh | bash
# Extra options go to the guided setup:   ... | bash -s -- --yes
# Environment: PHONEKEY_REF=<tag|branch> (default main)   PHONEKEY_DIR=<where to keep the checkout>   PHONEKEY_NO_SETUP=1 (download only)
#
# What this script does: clones the repository into ~/.local/share/phonekey and starts scripts/setup.sh, which explains and asks
# before every system change. It never runs sudo itself and never touches PAM by itself. Read it first if you prefer:
#     curl -fsSL https://raw.githubusercontent.com/bishal53-09/PhoneKey/main/get.sh | less
set -euo pipefail
REPO_URL="${PHONEKEY_REPO:-https://github.com/bishal53-09/PhoneKey.git}"
REF="${PHONEKEY_REF:-main}"
DEST="${PHONEKEY_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/phonekey}"
die() { echo "phonekey: $*" >&2; exit 1; }

[ "$(id -u)" -ne 0 ] || die "run as your normal user, not root (the setup uses sudo only where needed)."
if ! command -v git >/dev/null; then
    if [ "$(uname -s)" = Darwin ]; then die "git is required. Install the Xcode command line tools:  xcode-select --install   (then run this again)"
    else die "git is required:  sudo apt install git   (then run this again)"; fi
fi

if [ -d "$DEST/.git" ]; then
    echo "Updating $DEST ($REF)..."
    [ -z "$(git -C "$DEST" status --porcelain)" ] || die "$DEST has local changes; commit/stash them or set PHONEKEY_DIR to another folder."
    git -C "$DEST" fetch --quiet --depth 1 origin "$REF" && git -C "$DEST" checkout --quiet --detach FETCH_HEAD || die "could not update $DEST"
elif [ -e "$DEST" ] && [ -n "$(ls -A "$DEST" 2>/dev/null)" ]; then
    die "$DEST exists and is not a PhoneKey checkout; set PHONEKEY_DIR to another folder."
else
    echo "Downloading PhoneKey ($REF) to $DEST ..."
    mkdir -p "$(dirname "$DEST")"
    git clone --quiet --depth 1 --branch "$REF" "$REPO_URL" "$DEST" || die "download failed (check the network and PHONEKEY_REF)."
fi
echo "Version: $(git -C "$DEST" describe --tags --always 2>/dev/null || echo unknown)  ($(git -C "$DEST" rev-parse --short HEAD))"

[ -z "${PHONEKEY_NO_SETUP:-}" ] || { echo "Downloaded. Next:  $DEST/scripts/setup.sh"; exit 0; }
echo "Starting the guided setup (it asks before every system change; Ctrl+C stops safely)..."
echo
# When piped from curl, stdin is the script itself: give the interactive setup the real terminal.
if [ -t 0 ]; then exec "$DEST/scripts/setup.sh" "$@"
elif ( : < /dev/tty ) 2>/dev/null; then exec "$DEST/scripts/setup.sh" "$@" < /dev/tty
else die "no terminal available. Run it yourself:  $DEST/scripts/setup.sh"; fi
