#!/bin/sh
# Safely add/remove the PhoneKey line in a PAM service file. Never overwrites blindly:
#  - timestamped backup first, edit a temp copy, verify, then atomic rename
#  - the line is "sufficient": it can only ADD a way in; password auth stays untouched
# usage: pam-config.sh enable|disable|status SERVICE      (SERVICE: sudo | gdm-password | any /etc/pam.d name)
#        pam-config.sh disable-all
set -eu
PAM_DIR="${PAM_DIR:-/etc/pam.d}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/phonekey}"
VENDOR_DIR="${VENDOR_DIR:-/usr/lib/pam.d}"   # newer Ubuntu ships some services (e.g. polkit-1) here; a file in PAM_DIR overrides it
MODULE="${PHONEKEY_MODULE:-pam_phonekey.so}"
BEGIN="# PHONEKEY-BEGIN (managed by phonekey; undo: sudo phonekey-pam disable-all)"
END="# PHONEKEY-END"

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || [ -n "${PHONEKEY_TEST:-}" ] || die "run as root"

enable() {
    f="$PAM_DIR/$1"; created=0
    if [ ! -f "$f" ]; then
        # vendor-only service: start from an exact copy of the vendor file; disable removes the copy again
        [ -f "$VENDOR_DIR/$1" ] || die "$f not found (and no vendor file in $VENDOR_DIR)"
        created=1; src="$VENDOR_DIR/$1"
    else src="$f"; fi
    grep -q "PHONEKEY-BEGIN" "$src" && { echo "$1: already enabled"; return 0; }
    grep -qE '^[[:space:]]*(auth|@include[[:space:]]+common-auth)' "$src" || die "$src has no auth line; refusing to guess"
    mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
    bak="$BACKUP_DIR/$1.$(date +%Y%m%d-%H%M%S).orig"; cp -p "$src" "$bak"
    tmp="$(mktemp "$PAM_DIR/.phonekey.XXXXXX")"
    # Insert just before "@include common-auth" (so nologin / root-login checks that precede it still run first);
    # if the file has no such include, before the first auth line.
    if grep -qE '^[[:space:]]*@include[[:space:]]+common-auth' "$src"; then pat='^[[:space:]]*@include[[:space:]]+common-auth'
    else pat='^[[:space:]]*auth'; fi
    args=""; [ "$1" = "gdm-password" ] && args=" timeout=20"   # password prompt only appears after we give up
    awk -v b="$BEGIN" -v e="$END" -v m="$MODULE$args" -v pat="$pat" 'BEGIN{done=0}
        !done && $0 ~ pat {print b; print "auth sufficient " m; print e; done=1}
        {print}' "$src" > "$tmp"
    [ "$(grep -c "^auth sufficient $MODULE" "$tmp")" -eq 1 ] || { rm -f "$tmp"; die "verification failed; $f untouched"; }
    chmod --reference="$src" "$tmp"; chown --reference="$src" "$tmp" 2>/dev/null || true
    mv "$tmp" "$f"
    [ "$created" = 1 ] && echo "$1: created $f from $src"
    echo "$1: enabled (backup: $bak)"
}

disable() {
    f="$PAM_DIR/$1"; [ -f "$f" ] || die "$f not found"
    grep -q "PHONEKEY-BEGIN" "$f" || { echo "$1: not enabled"; return 0; }
    cp -p "$f" "$BACKUP_DIR/$1.$(date +%Y%m%d-%H%M%S).before-disable" 2>/dev/null || { mkdir -p "$BACKUP_DIR" && cp -p "$f" "$BACKUP_DIR/$1.$(date +%Y%m%d-%H%M%S).before-disable"; }
    tmp="$(mktemp "$PAM_DIR/.phonekey.XXXXXX")"
    awk '/PHONEKEY-BEGIN/{skip=1} !skip{print} /# PHONEKEY-END/{skip=0}' "$f" > "$tmp"
    grep -q "PHONEKEY" "$tmp" && { rm -f "$tmp"; die "could not cleanly remove block from $f"; }
    chmod --reference="$f" "$tmp"; chown --reference="$f" "$tmp" 2>/dev/null || true
    if [ -f "$VENDOR_DIR/$1" ] && cmp -s "$tmp" "$VENDOR_DIR/$1"; then
        rm -f "$tmp" "$f"; echo "$1: disabled (override removed; the system's own $VENDOR_DIR/$1 applies again)"; return 0
    fi
    mv "$tmp" "$f"; echo "$1: disabled"
}

status() { if grep -q "PHONEKEY-BEGIN" "$PAM_DIR/$1" 2>/dev/null; then echo "$1: ENABLED"; else echo "$1: disabled"; fi; }

cmd="${1:-}"; svc="${2:-}"
case "$cmd" in
    enable|disable|status) [ -n "$svc" ] || die "usage: $0 $cmd SERVICE"
        case "$svc" in */*|.*) die "bad service name";; esac; "$cmd" "$svc";;
    disable-all) for f in "$PAM_DIR"/*; do [ -f "$f" ] && grep -q PHONEKEY-BEGIN "$f" && disable "$(basename "$f")"; done; true;;
    *) die "usage: $0 enable|disable|status SERVICE | disable-all";;
esac
