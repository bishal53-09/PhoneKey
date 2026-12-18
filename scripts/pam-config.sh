#!/bin/sh
# Safely add/remove the PhoneKey line in a PAM service file. Never overwrites blindly:
#  - timestamped backup first, edit a temp copy, verify, then atomic rename
#  - the line is "sufficient": it can only ADD a way in; password auth stays untouched
# usage: pam-config.sh enable|disable|status SERVICE      (SERVICE: sudo | polkit-1 | gdm-password | any /etc/pam.d name)
#        pam-config.sh disable-all
# macOS: "sudo" is configured in /etc/pam.d/sudo_local (Apple's supported, update-proof drop-in) when the system sudo file includes it.
set -eu
OS="${PHONEKEY_OS:-$(uname -s)}"
PAM_DIR="${PAM_DIR:-/etc/pam.d}"
if [ "$OS" = Darwin ]; then
    BACKUP_DIR="${BACKUP_DIR:-/usr/local/var/phonekey-backups}"
    MODULE="${PHONEKEY_MODULE:-/usr/local/lib/pam/pam_phonekey.so}"     # absolute path: macOS keeps third-party modules out of /usr/lib/pam
    VENDOR_DIR="${VENDOR_DIR:-/nonexistent}"
else
    BACKUP_DIR="${BACKUP_DIR:-/var/backups/phonekey}"
    MODULE="${PHONEKEY_MODULE:-pam_phonekey.so}"
    VENDOR_DIR="${VENDOR_DIR:-/usr/lib/pam.d}"   # newer Ubuntu ships some services (e.g. polkit-1) here; a file in PAM_DIR overrides it
fi
BEGIN="# PHONEKEY-BEGIN (managed by phonekey; undo: sudo phonekey-pam disable-all)"
END="# PHONEKEY-END"
CREATED="# created by phonekey (removed again by: phonekey-pam disable)"

die() { echo "error: $*" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || [ -n "${PHONEKEY_TEST:-}" ] || die "run as root"

# Which file in PAM_DIR configures service $1?
resolve() {
    if [ "$OS" = Darwin ] && [ "$1" = sudo ] && grep -q "sudo_local" "$PAM_DIR/sudo" 2>/dev/null; then echo sudo_local; else echo "$1"; fi
}

has_real_lines() { grep -qvE '^[[:space:]]*(#|$)' "$1"; }

enable() {
    name="$(resolve "$1")"; f="$PAM_DIR/$name"; created=0; newfile=0
    if [ ! -f "$f" ]; then
        if [ -f "$VENDOR_DIR/$name" ]; then
            # vendor-only service: start from an exact copy of the vendor file; disable removes the copy again
            created=1; src="$VENDOR_DIR/$name"
        elif [ "$name" = sudo_local ]; then
            newfile=1; src="$f"
        else die "$f not found (and no vendor file in $VENDOR_DIR)"; fi
    else src="$f"; fi
    if [ "$newfile" = 0 ]; then
        grep -q "PHONEKEY-BEGIN" "$src" && { echo "$name: already enabled"; return 0; }
        if [ "$name" != sudo_local ]; then
            grep -qE '^[[:space:]]*(auth|@include[[:space:]]+common-auth)' "$src" || die "$src has no auth line; refusing to guess"
        fi
    fi
    mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
    bak="none (new file)"
    if [ "$newfile" = 0 ]; then bak="$BACKUP_DIR/$name.$(date +%Y%m%d-%H%M%S).orig"; cp -p "$src" "$bak"; fi
    tmp="$(mktemp "$PAM_DIR/.phonekey.XXXXXX")"
    if [ "$newfile" = 1 ]; then
        printf '%s\n' "$CREATED" > "$tmp"; chmod 644 "$tmp"; chown root "$tmp" 2>/dev/null || true
    else
        cp -p "$src" "$tmp"      # same owner/mode as the original; content is replaced below
    fi
    # Insert just before "@include common-auth" (so nologin / root-login checks that precede it still run first);
    # otherwise before the first auth line; a drop-in with no auth line yet (sudo_local) just gets the block appended.
    args=""; [ "$1" = "gdm-password" ] && args=" timeout=20"   # password prompt only appears after we give up
    if grep -qE '^[[:space:]]*@include[[:space:]]+common-auth' "$tmp"; then pat='^[[:space:]]*@include[[:space:]]+common-auth'
    elif grep -qE '^[[:space:]]*auth' "$tmp"; then pat='^[[:space:]]*auth'
    else pat='^$never$'; fi
    awk -v b="$BEGIN" -v e="$END" -v m="$MODULE$args" -v pat="$pat" 'BEGIN{done=0}
        !done && $0 ~ pat {print b; print "auth sufficient " m; print e; done=1}
        {print}
        END{ if (!done) {print b; print "auth sufficient " m; print e} }' "$tmp" > "$tmp.new" && cat "$tmp.new" > "$tmp" && rm -f "$tmp.new"
    [ "$(grep -c "^auth sufficient $MODULE" "$tmp")" -eq 1 ] || { rm -f "$tmp"; die "verification failed; $f untouched"; }
    mv "$tmp" "$f"
    [ "$created" = 1 ] && echo "$name: created $f from $src"
    echo "$name: enabled (backup: $bak)"
}

disable() {
    name="$(resolve "$1")"; f="$PAM_DIR/$name"; [ -f "$f" ] || die "$f not found"
    grep -q "PHONEKEY-BEGIN" "$f" || { echo "$name: not enabled"; return 0; }
    mkdir -p "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
    cp -p "$f" "$BACKUP_DIR/$name.$(date +%Y%m%d-%H%M%S).before-disable"
    tmp="$(mktemp "$PAM_DIR/.phonekey.XXXXXX")"
    cp -p "$f" "$tmp"
    awk '/PHONEKEY-BEGIN/{skip=1} !skip{print} /# PHONEKEY-END/{skip=0}' "$f" > "$tmp.new" && cat "$tmp.new" > "$tmp" && rm -f "$tmp.new"
    grep -q "PHONEKEY" "$tmp" && { rm -f "$tmp"; die "could not cleanly remove block from $f"; }
    if [ -f "$VENDOR_DIR/$name" ] && cmp -s "$tmp" "$VENDOR_DIR/$name"; then
        rm -f "$tmp" "$f"; echo "$name: disabled (override removed; the system's own $VENDOR_DIR/$name applies again)"; return 0
    fi
    if grep -qF "$CREATED" "$tmp" && ! has_real_lines "$tmp"; then
        rm -f "$tmp" "$f"; echo "$name: disabled (file we created removed)"; return 0
    fi
    mv "$tmp" "$f"; echo "$name: disabled"
}

status() { if grep -q "PHONEKEY-BEGIN" "$PAM_DIR/$(resolve "$1")" 2>/dev/null; then echo "$1: ENABLED"; else echo "$1: disabled"; fi; }

cmd="${1:-}"; svc="${2:-}"
case "$cmd" in
    enable|disable|status) [ -n "$svc" ] || die "usage: $0 $cmd SERVICE"
        case "$svc" in */*|.*) die "bad service name";; esac; "$cmd" "$svc";;
    disable-all) for f in "$PAM_DIR"/*; do [ -f "$f" ] && grep -q PHONEKEY-BEGIN "$f" && disable "$(basename "$f")"; done; true;;
    *) die "usage: $0 enable|disable|status SERVICE | disable-all";;
esac
