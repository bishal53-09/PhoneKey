#!/usr/bin/env bash
# PhoneKey guided setup for Ubuntu and macOS (detected automatically). Run as your normal user (it uses sudo only for system steps):
#     ./scripts/setup.sh                 full setup
#     ./scripts/setup.sh --only phone    run just some steps: deps,build,apk,phone,daemon,firewall,pair,test,bt,sudo
#     ./scripts/setup.sh --apk FILE      use a prebuilt APK instead of building one
#     ./scripts/setup.sh --yes           accept defaults (never enables sudo integration or opens the firewall without asking)
# Safe to re-run: every step checks what is already done. It never edits PAM except in the final, confirmed step.
set -u
cd "$(dirname "$0")/.."
ROOT="$PWD"; PKG=dev.phonekey.app; PORT=47821
OS="$(uname -s)"
YES=0; ONLY=""; APK_ARG=""; SERIAL=""
while [ $# -gt 0 ]; do case "$1" in
    --yes|-y) YES=1;; --only) ONLY="$2"; shift;; --apk) APK_ARG="$2"; shift;;
    -h|--help) sed -n '2,9p' "$0"; exit 0;; *) echo "unknown option $1"; exit 2;; esac; shift; done

if [ -t 1 ]; then B=$'\e[1m'; G=$'\e[32m'; Y=$'\e[33m'; R=$'\e[31m'; N=$'\e[0m'; else B=; G=; Y=; R=; N=; fi
step() { echo; echo "${B}== $*${N}"; }
ok()   { echo "${G}✓${N} $*"; }
warn() { echo "${Y}!${N} $*"; }
bad()  { echo "${R}✗${N} $*"; }
want() { [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]; }
ask()  { # ask "question" [default y|n]
    local d="${2:-y}" a; [ "$YES" = 1 ] && [ "$d" = y ] && return 0
    read -r -p "$1 [$( [ "$d" = y ] && echo Y/n || echo y/N )] " a; a="${a:-$d}"; [[ "$a" =~ ^[Yy] ]]; }
pause() { read -r -p "${1:-Press Enter to continue...}" _; }
# pk: run the phonekey CLI (as root). PHONEKEY_CMD overrides it for development/testing.
pk() { if [ -n "${PHONEKEY_CMD:-}" ]; then PYTHONUNBUFFERED=1 $PHONEKEY_CMD "$@"; else sudo env PYTHONUNBUFFERED=1 "${PKBIN:-phonekey}" "$@"; fi; }
need_sudo() { sudo -v || { bad "sudo is required for this step"; exit 1; }; }

[ "$(id -u)" -ne 0 ] || { bad "Run as your normal user, not root (adb and the app build must not run as root)."; exit 1; }
if [ "$OS" = Darwin ]; then
    echo "${B}PhoneKey setup${N} — macOS $(sw_vers -productVersion 2>/dev/null) ($(uname -m))"
    warn "macOS support is new: phone approval for sudo over Wi-Fi. No Bluetooth link and no lock/unlock features yet."
    PKBIN=/usr/local/bin/phonekey; ADB_HINT="brew install --cask android-platform-tools"
else
    [ -f /etc/os-release ] && . /etc/os-release
    echo "${B}PhoneKey setup${N} — ${PRETTY_NAME:-unknown OS}"
    [ "${ID:-}" = ubuntu ] || warn "Only Ubuntu is tested; continuing anyway."
    command -v systemctl >/dev/null || { bad "systemd is required"; exit 1; }
    ADB_HINT="sudo apt install android-tools-adb"
fi
sha_check() { if command -v sha256sum >/dev/null; then sha256sum -c --quiet "$1"; else shasum -a 256 -c --quiet "$1"; fi; }

# ---------------------------------------------------------------- deps
if want deps; then
    step "1/10 System packages"
    if [ "$OS" = Darwin ]; then
        if ! xcode-select -p >/dev/null 2>&1; then
            warn "The Xcode command line tools (C compiler, git, make) are missing."
            if ask "Start their installation now? (a system dialog opens)"; then xcode-select --install 2>/dev/null; pause "Press Enter when the installation has finished..."; fi
        else ok "Xcode command line tools present"; fi
        if ! command -v brew >/dev/null; then warn "Homebrew is not installed (https://brew.sh). It is used for qrencode, adb and a recent Python; you can install those another way."; fi
        pyok() { [ -x "$1" ] && "$1" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; }
        PYBIN=""; for p in "${PHONEKEY_PYTHON:-}" /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do [ -n "$p" ] && pyok "$p" && PYBIN="$p" && break; done
        if [ -z "$PYBIN" ]; then
            warn "Python 3.10 or newer is required."
            if command -v brew >/dev/null && ask "Install it with Homebrew (brew install python)?"; then brew install python; for p in /opt/homebrew/bin/python3 /usr/local/bin/python3; do pyok "$p" && PYBIN="$p" && break; done; fi
            [ -n "$PYBIN" ] || { bad "Python 3.10+ not found. Install it (brew install python) and re-run."; exit 1; }
        fi
        ok "Python: $PYBIN"
        if [ ! -x "$ROOT/.venv/bin/python" ] || ! "$ROOT/.venv/bin/python" -c "import cryptography" 2>/dev/null; then
            echo "   Creating a project-local Python environment (.venv) for the build and tests..."
            "$PYBIN" -m venv "$ROOT/.venv" && "$ROOT/.venv/bin/pip" install --quiet --disable-pip-version-check "cryptography>=41" || { bad "could not set up .venv"; exit 1; }
        fi
        export PYTHON="$ROOT/.venv/bin/python"; export PHONEKEY_PYTHON="$PYBIN"; ok "build/test environment ready (.venv)"
        for pair in qrencode:qrencode "adb:--cask android-platform-tools"; do
            c="${pair%%:*}"; f="${pair#*:}"
            if command -v "$c" >/dev/null || { [ "$c" = adb ] && { [ -x "$HOME/Library/Android/sdk/platform-tools/adb" ] || [ -x /opt/homebrew/bin/adb ] || [ -x /usr/local/bin/adb ]; }; }; then :
            elif command -v brew >/dev/null && ask "Install $c with Homebrew (brew install $f)?"; then brew install $f || warn "brew install $f failed"
            else warn "$c is missing (QR codes in the terminal / USB phone setup need it; optional)"; fi
        done
    else
        declare -A PKGS=( [python3]=python3 [gcc]=build-essential [make]=make [qrencode]=qrencode [adb]=android-tools-adb )
        miss=()
        have() { command -v "$1" >/dev/null && return 0; [ "$1" = adb ] && [ -x "$HOME/Android/Sdk/platform-tools/adb" ]; }
        for c in "${!PKGS[@]}"; do have "$c" || miss+=("${PKGS[$c]}"); done
        python3 -c "import cryptography" 2>/dev/null || miss+=(python3-cryptography)
        python3 -c "import dbus, gi" 2>/dev/null || miss+=(python3-dbus python3-gi)
        command -v bluetoothctl >/dev/null || miss+=(bluez)
        # de-duplicate
        miss=($(printf '%s\n' "${miss[@]}" | sort -u))
        if [ ${#miss[@]} -gt 0 ]; then
            warn "Missing packages: ${miss[*]}"
            if ask "Install them with apt now?"; then need_sudo; sudo apt-get update -qq && sudo apt-get install -y "${miss[@]}" || { bad "apt failed"; exit 1; }
            else warn "Skipping; later steps may fail."; fi
        else ok "all required packages present"; fi
    fi
fi

# ---------------------------------------------------------------- tests + build
if want build; then
    step "2/10 Build the PAM module and run the test-suite"
    make build >/dev/null 2>&1 && ok "built build/pam_phonekey.so" || { make build; bad "build failed"; exit 1; }
    if ask "Run the automated tests (about 30 s, changes nothing)?" y; then
        make test 2>&1 | grep -E "^Ran|^OK|FAIL|ERROR" | sed 's/^/   /'
    fi
fi

# ---------------------------------------------------------------- apk
find_adb() { ADB="$(command -v adb || true)"; [ -n "$ADB" ] || { for c in "$HOME/Android/Sdk/platform-tools/adb" "$HOME/Library/Android/sdk/platform-tools/adb" /opt/homebrew/bin/adb /usr/local/bin/adb; do [ -x "$c" ] && ADB="$c" && break; done; }; }
APK="$ROOT/android/app/build/outputs/apk/debug/app-debug.apk"
if want apk; then
    step "3/10 Android app package"
    if [ -n "$APK_ARG" ]; then APK="$(readlink -f "$APK_ARG")"; [ -f "$APK" ] && ok "using $APK" || { bad "no such file: $APK_ARG"; exit 1; }
    else
        stale=1
        if [ -f "$APK" ] && [ -z "$(find android/app/src android/app/build.gradle.kts -newer "$APK" -type f 2>/dev/null | head -1)" ]; then stale=0; fi
        if [ $stale = 0 ]; then ok "APK is up to date"
        else
            J=""; for j in /usr/lib/jvm/java-17-openjdk-amd64 /usr/lib/jvm/java-21-openjdk-amd64; do [ -x "$j/bin/javac" ] && J="$j" && break; done
            if [ -z "$J" ] && [ "$OS" = Darwin ]; then J="$(/usr/libexec/java_home -v 17 2>/dev/null || /usr/libexec/java_home -v 21 2>/dev/null || true)"; fi
            SDK="${ANDROID_HOME:-$HOME/Android/Sdk}"; [ "$OS" = Darwin ] && SDK="${ANDROID_HOME:-$HOME/Library/Android/sdk}"
            if [ -z "$J" ] || [ ! -d "$SDK/platforms" ]; then
                # No Android build tools here (the normal case for someone who just ran the curl installer): use the published APK.
                REL="${PHONEKEY_RELEASE_URL:-https://github.com/bishal53-09/PhoneKey/releases/latest/download}"
                CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/phonekey"; mkdir -p "$CACHE"
                echo "No Android build tools found; downloading the prebuilt app from the latest release..."
                if curl -fsSL -o "$CACHE/phonekey.apk" "$REL/phonekey.apk" && curl -fsSL -o "$CACHE/phonekey.apk.sha256" "$REL/phonekey.apk.sha256" &&
                   (cd "$CACHE" && sha_check phonekey.apk.sha256); then
                    APK="$CACHE/phonekey.apk"; ok "downloaded and checksum-verified $APK"
                else
                    rm -f "$CACHE/phonekey.apk" "$CACHE/phonekey.apk.sha256"
                    bad "Could not download a release APK (none published yet, or no network)."
                    echo "   Options: build it yourself (JDK 17 + Android SDK: sudo apt install openjdk-17-jdk, install Android Studio or the command-line tools,"
                    echo "   set ANDROID_HOME, re-run), or pass a prebuilt file:  ./scripts/setup.sh --apk /path/to/phonekey.apk"
                fi
            else
                echo "Building the app (first build downloads dependencies; a few minutes)..."
                echo "sdk.dir=$SDK" > android/local.properties
                make apk >/tmp/phonekey-apk-build.log 2>&1 && ok "built $APK" || { tail -20 /tmp/phonekey-apk-build.log; bad "app build failed (full log: /tmp/phonekey-apk-build.log)"; }
            fi
        fi
        [ -f "$APK" ] || warn "No APK available; the phone step will be skipped. Re-run with --apk FILE once you have one."
    fi
fi

# ---------------------------------------------------------------- phone
adb_state() { "$ADB" devices 2>/dev/null | awk 'NR>1 && NF>=2 {print $1" "$2}'; }
usb_hint() {
    if command -v lsusb >/dev/null; then
        if lsusb 2>/dev/null | grep -qiE "samsung|google|xiaomi|oneplus|motorola|huawei|oppo|realme|sony|nothing|android"; then
            echo "   A phone-like USB device IS visible to the laptop, so the cable works. Check USB debugging below."
        else
            echo "   No phone-like USB device is visible. Use a DATA cable (not charge-only), try another port, and on the phone pull down the"
            echo "   notification 'Charging this device via USB' and pick 'File transfer / Android Auto'."
        fi
    fi
}
guide_usb_debugging() {
    cat <<MSG

   ${B}Enable USB debugging on the phone${N}
   1. Settings → About phone → Software information → tap ${B}Build number${N} 7 times (enter your PIN). "Developer mode enabled".
   2. Settings → ${B}Developer options${N} → turn on ${B}USB debugging${N}.
   3. Plug the phone in with a data cable. On the phone pick "File transfer" in the USB notification.
   4. A dialog "Allow USB debugging?" appears: tick "Always allow from this computer" and tap ${B}Allow${N}.
   Samsung only: if installs are blocked, turn off ${B}Settings → Security and privacy → Auto Blocker${N} (or its "Block software updates / USB commands" option) during setup.
   Xiaomi/Redmi/Poco only: also enable "Install via USB" and "USB debugging (Security settings)" in Developer options.
MSG
}
wait_for_phone() {   # sets SERIAL
    find_adb
    if [ -z "$ADB" ]; then bad "adb not found. Run: $ADB_HINT"; return 1; fi
    "$ADB" start-server >/dev/null 2>&1
    local tries=0
    while :; do
        L=(); while IFS= read -r line; do [ -n "$line" ] && L+=("$line"); done < <(adb_state)
        local ready=() unauth=() off=() noperm=()
        for l in ${L[@]+"${L[@]}"}; do case "$l" in *" device") ready+=("${l%% *}");; *unauthorized) unauth+=("${l%% *}");; *offline) off+=("${l%% *}");; *"no permissions"*) noperm+=("${l%% *}");; esac; done
        if [ ${#ready[@]} -eq 1 ]; then SERIAL="${ready[0]}"; return 0
        elif [ ${#ready[@]} -gt 1 ]; then
            echo "Several devices connected:"; local i=1; for s in "${ready[@]}"; do echo "  $i) $s  $("$ADB" -s "$s" shell getprop ro.product.model 2>/dev/null)"; i=$((i+1)); done
            read -r -p "Choose number: " n; SERIAL="${ready[$((n-1))]:-}"; [ -n "$SERIAL" ] && return 0
        elif [ ${#unauth[@]} -gt 0 ]; then
            warn "The phone is connected but has not authorised this computer."
            echo "   Look at the phone screen: tap ${B}Allow${N} on the 'Allow USB debugging?' dialog (tick 'Always allow'). If none appears,"
            echo "   unplug and replug, or in Developer options tap 'Revoke USB debugging authorizations' and replug."
        elif [ ${#off[@]} -gt 0 ]; then
            warn "The phone shows as 'offline'. Restarting adb and asking you to replug the cable."
            "$ADB" kill-server >/dev/null 2>&1; "$ADB" start-server >/dev/null 2>&1
        elif "$ADB" devices 2>&1 | grep -q "no permissions"; then
            warn "adb has no permission to access the phone (missing udev rule)."
            echo "   Fix:  sudo apt install android-sdk-platform-tools-common   then replug the phone"
            echo "   (it installs the udev rules; also make sure you are in the 'plugdev' group:  sudo usermod -aG plugdev \$USER  and log in again)."
        else
            warn "No phone detected."; usb_hint; guide_usb_debugging
        fi
        tries=$((tries+1))
        read -r -p "Press Enter to check again, 's' to skip the phone steps, 'q' to quit: " a
        case "$a" in s|S) return 1;; q|Q) exit 1;; esac
        [ $tries -gt 40 ] && return 1
    done
}
phone_setup() {
    local A="$ADB -s $SERIAL" model
    model="$($A shell getprop ro.product.model 2>/dev/null | tr -d '\r')"; ok "phone connected: ${model:-$SERIAL}"
    local sdk; sdk="$($A shell getprop ro.build.version.sdk | tr -d '\r')"
    [ "${sdk:-0}" -ge 30 ] 2>/dev/null || { bad "PhoneKey needs Android 11 or newer (this phone is API ${sdk:-?})."; return 1; }
    $A shell pm list features 2>/dev/null | grep -q "android.hardware.fingerprint" || warn "This phone does not report a fingerprint sensor; PhoneKey needs one (strong biometric)."
    local out
    out="$($A install -r "$APK" 2>&1)"
    if echo "$out" | grep -q Success; then ok "PhoneKey app installed"
    elif echo "$out" | grep -q "UPDATE_INCOMPATIBLE"; then
        warn "A differently-signed PhoneKey is installed (its pairing data will be lost if removed)."
        if ask "Uninstall it and install this one?"; then $A uninstall $PKG >/dev/null; $A install "$APK" 2>&1 | tail -1; else return 1; fi
    else
        bad "install failed: $(echo "$out" | tail -2 | tr '\n' ' ')"
        echo "$out" | grep -qiE "USER_RESTRICTED|INSTALL_FAILED_USER_RESTRICTED|Auto Blocker|blocked" &&
            echo "   The phone blocks USB installs. Samsung: turn off Auto Blocker. Xiaomi: enable 'Install via USB'. Then run this again."
        echo "$out" | grep -q "INSUFFICIENT_STORAGE" && echo "   The phone is out of storage."
        return 1
    fi
    # "fix all": grant everything that can be granted over adb, so nothing has to be tapped later
    for p in android.permission.POST_NOTIFICATIONS android.permission.BLUETOOTH_CONNECT android.permission.CAMERA; do
        $A shell pm grant $PKG "$p" >/dev/null 2>&1 && ok "granted ${p##*.}" || warn "could not grant ${p##*.} (the app will ask)"
    done
    $A shell appops set $PKG SYSTEM_ALERT_WINDOW allow >/dev/null 2>&1 && ok "instant fingerprint prompt enabled (display over other apps)" || warn "enable 'Display over other apps' for PhoneKey on the phone for the instant prompt"
    $A shell appops set $PKG USE_FULL_SCREEN_INTENT allow >/dev/null 2>&1 && ok "full-screen requests allowed (screen off / locked)" || true
    $A shell cmd deviceidle whitelist +$PKG >/dev/null 2>&1 && ok "excluded from battery optimisation" || warn "exclude PhoneKey from battery optimisation on the phone (Settings → Apps → PhoneKey → Battery → Unrestricted)"
    $A shell am start -n $PKG/.MainActivity >/dev/null 2>&1 || true
    ok "app launched on the phone"
    $A shell settings get global bluetooth_on 2>/dev/null | grep -q 1 && ok "phone Bluetooth is on" || warn "turn Bluetooth on on the phone to use the Bluetooth fallback"
}
if want phone; then
    step "4/10 Phone: install the app"
    find_adb
    if [ ! -f "$APK" ]; then warn "no APK found; skipping phone install"
    elif wait_for_phone; then phone_setup || warn "phone setup incomplete (see above)"
    else warn "Skipped. You can install later:  adb install -r $APK  — or re-run ./scripts/setup.sh --only phone"; fi
fi

# ---------------------------------------------------------------- daemon
if want daemon; then
    step "5/10 Install the PhoneKey daemon ($([ "$OS" = Darwin ] && echo Wi-Fi || echo "Wi-Fi + Bluetooth"))"
    [ -f build/pam_phonekey.so ] || make build >/dev/null
    need_sudo
    if [ "$OS" = Darwin ]; then
        sudo env PHONEKEY_PYTHON="${PHONEKEY_PYTHON:-}" ./scripts/install-macos.sh 2>&1 | sed 's/^/   /' | grep -vE "^   (Next|  [0-9]\.|  Undo|PhoneKey installed|$)" || true
        if [ -S /var/db/phonekey/run/admin.sock ] || sudo test -S /var/db/phonekey/run/admin.sock; then ok "phonekeyd is running (launchd: dev.phonekey.phonekeyd)"
        else bad "phonekeyd is not running: sudo tail -30 /var/db/phonekey/daemon.log"; exit 1; fi
        pk status 2>&1 | sed 's/^/   /'
    else
    if ! systemctl is-active --quiet bluetooth; then warn "bluetooth service is not running"; ask "Enable and start it?" && sudo systemctl enable --now bluetooth; fi
    rfkill list bluetooth 2>/dev/null | grep -q "Soft blocked: yes" && { warn "Bluetooth is soft-blocked"; sudo rfkill unblock bluetooth && ok "unblocked"; }
    bluetoothctl show 2>/dev/null | grep -q "Powered: yes" || { warn "Bluetooth adapter is off; powering on"; bluetoothctl power on >/dev/null 2>&1 || sudo bluetoothctl power on >/dev/null 2>&1; }
    sudo ./scripts/install.sh 2>&1 | sed 's/^/   /' | grep -vE "^   (Next|  [0-9]\.|  Undo|PhoneKey installed|$)" || true
    sleep 1
    if systemctl is-active --quiet phonekeyd; then ok "phonekeyd is running"; else bad "phonekeyd is not running: journalctl -u phonekeyd -e"; exit 1; fi
    pk status 2>&1 | sed 's/^/   /'
    pk status 2>&1 | grep -q "bluetooth:   unavailable" && warn "Bluetooth transport unavailable (Wi-Fi still works): journalctl -u phonekeyd | grep bluetooth"
    fi
fi

# ---------------------------------------------------------------- firewall
if want firewall; then
    step "6/10 Firewall (Wi-Fi path; Bluetooth needs no firewall rule)"
    if [ "$OS" = Darwin ]; then
        ok "macOS: the installer already allowed the daemon through the application firewall (if it is on)"
        echo "   If pairing times out: System Settings → Network → Firewall → Options, and allow incoming connections for Python."
    elif command -v ufw >/dev/null && systemctl is-active --quiet ufw; then
        if sudo ufw status 2>/dev/null | grep -q "$PORT"; then ok "ufw already allows port $PORT"
        else
            net="$(ip -4 route show default | awk '{print $5; exit}' | xargs -I{} ip -4 -o addr show dev {} | awk '{print $4; exit}' | python3 -c 'import sys,ipaddress;print(ipaddress.ip_interface(sys.stdin.read().strip()).network)' 2>/dev/null)"
            if [ -n "$net" ] && ask "Allow phones on your local network ($net) to reach port $PORT/tcp?"; then
                sudo ufw allow from "$net" to any port $PORT proto tcp && ok "rule added"
            else warn "No rule added. Wi-Fi pairing will not work through ufw; Bluetooth still can."; fi
        fi
    else ok "ufw is not active; nothing to do"; fi
fi

quiet_phone() {   # sets SERIAL if exactly one authorised phone with PhoneKey installed is connected; silent otherwise
    find_adb; [ -n "${ADB:-}" ] || return 1
    [ -n "$SERIAL" ] && return 0
    local l=() line; while IFS= read -r line; do [ -n "$line" ] && l+=("$line"); done < <("$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device"{print $1}')
    [ ${#l[@]} -eq 1 ] || return 1
    "$ADB" -s "${l[0]}" shell pm list packages "$PKG" 2>/dev/null | grep -q "$PKG" || return 1
    SERIAL="${l[0]}"
}
# Hand the pairing link to the app over USB (via stdin, so the one-time secret never appears in a process list).
send_link() {
    printf '%s\n' "$1" | "$ADB" -s "$SERIAL" shell 'read u; am start -a android.intent.action.VIEW -d "$u" dev.phonekey.app' >/dev/null 2>&1 &&
        echo "   ${G}✓${N} Pairing link sent to the phone over USB — the app should now show the 6-digit code. (You can still scan the QR instead.)"
}

# ---------------------------------------------------------------- pair
if want pair; then
    step "7/10 Pair the phone"
    if [ -n "$(pk devices 2>/dev/null | awk 'NR>1')" ] && ! pk devices 2>/dev/null | grep -q "No paired"; then
        pk devices; ask "A phone is already paired. Pair another one?" n || SKIP_PAIR=1
    fi
    if [ -z "${SKIP_PAIR:-}" ]; then
        cat <<MSG
   On the phone: open PhoneKey → "Pair a computer" → "Scan QR code". Phone and laptop need the same Wi-Fi ${B}or${N} phone Bluetooth on and in range.
   Compare the 6-digit codes on both screens; confirm on both.
MSG
        pause "Press Enter to show the QR code..."
        if quiet_phone; then
            echo "   A phone is connected over USB: the pairing link will be sent to the app automatically."
            pk pair | tee >( while IFS= read -r line; do case "$line" in "Pairing link: "*) send_link "${line#Pairing link: }"; break;; esac; done; cat >/dev/null ) \
                || warn "pairing did not complete; re-run:  ./scripts/setup.sh --only pair"
        else
            pk pair || warn "pairing did not complete; re-run:  ./scripts/setup.sh --only pair"
        fi
    fi
fi

# ---------------------------------------------------------------- test
if want test; then
    step "8/10 Test an approval (no PAM involved)"
    if ask "Send a test request now? Approve it with your fingerprint on the phone."; then
        pk test && ok "approval verified end to end" || { bad "test did not succeed (see: sudo phonekey logs -n 15)"; exit 1; }
    fi
fi

# ---------------------------------------------------------------- bluetooth check
if want bt; then
    step "9/10 Bluetooth check (works without shared Wi-Fi)"
    if [ "$OS" = Darwin ]; then warn "Skipped: the Bluetooth link is Linux-only for now; on macOS the phone and Mac need the same Wi-Fi network."
    elif ! quiet_phone; then warn "No USB-connected phone with the app; skipping the automatic check. Manual check: turn the phone's Wi-Fi off, wait a minute, run 'sudo phonekey devices' (should say online/bluetooth), then 'sudo phonekey test'."
    elif ask "Briefly turn the phone's Wi-Fi off (it is turned back on afterwards) to confirm approvals work over Bluetooth alone?"; then
        restore_wifi() { "$ADB" -s "$SERIAL" shell svc wifi enable >/dev/null 2>&1; }
        trap 'restore_wifi; exit 130' INT TERM
        "$ADB" -s "$SERIAL" shell svc wifi disable >/dev/null 2>&1
        echo "   Waiting for the app to switch to Bluetooth (up to ~90 s)..."
        via=""; for _ in $(seq 1 45); do pk devices 2>/dev/null | grep -q "online/bluetooth" && { via=bluetooth; break; }; sleep 2; done
        if [ "$via" = bluetooth ]; then
            ok "phone is connected over Bluetooth"
            echo "   Approve the test request on the phone:"
            pk test && ok "approval verified over Bluetooth" || bad "approval over Bluetooth failed (sudo phonekey logs -n 15)"
        else
            bad "phone did not connect over Bluetooth."
            echo "   Check: Bluetooth on in the phone, phone within ~10 m, app has Bluetooth permission (app → Security tab),"
            echo "   'sudo phonekey status' shows a bluetooth address, and: journalctl -u phonekeyd | grep -i bluetooth"
        fi
        restore_wifi; trap - INT TERM; ok "phone Wi-Fi turned back on"
    fi
fi

# ---------------------------------------------------------------- sudo + graphical prompts
if want sudo; then
    step "10/10 Use the phone for sudo and for graphical \"Authentication Required\" dialogs"
    pam_on() { sudo phonekey-pam status "$1" 2>/dev/null | grep -q ENABLED; }
    todo=""; pam_on sudo || todo="sudo"
    [ "$OS" = Darwin ] || { pam_on polkit-1 || todo="$todo polkit-1"; }
    if [ -z "${todo// /}" ]; then ok "sudo and the graphical prompts already use PhoneKey"
    else
        if [ "$OS" = Darwin ]; then cat <<MSG
   This adds ONE line (auth sufficient pam_phonekey.so) to /etc/pam.d/sudo_local (Apple's drop-in for sudo; it survives macOS updates).
   Your password and Touch ID keep working: if the phone denies, is off, or does not answer within ~35 s, sudo asks as usual.
   Recovery at any time:  sudo phonekey-pam disable-all
MSG
        else cat <<MSG
   This adds ONE line (auth sufficient pam_phonekey.so) to each of these PAM services, after backing the file up:
     sudo      - terminal sudo
     polkit-1  - the GNOME "Authentication Required" dialogs (Software updates, Settings, mounting disks, pkexec...)
   Your password keeps working everywhere: if the phone denies, is off, or does not answer within ~35 s, the normal password prompt follows.
   Recovery at any time:  sudo phonekey-pam disable-all
MSG
        fi
        if ask "Enable it now?" n; then
            warn "Safety: open a second terminal and run 'sudo -s' there. Keep that root shell open until you have tested."
            pause "Press Enter once that root shell is open..."
            for svc in $todo; do sudo phonekey-pam enable "$svc" || exit 1; done
            echo; echo "Testing: approve on the phone (or type your password)."
            case "$todo" in *sudo*)
                sudo -k; if sudo true; then ok "sudo works"; else bad "sudo failed"; warn "Reverting sudo"; sudo phonekey-pam disable sudo; fi;; esac
            case "$todo" in *polkit-1*)
                if command -v pkexec >/dev/null; then
                    if pkexec true; then ok "graphical/pkexec authentication works"; else bad "pkexec failed (cancelled?)"; ask "Revert the graphical-prompt change?" y && sudo phonekey-pam disable polkit-1; fi
                else warn "pkexec not found; test by opening any dialog that asks for your password."; fi;; esac
        else warn "Not enabled. Later:  make pam-sudo   make pam-polkit"; fi
    fi
    if [ "$OS" = Darwin ]; then :
    elif ! pam_on gdm-password; then
        echo
        echo "   Optional: unlock the GNOME LOCK SCREEN with the phone (service gdm-password)."
        echo "   The login screen after boot keeps asking for your password (a phone login could not unlock your keyring)."
        if ask "Enable lock-screen unlock? (not verified on every desktop; keep your password handy)" n; then
            sudo phonekey-pam enable gdm-password && ok "enabled. Test: lock the screen (Super+L), then wake it; approve on the phone."
        fi
    else ok "lock-screen unlock already enabled"; fi
    echo; ok "Setup complete.  Try:  sudo -k; sudo true   → the fingerprint prompt appears on the phone."
    if [ "$OS" = Darwin ]; then echo "   Status: make status. Undo everything: make pam-off && make uninstall"
    else echo "   Optional graphical login: make pam-gdm (untested). Status: make status. Undo everything: make pam-off && make uninstall"; fi
fi
