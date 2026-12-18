# PhoneKey — run `make help`
SHELL := /bin/sh
PYTHON ?= python3
CC ?= gcc
BUILD := build
CFLAGS ?= -std=gnu11 -O2 -Wall -Wextra -Werror -fPIC -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS ?= -Wl,-z,relro,-z,now
UNAME := $(shell uname -s)
ifeq ($(UNAME),Darwin)
ANDROID_HOME ?= $(HOME)/Library/Android/sdk
# Gradle 8.13 does not run on JDK 25; use 17 (or 21).
JAVA_HOME_ANDROID ?= $(shell /usr/libexec/java_home -v 17 2>/dev/null || /usr/libexec/java_home -v 21 2>/dev/null)
LDFLAGS :=
PAM_LINK = -dynamiclib -arch arm64 -arch arm64e -arch x86_64 -o $(BUILD)/pam_phonekey.so linux/pam/pam_phonekey.c -lpam
INSTALL_SCRIPT = ./scripts/install-macos.sh
UNINSTALL_SCRIPT = ./scripts/uninstall-macos.sh
PKG_HINT = brew install python qrencode (and Xcode command line tools: xcode-select --install); then: python3 -m venv .venv && .venv/bin/pip install cryptography; make PYTHON=.venv/bin/python ...
else
ANDROID_HOME ?= $(HOME)/Android/Sdk
JAVA_HOME_ANDROID ?= $(firstword $(wildcard /usr/lib/jvm/java-17-openjdk-amd64 /usr/lib/jvm/java-21-openjdk-amd64))
PAM_LINK = -shared -o $(BUILD)/pam_phonekey.so linux/pam/pam_phonekey.c -l:libpam.so.0
INSTALL_SCRIPT = ./scripts/install.sh
UNINSTALL_SCRIPT = ./scripts/uninstall.sh
PKG_HINT = sudo apt install python3-cryptography build-essential qrencode
endif

.PHONY: setup help check-deps build test test-protocol test-integration install uninstall purge \
        pam-sudo pam-sudo-off pam-polkit pam-polkit-off pam-gdm pam-gdm-off pam-off status pair devices logs dev apk apk-install android-test clean

setup:  ## guided full setup (packages, app, phone, daemon, firewall, pairing, sudo)
	./scripts/setup.sh

help:  ## show this help
	@grep -E '^[a-zA-Z_-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  make %-18s %s\n", $$1, $$2}'

check-deps:  ## verify build/run prerequisites
	@$(PYTHON) -c "import cryptography" 2>/dev/null || { echo "MISSING python 'cryptography' for $(PYTHON). Try: $(PKG_HINT)"; exit 1; }
	@command -v $(CC) >/dev/null || { echo "MISSING a C compiler. Try: $(PKG_HINT)"; exit 1; }
	@command -v qrencode >/dev/null || echo "note: install 'qrencode' to show the pairing QR in the terminal"
	@echo "dependencies OK"

build: check-deps  ## compile the PAM module -> build/pam_phonekey.so
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(LDFLAGS) $(PAM_LINK)
	@echo "built $(BUILD)/pam_phonekey.so"

test: test-protocol test-integration  ## run all Linux-side tests (no root, no phone needed)

test-protocol:  ## protocol vector + encoding tests
	$(PYTHON) -I -W ignore -m unittest discover -s tests/protocol -p 'test_*.py'

test-integration:  ## daemon + simulated phone + real libpam tests
	$(PYTHON) -I -W ignore -m unittest discover -s tests/integration -p 'test_*.py'

install: build  ## install daemon, CLI, PAM module, systemd unit (root; does NOT change PAM config)
	sudo $(INSTALL_SCRIPT)

uninstall:  ## remove PhoneKey (keeps paired devices)
	sudo $(UNINSTALL_SCRIPT)

purge:  ## remove PhoneKey and all its data
	sudo $(UNINSTALL_SCRIPT) --purge

pam-sudo:  ## enable phone approval for sudo (keep a root shell open!)
	sudo phonekey-pam enable sudo

pam-sudo-off:  ## disable it for sudo
	sudo phonekey-pam disable sudo

pam-polkit:  ## enable phone approval for graphical "Authentication Required" dialogs (GNOME)
	sudo phonekey-pam enable polkit-1

pam-polkit-off:
	sudo phonekey-pam disable polkit-1

pam-gdm:  ## phone unlock for the GNOME lock screen (login screen stays password-only)
	sudo phonekey-pam enable gdm-password

pam-gdm-off:
	sudo phonekey-pam disable gdm-password

pam-off:  ## RECOVERY: remove PhoneKey from every PAM service
	sudo phonekey-pam disable-all

status:  ## daemon + PAM status
	@if command -v systemctl >/dev/null; then systemctl is-active phonekeyd || true; else sudo launchctl print system/dev.phonekey.phonekeyd 2>/dev/null | grep -E 'state|pid' | head -2 || true; fi
	@sudo phonekey status
	@for s in sudo polkit-1 gdm-password; do phonekey-pam status $$s 2>/dev/null || true; done

pair:  ## pair a phone (shows QR)
	sudo phonekey pair

devices:
	sudo phonekey devices

logs:
	sudo phonekey logs

dev:  ## run an unprivileged dev daemon (no root, no PAM)
	./scripts/development.sh

apk:  ## build the Android debug APK -> android/app/build/outputs/apk/debug/
	cd android && JAVA_HOME=$(JAVA_HOME_ANDROID) ANDROID_HOME=$(ANDROID_HOME) ./gradlew --no-daemon :app:assembleDebug

apk-install: apk  ## install the debug APK on a USB-connected phone (adb)
	adb install -r android/app/build/outputs/apk/debug/app-debug.apk

android-test:  ## Android JVM unit tests (protocol vector, payload encoding)
	cd android && JAVA_HOME=$(JAVA_HOME_ANDROID) ANDROID_HOME=$(ANDROID_HOME) ./gradlew --no-daemon :app:testDebugUnitTest

clean:
	rm -rf $(BUILD) .dev-state android/build android/app/build android/.gradle
