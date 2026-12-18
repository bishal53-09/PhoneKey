"""Bluetooth transport: an RFCOMM service registered with BlueZ (Profile1). BlueZ owns the listening socket and the SDP record
and hands us each accepted connection as a file descriptor. The link is NOT trusted: the same pinned-TLS 1.3 session and
pairing/session proofs run on top, exactly as over Wi-Fi."""
import logging, socket, threading

log = logging.getLogger("phonekeyd.bt")
BT_UUID = "7c3e2a10-4b1f-4f6e-9a55-0d6b6f1a9e42"
PROFILE_PATH = "/dev/phonekey/profile"
RFCOMM_CHANNEL = 22   # BlueZ opens a listener for a vendor UUID only when a channel is given


class BluetoothListener:
    def __init__(self, loop, on_socket):
        self.loop, self.on_socket = loop, on_socket
        self.address = None

    def start(self):
        """Register with BlueZ. Returns the adapter address, or None if Bluetooth is unavailable (never fatal)."""
        try:
            import dbus, dbus.service, dbus.mainloop.glib
            from gi.repository import GLib
            dbus.mainloop.glib.DBusGMainLoop(set_as_default=True)
            bus = dbus.SystemBus()
            owner = self

            class Profile(dbus.service.Object):
                @dbus.service.method("org.bluez.Profile1", in_signature="oha{sv}", out_signature="")
                def NewConnection(self, device, fd, props):
                    log.info("bluetooth: incoming connection from %s", device)
                    sock = socket.socket(fileno=fd.take())
                    owner.loop.call_soon_threadsafe(owner.on_socket, sock, str(device))

                @dbus.service.method("org.bluez.Profile1", in_signature="o", out_signature="")
                def RequestDisconnection(self, device): pass

                @dbus.service.method("org.bluez.Profile1", in_signature="", out_signature="")
                def Release(self): pass

            self._profile = Profile(bus, PROFILE_PATH)
            mgr = dbus.Interface(bus.get_object("org.bluez", "/org/bluez"), "org.bluez.ProfileManager1")
            mgr.RegisterProfile(PROFILE_PATH, BT_UUID, {
                "Name": "PhoneKey", "Role": "server", "Channel": dbus.UInt16(RFCOMM_CHANNEL),
                "RequireAuthentication": False, "RequireAuthorization": False})
            props = dbus.Interface(bus.get_object("org.bluez", "/org/bluez/hci0"), "org.freedesktop.DBus.Properties")
            self.address = str(props.Get("org.bluez.Adapter1", "Address"))
            threading.Thread(target=GLib.MainLoop().run, name="bluez-dbus", daemon=True).start()
            log.info("bluetooth service registered on adapter %s", self.address)
            return self.address
        except Exception as e:   # no adapter, no BlueZ, no python3-dbus ...: Wi-Fi keeps working
            log.warning("bluetooth transport disabled: %s", e)
            return None
