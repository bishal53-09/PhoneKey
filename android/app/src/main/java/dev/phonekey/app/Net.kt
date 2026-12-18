package dev.phonekey.app

import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetSocketAddress
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/** TLS 1.3 socket that trusts exactly one certificate: the one whose SHA-256 was learned out-of-band (QR code). */
object PinnedTls {
    /** Android may route the default network over mobile data while Wi-Fi is connected; LAN addresses are only reachable via Wi-Fi/Ethernet. */
    private fun lanNetwork(): android.net.Network? = runCatching {
        val cm = PhoneKeyApp.instance.getSystemService(android.net.ConnectivityManager::class.java)
        cm.allNetworks.firstOrNull { n ->
            cm.getNetworkCapabilities(n)?.let { it.hasTransport(android.net.NetworkCapabilities.TRANSPORT_WIFI) ||
                it.hasTransport(android.net.NetworkCapabilities.TRANSPORT_ETHERNET) } == true
        }
    }.getOrNull()

    fun connect(host: String, port: Int, pin: ByteArray, timeoutMs: Int = 8000, lan: Boolean = true): SSLSocket {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = throw java.security.cert.CertificateException()
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (chain.isEmpty() || !java.security.MessageDigest.isEqual(Protocol.sha256(chain[0].encoded), pin))
                    throw java.security.cert.CertificateException("computer's certificate does not match the paired one")
            }
            override fun getAcceptedIssuers() = emptyArray<X509Certificate>()
        }
        val ctx = SSLContext.getInstance("TLSv1.3").apply { init(null, arrayOf(tm), java.security.SecureRandom()) }
        val raw = (if (lan) lanNetwork()?.socketFactory?.createSocket() else null) ?: java.net.Socket()   // bind to Wi-Fi/Ethernet, not mobile data
        raw.connect(InetSocketAddress(host, port), timeoutMs)
        val s = ctx.socketFactory.createSocket(raw, host, port, true) as SSLSocket   // no hostname check: trust is the pin
        s.enabledProtocols = arrayOf("TLSv1.3"); s.soTimeout = timeoutMs
        s.startHandshake()
        return s
    }
}


/**
 * Bluetooth RFCOMM to the laptop. The Bluetooth link itself is NOT trusted (insecure RFCOMM, no OS bonding needed): the stream is
 * relayed to a one-shot loopback port so the exact same pinned-TLS 1.3 code runs on top, giving the same authentication
 * and encryption as over Wi-Fi.
 */
object BtTransport {
    val SERVICE_UUID: java.util.UUID = java.util.UUID.fromString("7c3e2a10-4b1f-4f6e-9a55-0d6b6f1a9e42")

    fun hasPermission(ctx: android.content.Context) = ctx.checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT) ==
        android.content.pm.PackageManager.PERMISSION_GRANTED

    @android.annotation.SuppressLint("MissingPermission")
    fun open(mac: String): Pair<Int, AutoCloseable> {
        val app = PhoneKeyApp.instance
        if (!hasPermission(app)) throw java.io.IOException("Bluetooth permission not granted")
        val adapter = app.getSystemService(android.bluetooth.BluetoothManager::class.java)?.adapter ?: throw java.io.IOException("no Bluetooth")
        if (!adapter.isEnabled) throw java.io.IOException("Bluetooth is off")
        // no cancelDiscovery(): we never scan, and it would need the BLUETOOTH_SCAN permission
        val bs = adapter.getRemoteDevice(mac).createInsecureRfcommSocketToServiceRecord(SERVICE_UUID)
        try { bs.connect() } catch (e: Exception) { runCatching { bs.close() }; throw java.io.IOException("Bluetooth connect failed: ${e.message}") }
        val srv = java.net.ServerSocket(0, 1, java.net.InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))   // explicit IPv4: getLoopbackAddress() may be ::1
        val closer = AutoCloseable { runCatching { bs.close() }; runCatching { srv.close() } }
        Thread {
            try {
                srv.soTimeout = 10_000
                val local = srv.accept(); srv.close()          // exactly one connection, then the port is gone
                val t = Thread { runCatching { bs.inputStream.copyTo(local.getOutputStream()) }; runCatching { local.close(); bs.close() } }
                t.isDaemon = true; t.start()
                runCatching { local.getInputStream().copyTo(bs.outputStream) }
            } catch (_: Exception) {}
            closer.close()
        }.apply { isDaemon = true; name = "pk-bt-relay" }.start()
        return srv.localPort to closer
    }

    /** Pinned TLS over Bluetooth. Caller must close the returned closer when the session ends. */
    fun connectTls(mac: String, pin: ByteArray): Pair<SSLSocket, AutoCloseable> {
        val (port, closer) = open(mac)
        try { return PinnedTls.connect("127.0.0.1", port, pin, timeoutMs = 10_000, lan = false) to closer }
        catch (e: Exception) { closer.close(); throw e }
    }
}

sealed interface Conn { data object Offline : Conn; data class Connecting(val note: String = "") : Conn; data class Online(val via: String) : Conn
    data class Failed(val reason: String) : Conn }

interface HostEvents {
    fun onChallenge(c: Challenge)
    fun onCancel(hostId: String, requestId: String)
    fun onRevoked(hostId: String)
    fun onBtAddress(hostId: String, mac: String)
}

/** Persistent session to one paired computer: reconnects with backoff, answers pings, delivers challenges. */
class HostConnection(private val host: Host, private val keys: Keys, private val events: HostEvents) {
    private val _state = MutableStateFlow<Conn>(Conn.Offline)
    val state: StateFlow<Conn> = _state
    @Volatile private var out: DataOutputStream? = null
    private val writeLock = Any()
    val addressForCompare get() = host.address

    suspend fun run() {
        var backoff = 1000L
        while (currentCoroutineContext().isActive) {
            try { session { backoff = 1000L } }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { _state.value = Conn.Failed(e.message ?: e.javaClass.simpleName) }
            out = null; laptopState.value = "unknown"
            delay(backoff); backoff = minOf(backoff * 2, 30_000L)
        }
    }

    private suspend fun session(onUp: () -> Unit) = withContext(Dispatchers.IO) {
        _state.value = Conn.Connecting()
        val pin = Protocol.unhex(host.fingerprintHex)
        var closer: AutoCloseable? = null
        var via = "Wi-Fi"
        val order = if (lastVia == "Bluetooth" && host.bt != null) listOf("Bluetooth", "Wi-Fi") else listOf("Wi-Fi", "Bluetooth")
        var failure: Exception? = null
        var opened: SSLSocket? = null
        for (t in order) {
            if (t == "Bluetooth" && host.bt == null) continue
            try {
                if (t == "Wi-Fi") { val a = host.address
                    opened = PinnedTls.connect(a.substringBeforeLast(":"), a.substringAfterLast(":").toInt(), pin, timeoutMs = 4000) }
                else { val r = BtTransport.connectTls(host.bt!!, pin); opened = r.first; closer = r.second }
                via = t; break
            } catch (e: CancellationException) { throw e }
            catch (e: Exception) { failure = if (failure == null) e else java.io.IOException("${failure.message?.take(90)}; ${e.message?.take(120)}") }
        }
        val sock = opened ?: throw (failure ?: java.io.IOException("no transport"))
        val pinger = launch { while (isActive) { delay(30_000); send(JSONObject().put("v", 1).put("type", "ping")) } }
        try {
            val inp = DataInputStream(sock.inputStream); val o = DataOutputStream(sock.outputStream)
            val hello = Protocol.readFrame(inp)
            if (hello.optString("host_id") != host.hostId) throw SecurityException("unexpected computer identity")
            val nonce = Protocol.b64d(hello.getString("server_nonce"))
            val msg = Protocol.sessionMessage(nonce, Protocol.unhex(host.fingerprintHex), Protocol.unhex(host.deviceId))
            Protocol.writeFrame(o, JSONObject().put("v", 1).put("type", "session_proof").put("device_id", host.deviceId)
                .put("sig", Protocol.b64e(keys.signTransport(host.hostId, msg))))
            val ok = Protocol.readFrame(inp)
            if (ok.optString("type") != "session_ok") throw SecurityException("session rejected (revoked on the computer?)")
            // learned only inside the authenticated session, so a nearby attacker cannot redirect us to another Bluetooth device
            ok.optString("bt").takeIf { Regex("([0-9A-F]{2}:){5}[0-9A-F]{2}").matches(it) && it != host.bt }?.let { events.onBtAddress(host.hostId, it) }
            out = o; sock.soTimeout = 90_000; lastVia = via; _state.value = Conn.Online(via); onUp()
            while (isActive) {
                val m = Protocol.readFrame(inp)
                when (m.optString("type")) {
                    "auth_challenge" -> parseChallenge(m)?.let(events::onChallenge)
                    "auth_cancel" -> events.onCancel(host.hostId, m.optString("request_id"))
                    "revoked" -> { events.onRevoked(host.hostId); throw CancellationException("revoked") }
                    "pong" -> {}
                    "lock_state" -> laptopState.value = m.optString("state", "unknown")
                    "lock_result" -> showLockResult(if (m.optBoolean("ok")) "Locked" else "Could not lock: " + m.optString("reason", "unknown"))
                }
            }
        } finally { pinger.cancel(); runCatching { sock.close() }; runCatching { closer?.close() } }
    }

    @Volatile private var lastVia = "Wi-Fi"

    /** Validate everything the server sent before it can reach the UI; reject anything not for this phone/computer. */
    private fun parseChallenge(m: JSONObject): Challenge? = runCatching {
        val c = Challenge(m.getString("request_id"), Protocol.b64d(m.getString("nonce")), m.getString("host_id"), m.getString("host_name"),
            m.getString("device_id"), m.getString("purpose"), m.getString("target_user"), m.optString("detail", ""), m.getLong("issued_at"), m.getLong("expires_at"))
        require(c.hostId == host.hostId && c.deviceId == host.deviceId && c.ttlMs in 1_000..120_000)
        c.payload()   // validates lengths/purpose
        c
    }.getOrNull()

    /** Status of the last "lock this computer" tap: null, "Locking…", "Locked", or an error. */
    val lockResult = MutableStateFlow<String?>(null)
    /** What the computer says about its own screen: locked | unlocked | none | unknown. Reset when the link drops (stale otherwise). */
    val laptopState = MutableStateFlow("unknown")
    /** A result is only a momentary confirmation: clear it so the card never claims "Locked" after the laptop was unlocked. */
    private fun showLockResult(text: String) {
        lockResult.value = text
        GlobalScope.launch { delay(if (text == "Locked") 3000 else 8000); if (lockResult.value == text) lockResult.value = null }
    }
    fun requestLock() {
        lockResult.value = "Locking…"
        send(JSONObject().put("v", 1).put("type", "lock"))
        GlobalScope.launch { delay(8000); if (lockResult.value == "Locking…") showLockResult("No answer from the computer") }
    }

    fun respond(requestId: String, signatureDer: ByteArray?) {
        val m = JSONObject().put("v", 1).put("type", "auth_response").put("request_id", requestId)
        if (signatureDer != null) m.put("result", "approved").put("signature", Protocol.b64e(signatureDer)) else m.put("result", "denied")
        send(m)
    }

    /** Android forbids network writes on the main thread (approvals are sent from the UI thread), so write on a worker. */
    private fun send(m: JSONObject) {
        writer.execute {
            val o = out
            if (o == null) { android.util.Log.w("PhoneKey", "send ${m.optString("type")}: not connected"); return@execute }
            try { synchronized(writeLock) { Protocol.writeFrame(o, m) } }
            catch (e: Exception) { android.util.Log.e("PhoneKey", "send ${m.optString("type")} failed", e) }
        }
    }
    private val writer = java.util.concurrent.Executors.newSingleThreadExecutor()
}

/** Pairing against a QR link. Suspends at the SAS step until the user confirms the codes match. */
object Pairing {
    sealed interface State { data object Connecting : State; data class Confirm(val sas: String, val confirm: (Boolean) -> Unit) : State
        data class Done(val host: Host) : State; data class Failed(val reason: String) : State }

    suspend fun pair(link: PairingLink, keys: Keys, deviceName: String, report: (State) -> Unit): Host = withContext(Dispatchers.IO) {
        report(State.Connecting)
        var closer: AutoCloseable? = null
        val sock = try { PinnedTls.connect(link.host, link.port, link.fingerprint, timeoutMs = 5000) }
        catch (e: Exception) {
            if (link.bt == null) throw e
            try { BtTransport.connectTls(link.bt, link.fingerprint).let { closer = it.second; it.first } }
            catch (e2: Exception) { throw java.io.IOException("Wi-Fi: ${e.message}; Bluetooth: ${e2.message}") }
        }
        try {
            sock.soTimeout = 130_000
            val inp = DataInputStream(sock.inputStream); val out = DataOutputStream(sock.outputStream)
            val hello = Protocol.readFrame(inp)
            val hostId = hello.getString("host_id"); val nonce = Protocol.b64d(hello.getString("server_nonce"))
            val k = keys.createFor(hostId)
            try {
                Protocol.writeFrame(out, JSONObject().put("v", 1).put("type", "pair_request").put("sid", link.sessionId)
                    .put("device_name", deviceName).put("transport_pub", Protocol.b64e(k.transportPub))
                    .put("approval_pub", Protocol.b64e(k.approvalPub)).put("hardware_backed", k.hardwareBacked)
                    .put("proof", Protocol.b64e(Protocol.pairProof(link.secret, nonce, link.fingerprint, k.transportPub, k.approvalPub))))
                if (Protocol.readFrame(inp).optString("type") != "pair_pending") throw SecurityException("computer rejected pairing")
                val answer = CompletableDeferred<Boolean>()
                report(State.Confirm(Protocol.sasCode(link.secret, nonce, k.transportPub, k.approvalPub)) { answer.complete(it) })
                val ok = answer.await()
                Protocol.writeFrame(out, JSONObject().put("v", 1).put("type", "pair_confirm").put("ok", ok))
                val r = Protocol.readFrame(inp)
                if (r.optString("type") != "pair_ok") throw SecurityException("pairing was not confirmed on the computer")
                Host(hostId, r.optString("host_name", link.hostName), "${link.host}:${link.port}", Protocol.hex(link.fingerprint),
                    r.getString("device_id"), k.hardwareBacked, System.currentTimeMillis() / 1000, link.bt)
            } catch (e: Exception) { keys.delete(hostId); throw e }
        } finally { runCatching { sock.close() }; runCatching { closer?.close() } }
    }
}
