package dev.phonekey.app

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

data class Host(val hostId: String, val name: String, val address: String, val fingerprintHex: String, val deviceId: String,
                val hardwareBacked: Boolean, val pairedAt: Long, val bt: String? = null)

data class Challenge(val requestId: String, val nonce: ByteArray, val hostId: String, val hostName: String, val deviceId: String,
                     val purpose: String, val targetUser: String, val detail: String, val issuedAt: Long, val expiresAt: Long,
                     val receivedAtMs: Long = System.currentTimeMillis()) {
    val ttlMs get() = (expiresAt - issuedAt) * 1000
    /** Local expiry from receipt time + ttl, so a wrong phone clock cannot extend or shorten the window. */
    fun remainingMs(now: Long = System.currentTimeMillis()) = receivedAtMs + ttlMs - now
    fun payload() = Protocol.encodeAuthPayload(Protocol.unhex(requestId), nonce, Protocol.unhex(hostId), hostName,
        Protocol.unhex(deviceId), purpose, targetUser, detail, issuedAt, expiresAt)
}

fun purposeLabel(p: String) = when (p) {
    "sudo" -> "Run a command as administrator (sudo)"; "login" -> "Log in"; "unlock" -> "Unlock the screen"
    "polkit" -> "System administration prompt"; else -> "Test request" }

data class HistoryEntry(val time: Long, val hostName: String, val purpose: String, val user: String, val outcome: String)

/** Non-secret state only (no keys, no biometrics): trusted computers and history, in app-private storage. */
class Repository(ctx: Context) {
    private val hostsFile = File(ctx.filesDir, "hosts.json")
    private val histFile = File(ctx.filesDir, "history.json")
    private val _hosts = MutableStateFlow(loadHosts())
    private val _history = MutableStateFlow(loadHistory())
    val hosts: StateFlow<List<Host>> = _hosts
    val history: StateFlow<List<HistoryEntry>> = _history

    private fun loadHosts() = runCatching {
        val a = JSONArray(hostsFile.readText())
        (0 until a.length()).map { a.getJSONObject(it).let { o ->
            Host(o.getString("hostId"), o.getString("name"), o.getString("address"), o.getString("fp"), o.getString("deviceId"),
                o.getBoolean("hw"), o.getLong("pairedAt"), o.optString("bt").ifEmpty { null }) } }
    }.getOrDefault(emptyList())

    private fun loadHistory() = runCatching {
        val a = JSONArray(histFile.readText())
        (0 until a.length()).map { a.getJSONObject(it).let { o ->
            HistoryEntry(o.getLong("t"), o.getString("host"), o.getString("purpose"), o.getString("user"), o.getString("outcome")) } }
    }.getOrDefault(emptyList())

    @Synchronized private fun saveHosts(l: List<Host>) {
        val a = JSONArray(); l.forEach { a.put(JSONObject().put("hostId", it.hostId).put("name", it.name).put("address", it.address)
            .put("fp", it.fingerprintHex).put("deviceId", it.deviceId).put("hw", it.hardwareBacked).put("pairedAt", it.pairedAt).put("bt", it.bt ?: "")) }
        hostsFile.writeText(a.toString()); _hosts.value = l
    }

    @Synchronized fun addHost(h: Host) = saveHosts(_hosts.value.filter { it.hostId != h.hostId } + h)
    @Synchronized fun removeHost(hostId: String) = saveHosts(_hosts.value.filter { it.hostId != hostId })
    @Synchronized fun updateBt(hostId: String, bt: String) = saveHosts(_hosts.value.map { if (it.hostId == hostId) it.copy(bt = bt) else it })
    @Synchronized fun updateAddress(hostId: String, address: String) =
        saveHosts(_hosts.value.map { if (it.hostId == hostId) it.copy(address = address) else it })

    @Synchronized fun log(e: HistoryEntry) {
        val l = (listOf(e) + _history.value).take(200)
        val a = JSONArray(); l.forEach { a.put(JSONObject().put("t", it.time).put("host", it.hostName).put("purpose", it.purpose)
            .put("user", it.user).put("outcome", it.outcome)) }
        histFile.writeText(a.toString()); _history.value = l
    }

    @Synchronized fun clearHistory() { histFile.delete(); _history.value = emptyList() }
}
