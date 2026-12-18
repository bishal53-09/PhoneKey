package dev.phonekey.app

import org.json.JSONObject
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Wire format shared with the Ubuntu daemon. See protocol/specification.md. Pure JVM so it is unit-testable. */
object Protocol {
    val PURPOSES = setOf("sudo", "login", "unlock", "polkit", "test")
    private val AUTH_DOMAIN = "PHONEKEY-AUTH-V2".toByteArray(Charsets.US_ASCII)
    private val PAIR_DOMAIN = "PHONEKEY-PAIR-V1".toByteArray(Charsets.US_ASCII)
    private val SAS_DOMAIN = "PHONEKEY-SAS-V1".toByteArray(Charsets.US_ASCII)
    private val SESSION_DOMAIN = "PHONEKEY-SESSION-V1".toByteArray(Charsets.US_ASCII)
    const val MAX_FRAME = 16 * 1024

    fun b64e(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    fun b64d(s: String): ByteArray = Base64.getUrlDecoder().decode(s)
    fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    fun unhex(s: String): ByteArray {
        require(s.length % 2 == 0) { "bad hex" }
        return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }
    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    private fun lp(b: ByteArray) = ByteBuffer.allocate(4 + b.size).putInt(b.size).put(b).array()

    /** The exact bytes the approval key signs (AUTH-V2). Every field of the request is bound. */
    fun encodeAuthPayload(requestId: ByteArray, nonce: ByteArray, hostId: ByteArray, hostName: String, deviceId: ByteArray,
                          purpose: String, targetUser: String, detail: String, issuedAt: Long, expiresAt: Long): ByteArray {
        require(requestId.size == 16 && nonce.size == 32 && hostId.size == 16 && deviceId.size == 16) { "bad fixed field" }
        val hn = hostName.toByteArray(); val tu = targetUser.toByteArray(); val dt = detail.toByteArray()
        require(hn.size <= 64 && tu.size <= 32 && dt.size <= 160 && purpose in PURPOSES) { "bad variable field" }
        val parts = listOf(AUTH_DOMAIN, lp(requestId), lp(nonce), lp(hostId), lp(hn), lp(deviceId), lp(purpose.toByteArray()), lp(tu), lp(dt),
            ByteBuffer.allocate(16).putLong(issuedAt).putLong(expiresAt).array())
        return parts.fold(ByteArray(0)) { a, b -> a + b }
    }

    private fun hmac(key: ByteArray, data: ByteArray) =
        Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }.doFinal(data)

    fun pairProof(secret: ByteArray, serverNonce: ByteArray, hostFp: ByteArray, transportPub: ByteArray, approvalPub: ByteArray) =
        hmac(secret, PAIR_DOMAIN + serverNonce + hostFp + lp(transportPub) + lp(approvalPub))

    fun sasCode(secret: ByteArray, serverNonce: ByteArray, transportPub: ByteArray, approvalPub: ByteArray): String {
        val d = hmac(secret, SAS_DOMAIN + serverNonce + lp(transportPub) + lp(approvalPub))
        val v = ByteBuffer.wrap(d, 0, 4).int.toLong() and 0xffffffffL
        return "%06d".format(v % 1_000_000)
    }

    fun sessionMessage(serverNonce: ByteArray, hostFp: ByteArray, deviceId: ByteArray) = SESSION_DOMAIN + serverNonce + hostFp + deviceId

    fun writeFrame(out: DataOutputStream, obj: JSONObject) {
        val data = obj.toString().toByteArray()
        require(data.size <= MAX_FRAME) { "frame too large" }
        out.writeInt(data.size); out.write(data); out.flush()
    }

    fun readFrame(inp: DataInputStream): JSONObject {
        val n = inp.readInt()
        if (n <= 0 || n > MAX_FRAME) throw java.io.IOException("bad frame length")   // checked before allocating
        val b = ByteArray(n); inp.readFully(b)
        return JSONObject(String(b))
    }
}

/** A pairing QR / deep link. */
data class PairingLink(val host: String, val port: Int, val fingerprint: ByteArray, val sessionId: String, val secret: ByteArray, val hostName: String, val bt: String? = null) {
    companion object {
        fun parse(text: String): PairingLink {
            val u = java.net.URI(text.trim())
            require(u.scheme == "phonekey" && u.host == "pair") { "not a PhoneKey pairing code" }
            val q = (u.rawQuery ?: "").split("&").mapNotNull { it.split("=", limit = 2).takeIf { p -> p.size == 2 } }
                .associate { it[0] to java.net.URLDecoder.decode(it[1], "UTF-8") }
            require(q["v"] == "1") { "unsupported version" }
            val hp = q["host"]!!.substringBeforeLast(":"); val port = q["host"]!!.substringAfterLast(":").toInt()
            val fp = Protocol.unhex(q["fp"]!!); require(fp.size == 32) { "bad fingerprint" }
            val bt = q["bt"]?.also { require(Regex("([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}").matches(it)) { "bad bluetooth address" } }?.uppercase()
            return PairingLink(hp, port, fp, q["sid"]!!, Protocol.b64d(q["sec"]!!), q["name"] ?: hp, bt)
        }
    }
}
