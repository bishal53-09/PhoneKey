package dev.phonekey.app

import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/** Conformance with the shared reference vector produced by protocol/examples/gen_vector.py (Python/cryptography). */
class ProtocolTest {
    private val v = JSONObject(File("../../protocol/examples/auth-v2.json").readText())
    private val f = v.getJSONObject("fields")

    private fun encode(overrides: Map<String, Any> = emptyMap()): ByteArray {
        fun s(k: String) = (overrides[k] ?: f.get(k)).toString()
        return Protocol.encodeAuthPayload(Protocol.unhex(s("request_id")), Protocol.unhex(s("nonce")), Protocol.unhex(s("host_id")),
            s("host_name"), Protocol.unhex(s("device_id")), s("purpose"), s("target_user"), s("detail"), s("issued_at").toLong(), s("expires_at").toLong())
    }

    private fun verify(payload: ByteArray): Boolean {
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Protocol.unhex(v.getString("public_key_spki_der_hex"))))
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(pub); update(payload); verify(Protocol.unhex(v.getString("signature_der_hex")))
        }
    }

    @Test fun bytesMatchReference() = assertEquals(v.getString("signed_payload_hex"), Protocol.hex(encode()))

    @Test fun referenceSignatureVerifiesOnAndroidEncoding() = assertTrue(verify(encode()))

    @Test fun everyFieldIsBound() {
        for ((k, alt) in mapOf("request_id" to "ff".repeat(16), "nonce" to "ff".repeat(32), "host_id" to "ff".repeat(16),
            "device_id" to "ff".repeat(16), "host_name" to "x", "purpose" to "login", "target_user" to "root", "detail" to "sudo rm -rf /", "issued_at" to 1L, "expires_at" to 2L))
            assertFalse(k, verify(encode(mapOf(k to alt))))
    }

    @Test fun rejectsBadInput() {
        assertThrows(IllegalArgumentException::class.java) { encode(mapOf("purpose" to "rm -rf")) }
        assertThrows(IllegalArgumentException::class.java) { encode(mapOf("nonce" to "00")) }
    }

    @Test fun pairingLinkParsing() {
        val l = PairingLink.parse("phonekey://pair?v=1&host=192.168.1.5:47821&fp=${"ab".repeat(32)}&sid=0011&sec=AAECAwQFBgcICQoLDA0ODw&name=my-laptop")
        assertEquals(47821, l.port); assertEquals("192.168.1.5", l.host); assertEquals(16, l.secret.size); assertEquals("my-laptop", l.hostName)
        assertThrows(IllegalArgumentException::class.java) { PairingLink.parse("https://evil.example/pair") }
    }

    @Test fun sasMatchesPythonReference() {
        // computed by linux/daemon/phonekey/protocol.py sas_code(b"\x01"*16, b"\x02"*32, b"\x03"*5, b"\x04"*5)
        assertEquals(EXPECTED_SAS, Protocol.sasCode(ByteArray(16) { 1 }, ByteArray(32) { 2 }, ByteArray(5) { 3 }, ByteArray(5) { 4 }))
    }

    @Test fun pairProofMatchesPythonReference() = assertEquals(
        "532e9a9d4e629a842cf18bd6cadc6a24c505cde4caf140353051477c0901ef5a",
        Protocol.hex(Protocol.pairProof(ByteArray(16) { 1 }, ByteArray(32) { 2 }, ByteArray(32) { 5 }, ByteArray(5) { 3 }, ByteArray(5) { 4 })))

    companion object { const val EXPECTED_SAS = "793416" }
}

class PairingLinkBtTest {
    @Test fun parsesBluetoothAddress() {
        val l = PairingLink.parse("phonekey://pair?v=1&host=1.2.3.4:47821&fp=${"ab".repeat(32)}&sid=0011&sec=AAECAwQFBgcICQoLDA0ODw&name=x&bt=c8:a3:e8:85:4a:78")
        assertEquals("00:11:22:33:44:55", l.bt)
        assertNull(PairingLink.parse("phonekey://pair?v=1&host=1.2.3.4:47821&fp=${"ab".repeat(32)}&sid=0011&sec=AAECAwQFBgcICQoLDA0ODw").bt)
        assertThrows(IllegalArgumentException::class.java) { PairingLink.parse("phonekey://pair?v=1&host=1.2.3.4:47821&fp=${"ab".repeat(32)}&sid=1&sec=AAECAwQFBgcICQoLDA0ODw&bt=zz") }
    }
}
