package dev.phonekey.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * Two keys per paired computer, both P-256 in the Android Keystore (private keys never leave it):
 *  - transport: no user auth; signs the background session proof so the connection can stay up.
 *  - approval:  requires a fresh STRONG biometric for every signature (timeout 0, CryptoObject) and is invalidated when a new
 *               fingerprint is enrolled. No device-credential fallback: PIN/pattern cannot approve.
 * PhoneKey never sees, stores or sends fingerprint data; BiometricPrompt only unlocks the key for one signature.
 */
class Keys {
    private val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun alias(kind: String, hostId: String) = "phonekey_${kind}_$hostId"

    data class Created(val transportPub: ByteArray, val approvalPub: ByteArray, val hardwareBacked: Boolean)

    fun createFor(hostId: String): Created {
        delete(hostId)
        val tp = generate(alias("transport", hostId), authRequired = false)
        val ap = generate(alias("approval", hostId), authRequired = true)
        return Created(tp.first, ap.first, tp.second && ap.second)
    }

    private fun generate(alias: String, authRequired: Boolean): Pair<ByteArray, Boolean> {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .apply {
                if (authRequired) {
                    setUserAuthenticationRequired(true)
                    setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)   // every use, biometric only
                    setInvalidatedByBiometricEnrollment(true)
                }
                if (strongBox) setIsStrongBoxBacked(true)
            }.build()
        val gen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try { gen.initialize(spec(true)); gen.generateKeyPair() }
        catch (e: StrongBoxUnavailableException) { gen.initialize(spec(false)); gen.generateKeyPair() }
        val key = ks.getKey(alias, null) as PrivateKey
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        @Suppress("DEPRECATION") val hw = info.isInsideSecureHardware
        return ks.getCertificate(alias).publicKey.encoded to hw
    }

    fun delete(hostId: String) {
        for (k in listOf("transport", "approval")) runCatching { ks.deleteEntry(alias(k, hostId)) }
    }

    fun signTransport(hostId: String, data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(ks.getKey(alias("transport", hostId), null) as PrivateKey); update(data); sign()
        }

    /** Returns an initialised Signature for BiometricPrompt.CryptoObject, or throws KeyInvalidated if the key is unusable. */
    fun approvalSignature(hostId: String): Signature {
        val key = ks.getKey(alias("approval", hostId), null) as? PrivateKey ?: throw KeyInvalidated("approval key missing")
        try {
            return Signature.getInstance("SHA256withECDSA").apply { initSign(key) }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw KeyInvalidated("A fingerprint was added or removed on this phone, so the key was invalidated. Re-pair this computer.")
        }
    }

    class KeyInvalidated(msg: String) : Exception(msg)
}
