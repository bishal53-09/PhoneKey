package dev.phonekey.app

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

object Approval {
    fun biometricStatus(a: FragmentActivity) =
        BiometricManager.from(a).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

    /**
     * Ask for a fingerprint bound to the approval key (CryptoObject). The signature is released ONLY by the Keystore after
     * BiometricPrompt succeeds. Cancel, error, lockout or timeout => denial; there is no path that signs without the fingerprint.
     */
    fun approve(a: FragmentActivity, app: PhoneKeyApp, c: Challenge, onResult: (String) -> Unit): BiometricPrompt? {
        if (c.remainingMs() <= 0) { app.hub.finish(c, "expired", null, notify = false); onResult("expired"); return null }
        val sig = try { app.keys.approvalSignature(c.hostId) } catch (e: Keys.KeyInvalidated) {
            app.hub.finish(c, "failed: key invalidated", null); onResult(e.message ?: "key invalidated"); return null
        }
        val prompt = BiometricPrompt(a, ContextCompat.getMainExecutor(a), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                val s = r.cryptoObject?.signature
                if (s == null || c.remainingMs() <= 0) { app.hub.finish(c, "expired", null); return onResult("expired") }
                val der = runCatching { s.update(c.payload()); s.sign() }.getOrNull()
                if (der == null) { app.hub.finish(c, "failed", null); onResult("failed") }
                else { app.hub.finish(c, "approved", der); onResult("approved") }
            }
            override fun onAuthenticationError(code: Int, msg: CharSequence) { app.hub.finish(c, "denied (cancelled)", null); onResult("cancelled") }
            // onAuthenticationFailed = one non-matching finger; the prompt stays open and the system enforces lockout.
        })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(when (c.purpose) { "unlock" -> "Unlock ${c.hostName}"; "sudo" -> "Run as admin on ${c.hostName}"; else -> "Approve ${c.purpose} on ${c.hostName}" })
            .setSubtitle(if (c.detail.isNotEmpty()) c.detail else "For user: ${c.targetUser}")
            .setDescription((if (c.detail.isNotEmpty()) "For user ${c.targetUser}. " else "") + "Only approve if you just started this on your computer.")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setConfirmationRequired(false).build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
        return prompt
    }
}
