package dev.phonekey.app

import android.os.Bundle
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch

/**
 * Transparent, UI-less host for the system fingerprint sheet. It shows nothing of its own: the user sees only Android's biometric
 * prompt (which names the computer, action and user) over whatever they were doing, and the activity disappears when the request
 * is resolved. Cancelling the sheet denies the request; there is no path that approves without the fingerprint.
 */
class PromptActivity : FragmentActivity() {
    private var prompt: BiometricPrompt? = null
    private var current: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val app = application as PhoneKeyApp
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                app.hub.pending.collect { list ->
                    val cur = current
                    if (cur != null && list.none { it.requestId == cur }) { prompt?.cancelAuthentication(); current = null; prompt = null }
                    if (current == null) {
                        val next = list.firstOrNull { app.hub.markPrompted(it.requestId) }
                        if (next != null) { current = next.requestId; prompt = Approval.approve(this@PromptActivity, app, next) {} }
                        else if (list.isEmpty()) finish()
                    }
                }
            }
        }
    }

    override fun finish() { super.finish(); overridePendingTransition(0, 0) }
}
