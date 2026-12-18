package dev.phonekey.app

import android.Manifest
import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.fragment.app.FragmentActivity
import dev.phonekey.app.ui.PhoneKeyUi

class MainActivity : FragmentActivity() {
    private val link = androidx.compose.runtime.mutableStateOf<String?>(null)

    private val perms = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {}

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        link.value = intent?.dataString
        perms.launch(arrayOf(Manifest.permission.POST_NOTIFICATIONS, Manifest.permission.BLUETOOTH_CONNECT))
        val app = application as PhoneKeyApp
        if (app.repo.hosts.value.isNotEmpty()) runCatching { ConnectionService.start(this) }
        setContent { PhoneKeyUi(this, app, link.value) { link.value = null } }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        intent.dataString?.let { link.value = it }
    }
}
