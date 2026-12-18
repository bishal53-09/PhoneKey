package dev.phonekey.app.ui

import androidx.activity.compose.BackHandler
import androidx.biometric.BiometricManager
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.LifecycleResumeEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import dev.phonekey.app.*
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

private enum class Tab { Computers, History, Settings }

@Composable
fun PhoneKeyUi(activity: FragmentActivity, app: PhoneKeyApp, deepLink: String?, clearLink: () -> Unit) {
    MaterialTheme(colorScheme = lightColorScheme(primary = androidx.compose.ui.graphics.Color(0xFF1B5E20))) {
        Surface(Modifier.fillMaxSize().systemBarsPadding()) {
            val hosts by app.repo.hosts.collectAsStateWithLifecycle()
            val pending by app.hub.pending.collectAsStateWithLifecycle()
            var onboarded by rememberSaveable { mutableStateOf(hosts.isNotEmpty()) }
            var pairing by rememberSaveable { mutableStateOf(false) }
            var detail by rememberSaveable { mutableStateOf<String?>(null) }
            var tab by rememberSaveable { mutableStateOf(Tab.Computers) }
            LaunchedEffect(deepLink) { if (deepLink != null) { onboarded = true; pairing = true } }
            // Only when the app was opened BY a request (tapping the notification, i.e. no instant-prompt permission) does it step back
            // once that request is resolved. If you opened the app yourself it stays open: the fingerprint sheet is shown by the
            // transparent PromptActivity on top of whatever you were doing and disappears on its own.
            val openedByRequest = remember { pending.isNotEmpty() }
            LaunchedEffect(pending.isNotEmpty()) {
                if (openedByRequest && pending.isEmpty()) { delay(150); activity.moveTaskToBack(true) }
            }

            when {
                pending.isNotEmpty() -> ApprovalScreen(activity, app, pending.first())   // always wins: user must decide
                !onboarded -> Welcome { onboarded = true; pairing = true }
                pairing -> PairScreen(app, deepLink) { pairing = false; clearLink() }
                detail != null -> hosts.find { it.hostId == detail }?.let { DeviceScreen(app, it) { detail = null } } ?: run { detail = null }
                else -> Scaffold(bottomBar = {
                    NavigationBar {
                        NavigationBarItem(tab == Tab.Computers, { tab = Tab.Computers }, { Icon(Icons.Default.Home, null) }, label = { Text("Computers") })
                        NavigationBarItem(tab == Tab.History, { tab = Tab.History }, { Icon(Icons.Default.Info, null) }, label = { Text("History") })
                        NavigationBarItem(tab == Tab.Settings, { tab = Tab.Settings }, { Icon(Icons.Default.Settings, null) }, label = { Text("Security") })
                    }
                }) { pad ->
                    Box(Modifier.padding(pad)) {
                        when (tab) {
                            Tab.Computers -> ComputersScreen(app, { pairing = true }, { detail = it })
                            Tab.History -> HistoryScreen(app)
                            Tab.Settings -> SettingsScreen(activity, app)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun Welcome(onStart: () -> Unit) = Column(Modifier.fillMaxSize().padding(28.dp), verticalArrangement = Arrangement.Center) {
    Text("PhoneKey", fontSize = 36.sp, fontWeight = FontWeight.Bold)
    Spacer(Modifier.height(12.dp))
    Text("Approve sudo and login on your Ubuntu laptop with your fingerprint.", fontSize = 18.sp)
    Spacer(Modifier.height(20.dp))
    Text("• Your fingerprint never leaves this phone. Android's secure hardware only unlocks a signing key.\n" +
        "• Every request shows what is being approved and needs your fingerprint. Nothing is ever approved automatically.\n" +
        "• Your laptop password always keeps working.")
    Spacer(Modifier.height(28.dp))
    Button(onStart, Modifier.fillMaxWidth()) { Text("Pair a computer") }
    Spacer(Modifier.height(8.dp))
    Text("On the laptop, run:  sudo phonekey pair", style = MaterialTheme.typography.bodySmall)
}

@Composable
private fun ComputersScreen(app: PhoneKeyApp, onPair: () -> Unit, onOpen: (String) -> Unit) {
    val hosts by app.repo.hosts.collectAsStateWithLifecycle()
    val states by app.hub.states.collectAsStateWithLifecycle()
    val locks by app.hub.lockStates.collectAsStateWithLifecycle()
    val screens by app.hub.laptopStates.collectAsStateWithLifecycle()
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Connected computers", fontSize = 24.sp, fontWeight = FontWeight.Bold)
        Spacer(Modifier.height(12.dp))
        if (hosts.isEmpty()) Text("No computers paired yet.")
        LazyColumn(Modifier.weight(1f)) {
            items(hosts) { h ->
                val st = states[h.hostId]
                Card(onClick = { onOpen(h.hostId) }, modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Column(Modifier.padding(16.dp)) {
                        Text(h.name, fontSize = 18.sp, fontWeight = FontWeight.SemiBold)
                        Text(when (st) { is Conn.Online -> "● Connected via ${st.via}"; is Conn.Connecting -> "Connecting…"; is Conn.Failed -> "Offline: ${st.reason}"; else -> "Offline" })
                        Text(h.address + if (h.hardwareBacked) "  · hardware-backed key" else "  · SOFTWARE key", style = MaterialTheme.typography.bodySmall)
                        val canLock = screens[h.hostId] != "unsupported"   // e.g. macOS computers cannot be locked from here
                        if (st is Conn.Online && canLock) when (screens[h.hostId]) {
                            "locked" -> Text("🔒 Screen locked", fontWeight = FontWeight.SemiBold)
                            "unlocked" -> Text("🔓 Screen unlocked", fontWeight = FontWeight.SemiBold)
                            "none" -> Text("Login screen (nobody logged in)")
                            else -> Text("Screen state unknown")
                        }
                        if (st is Conn.Online && canLock) Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                            Button({ app.hub.lock(h.hostId) }, enabled = locks[h.hostId] != "Locking…" && screens[h.hostId] != "locked") { Text("Lock this computer") }
                            locks[h.hostId]?.let { Text("  $it", color = if (it.startsWith("Could") || it.startsWith("No ")) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface) }
                        }
                    }
                }
            }
        }
        Button(onPair, Modifier.fillMaxWidth()) { Text("Pair new computer") }
    }
}

@Composable
private fun PairScreen(app: PhoneKeyApp, deepLink: String?, close: () -> Unit) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var text by rememberSaveable { mutableStateOf(deepLink ?: "") }
    var state by remember { mutableStateOf<Pairing.State?>(null) }
    var started by remember { mutableStateOf(false) }
    BackHandler { close() }

    fun start(raw: String) {
        if (started) return
        val link = runCatching { PairingLink.parse(raw) }.getOrElse { state = Pairing.State.Failed(it.message ?: "invalid code"); return }
        started = true
        scope.launch {
            try {
                val host = Pairing.pair(link, app.keys, android.os.Build.MODEL) { s -> state = s }
                app.repo.addHost(host); ConnectionService.start(ctx); state = Pairing.State.Done(host)
            } catch (e: Exception) {
                state = Pairing.State.Failed(when (e) {
                    is java.io.EOFException -> "the computer closed the connection (pairing was declined, or it timed out). Run the pairing command again."
                    else -> e.message ?: e.javaClass.simpleName })
            }
            started = false
        }
    }
    val scan = rememberLauncherForScan { it?.let { r -> text = r; start(r) } }
    LaunchedEffect(deepLink) { if (deepLink != null) start(deepLink) }

    Column(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Pair new Ubuntu computer", fontSize = 24.sp, fontWeight = FontWeight.Bold)
        when (val s = state) {
            null, is Pairing.State.Failed -> {
                Text("1. On the laptop run  sudo phonekey pair\n2. Scan the QR code it shows (same Wi-Fi network).")
                Button(scan, Modifier.fillMaxWidth()) { Text("Scan QR code") }
                OutlinedTextField(text, { text = it }, label = { Text("…or paste the pairing link") }, modifier = Modifier.fillMaxWidth())
                Button({ start(text) }, Modifier.fillMaxWidth(), enabled = text.isNotBlank()) { Text("Pair") }
                if (s is Pairing.State.Failed) Text("Pairing failed: ${s.reason}", color = MaterialTheme.colorScheme.error)
            }
            Pairing.State.Connecting -> { CircularProgressIndicator(); Text("Connecting securely…") }
            is Pairing.State.Confirm -> {
                Text("Confirm this code matches the one on your laptop:")
                Text(s.sas.chunked(3).joinToString(" "), fontSize = 44.sp, fontWeight = FontWeight.Bold)
                Text("If the codes differ, tap Reject — someone else may be trying to pair.")
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    OutlinedButton({ s.confirm(false) }, Modifier.weight(1f)) { Text("Reject") }
                    Button({ s.confirm(true) }, Modifier.weight(1f)) { Text("Codes match") }
                }
            }
            is Pairing.State.Done -> {
                Text("Paired with ${s.host.name}.", fontSize = 18.sp)
                if (!s.host.hardwareBacked) Text("Warning: this phone's key is not hardware-backed.", color = MaterialTheme.colorScheme.error)
                Text("On the laptop confirm the code too, then run  sudo phonekey test.")
            }
        }
        Spacer(Modifier.weight(1f))
        TextButton(close) { Text(if (state is Pairing.State.Done) "Done" else "Cancel") }
    }
}

@Composable
private fun rememberLauncherForScan(onResult: (String?) -> Unit): () -> Unit {
    val l = androidx.activity.compose.rememberLauncherForActivityResult(ScanContract()) { onResult(it.contents) }
    return { l.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setPrompt("Scan the QR code on your laptop").setBeepEnabled(false).setOrientationLocked(false)) }
}

@Composable
fun ApprovalScreen(activity: FragmentActivity, app: PhoneKeyApp, c: Challenge) {
    var left by remember(c.requestId) { mutableLongStateOf(c.remainingMs()) }
    var note by remember(c.requestId) { mutableStateOf<String?>(null) }
    LaunchedEffect(c.requestId) { while (left > 0) { delay(250); left = c.remainingMs() } }
    val fmt = remember { DateFormat.getTimeInstance(DateFormat.MEDIUM) }
    Column(Modifier.fillMaxSize().padding(24.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Spacer(Modifier.height(24.dp))
        Text("Authentication request", style = MaterialTheme.typography.labelLarge)
        Text(c.hostName, fontSize = 34.sp, fontWeight = FontWeight.Bold)
        Card(Modifier.fillMaxWidth()) { Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Requested action", style = MaterialTheme.typography.labelSmall)
            Text(purposeLabel(c.purpose), fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            if (c.detail.isNotEmpty()) {
                Text("Command", style = MaterialTheme.typography.labelSmall)
                Text(c.detail, fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace, fontSize = 16.sp)
            }
            Text("For user: ${c.targetUser}")
            Text("Requested at ${fmt.format(Date(c.receivedAtMs))}")
        } }
        Text(if (left > 0) "Expires in ${(left + 999) / 1000} s" else "Expired", color = if (left < 8000) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface)
        Text("Only approve if you just started this action on your computer.", style = MaterialTheme.typography.bodyMedium)
        note?.let { Text(it, color = MaterialTheme.colorScheme.error) }
        Spacer(Modifier.weight(1f))
        Button({ Approval.approve(activity, app, c) { note = if (it == "approved") null else it } }, Modifier.fillMaxWidth().height(56.dp), enabled = left > 0) {
            Text("Approve with fingerprint", fontSize = 18.sp)
        }
        OutlinedButton({ app.hub.finish(c, "denied (rejected)", null) }, Modifier.fillMaxWidth().height(52.dp)) { Text("Reject") }
    }
}

@Composable
private fun HistoryScreen(app: PhoneKeyApp) {
    val h by app.repo.history.collectAsStateWithLifecycle()
    val fmt = remember { DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT) }
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Authentication history", fontSize = 24.sp, fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            if (h.isNotEmpty()) TextButton({ app.repo.clearHistory() }) { Text("Clear") }
        }
        if (h.isEmpty()) Text("Nothing yet.")
        LazyColumn { items(h) { e ->
            ListItem(headlineContent = { Text("${e.purpose} on ${e.hostName} (${e.user})") },
                supportingContent = { Text(fmt.format(Date(e.time * 1000))) }, trailingContent = { Text(e.outcome) })
            HorizontalDivider()
        } }
    }
}

@Composable
private fun SettingsScreen(activity: FragmentActivity, app: PhoneKeyApp) {
    val hosts by app.repo.hosts.collectAsStateWithLifecycle()
    val st = Approval.biometricStatus(activity)
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Security", fontSize = 24.sp, fontWeight = FontWeight.Bold)
        Text(when (st) {
            BiometricManager.BIOMETRIC_SUCCESS -> "✓ Strong biometric (fingerprint) is available and enrolled."
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "✗ No fingerprint enrolled. Add one in Android settings, then re-pair."
            else -> "✗ This phone has no usable strong biometric. PhoneKey cannot approve requests."
        })
        Text("Approval keys require your fingerprint for every single signature. PIN/pattern cannot approve. If you add or remove a fingerprint, keys are invalidated and you must re-pair.", style = MaterialTheme.typography.bodySmall)
        HorizontalDivider()
        hosts.forEach { Text("${it.name}: ${if (it.hardwareBacked) "hardware-backed key" else "SOFTWARE key (weaker)"}") }
        HorizontalDivider()
        val ctx = androidx.compose.ui.platform.LocalContext.current
        var overlay by remember { mutableStateOf(android.provider.Settings.canDrawOverlays(ctx)) }
        var bt by remember { mutableStateOf(BtTransport.hasPermission(ctx)) }
        LifecycleResumeEffect(Unit) { overlay = android.provider.Settings.canDrawOverlays(ctx); bt = BtTransport.hasPermission(ctx); onPauseOrDispose {} }
        Text(if (overlay) "✓ Instant prompt: the fingerprint prompt opens as soon as a request arrives." else
            "✗ Instant prompt is off: while you use the phone you only get a banner to tap. Allow \"Display over other apps\" for PhoneKey.")
        if (!overlay) Button({ ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            android.net.Uri.parse("package:${ctx.packageName}"))) }) { Text("Allow instant prompt") }
        Text(if (bt) "✓ Bluetooth permission granted (works without shared Wi-Fi)." else "✗ Bluetooth permission missing: the Bluetooth fallback cannot connect.")
        if (!bt) Button({ ctx.startActivity(android.content.Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            android.net.Uri.parse("package:${ctx.packageName}"))) }) { Text("Open app permissions") }
        Text("Tip: exclude PhoneKey from battery optimisation so requests arrive while the screen is off.", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun DeviceScreen(app: PhoneKeyApp, h: Host, back: () -> Unit) {
    BackHandler { back() }
    var addr by remember(h.hostId) { mutableStateOf(h.address) }
    var confirm by remember { mutableStateOf(false) }
    val fmt = remember { DateFormat.getDateTimeInstance() }
    Column(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(h.name, fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text("Paired ${fmt.format(Date(h.pairedAt * 1000))}")
        Text("Key: ${if (h.hardwareBacked) "hardware-backed" else "software"}  ·  fingerprint-bound")
        Text("Certificate SHA-256:\n${h.fingerprintHex.chunked(8).joinToString(" ")}", style = MaterialTheme.typography.bodySmall)
        OutlinedTextField(addr, { addr = it }, label = { Text("Address (host:port) — change if the laptop's IP changed") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
        Button({ app.repo.updateAddress(h.hostId, addr.trim()) }, enabled = addr.trim() != h.address && addr.contains(":")) { Text("Save address") }
        Spacer(Modifier.weight(1f))
        if (!confirm) OutlinedButton({ confirm = true }, Modifier.fillMaxWidth()) { Text("Remove this computer…") }
        else {
            Text("This deletes the keys on this phone. Also run  sudo phonekey revoke ${h.deviceId.take(8)}  on the laptop.", color = MaterialTheme.colorScheme.error)
            Button({ app.repo.removeHost(h.hostId); app.keys.delete(h.hostId); back() }, Modifier.fillMaxWidth(),
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)) { Text("Remove and delete keys") }
        }
        TextButton(back) { Text("Back") }
    }
}
