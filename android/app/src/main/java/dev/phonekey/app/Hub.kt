package dev.phonekey.app

import android.app.*
import android.content.*
import android.os.Build
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*

class PhoneKeyApp : Application() {
    val repo by lazy { Repository(this) }
    val keys by lazy { Keys() }
    val hub by lazy { Hub(this) }
    override fun onCreate() {
        super.onCreate()
        instance = this
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_REQ, "Authentication requests", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(NotificationChannel(CH_SVC, "Connection status", NotificationManager.IMPORTANCE_MIN))
    }
    companion object { lateinit var instance: PhoneKeyApp; const val CH_REQ = "requests"; const val CH_SVC = "service" }
}

/** Owns the live connections and the list of requests waiting for the user. */
class Hub(private val app: PhoneKeyApp) : HostEvents {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val jobs = mutableMapOf<String, Pair<Job, HostConnection>>()
    val pending = MutableStateFlow<List<Challenge>>(emptyList())
    val states = MutableStateFlow<Map<String, Conn>>(emptyMap())

    val lockStates = MutableStateFlow<Map<String, String>>(emptyMap())
    val laptopStates = MutableStateFlow<Map<String, String>>(emptyMap())
    fun lock(hostId: String) { jobs[hostId]?.second?.requestLock() }

    @Synchronized fun sync(hosts: List<Host>) {
        jobs.filterKeys { id -> hosts.none { it.hostId == id } }.forEach { (id, p) -> p.first.cancel(); jobs.remove(id) }
        for (h in hosts) {
            val cur = jobs[h.hostId]
            if (cur != null && cur.second.hostAddress == h.address) continue
            cur?.first?.cancel()
            val c = HostConnection(h, app.keys, this)
            val j = scope.launch { launch { c.state.collect { s -> states.update { it + (h.hostId to s) } } }
                launch { c.laptopState.collect { s -> laptopStates.update { it + (h.hostId to s) } } }
                launch { c.lockResult.collect { r -> lockStates.update { m -> if (r == null) m - h.hostId else m + (h.hostId to r) } } }; c.run() }
            jobs[h.hostId] = j to c
        }
    }

    override fun onChallenge(c: Challenge) {
        pending.update { it.filter { x -> x.requestId != c.requestId } + c }
        Notifier.show(app, c)
        // With "Display over other apps" granted, Android lets us show the fingerprint prompt immediately, over whatever app is in use.
        if (android.provider.Settings.canDrawOverlays(app))
            runCatching { app.startActivity(Intent(app, PromptActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NO_ANIMATION)) }
    }

    private val prompted = mutableSetOf<String>()
    /** True the first time a request asks for its automatic fingerprint prompt. */
    @Synchronized fun markPrompted(requestId: String) = prompted.add(requestId)

    override fun onCancel(hostId: String, requestId: String) {
        pending.value.find { it.requestId == requestId }?.let { finish(it, "cancelled", null, notify = false) }
    }

    override fun onBtAddress(hostId: String, mac: String) = app.repo.updateBt(hostId, mac)

    override fun onRevoked(hostId: String) { app.repo.removeHost(hostId); app.keys.delete(hostId) }

    /** Single exit for every request: reply (signature or denial), log, clear notification. Never approves silently. */
    fun finish(c: Challenge, outcome: String, signature: ByteArray?, notify: Boolean = true) {
        if (pending.value.none { it.requestId == c.requestId }) return
        pending.update { it.filter { x -> x.requestId != c.requestId } }
        if (notify) jobs[c.hostId]?.second?.respond(c.requestId, signature)
        app.repo.log(HistoryEntry(System.currentTimeMillis() / 1000, c.hostName, c.purpose, c.targetUser, outcome))
        Notifier.clear(app, c)
    }

    fun sweepExpired() { pending.value.filter { it.remainingMs() <= 0 }.forEach { finish(it, "expired", null, notify = false) } }
}

private val HostConnection.hostAddress get() = this.addressForCompare

object Notifier {
    private fun id(c: Challenge) = c.requestId.hashCode()
    fun show(ctx: Context, c: Challenge) {
        val open = PendingIntent.getActivity(ctx, id(c), Intent(ctx, PromptActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NO_ANIMATION), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val n = NotificationCompat.Builder(ctx, PhoneKeyApp.CH_REQ).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle(if (c.purpose == "unlock") "Unlock ${c.hostName}?" else "Approve ${c.purpose} on ${c.hostName}?").setContentText(if (c.detail.isNotEmpty()) c.detail else "Requested for user ${c.targetUser}. Tap to review.")
            .setPriority(NotificationCompat.PRIORITY_MAX).setCategory(NotificationCompat.CATEGORY_CALL)
            .setContentIntent(open).setFullScreenIntent(open, true).setTimeoutAfter(c.remainingMs()).setAutoCancel(true).build()
        runCatching { ctx.getSystemService(NotificationManager::class.java).notify(id(c), n) }   // POST_NOTIFICATIONS may be denied
    }
    fun clear(ctx: Context, c: Challenge) = ctx.getSystemService(NotificationManager::class.java).cancel(id(c))
}

class ConnectionService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    override fun onBind(i: Intent?) = null
    override fun onStartCommand(i: Intent?, f: Int, s: Int): Int {
        val app = application as PhoneKeyApp
        val n = NotificationCompat.Builder(this, PhoneKeyApp.CH_SVC).setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("PhoneKey is ready").setContentText("Listening for requests from your paired computers").setOngoing(true).build()
        if (Build.VERSION.SDK_INT >= 34) startForeground(1, n, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(1, n)
        scope.coroutineContext.cancelChildren()
        scope.launch { app.repo.hosts.collect { h -> if (h.isEmpty()) stopSelf() else app.hub.sync(h) } }
        scope.launch { while (isActive) { delay(500); app.hub.sweepExpired() } }
        return START_STICKY
    }
    override fun onDestroy() { scope.cancel(); super.onDestroy() }
    companion object { fun start(ctx: Context) = ctx.startForegroundService(Intent(ctx, ConnectionService::class.java)) }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        if (i.action == Intent.ACTION_BOOT_COMPLETED && (ctx.applicationContext as PhoneKeyApp).repo.hosts.value.isNotEmpty())
            runCatching { ConnectionService.start(ctx) }
    }
}
