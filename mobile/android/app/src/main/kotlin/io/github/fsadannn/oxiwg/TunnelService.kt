package io.github.fsadannn.oxiwg

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.SystemClock
import android.system.OsConstants
import android.text.format.DateFormat
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.util.Date
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Keeps the tunnel up, with or without the app's window. Flutter never runs here.
 *
 * Connecting and disconnecting happen one after the other on [worker]: both take a while.
 */
class TunnelService : VpnService(), EngineHost {
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val notifications by lazy { getSystemService(NotificationManager::class.java) }
    private val workerThread = HandlerThread("oxiwg-service").apply { start() }
    private val worker = Handler(workerThread.looper)

    /** The network the phone uses under the VPN. */
    @Volatile private var network: Network? = null

    /** The network the engine last started on. Only [worker] uses it, and [networkCallback]. */
    private var engineNetwork: Network? = null
    private var engineTransport: String? = null
    private var engineRunning = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var testLog: TestLog? = null

    /** The first answer of the server in this connection. */
    @Volatile private var connectedAt: Date? = null

    override fun onCreate() {
        super.onCreate()
        TestLog.open(this)
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        val origin = origin(intent)
        if (intent?.action == ACTION_DISCONNECT) {
            Engine.log("asked to disconnect from $origin")
            worker.post { disconnect(null) }
            return START_NOT_STICKY
        }
        Engine.log("asked to connect from $origin; ${version(this)}")
        showInForeground()
        worker.post { connect() }
        return START_STICKY
    }

    /** Who started the service, for the log. */
    private fun origin(intent: Intent?): String =
        when {
            intent == null -> "Android, after it was killed"
            intent.action == SERVICE_INTERFACE -> "Android's always-on VPN"
            else -> intent.getStringExtra(ORIGIN) ?: "somewhere unknown"
        }

    /** The user disconnected from Android's settings, or another VPN took over. */
    override fun onRevoke() {
        worker.post {
            disconnect("Android turned the VPN off, or another VPN app took over")
            revoked = true
        }
    }

    override fun onDestroy() {
        worker.post {
            tearDown()
            workerThread.quitSafely()
        }
        super.onDestroy()
    }

    /** Also changes over from the tunnel that is running to another one. */
    private fun connect() {
        val store = TunnelStore(this)
        val name = store.selected
        if (engineRunning && name == tunnel) {
            Engine.status()?.let { stateChanged(JSONObject(it).getString("state")) }
            return
        }
        state = "connecting"
        error = null
        revoked = false
        move = null
        connectedAt = null
        try {
            if (name == null) throw IllegalStateException("No tunnel imported yet")
            if (prepare(this) != null) throw IllegalStateException("Android hasn't allowed OxiWG to create a VPN")
            val conf = store.load(name)
            // The engine of the old tunnel goes on until the new one takes its place, so that
            // nothing goes around the VPN in between.
            finishMeasurement()
            tunnel = name
            notifications.notify(NOTIFICATION, notification())
            if (networkCallback == null) watchNetwork()
            val profile = JSONObject(Engine.describe(conf))
            val tun =
                builder(name, profile).establish()
                    ?: throw IllegalStateException("Android didn't create the VPN")
            engineNetwork = network
            engineTransport = transport(network)
            Engine.start(tun.detachFd(), conf, this)
            engineRunning = true
            measurement = Measurement(this)
            // Its DNS server is usually the closest thing behind the tunnel.
            val pingTarget = profile.getJSONArray("dns").strings().firstOrNull { ':' !in it } ?: "1.1.1.1"
            testLog = TestLog(this, worker, { network }, pingTarget).also(TestLog::start)
            followNetwork()
        } catch (e: Exception) {
            Log.w(TAG, "could not connect", e)
            Engine.log("could not connect: $e")
            disconnect(e.message ?: e.toString())
        }
    }

    private fun builder(
        name: String,
        profile: JSONObject,
    ): Builder {
        val b = Builder().setSession(name).setMtu(profile.getInt("mtu"))
        for ((address, prefix) in profile.getJSONArray("addresses").networks()) b.addAddress(address, prefix)
        for ((address, prefix) in profile.getJSONArray("routes").networks()) b.addRoute(address, prefix)
        for (server in profile.getJSONArray("dns").strings()) b.addDnsServer(server)
        for (domain in profile.getJSONArray("searchDomains").strings()) b.addSearchDomain(domain)
        // Android blocks an address family the VPN has nothing for. Right when the tunnel
        // carries everything of the other one (nothing goes around it), wrong when it doesn't.
        if (!profile.getBoolean("blockOtherFamily")) {
            b.allowFamily(OsConstants.AF_INET)
            b.allowFamily(OsConstants.AF_INET6)
        }
        // Metered or not, as the network underneath; the default is always metered.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) b.setMetered(false)
        return b.setConfigureIntent(openApp())
    }

    private fun disconnect(reason: String?) {
        reason?.let { Engine.log("disconnecting: $it") }
        tearDown()
        error = reason
        state = "disconnected"
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun tearDown() {
        finishMeasurement()
        networkCallback?.let(connectivity::unregisterNetworkCallback)
        networkCallback = null
        network = null
        offline = false
        Engine.stop()
    }

    private fun finishMeasurement() {
        testLog?.stop()
        testLog = null
        if (!engineRunning) return
        engineRunning = false
        rememberLockdown()
        val status = Engine.status()
        measurement?.finish(status)
        if (status != null && !JSONObject(status).isNull("handshakeAge")) {
            tunnel?.let(TunnelStore(this)::connectedNow)
        }
    }

    /** Android only answers while the VPN is up, and the window has to know it after disconnecting. */
    private fun rememberLockdown() {
        settings(this).edit().putBoolean(LOCKDOWN, lockdown).apply()
    }

    // Networks

    private fun watchNetwork() {
        val first = CountDownLatch(1)
        val callback =
            object : ConnectivityManager.NetworkCallback() {
                private var described = ""

                override fun onAvailable(available: Network) {
                    Engine.log("network available: $available")
                    network = available
                    offline = false
                    first.countDown()
                    worker.post(::updateNotification)
                    worker.post(::followNetwork)
                }

                override fun onCapabilitiesChanged(
                    changed: Network,
                    capabilities: NetworkCapabilities,
                ) {
                    // Also called for every change of signal or estimated speed.
                    val internet = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    val now = "$changed internet=$internet mobile=${
                        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    }"
                    if (now != described) Engine.log("network is $now")
                    described = now
                }

                override fun onLost(lost: Network) {
                    Engine.log("network lost: $lost")
                    if (network == lost) {
                        network = null
                        offline = true
                        worker.post(::updateNotification)
                    }
                }
            }
        // The app's own default network is the VPN itself, so ask for the best one that isn't.
        val request =
            NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            connectivity.registerBestMatchingNetworkCallback(request, callback, Handler(mainLooper))
        } else {
            connectivity.requestNetwork(request, callback)
        }
        networkCallback = callback
        // Comes at once unless the phone is offline; then the engine starts when it is back.
        first.await(1, TimeUnit.SECONDS)
        offline = network == null
    }

    /** Tells the engine if the phone moved to another network since it started. */
    private fun followNetwork() {
        val current = network ?: return
        if (!engineRunning || current == engineNetwork) return
        engineNetwork = current
        val now = transport(current)
        move = Move(engineTransport, now)
        engineTransport = now
        Engine.networkChanged()
    }

    /** As the window says it. */
    private fun transport(network: Network?): String? {
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return null
        return when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            else -> null
        }
    }

    // What the engine asks for

    override fun resolve(host: String): String? =
        try {
            // Without a network this would go through the VPN that isn't working yet.
            network?.getAllByName(host)?.firstOrNull()?.hostAddress?.substringBefore('%')
        } catch (e: Exception) {
            Log.w(TAG, "could not resolve the server", e)
            null
        }

    override fun stateChanged(state: String) {
        TunnelService.state = state
        // Also here, in case Android kills the app before it disconnects.
        if (state == "connected") {
            tunnel?.let(TunnelStore(this)::connectedNow)
            if (connectedAt == null) connectedAt = Date()
        }
        notifications.notify(NOTIFICATION, notification())
    }

    // Notification

    private fun showInForeground() {
        val channel = NotificationChannel(CHANNEL, "VPN status", NotificationManager.IMPORTANCE_LOW)
        channel.setShowBadge(false)
        notifications.createNotificationChannel(channel)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION, notification())
        }
    }

    /** On [worker], so it never comes back after disconnecting. */
    private fun updateNotification() {
        if (engineRunning) notifications.notify(NOTIFICATION, notification())
    }

    /** Only changes with the state: counters here would wake the phone up for nothing. */
    private fun notification(): Notification {
        val name = tunnel ?: TunnelStore(this).selected ?: "OxiWG"
        val since = connectedAt?.let { "Since ${DateFormat.getTimeFormat(this).format(it)}" }
        val (title, text) =
            when {
                offline -> "No internet" to "$name continues as soon as there is a network"
                state == "connected" -> "Connected to $name" to since
                state == "reconnecting" -> "Reconnecting to $name" to "The server stopped answering"
                state == "no_answer" -> "$name isn't answering" to "Still trying"
                else -> "Connecting to $name" to "Waiting for the server to answer"
            }
        val disconnect =
            PendingIntent.getService(
                this,
                1,
                Intent(this, TunnelService::class.java).setAction(ACTION_DISCONNECT).putExtra(ORIGIN, "the notification"),
                // Updates the one an older version of the app may have left.
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        val action = Notification.Action.Builder(null, "Disconnect", disconnect)
        // With the phone locked, only its owner can take the tunnel down.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) action.setAuthenticationRequired(true)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(0xFFD9783F.toInt())
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openApp())
            .setOngoing(true)
            .setShowWhen(false)
            .addAction(action.build())
            .build()
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    companion object {
        private const val TAG = "OxiWG"
        private const val CHANNEL = "status"
        private const val NOTIFICATION = 1
        private const val LOCKDOWN = "lockdown"
        private const val ORIGIN = "origin"
        private const val ACTION_DISCONNECT = "io.github.fsadannn.oxiwg.DISCONNECT"

        /** `disconnected`, or one of the engine's states. */
        @Volatile var state = "disconnected"
            private set(value) {
                field = value
                ConnectTile.refresh()
            }

        /** Why it is disconnected, if the user didn't ask for it. */
        @Volatile var error: String? = null
            private set

        /** Android, or the VPN of another app, disconnected it. */
        @Volatile var revoked = false
            private set

        /** "Block connections without VPN" is on, for this app. Any instance can answer it. */
        private val lockdown: Boolean
            get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && TunnelService().isLockdownEnabled

        /** Disconnected, what it was the last time the VPN was up: the user can have changed it. */
        fun lockdown(context: Context): Boolean =
            if (state == "disconnected") settings(context).getBoolean(LOCKDOWN, false) else lockdown

        fun settings(context: Context): SharedPreferences =
            context.getSharedPreferences("settings", Context.MODE_PRIVATE)

        /** The tunnel that is running, or the last one that did. */
        @Volatile var tunnel: String? = null
            private set

        /** There is no network under the tunnel. */
        @Volatile var offline = false
            private set

        /** The last change of network of this connection. */
        @Volatile var move: Move? = null
            private set

        fun renamed(
            from: String,
            to: String,
        ) {
            if (tunnel == from) tunnel = to
        }

        /** Of this connection, or of the last one. */
        @Volatile var measurement: Measurement? = null
            private set

        /** [from] goes to the log: "the app", for one. */
        fun connect(
            context: Context,
            from: String,
        ) {
            state = "connecting"
            context.startForegroundService(Intent(context, TunnelService::class.java).putExtra(ORIGIN, from))
        }

        fun disconnect(
            context: Context,
            from: String,
        ) {
            val intent = Intent(context, TunnelService::class.java).setAction(ACTION_DISCONNECT)
            context.startService(intent.putExtra(ORIGIN, from))
        }

        /** Of this app: the name and the build number. */
        @Suppress("DEPRECATION") // its replacement needs Android 9
        fun version(context: Context): String {
            val info = context.packageManager.getPackageInfo(context.packageName, 0)
            return "OxiWG ${info.versionName} (${info.versionCode})"
        }
    }
}

class Move(private val from: String?, private val to: String?) {
    private val at = SystemClock.elapsedRealtime()

    fun toMap() = mapOf("from" to from, "to" to to, "seconds" to (SystemClock.elapsedRealtime() - at) / 1000)
}

private fun JSONArray.strings(): List<String> = List(length(), ::getString)

private fun JSONArray.networks(): List<Pair<InetAddress, Int>> =
    strings().map {
        // Always addresses, so this never looks a name up.
        InetAddress.getByName(it.substringBefore('/')) to it.substringAfter('/').toInt()
    }
