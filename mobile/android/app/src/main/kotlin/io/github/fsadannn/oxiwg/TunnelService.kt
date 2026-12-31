package io.github.fsadannn.oxiwg

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.system.OsConstants
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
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
    private var engineRunning = false
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var testLog: TestLog? = null

    override fun onCreate() {
        super.onCreate()
        TestLog.open(this)
    }

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        if (intent?.action == ACTION_DISCONNECT) {
            worker.post { disconnect(null) }
            return START_NOT_STICKY
        }
        // From the app, from Android's "Always-on VPN", or restarted after being killed.
        showInForeground()
        worker.post { connect() }
        return START_STICKY
    }

    /** The user disconnected from Android's settings, or another VPN took over. */
    override fun onRevoke() {
        worker.post { disconnect("Android turned the VPN off, or another VPN app took over") }
    }

    override fun onDestroy() {
        worker.post {
            tearDown()
            workerThread.quitSafely()
        }
        super.onDestroy()
    }

    private fun connect() {
        if (engineRunning) return
        state = "connecting"
        error = null
        try {
            val store = TunnelStore(this)
            val conf = store.load() ?: throw IllegalStateException("No tunnel imported yet")
            if (prepare(this) != null) throw IllegalStateException("Android hasn't allowed OxiWG to create a VPN")
            watchNetwork()
            val profile = JSONObject(Engine.describe(conf))
            val tun =
                builder(store.name ?: "OxiWG", profile).establish()
                    ?: throw IllegalStateException("Android didn't create the VPN")
            engineNetwork = network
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
        testLog?.stop()
        testLog = null
        networkCallback?.let(connectivity::unregisterNetworkCallback)
        networkCallback = null
        network = null
        if (engineRunning) {
            measurement?.finish(Engine.status())
            engineRunning = false
        }
        Engine.stop()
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
                    first.countDown()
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
                    if (network == lost) network = null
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
    }

    /** Tells the engine if the phone moved to another network since it started. */
    private fun followNetwork() {
        val current = network ?: return
        if (!engineRunning || current == engineNetwork) return
        engineNetwork = current
        Engine.networkChanged()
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

    /** Only changes with the state: counters here would wake the phone up for nothing. */
    private fun notification(): Notification {
        val text =
            when (state) {
                "connected" -> "Connected"
                "reconnecting" -> "The server stopped answering. Reconnecting…"
                "no_answer" -> "The server isn't answering. Still trying…"
                else -> "Connecting…"
            }
        val disconnect =
            PendingIntent.getService(
                this,
                1,
                Intent(this, TunnelService::class.java).setAction(ACTION_DISCONNECT),
                PendingIntent.FLAG_IMMUTABLE,
            )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setColor(0xFFD9783F.toInt())
            .setContentTitle(TunnelStore(this).name ?: "OxiWG")
            .setContentText(text)
            .setContentIntent(openApp())
            .setOngoing(true)
            .setShowWhen(false)
            .addAction(Notification.Action.Builder(null, "Disconnect", disconnect).build())
            .build()
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    companion object {
        private const val TAG = "OxiWG"
        private const val CHANNEL = "status"
        private const val NOTIFICATION = 1
        private const val ACTION_DISCONNECT = "io.github.fsadannn.oxiwg.DISCONNECT"

        /** `disconnected`, or one of the engine's states. */
        @Volatile var state = "disconnected"
            private set

        /** Why it is disconnected, if the user didn't ask for it. */
        @Volatile var error: String? = null
            private set

        /** Of this connection, or of the last one. */
        @Volatile var measurement: Measurement? = null
            private set

        fun connect(context: Context) {
            state = "connecting"
            context.startForegroundService(Intent(context, TunnelService::class.java))
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, TunnelService::class.java).setAction(ACTION_DISCONNECT))
        }
    }
}

private fun JSONArray.strings(): List<String> = List(length(), ::getString)

private fun JSONArray.networks(): List<Pair<InetAddress, Int>> =
    strings().map {
        // Always addresses, so this never looks a name up.
        InetAddress.getByName(it.substringBefore('/')) to it.substringAfter('/').toInt()
    }
