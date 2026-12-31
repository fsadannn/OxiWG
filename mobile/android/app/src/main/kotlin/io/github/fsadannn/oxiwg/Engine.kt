package io.github.fsadannn.oxiwg

/** The Rust engine (`crates/android`). Failures throw a RuntimeException with a message to show. */
object Engine {
    init {
        System.loadLibrary("oxiwg_android")
    }

    /** What a `.conf` asks of the system's VPN, as JSON. Throws if it isn't valid. */
    @JvmStatic external fun describe(conf: String): String

    /** Runs the tunnel on [tunFd], which it owns from then on. Looks names up: not on the UI thread. */
    @JvmStatic external fun start(tunFd: Int, conf: String, host: EngineHost)

    /** Waits for the engine's threads: not on the UI thread. */
    @JvmStatic external fun stop()

    @JvmStatic external fun networkChanged()

    /** The running tunnel's state and counters as JSON, or null without one. */
    @JvmStatic external fun status(): String?

    /** Starts writing the log to the file [path]. More calls do nothing. */
    @JvmStatic external fun initLogging(path: String)

    /** Adds a line to the log. */
    @JvmStatic external fun log(text: String)

    @JvmStatic external fun readLog(): String
}

/** What the engine needs from the app. Called on the engine's threads. */
interface EngineHost {
    /** Keeps the socket's traffic out of the VPN. */
    fun protect(socket: Int): Boolean

    /** An address of [host], looked up outside the VPN. */
    fun resolve(host: String): String?

    /** Must not wait for [Engine.stop]. */
    fun stateChanged(state: String)
}
