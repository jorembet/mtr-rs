package com.mtrrs.app

import org.json.JSONObject

data class HopRow(
    val ttl: Int,
    val ip: String?,
    val host: String,
    val asn: String?,
    val lossPct: Double,
    val sent: Long,
    val received: Long,
    val lastMs: Double,
    val avgMs: Double,
    val bestMs: Double,
    val worstMs: Double,
    val stdevMs: Double,
    val waiting: Boolean
)

data class MtrSnapshot(
    val running: Boolean = false,
    val paused: Boolean = false,
    val backend: String = "",
    val targetHost: String = "",
    val targetIp: String = "",
    val localIp: String = "",
    val cycles: Long = 0,
    val hops: List<HopRow> = emptyList()
)

object MtrBridge {
    private var loaded = false
    private var loadError: String? = null

    init {
        try {
            System.loadLibrary("mtr_core")
            loaded = true
        } catch (t: UnsatisfiedLinkError) {
            loadError = "Native library libmtr_core.so belum terpasang di APK (${t.message})"
        }
    }

    fun isReady(): Boolean = loaded
    fun initError(): String? = loadError

    private external fun nativeStart(
        target: String,
        ipMode: Int,
        maxTtl: Int,
        resolveDns: Boolean,
        showIps: Boolean,
        showAsn: Boolean
    ): String

    private external fun nativeStop()
    private external fun nativeReset()
    private external fun nativeTogglePause()
    private external fun nativeSetFlags(resolveDns: Boolean, showIps: Boolean, showAsn: Boolean)
    private external fun nativeGetSnapshotJson(): String

    fun start(
        target: String,
        ipMode: Int,
        maxTtl: Int = 30,
        resolveDns: Boolean = true,
        showIps: Boolean = false,
        showAsn: Boolean = true
    ): String {
        if (!loaded) return loadError ?: "Native library not loaded"
        return nativeStart(target, ipMode, maxTtl, resolveDns, showIps, showAsn)
    }

    fun stop() {
        if (loaded) nativeStop()
    }

    fun reset() {
        if (loaded) nativeReset()
    }

    fun togglePause() {
        if (loaded) nativeTogglePause()
    }

    fun setFlags(resolveDns: Boolean, showIps: Boolean, showAsn: Boolean) {
        if (loaded) nativeSetFlags(resolveDns, showIps, showAsn)
    }

    fun digQuery(params: DigQueryParams): DigResult {
        return DnsClient.execute(params)
    }

    fun getSnapshot(): MtrSnapshot {
        if (!loaded) return MtrSnapshot()
        val raw = nativeGetSnapshotJson()
        if (raw.isBlank() || raw == "{}") return MtrSnapshot()
        return try {
            val obj = JSONObject(raw)
            val arr = obj.optJSONArray("hops")
            val hops = mutableListOf<HopRow>()
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val h = arr.getJSONObject(i)
                    hops.add(
                        HopRow(
                            ttl = h.optInt("ttl"),
                            ip = if (h.isNull("ip")) null else h.optString("ip"),
                            host = h.optString("host", "(waiting for reply)"),
                            asn = if (h.isNull("asn")) null else h.optString("asn"),
                            lossPct = h.optDouble("loss_pct", 0.0),
                            sent = h.optLong("sent", 0),
                            received = h.optLong("received", 0),
                            lastMs = h.optDouble("last_ms", 0.0),
                            avgMs = h.optDouble("avg_ms", 0.0),
                            bestMs = h.optDouble("best_ms", 0.0),
                            worstMs = h.optDouble("worst_ms", 0.0),
                            stdevMs = h.optDouble("stdev_ms", 0.0),
                            waiting = h.optBoolean("waiting", true)
                        )
                    )
                }
            }
            MtrSnapshot(
                running = obj.optBoolean("running", false),
                paused = obj.optBoolean("paused", false),
                backend = obj.optString("backend", ""),
                targetHost = obj.optString("target_host", ""),
                targetIp = obj.optString("target_ip", ""),
                localIp = obj.optString("local_ip", ""),
                cycles = obj.optLong("cycles", 0),
                hops = hops
            )
        } catch (_: Exception) {
            MtrSnapshot()
        }
    }
}
