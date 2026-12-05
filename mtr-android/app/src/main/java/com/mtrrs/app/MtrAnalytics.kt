package com.mtrrs.app

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import java.io.File
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.NetworkInterface
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.abs

enum class AndroidLossDiag {
    CLEAN,
    RATE_LIMITED,
    ACTUAL_LOSS
}

data class HopExtraMetrics(
    val samples: List<Double?> = emptyList(),
    val emaMs: Double = 0.0,
    val jintMs: Double = 0.0,
    val javgMs: Double = 0.0,
    val jmaxMs: Double = 0.0,
    val lastSentSeen: Long = 0,
    val lastRecvSeen: Long = 0,
    val prevRtt: Double? = null,
    val jitterSum: Double = 0.0,
    val jitterCount: Long = 0
) {
    fun sparklineUnicode(width: Int = 24): String {
        val blocks = charArrayOf('▁', '▂', '▃', '▄', '▅', '▆', '▇', '█')
        val slice = if (samples.size > width) samples.takeLast(width) else samples
        if (slice.isEmpty()) return ""
        val valid = slice.filterNotNull()
        val maxV = (valid.maxOrNull() ?: 10.0).coerceAtLeast(10.0)
        val minV = valid.minOrNull() ?: 0.0
        val span = (maxV - minV).coerceAtLeast(1.0)
        return buildString(slice.size) {
            for (s in slice) {
                if (s == null) {
                    append('×')
                } else {
                    val idx = (((s - minV) / span).coerceIn(0.0, 1.0) * 7.0).toInt().coerceIn(0, 7)
                    append(blocks[idx])
                }
            }
        }
    }
}

class MtrMetricsTracker {
    private val map = mutableMapOf<Int, HopExtraMetrics>()
    private var lastTarget: String = ""
    private var lastCycles: Long = 0

    fun reset() {
        map.clear()
        lastCycles = 0
    }

    fun update(snapshot: MtrSnapshot): Map<Int, HopExtraMetrics> {
        if (snapshot.targetIp != lastTarget || snapshot.cycles < lastCycles) {
            map.clear()
            lastTarget = snapshot.targetIp
        }
        lastCycles = snapshot.cycles

        for (h in snapshot.hops) {
            val cur = map[h.ttl] ?: HopExtraMetrics()
            if (h.sent > cur.lastSentSeen) {
                val gotReply = h.received > cur.lastRecvSeen
                val nextSamples = (cur.samples + if (gotReply) h.lastMs else null).takeLast(60)
                var ema = cur.emaMs
                var jint = cur.jintMs
                var jsum = cur.jitterSum
                var jcnt = cur.jitterCount
                var jmax = cur.jmaxMs
                var prevRtt = cur.prevRtt

                if (gotReply && h.lastMs > 0.0) {
                    ema = if (ema == 0.0) h.lastMs else 0.25 * h.lastMs + 0.75 * ema
                    if (prevRtt != null) {
                        jint = abs(h.lastMs - prevRtt)
                        jsum += jint
                        jcnt += 1
                        if (jint > jmax) jmax = jint
                    }
                    prevRtt = h.lastMs
                }

                map[h.ttl] = HopExtraMetrics(
                    samples = nextSamples,
                    emaMs = ema,
                    jintMs = jint,
                    javgMs = if (jcnt > 0) jsum / jcnt else 0.0,
                    jmaxMs = jmax,
                    lastSentSeen = h.sent,
                    lastRecvSeen = h.received,
                    prevRtt = prevRtt,
                    jitterSum = jsum,
                    jitterCount = jcnt
                )
            }
        }
        return map.toMap()
    }
}

object MtrAnalytics {
    fun hopLatencyDelta(hops: List<HopRow>, idx: Int): Double? {
        val cur = hops.getOrNull(idx) ?: return null
        if (cur.waiting || cur.received == 0L) return null
        for (p in idx - 1 downTo 0) {
            val prev = hops[p]
            if (!prev.waiting && prev.received > 0L) {
                return cur.avgMs - prev.avgMs
            }
        }
        return null
    }

    fun diagnoseLoss(hops: List<HopRow>, idx: Int): AndroidLossDiag {
        val h = hops.getOrNull(idx) ?: return AndroidLossDiag.CLEAN
        if (h.sent < 3 || h.lossPct < 1.0) return AndroidLossDiag.CLEAN
        val lastResp = hops.indexOfLast { it.received > 0L }
        if (lastResp > idx) {
            val destLoss = hops[lastResp].lossPct
            if (destLoss < 5.0 && (h.lossPct - destLoss) >= 5.0) {
                return AndroidLossDiag.RATE_LIMITED
            }
        }
        return AndroidLossDiag.ACTUAL_LOSS
    }

    fun buildTextReport(snap: MtrSnapshot, extras: Map<Int, HopExtraMetrics>): String {
        val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US).format(Date())
        return buildString {
            append("Start: $ts  [mtr-rs Android | ${snap.localIp} -> ${snap.targetHost} (${snap.targetIp}) | ${snap.backend} | cycles: ${snap.cycles}]\n")
            append(String.format(Locale.US, "%-3s %-9s %-24s %6s %4s %6s %6s %6s %6s %6s %6s %6s  %s\n",
                "#", "ASN", "HOST", "Loss%", "Snt", "Last", "Avg", "EMA", "Best", "Wrst", "Javg", "Jmax", "SPARK"))
            for (h in snap.hops) {
                val ex = extras[h.ttl] ?: HopExtraMetrics()
                append(String.format(Locale.US, "%2d. %-9s %-24s %5.1f%% %4d %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f %6.1f  %s\n",
                    h.ttl, h.asn ?: "???", h.host.take(24), h.lossPct, h.sent,
                    h.lastMs, h.avgMs, ex.emaMs, h.bestMs, h.worstMs, ex.javgMs, ex.jmaxMs, ex.sparklineUnicode(16)))
            }
        }
    }

    fun buildCsvReport(snap: MtrSnapshot, extras: Map<Int, HopExtraMetrics>): String = buildString {
        append("Hop,ASN,Host,IP,Loss%,Sent,Recv,Last_ms,Avg_ms,EMA_ms,Best_ms,Worst_ms,StDev_ms,Jint_ms,Javg_ms,Jmax_ms,Sparkline\n")
        for (h in snap.hops) {
            val ex = extras[h.ttl] ?: HopExtraMetrics()
            append("${h.ttl},${h.asn ?: "???"},\"${h.host.replace("\"", "\"\"")}\",${h.ip ?: ""},${"%.1f".format(Locale.US, h.lossPct)},${h.sent},${h.received},${"%.2f".format(Locale.US, h.lastMs)},${"%.2f".format(Locale.US, h.avgMs)},${"%.2f".format(Locale.US, ex.emaMs)},${"%.2f".format(Locale.US, h.bestMs)},${"%.2f".format(Locale.US, h.worstMs)},${"%.2f".format(Locale.US, h.stdevMs)},${"%.2f".format(Locale.US, ex.jintMs)},${"%.2f".format(Locale.US, ex.javgMs)},${"%.2f".format(Locale.US, ex.jmaxMs)},\"${ex.sparklineUnicode(20)}\"\n")
        }
    }

    fun buildJsonReport(snap: MtrSnapshot, extras: Map<Int, HopExtraMetrics>): String = buildString {
        append("{\n")
        append("  \"tool\": \"mtr-rs Android\",\n")
        append("  \"target_host\": \"${snap.targetHost}\",\n")
        append("  \"target_ip\": \"${snap.targetIp}\",\n")
        append("  \"backend\": \"${snap.backend}\",\n")
        append("  \"cycles\": ${snap.cycles},\n")
        append("  \"hops\": [\n")
        snap.hops.forEachIndexed { idx, h ->
            val ex = extras[h.ttl] ?: HopExtraMetrics()
            val comma = if (idx + 1 < snap.hops.size) "," else ""
            append("    {\"ttl\":${h.ttl},\"asn\":\"${h.asn ?: "???"}\",\"host\":\"${h.host.replace("\"", "\\\"")}\",\"ip\":\"${h.ip ?: ""}\",\"loss_pct\":${"%.2f".format(Locale.US, h.lossPct)},\"sent\":${h.sent},\"recv\":${h.received},\"last_ms\":${"%.2f".format(Locale.US, h.lastMs)},\"avg_ms\":${"%.2f".format(Locale.US, h.avgMs)},\"ema_ms\":${"%.2f".format(Locale.US, ex.emaMs)},\"jint_ms\":${"%.2f".format(Locale.US, ex.jintMs)},\"javg_ms\":${"%.2f".format(Locale.US, ex.javgMs)},\"jmax_ms\":${"%.2f".format(Locale.US, ex.jmaxMs)},\"sparkline\":\"${ex.sparklineUnicode(20)}\"}$comma\n")
        }
        append("  ]\n}\n")
    }

    fun buildHtmlReport(snap: MtrSnapshot, extras: Map<Int, HopExtraMetrics>): String {
        val rows = buildString {
            for (h in snap.hops) {
                val ex = extras[h.ttl] ?: HopExtraMetrics()
                val cls = when {
                    h.lossPct >= 50.0 -> "bad"
                    h.lossPct > 0.0 -> "warn"
                    else -> "good"
                }
                append("<tr><td>${h.ttl}</td><td>${h.asn ?: "???"}</td><td>${h.host}</td><td class=\"$cls\">${"%.1f".format(Locale.US, h.lossPct)}%</td><td>${h.sent}</td><td>${"%.1f".format(Locale.US, h.avgMs)}</td><td>${"%.1f".format(Locale.US, ex.emaMs)}</td><td>${"%.1f".format(Locale.US, ex.javgMs)}</td><td>${"%.1f".format(Locale.US, ex.jmaxMs)}</td><td>${ex.sparklineUnicode(20)}</td></tr>\n")
            }
        }
        return """<!DOCTYPE html><html><head><meta charset="utf-8"><title>mtr-rs Report ${snap.targetHost}</title>
<style>body{font-family:sans-serif;background:#16181f;color:#eaecef;padding:16px}table{width:100%;border-collapse:collapse;font-family:monospace;font-size:13px}th,td{padding:6px;border-bottom:1px solid #2e3342;text-align:left}.good{color:#50fa7b}.warn{color:#f1fa8c}.bad{color:#ff5555}</style></head>
<body><h2>mtr-rs Report — ${snap.targetHost} (${snap.targetIp})</h2>
<p>Backend: ${snap.backend} | Cycles: ${snap.cycles}</p>
<table><tr><th>#</th><th>ASN</th><th>Host</th><th>Loss%</th><th>Snt</th><th>Avg</th><th>EMA</th><th>Javg</th><th>Jmax</th><th>Sparkline</th></tr>$rows</table></body></html>"""
    }

    fun shareText(ctx: Context, subject: String, content: String) {
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, subject)
            putExtra(Intent.EXTRA_TEXT, content)
        }
        ctx.startActivity(Intent.createChooser(intent, subject))
    }

    fun saveRecord(ctx: Context, snap: MtrSnapshot, extras: Map<Int, HopExtraMetrics>): String {
        val file = File(ctx.filesDir, "mtr-last-record.json")
        file.writeText(buildJsonReport(snap, extras))
        return file.name
    }

    fun hasRecord(ctx: Context): Boolean = File(ctx.filesDir, "mtr-last-record.json").exists()

    fun loadReplay(ctx: Context): Pair<MtrSnapshot, Map<Int, HopExtraMetrics>>? {
        val file = File(ctx.filesDir, "mtr-last-record.json")
        if (!file.exists()) return null
        return try {
            val obj = org.json.JSONObject(file.readText())
            val arr = obj.optJSONArray("hops")
            val hops = mutableListOf<HopRow>()
            val extras = mutableMapOf<Int, HopExtraMetrics>()
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val h = arr.getJSONObject(i)
                    val ttl = h.optInt("ttl")
                    hops.add(
                        HopRow(
                            ttl = ttl,
                            ip = h.optString("ip").ifEmpty { null },
                            host = h.optString("host", "???"),
                            asn = h.optString("asn").ifEmpty { null },
                            lossPct = h.optDouble("loss_pct", 0.0),
                            sent = h.optLong("sent", 0),
                            received = h.optLong("recv", 0),
                            lastMs = h.optDouble("last_ms", 0.0),
                            avgMs = h.optDouble("avg_ms", 0.0),
                            bestMs = h.optDouble("last_ms", 0.0),
                            worstMs = h.optDouble("avg_ms", 0.0),
                            stdevMs = 0.0,
                            waiting = false
                        )
                    )
                    extras[ttl] = HopExtraMetrics(
                        emaMs = h.optDouble("ema_ms", 0.0),
                        jintMs = h.optDouble("jint_ms", 0.0),
                        javgMs = h.optDouble("javg_ms", 0.0),
                        jmaxMs = h.optDouble("jmax_ms", 0.0)
                    )
                }
            }
            MtrSnapshot(
                running = false,
                paused = false,
                backend = "replay(${obj.optString("backend", "recorded")})",
                targetHost = obj.optString("target_host", "unknown"),
                targetIp = obj.optString("target_ip", ""),
                localIp = "offline",
                cycles = obj.optLong("cycles", 0),
                hops = hops
            ) to extras
        } catch (_: Exception) {
            null
        }
    }

    fun getNetworkSummary(ctx: Context): String {
        return try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            val net = cm?.activeNetwork
            val caps = if (net != null) cm.getNetworkCapabilities(net) else null
            when {
                caps == null -> "Offline"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> {
                    val down = caps.linkDownstreamBandwidthKbps / 1000
                    "Wi-Fi (${down} Mbps)"
                }
                caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
                caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
                else -> "Connected"
            }
        } catch (_: Exception) {
            "Unknown"
        }
    }

    fun runDoctor(ctx: Context, target: String): String = buildString {
        append("=== mtr-rs Doctor (Android Self-Check) ===\n")
        append("Device        : ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE} / API ${Build.VERSION.SDK_INT})\n")
        append("Native Core   : ${if (MtrBridge.isReady()) "OK (libmtr_core.so loaded)" else "ERROR (${MtrBridge.initError()})"}\n")
        append("Active Link   : ${getNetworkSummary(ctx)}\n")

        // Local IPs
        val localIps = mutableListOf<String>()
        try {
            val nis = NetworkInterface.getNetworkInterfaces()
            while (nis != null && nis.hasMoreElements()) {
                val ni = nis.nextElement()
                if (!ni.isUp || ni.isLoopback) continue
                for (ia in ni.interfaceAddresses) {
                    val a = ia.address ?: continue
                    if (a is Inet4Address) localIps.add("${ni.name}: ${a.hostAddress}")
                }
            }
        } catch (_: Exception) {
        }
        append("Local IPv4    : ${localIps.joinToString(", ").ifEmpty { "-" }}\n")

        val t = target.trim().ifEmpty { "1.1.1.1" }
        append("\n--- Target Check: $t ---\n")
        val t0 = System.nanoTime()
        try {
            val addrs = InetAddress.getAllByName(t)
            val ms = (System.nanoTime() - t0) / 1_000_000.0
            val v4 = addrs.filterIsInstance<Inet4Address>().mapNotNull { it.hostAddress }
            val v6 = addrs.filterIsInstance<Inet6Address>().mapNotNull { it.hostAddress }
            append(String.format(Locale.US, "DNS Resolve   : OK (%.1f ms)\n", ms))
            if (v4.isNotEmpty()) append("  IPv4 (A)    : ${v4.joinToString(", ")}\n")
            if (v6.isNotEmpty()) append("  IPv6 (AAAA) : ${v6.joinToString(", ")}\n")
        } catch (e: Exception) {
            append("DNS Resolve   : GAGAL (${e.message})\n")
        }
        append("\nStatus        : Self-check selesai (0 paket ICMP dikirim).\n")
    }
}
