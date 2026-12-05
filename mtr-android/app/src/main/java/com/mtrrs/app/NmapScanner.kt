package com.mtrrs.app

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.net.SocketTimeoutException
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class NmapPortResult(
    val port: Int,
    val state: String, // "open", "closed", "filtered", "open|filtered"
    val service: String,
    val version: String,
    val latencyMs: Double,
    val proto: String = "tcp",
    val reason: String = "",
    val scriptNotes: List<String> = emptyList()
)

data class NmapHostResult(
    val target: String,
    val ip: String,
    val isUp: Boolean,
    val latencyMs: Double?,
    val ports: List<NmapPortResult>,
    val closedCount: Int,
    val filteredCount: Int,
    val osGuess: String? = null
)

data class NmapReport(
    val ok: Boolean = true,
    val error: String = "",
    val hosts: List<NmapHostResult> = emptyList(),
    val elapsedSecs: Double = 0.0,
    val cancelled: Boolean = false,
    val formatted: String = ""
)

data class NmapParams(
    val target: String,
    val portSpec: String = "top100",
    val pingScan: Boolean = false,
    val serviceVersion: Boolean = true,
    val openOnly: Boolean = false,
    val scanUdp: Boolean = false,
    val scriptScan: Boolean = false,
    val osDetect: Boolean = false,
    val showReason: Boolean = true,
    val timeoutMs: Int = 500,
    val threads: Int = 48
)

object NmapScanner {
    val TOP_PORTS: List<Pair<Int, String>> = listOf(
        21 to "ftp", 22 to "ssh", 23 to "telnet", 25 to "smtp", 53 to "domain",
        80 to "http", 81 to "http-alt", 88 to "kerberos", 110 to "pop3", 111 to "rpcbind",
        123 to "ntp", 135 to "msrpc", 139 to "netbios-ssn", 143 to "imap", 161 to "snmp",
        179 to "bgp", 389 to "ldap", 443 to "https", 445 to "microsoft-ds", 465 to "smtps",
        514 to "shell", 548 to "afp", 554 to "rtsp", 587 to "submission", 631 to "ipp",
        636 to "ldaps", 873 to "rsync", 993 to "imaps", 995 to "pop3s", 1080 to "socks",
        1194 to "openvpn", 1433 to "ms-sql-s", 1521 to "oracle", 1883 to "mqtt", 2049 to "nfs",
        2222 to "ssh-alt", 2375 to "docker", 3000 to "http-alt", 3128 to "squid-http", 3306 to "mysql",
        3389 to "ms-wbt-server", 5000 to "upnp", 5060 to "sip", 5432 to "postgresql", 5555 to "adb",
        5672 to "amqp", 5900 to "vnc", 6379 to "redis", 6443 to "k8s-api", 6667 to "irc",
        8000 to "http-alt", 8008 to "http-alt", 8080 to "http-proxy", 8081 to "http-alt", 8291 to "winbox",
        8443 to "https-alt", 8888 to "http-alt", 9000 to "cslistener", 9090 to "zeus-admin", 9092 to "kafka",
        9100 to "jetdirect", 9200 to "elasticsearch", 11211 to "memcache", 15672 to "rabbitmq-mgmt", 27017 to "mongodb"
    )

    private val SERVICE_MAP: Map<Int, String> = TOP_PORTS.toMap()

    fun serviceName(port: Int): String = SERVICE_MAP[port] ?: "unknown"

    private fun parsePorts(spec: String): List<Int> {
        val t = spec.trim().lowercase(Locale.US)
        if (t.isEmpty() || t == "top100") return TOP_PORTS.map { it.first }
        if (t == "fast" || t == "top30" || t == "-f") return TOP_PORTS.take(30).map { it.first }
        val out = sortedSetOf<Int>()
        for (part in t.split(',')) {
            val p = part.trim()
            if (p.isEmpty()) continue
            if (p.contains('-')) {
                val (a, b) = p.split('-', limit = 2)
                val start = a.trim().toIntOrNull() ?: 1
                val end = b.trim().toIntOrNull() ?: 1024
                require(start in 1..65535 && end in 1..65535 && start <= end) { "Rentang port tidak valid: $p" }
                for (port in start..end) out.add(port)
            } else {
                val port = p.toIntOrNull() ?: throw IllegalArgumentException("Port tidak valid: $p")
                require(port in 1..65535) { "Port di luar rentang: $p" }
                out.add(port)
            }
        }
        require(out.isNotEmpty()) { "Daftar port kosong" }
        return out.toList()
    }

    private fun ipv4ToInt(addr: Inet4Address): Long {
        val b = addr.address
        return ((b[0].toLong() and 0xFF) shl 24) or
            ((b[1].toLong() and 0xFF) shl 16) or
            ((b[2].toLong() and 0xFF) shl 8) or
            (b[3].toLong() and 0xFF)
    }

    private fun intToIpv4(v: Long): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

    private fun expandTargets(raw: String): List<Pair<String, String>> {
        val out = mutableListOf<Pair<String, String>>()
        val seen = linkedSetOf<String>()
        for (tok in raw.split(',', ' ').map { it.trim() }.filter { it.isNotEmpty() }) {
            if (tok.contains('/')) {
                val (ipPart, prefStr) = tok.split('/', limit = 2)
                val pref = prefStr.toIntOrNull() ?: throw IllegalArgumentException("CIDR tidak valid: $tok")
                require(pref in 22..32) { "CIDR harus antara /22 sampai /32" }
                val base = InetAddress.getByName(ipPart) as? Inet4Address
                    ?: throw IllegalArgumentException("CIDR hanya mendukung IPv4: $tok")
                val mask = if (pref == 0) 0L else (0xFFFFFFFFL shl (32 - pref)) and 0xFFFFFFFFL
                val net = ipv4ToInt(base) and mask
                val count = 1L shl (32 - pref)
                val startI = if (pref <= 30) 1L else 0L
                val endI = if (pref <= 30) count - 1 else count
                for (i in startI until endI) {
                    val ip = intToIpv4(net + i)
                    if (seen.add(ip)) out.add(ip to ip)
                }
            } else if (tok.contains('-') && tok.count { it == '.' } == 3) {
                val idx = tok.lastIndexOf('.')
                val prefix3 = tok.substring(0, idx)
                val (aS, bS) = tok.substring(idx + 1).split('-', limit = 2)
                val a = aS.toIntOrNull()
                val b = bS.toIntOrNull()
                if (a != null && b != null && a in 0..255 && b in 0..255 && a <= b) {
                    for (oct in a..b) {
                        val ip = "$prefix3.$oct"
                        if (seen.add(ip)) out.add(ip to ip)
                    }
                } else {
                    val ip = InetAddress.getByName(tok).hostAddress ?: tok
                    if (seen.add(ip)) out.add(tok to ip)
                }
            } else {
                val ip = InetAddress.getByName(tok).hostAddress ?: tok
                if (seen.add(ip)) out.add(tok to ip)
            }
        }
        require(out.isNotEmpty()) { "Target tidak boleh kosong" }
        return out
    }

    private fun grabBanner(sock: Socket, port: Int, hostHint: String): String {
        return try {
            sock.soTimeout = 650
            val speakFirst = port in setOf(21, 22, 25, 110, 143, 587, 3306, 5900, 6667)
            val inp = sock.getInputStream()
            val buf = ByteArray(512)
            if (speakFirst) {
                val n = inp.read(buf)
                if (n > 0) return cleanBanner(String(buf, 0, n, Charsets.UTF_8))
            }
            val probe = when (port) {
                80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200 ->
                    "HEAD / HTTP/1.0\r\nHost: $hostHint\r\nConnection: close\r\n\r\n"
                6379 -> "PING\r\n"
                else -> if (!speakFirst) "\r\n" else null
            }
            if (probe != null) {
                sock.getOutputStream().write(probe.toByteArray(Charsets.UTF_8))
                sock.getOutputStream().flush()
                val reader = BufferedReader(InputStreamReader(inp))
                val lines = mutableListOf<String>()
                var line = reader.readLine()
                while (line != null && lines.size < 12) {
                    lines.add(line)
                    if (line.isEmpty()) break
                    line = reader.readLine()
                }
                if (lines.isNotEmpty()) {
                    if (lines[0].startsWith("HTTP/")) {
                        val srv = lines.firstOrNull { it.startsWith("Server:", ignoreCase = true) }
                            ?.substringAfter(':')?.trim()
                        return if (!srv.isNullOrEmpty()) "$srv (${lines[0]})" else lines[0].take(64)
                    }
                    return cleanBanner(lines[0])
                }
            }
            ""
        } catch (_: Exception) {
            ""
        }
    }

    private fun cleanBanner(s: String): String =
        s.lineSequence().firstOrNull().orEmpty()
            .filter { it.code in 32..126 }
            .take(64)
            .trim()

    private fun runBuiltinScripts(ip: String, port: Int, hostHint: String, banner: String, timeoutMs: Int): List<String> {
        val notes = mutableListOf<String>()
        if (banner.isNotEmpty()) {
            when (port) {
                21 -> notes.add("ftp-banner: $banner")
                22, 2222 -> notes.add("ssh-banner: $banner")
                25, 587 -> notes.add("smtp-banner: $banner")
                6379 -> notes.add("redis-info: $banner")
            }
        }
        val isHttp = port in setOf(80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090)
        if (isHttp) {
            try {
                Socket().use { s ->
                    s.connect(InetSocketAddress(ip, port), timeoutMs)
                    s.soTimeout = 700
                    val req = "GET / HTTP/1.0\r\nHost: $hostHint\r\nUser-Agent: mtr-rs-nmap\r\nConnection: close\r\n\r\n"
                    s.getOutputStream().write(req.toByteArray(Charsets.UTF_8))
                    s.getOutputStream().flush()
                    val buf = ByteArray(4096)
                    val n = s.getInputStream().read(buf)
                    if (n > 0) {
                        val body = String(buf, 0, n, Charsets.UTF_8)
                        val srvLine = body.lineSequence().firstOrNull { it.startsWith("Server:", ignoreCase = true) }
                            ?.substringAfter(':')?.trim()
                        if (!srvLine.isNullOrEmpty()) notes.add("http-server-header: $srvLine")
                        val m = Regex("<title[^>]*>([^<]{1,80})</title>", RegexOption.IGNORE_CASE).find(body)
                        val title = m?.groupValues?.getOrNull(1)?.replace(Regex("\\s+"), " ")?.trim()
                        if (!title.isNullOrEmpty()) notes.add("http-title: $title")
                    }
                }
            } catch (_: Exception) {
            }
        }
        return notes
    }

    private fun probeUdpPort(ip: String, port: Int, timeoutMs: Int): Triple<String, String, String> {
        // Returns (state, version, reason)
        return try {
            DatagramSocket().use { ds ->
                ds.soTimeout = timeoutMs.coerceAtMost(700)
                ds.connect(InetAddress.getByName(ip), port)
                val payload = when (port) {
                    53 -> byteArrayOf(
                        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x07, 'v'.code.toByte(), 'e'.code.toByte(), 'r'.code.toByte(), 's'.code.toByte(),
                        'i'.code.toByte(), 'o'.code.toByte(), 'n'.code.toByte(),
                        0x04, 'b'.code.toByte(), 'i'.code.toByte(), 'n'.code.toByte(), 'd'.code.toByte(),
                        0x00, 0x00, 0x10, 0x00, 0x03
                    )
                    123 -> ByteArray(48).also { it[0] = 0x1B }
                    else -> byteArrayOf(0x00, 0x00, 0x00, 0x00)
                }
                ds.send(DatagramPacket(payload, payload.size))
                val rx = ByteArray(512)
                val pkt = DatagramPacket(rx, rx.size)
                ds.receive(pkt)
                val info = when (port) {
                    53 -> "DNS UDP reply (${pkt.length}B)"
                    123 -> "NTP reply (${pkt.length}B)"
                    else -> "UDP reply (${pkt.length}B)"
                }
                Triple("open", info, "udp-response")
            }
        } catch (_: PortUnreachableException) {
            Triple("closed", "", "port-unreach")
        } catch (_: SocketTimeoutException) {
            Triple("open|filtered", "", "no-response")
        } catch (_: Exception) {
            Triple("filtered", "", "no-response")
        }
    }

    private fun guessOsFromPorts(ports: List<NmapPortResult>): String? {
        val openPorts = ports.filter { it.state == "open" }.map { it.port }.toSet()
        val banners = ports.joinToString(" ") { it.version + " " + it.scriptNotes.joinToString(" ") }.lowercase(Locale.US)
        return when {
            banners.contains("ubuntu") -> "Linux (Ubuntu)"
            banners.contains("debian") -> "Linux (Debian)"
            banners.contains("centos") || banners.contains("red hat") -> "Linux (RHEL/CentOS)"
            banners.contains("mikrotik") || 8291 in openPorts -> "MikroTik RouterOS"
            banners.contains("iis") || banners.contains("microsoft") || (445 in openPorts && 3389 in openPorts) -> "Microsoft Windows"
            135 in openPorts && 445 in openPorts -> "Microsoft Windows (SMB/RPC)"
            548 in openPorts -> "Apple macOS"
            5555 in openPorts -> "Android (ADB)"
            22 in openPorts && banners.contains("openssh") -> "Linux / Unix (OpenSSH)"
            22 in openPorts -> "Linux / Unix-like"
            openPorts.isNotEmpty() -> "Generic Network Device / Server"
            else -> null
        }
    }

    fun scan(
        params: NmapParams,
        cancelFlag: AtomicBoolean,
        onProgress: (done: Int, total: Int) -> Unit
    ): NmapReport {
        val t0 = System.currentTimeMillis()
        val ts = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US).format(Date())
        return try {
            val targets = expandTargets(params.target)
            val ports = if (params.pingScan) emptyList() else parsePorts(params.portSpec)
            val totalWork = if (params.pingScan) targets.size else targets.size * ports.size
            val done = AtomicInteger(0)
            onProgress(0, totalWork.coerceAtLeast(1))

            val pool = Executors.newFixedThreadPool(params.threads.coerceIn(4, 64))
            val hostResults = mutableListOf<NmapHostResult>()

            try {
                if (params.pingScan) {
                    val map = ConcurrentHashMap<Int, NmapHostResult>()
                    val futures = targets.mapIndexed { idx, (label, ip) ->
                        pool.submit {
                            if (cancelFlag.get()) return@submit
                            var up = false
                            var lat: Double? = null
                            for (p in listOf(80, 443, 22, 53, 445, 8080)) {
                                if (cancelFlag.get()) break
                                val s0 = System.nanoTime()
                                try {
                                    Socket().use { sock ->
                                        sock.connect(InetSocketAddress(ip, p), params.timeoutMs.coerceAtMost(450))
                                    }
                                    up = true
                                    lat = (System.nanoTime() - s0) / 1_000_000.0
                                    break
                                } catch (_: ConnectException) {
                                    up = true
                                    lat = (System.nanoTime() - s0) / 1_000_000.0
                                    break
                                } catch (_: Exception) {
                                }
                            }
                            map[idx] = NmapHostResult(label, ip, up, lat, emptyList(), 0, 0)
                            onProgress(done.incrementAndGet(), totalWork.coerceAtLeast(1))
                        }
                    }
                    futures.forEach { it.get() }
                    for (i in targets.indices) map[i]?.let { hostResults.add(it) }
                } else {
                    val showAllSmall = ports.size <= 20 && !params.openOnly
                    for ((label, ip) in targets) {
                        if (cancelFlag.get()) break
                        val found = ConcurrentHashMap<Int, NmapPortResult>()
                        val closed = AtomicInteger(0)
                        val filtered = AtomicInteger(0)
                        val bestUs = AtomicInteger(Int.MAX_VALUE)

                        val futures = ports.map { port ->
                            pool.submit {
                                if (cancelFlag.get()) return@submit
                                val s0 = System.nanoTime()
                                if (params.scanUdp) {
                                    val (st, ver, rsn) = probeUdpPort(ip, port, params.timeoutMs)
                                    val ms = (System.nanoTime() - s0) / 1_000_000.0
                                    if (st == "open") {
                                        bestUs.accumulateAndGet((ms * 1000).toInt().coerceAtLeast(1), ::minOf)
                                        found[port] = NmapPortResult(port, st, serviceName(port), ver, ms, "udp", rsn)
                                    } else if (st == "closed") {
                                        bestUs.accumulateAndGet((ms * 1000).toInt().coerceAtLeast(1), ::minOf)
                                        if (showAllSmall) {
                                            found[port] = NmapPortResult(port, st, serviceName(port), "", ms, "udp", rsn)
                                        } else closed.incrementAndGet()
                                    } else {
                                        if (showAllSmall) {
                                            found[port] = NmapPortResult(port, st, serviceName(port), "", ms, "udp", rsn)
                                        } else filtered.incrementAndGet()
                                    }
                                } else {
                                    try {
                                        Socket().use { sock ->
                                            sock.connect(InetSocketAddress(ip, port), params.timeoutMs)
                                            val ms = (System.nanoTime() - s0) / 1_000_000.0
                                            bestUs.accumulateAndGet((ms * 1000).toInt().coerceAtLeast(1), ::minOf)
                                            val ver = if (params.serviceVersion) grabBanner(sock, port, label) else ""
                                            val notes = if (params.scriptScan) runBuiltinScripts(ip, port, label, ver, params.timeoutMs) else emptyList()
                                            found[port] = NmapPortResult(port, "open", serviceName(port), ver, ms, "tcp", "syn-ack", notes)
                                        }
                                    } catch (_: ConnectException) {
                                        val ms = (System.nanoTime() - s0) / 1_000_000.0
                                        bestUs.accumulateAndGet((ms * 1000).toInt().coerceAtLeast(1), ::minOf)
                                        if (showAllSmall) {
                                            found[port] = NmapPortResult(port, "closed", serviceName(port), "", ms, "tcp", "conn-refused")
                                        } else {
                                            closed.incrementAndGet()
                                        }
                                    } catch (_: Exception) {
                                        val ms = (System.nanoTime() - s0) / 1_000_000.0
                                        if (showAllSmall) {
                                            found[port] = NmapPortResult(port, "filtered", serviceName(port), "", ms, "tcp", "no-response")
                                        } else {
                                            filtered.incrementAndGet()
                                        }
                                    }
                                }
                                onProgress(done.incrementAndGet(), totalWork.coerceAtLeast(1))
                            }
                        }
                        futures.forEach { it.get() }
                        val sorted = found.values.sortedBy { it.port }
                        val bUs = bestUs.get()
                        val isUp = bUs != Int.MAX_VALUE || sorted.any { it.state != "filtered" }
                        val osGuess = if (params.osDetect && isUp) guessOsFromPorts(sorted) else null
                        hostResults.add(
                            NmapHostResult(
                                target = label,
                                ip = ip,
                                isUp = isUp,
                                latencyMs = if (bUs != Int.MAX_VALUE) bUs / 1000.0 else null,
                                ports = sorted,
                                closedCount = closed.get(),
                                filteredCount = filtered.get(),
                                osGuess = osGuess
                            )
                        )
                    }
                }
            } finally {
                pool.shutdownNow()
            }

            val elapsed = (System.currentTimeMillis() - t0) / 1000.0
            val upCount = hostResults.count { it.isUp }
            val protoTag = if (params.scanUdp) "udp" else "tcp"
            val formatted = buildString {
                append("Starting mtr-rs nmap at $ts\n")
                for (h in hostResults) {
                    if (params.pingScan && !h.isUp) continue
                    val title = if (h.target != h.ip) "${h.target} (${h.ip})" else h.ip
                    append("Nmap scan report for $title\n")
                    if (h.isUp) {
                        if (h.latencyMs != null) {
                            append(String.format(Locale.US, "Host is up (%.4fs latency).\n", h.latencyMs / 1000.0))
                        } else {
                            append("Host is up.\n")
                        }
                    } else {
                        append("Host seems down.\n\n")
                        continue
                    }
                    if (!params.pingScan) {
                        if (h.closedCount > 0 || h.filteredCount > 0) {
                            append("Not shown: ${h.closedCount} closed, ${h.filteredCount} filtered $protoTag ports\n")
                        }
                        if (h.ports.isNotEmpty()) {
                            if (params.showReason) {
                                append("PORT       STATE          SERVICE        REASON         VERSION\n")
                            } else {
                                append("PORT       STATE          SERVICE          VERSION\n")
                            }
                            for (p in h.ports) {
                                if (params.openOnly && p.state != "open") continue
                                if (params.showReason) {
                                    append(String.format(Locale.US, "%-10s %-14s %-14s %-14s %s\n", "${p.port}/${p.proto}", p.state, p.service, p.reason, p.version))
                                } else {
                                    append(String.format(Locale.US, "%-10s %-14s %-16s %s\n", "${p.port}/${p.proto}", p.state, p.service, p.version))
                                }
                                for (note in p.scriptNotes) {
                                    append("|_ $note\n")
                                }
                            }
                        }
                        if (!h.osGuess.isNullOrEmpty()) {
                            append("OS details (heuristic): ${h.osGuess}\n")
                        }
                    }
                    append('\n')
                }
                append(String.format(Locale.US, "Nmap done: %d IP address(es) (%d up) scanned in %.2f seconds\n", hostResults.size, upCount, elapsed))
            }

            NmapReport(
                ok = true,
                hosts = hostResults,
                elapsedSecs = elapsed,
                cancelled = cancelFlag.get(),
                formatted = formatted
            )
        } catch (e: Exception) {
            NmapReport(ok = false, error = e.message ?: e.javaClass.simpleName)
        }
    }
}
