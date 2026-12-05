package com.mtrrs.app

import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.math.BigInteger
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

// ============================================================================
// 1. SSL / TLS Analyzer
// ============================================================================

data class AndroidCertInfo(
    val subject: String,
    val issuer: String,
    val serialHex: String,
    val notBefore: String,
    val notAfter: String,
    val daysRemaining: Long,
    val sans: List<String>,
    val sigAlg: String,
    val pubKeyAlg: String
)

data class AndroidTlsResult(
    val ok: Boolean = true,
    val error: String = "",
    val host: String = "",
    val port: Int = 443,
    val ip: String = "",
    val protocol: String = "",
    val cipherSuite: String = "",
    val handshakeMs: Double = 0.0,
    val certs: List<AndroidCertInfo> = emptyList(),
    val formatted: String = ""
)

// ============================================================================
// 2. Routing Table by Interfaces
// ============================================================================

data class AndroidRouteEntry(
    val iface: String,
    val family: String,
    val destination: String,
    val gateway: String,
    val netmask: String,
    val metric: String,
    val flags: String
)

data class AndroidRoutingTable(
    val byInterface: Map<String, List<AndroidRouteEntry>>,
    val formatted: String
)

// ============================================================================
// 3. WHOIS
// ============================================================================

data class AndroidWhoisResult(
    val ok: Boolean = true,
    val error: String = "",
    val query: String = "",
    val servers: List<String> = emptyList(),
    val summary: List<Pair<String, String>> = emptyList(),
    val raw: String = ""
)

// ============================================================================
// 4. IP Calculator (with Sub-Subnet Split up to /29 & /30)
// ============================================================================

data class AndroidSubnetRow(
    val cidr: String,
    val range: String,
    val broadcast: String,
    val capacity: String
)

data class AndroidIpCalcResult(
    val ok: Boolean = true,
    val error: String = "",
    val input: String = "",
    val family: String = "IPv4",
    val prefix: Int = 24,
    val splitPrefix: Int? = null,
    val rows: List<Pair<String, String>> = emptyList(),
    val subnets: List<AndroidSubnetRow> = emptyList(),
    val formatted: String = ""
)

object NetTools {
    fun analyzeTls(hostRaw: String, port: Int = 443): AndroidTlsResult {
        val host = hostRaw.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
        if (host.isEmpty()) return AndroidTlsResult(ok = false, error = "Host tidak boleh kosong")

        return try {
            val trustAll = arrayOf<javax.net.ssl.TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, trustAll, SecureRandom())
            val factory = ctx.socketFactory

            val t0 = System.nanoTime()
            val addr = InetAddress.getByName(host)
            val ip = addr.hostAddress ?: host
            val sock = factory.createSocket() as SSLSocket
            sock.connect(InetSocketAddress(addr, port), 5000)
            sock.soTimeout = 5000
            // Set SNI via SSLParameters
            val params = sock.sslParameters
            try {
                val sniHost = javax.net.ssl.SNIHostName(host)
                params.serverNames = listOf(sniHost)
                sock.sslParameters = params
            } catch (_: Throwable) {
            }
            sock.startHandshake()
            val ms = (System.nanoTime() - t0) / 1_000_000.0
            val session = sock.session
            val proto = session.protocol ?: "Unknown"
            val cipher = session.cipherSuite ?: "Unknown"
            val peerCerts = try {
                session.peerCertificates.filterIsInstance<X509Certificate>()
            } catch (_: Exception) {
                emptyList()
            }
            sock.close()

            val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.US).apply {
                timeZone = TimeZone.getTimeZone("UTC")
            }
            val nowMs = System.currentTimeMillis()
            val certs = peerCerts.map { c ->
                val days = (c.notAfter.time - nowMs) / 86_400_000L
                val sans = mutableListOf<String>()
                try {
                    c.subjectAlternativeNames?.forEach { entry ->
                        val type = entry[0] as? Int
                        val value = entry[1]?.toString() ?: ""
                        when (type) {
                            2 -> sans.add("DNS:$value")
                            7 -> sans.add("IP:$value")
                        }
                    }
                } catch (_: Exception) {
                }
                val serial = c.serialNumber.toByteArray()
                    .joinToString(":") { "%02X".format(it.toInt() and 0xFF) }
                AndroidCertInfo(
                    subject = c.subjectX500Principal.name,
                    issuer = c.issuerX500Principal.name,
                    serialHex = serial,
                    notBefore = fmt.format(c.notBefore),
                    notAfter = fmt.format(c.notAfter),
                    daysRemaining = days,
                    sans = sans,
                    sigAlg = c.sigAlgName ?: "Unknown",
                    pubKeyAlg = c.publicKey?.algorithm ?: "Unknown"
                )
            }

            val formatted = buildString {
                append("=== SSL/TLS Analysis: $host:$port ($ip) ===\n")
                append("Protocol      : $proto\n")
                append("Cipher Suite  : $cipher\n")
                append(String.format(Locale.US, "Handshake RTT : %.1f ms\n", ms))
                append("Certificates  : ${certs.size} dalam chain\n")
                certs.forEachIndexed { idx, c ->
                    val role = if (idx == 0) "Leaf Certificate" else "Intermediate / CA"
                    val status = when {
                        c.daysRemaining < 0 -> "EXPIRED (${-c.daysRemaining} hari lalu)"
                        c.daysRemaining <= 30 -> "EXPIRING (${c.daysRemaining} hari lagi)"
                        else -> "VALID (${c.daysRemaining} hari lagi)"
                    }
                    append("\n--- [${idx + 1}] $role ---\n")
                    append("Subject       : ${c.subject}\n")
                    append("Issuer        : ${c.issuer}\n")
                    append("Valid From    : ${c.notBefore}\n")
                    append("Valid Until   : ${c.notAfter} [$status]\n")
                    append("Public Key    : ${c.pubKeyAlg} | Sig: ${c.sigAlg}\n")
                    append("Serial        : ${c.serialHex}\n")
                    if (c.sans.isNotEmpty()) {
                        append("SANs (${c.sans.size})      : ${c.sans.joinToString(", ")}\n")
                    }
                }
            }

            AndroidTlsResult(
                ok = true,
                host = host,
                port = port,
                ip = ip,
                protocol = proto,
                cipherSuite = cipher,
                handshakeMs = ms,
                certs = certs,
                formatted = formatted
            )
        } catch (e: Exception) {
            AndroidTlsResult(ok = false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    private fun hexLeToIpv4(hex: String): String {
        val v = hex.trim().toLongOrNull(16) ?: return hex
        val b0 = (v and 0xFF).toInt()
        val b1 = ((v ushr 8) and 0xFF).toInt()
        val b2 = ((v ushr 16) and 0xFF).toInt()
        val b3 = ((v ushr 24) and 0xFF).toInt()
        return "$b0.$b1.$b2.$b3"
    }

    private fun decodeRouteFlags(flags: Int): String = buildString {
        if ((flags and 0x01) != 0) append('U')
        if ((flags and 0x02) != 0) append('G')
        if ((flags and 0x04) != 0) append('H')
        if ((flags and 0x08) != 0) append('R')
        if ((flags and 0x10) != 0) append('D')
    }

    fun getRoutingTable(): AndroidRoutingTable {
        val map = sortedMapOf<String, MutableList<AndroidRouteEntry>>()

        // 1. Try /proc/net/route
        try {
            val f = File("/proc/net/route")
            if (f.canRead()) {
                f.readLines().drop(1).forEach { line ->
                    val cols = line.trim().split(Regex("\\s+"))
                    if (cols.size >= 8) {
                        val iface = cols[0]
                        val dest = hexLeToIpv4(cols[1])
                        val gw = hexLeToIpv4(cols[2])
                        val flags = decodeRouteFlags(cols[3].toIntOrNull(16) ?: 0)
                        val metric = cols[6]
                        val mask = hexLeToIpv4(cols[7])
                        map.getOrPut(iface) { mutableListOf() }.add(
                            AndroidRouteEntry(
                                iface = iface,
                                family = "IPv4",
                                destination = if (dest == "0.0.0.0" && mask == "0.0.0.0") "default (0.0.0.0)" else dest,
                                gateway = if (gw == "0.0.0.0") "on-link" else gw,
                                netmask = mask,
                                metric = metric,
                                flags = flags
                            )
                        )
                    }
                }
            }
        } catch (_: Exception) {
        }

        // 2. Fallback / supplement via NetworkInterface (always works on Android even with SELinux)
        if (map.isEmpty()) {
            try {
                val ifaces = NetworkInterface.getNetworkInterfaces()
                while (ifaces != null && ifaces.hasMoreElements()) {
                    val ni = ifaces.nextElement()
                    if (!ni.isUp) continue
                    for (ia in ni.interfaceAddresses) {
                        val addr = ia.address ?: continue
                        val fam = if (addr is Inet4Address) "IPv4" else "IPv6"
                        val hostAddr = addr.hostAddress?.substringBefore('%') ?: continue
                        map.getOrPut(ni.name) { mutableListOf() }.add(
                            AndroidRouteEntry(
                                iface = ni.name,
                                family = fam,
                                destination = "$hostAddr/${ia.networkPrefixLength}",
                                gateway = "on-link",
                                netmask = "MTU ${ni.mtu}",
                                metric = "-",
                                flags = if (ni.isLoopback) "UL" else "U"
                            )
                        )
                    }
                }
            } catch (_: Exception) {
            }
        }

        val formatted = buildString {
            append("=== Routing Table by Interface ===\n")
            map.forEach { (iface, list) ->
                append("\n[Interface: $iface] (${list.size} routes)\n")
                list.forEach { r ->
                    append("  ${r.family}  ${r.destination}  via ${r.gateway}  mask ${r.netmask}  metric ${r.metric}  ${r.flags}\n")
                }
            }
        }
        return AndroidRoutingTable(map, formatted)
    }

    private fun whoisTcp(server: String, query: String): String {
        Socket().use { sock ->
            sock.connect(InetSocketAddress(server, 43), 5000)
            sock.soTimeout = 5000
            sock.getOutputStream().write("$query\r\n".toByteArray(Charsets.UTF_8))
            sock.getOutputStream().flush()
            return BufferedReader(InputStreamReader(sock.getInputStream())).readText()
        }
    }

    private fun findWhoisReferral(text: String): String? {
        for (line in text.lineSequence()) {
            val l = line.trim()
            val lower = l.lowercase(Locale.US)
            for (pref in listOf("refer:", "whois:", "registrar whois server:", "whois server:")) {
                if (lower.startsWith(pref)) {
                    val v = l.substring(pref.length).trim()
                        .removePrefix("http://").removePrefix("https://").substringBefore('/').trim()
                    if (v.contains('.')) return v
                }
            }
        }
        return null
    }

    fun queryWhois(rawQuery: String, customServer: String = ""): AndroidWhoisResult {
        val q = rawQuery.trim()
        if (q.isEmpty()) return AndroidWhoisResult(ok = false, error = "Query WHOIS tidak boleh kosong")
        return try {
            val servers = mutableListOf<String>()
            var cur = customServer.trim().removePrefix("@").ifEmpty { "whois.iana.org" }
            var lastResp = ""
            repeat(3) {
                if (servers.contains(cur)) return@repeat
                servers.add(cur)
                val resp = whoisTcp(cur, q)
                lastResp = resp
                val next = if (customServer.isBlank()) findWhoisReferral(resp) else null
                if (next != null && !servers.contains(next)) {
                    cur = next
                } else {
                    return@repeat
                }
            }

            val wanted = listOf(
                "domain name:" to "Domain",
                "registrar:" to "Registrar",
                "creation date:" to "Created",
                "updated date:" to "Updated",
                "registry expiry date:" to "Expires",
                "expiration date:" to "Expires",
                "name server:" to "Name Server",
                "nserver:" to "Name Server",
                "netname:" to "NetName",
                "orgname:" to "Organization",
                "organization:" to "Organization",
                "descr:" to "Description",
                "country:" to "Country",
                "cidr:" to "CIDR",
                "inetnum:" to "Range"
            )
            val summary = mutableListOf<Pair<String, String>>()
            for (line in lastResp.lineSequence()) {
                val l = line.trim()
                if (l.isEmpty() || l.startsWith('%') || l.startsWith('#')) continue
                val low = l.lowercase(Locale.US)
                for ((pat, lbl) in wanted) {
                    if (low.startsWith(pat)) {
                        val v = l.substring(pat.length).trim()
                        if (v.isNotEmpty() && summary.size < 16) {
                            val pair = lbl to v
                            if (!summary.contains(pair)) summary.add(pair)
                        }
                        break
                    }
                }
            }

            AndroidWhoisResult(
                ok = true,
                query = q,
                servers = servers,
                summary = summary,
                raw = lastResp
            )
        } catch (e: Exception) {
            AndroidWhoisResult(ok = false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    private fun intToIpv4(v: Long): String =
        "${(v ushr 24) and 0xFF}.${(v ushr 16) and 0xFF}.${(v ushr 8) and 0xFF}.${v and 0xFF}"

    private fun ipv4Binary(v: Long): String =
        listOf((v ushr 24) and 0xFF, (v ushr 16) and 0xFF, (v ushr 8) and 0xFF, v and 0xFF)
            .joinToString(".") { it.toString(2).padStart(8, '0') }

    fun calculateIp(inputRaw: String, splitPrefixOpt: Int? = 29): AndroidIpCalcResult {
        val trimmed = inputRaw.trim()
        if (trimmed.isEmpty()) return AndroidIpCalcResult(ok = false, error = "Masukkan IP/CIDR (contoh: 192.168.1.10/24)")
        return try {
            val (ipStr, prefOpt) = if (trimmed.contains('/')) {
                val (a, b) = trimmed.split('/', limit = 2)
                a.trim() to (b.trim().toIntOrNull() ?: throw IllegalArgumentException("Prefix tidak valid: $b"))
            } else {
                trimmed to null
            }

            val addr = InetAddress.getByName(ipStr)
            if (addr is Inet4Address) {
                val prefix = prefOpt ?: 24
                require(prefix in 0..32) { "Prefix IPv4 harus 0..32" }
                val b = addr.address
                val ipLong = ((b[0].toLong() and 0xFF) shl 24) or
                    ((b[1].toLong() and 0xFF) shl 16) or
                    ((b[2].toLong() and 0xFF) shl 8) or
                    (b[3].toLong() and 0xFF)
                val mask = if (prefix == 0) 0L else (0xFFFFFFFFL shl (32 - prefix)) and 0xFFFFFFFFL
                val wild = mask.inv() and 0xFFFFFFFFL
                val net = ipLong and mask
                val bcast = net or wild
                val total = 1L shl (32 - prefix)
                val first = if (prefix >= 31) net else net + 1
                val last = if (prefix >= 31) bcast else bcast - 1
                val usable = when (prefix) {
                    32 -> 1L
                    31 -> 2L
                    else -> (total - 2).coerceAtLeast(0)
                }
                val o0 = b[0].toInt() and 0xFF
                val o1 = b[1].toInt() and 0xFF
                val ipClass = when (o0) {
                    in 0..127 -> "Class A"
                    in 128..191 -> "Class B"
                    in 192..223 -> "Class C"
                    in 224..239 -> "Class D (Multicast)"
                    else -> "Class E"
                }
                val scope = when {
                    addr.isSiteLocalAddress -> "Private (RFC 1918)"
                    addr.isLoopbackAddress -> "Loopback"
                    addr.isLinkLocalAddress -> "Link-Local"
                    o0 == 100 && (o1 and 0xC0) == 64 -> "CGNAT (RFC 6598)"
                    else -> "Public Global"
                }
                val ptr = "${b[3].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.$o0.in-addr.arpa."

                val rows = listOf(
                    "IP Address" to "${intToIpv4(ipLong)}/$prefix",
                    "Network" to "${intToIpv4(net)}/$prefix",
                    "Broadcast" to intToIpv4(bcast),
                    "Subnet Mask" to "${intToIpv4(mask)} (/$prefix)",
                    "Wildcard" to intToIpv4(wild),
                    "Host Range" to "${intToIpv4(first)} — ${intToIpv4(last)}",
                    "Total / Usable" to "$total total • $usable usable",
                    "Class / Scope" to "$ipClass • $scope",
                    "Binary IP" to ipv4Binary(ipLong),
                    "Binary Mask" to ipv4Binary(mask),
                    "Hex" to String.format(Locale.US, "0x%08X", ipLong),
                    "Reverse PTR" to ptr
                )

                val subnets = mutableListOf<AndroidSubnetRow>()
                var chosenSplit: Int? = null
                if (prefix < 30) {
                    val targetP = splitPrefixOpt?.takeIf { it > prefix && it <= 30 } ?: minOf(prefix + 2, 29)
                    if (targetP in (prefix + 1)..30) {
                        chosenSplit = targetP
                        val step = 1L shl (32 - targetP)
                        val count = (1L shl (targetP - prefix)).coerceAtMost(256)
                        for (idx in 0 until count) {
                            val sNet = net + idx * step
                            val sBcast = sNet + step - 1
                            val sUsable = (step - 2).coerceAtLeast(0)
                            subnets.add(
                                AndroidSubnetRow(
                                    cidr = "${intToIpv4(sNet)}/$targetP",
                                    range = "${intToIpv4(sNet + 1)} — ${intToIpv4(sBcast - 1)}",
                                    broadcast = intToIpv4(sBcast),
                                    capacity = "$sUsable hosts"
                                )
                            )
                        }
                    }
                }

                val formatted = buildString {
                    append("=== IPv4 Calculator: ${intToIpv4(ipLong)}/$prefix ===\n")
                    rows.forEach { (k, v) -> append(String.format(Locale.US, "%-16s: %s\n", k, v)) }
                    if (subnets.isNotEmpty()) {
                        append("\nSub-Subnet Split (/$chosenSplit — ${subnets.size} subnets):\n")
                        subnets.forEachIndexed { i, s ->
                            append(String.format(Locale.US, "%3d. %-18s %-33s bcast:%-15s %s\n", i + 1, s.cidr, s.range, s.broadcast, s.capacity))
                        }
                    }
                }

                AndroidIpCalcResult(
                    ok = true,
                    input = trimmed,
                    family = "IPv4",
                    prefix = prefix,
                    splitPrefix = chosenSplit,
                    rows = rows,
                    subnets = subnets,
                    formatted = formatted
                )
            } else if (addr is Inet6Address) {
                val prefix = prefOpt ?: 64
                require(prefix in 0..128) { "Prefix IPv6 harus 0..128" }
                val bytes = addr.address
                val ipBig = BigInteger(1, bytes)
                val allOnes = BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE)
                val maskBig = if (prefix == 0) BigInteger.ZERO else allOnes.shiftLeft(128 - prefix).and(allOnes)
                val netBig = ipBig.and(maskBig)
                val endBig = netBig.or(allOnes.xor(maskBig))

                fun bigToIpv6Str(v: BigInteger): String {
                    val raw = v.toByteArray()
                    val out = ByteArray(16)
                    val srcPos = (raw.size - 16).coerceAtLeast(0)
                    val len = raw.size.coerceAtMost(16)
                    val dstPos = 16 - len
                    System.arraycopy(raw, srcPos, out, dstPos, len)
                    return InetAddress.getByAddress(out).hostAddress ?: "::"
                }

                val expanded = (0 until 16 step 2).joinToString(":") { i ->
                    "%02x%02x".format(bytes[i].toInt() and 0xFF, bytes[i + 1].toInt() and 0xFF)
                }
                val seg0 = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
                val seg1 = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
                val isGlobal = (seg0 and 0xE000) == 0x2000
                val scope = when {
                    addr.isLoopbackAddress -> "Loopback (::1/128)"
                    addr.isAnyLocalAddress -> "Unspecified (::/128)"
                    addr.isLinkLocalAddress -> "Link-Local (fe80::/10)"
                    (seg0 and 0xFE00) == 0xFC00 -> "Unique Local (fc00::/7)"
                    addr.isMulticastAddress -> "Multicast (ff00::/8)"
                    seg0 == 0x2001 && seg1 == 0x0DB8 -> "Global Unicast — Doc (2001:db8::/32)"
                    isGlobal -> "Global Unicast (2000::/3)"
                    else -> "Reserved / IETF Special"
                }
                val allocRole = if (isGlobal && prefix in 32..64) {
                    when (prefix) {
                        32 -> "RIR Allocation (ISP / LIR)"
                        in 33..44 -> "ISP Regional / Aggregation"
                        in 45..48 -> "Site / Organization (/48)"
                        in 49..52 -> "Campus / Medium Site (/52)"
                        in 53..56 -> "SOHO / Broadband (/56)"
                        in 57..60 -> "Small LAN / Home (/60)"
                        in 61..63 -> "Multi-LAN Segment"
                        64 -> "Standard LAN (SLAAC /64)"
                        else -> "Global Prefix"
                    }
                } else if (prefix < 32) {
                    "Supernet / RIR Pool (< /32)"
                } else {
                    "Host / P2P (> /64)"
                }
                val slash64s = if (prefix <= 64) {
                    "2^${64 - prefix} (${BigInteger.ONE.shiftLeft(64 - prefix)})"
                } else "< 1 (/64)"
                val breakdown = when {
                    prefix <= 48 -> "${BigInteger.ONE.shiftLeft(48 - prefix)}×/48 • ${BigInteger.ONE.shiftLeft(56 - prefix)}×/56 • ${BigInteger.ONE.shiftLeft(64 - prefix)}×/64"
                    prefix <= 56 -> "${BigInteger.ONE.shiftLeft(56 - prefix)}×/56 • ${BigInteger.ONE.shiftLeft(64 - prefix)}×/64"
                    prefix <= 64 -> "${BigInteger.ONE.shiftLeft(64 - prefix)}×/64 (SLAAC)"
                    else -> "2^${128 - prefix} alamat"
                }

                val rows = listOf(
                    "IPv6 Compressed" to "${addr.hostAddress}/$prefix",
                    "IPv6 Expanded" to expanded,
                    "Network Prefix" to "${bigToIpv6Str(netBig)}/$prefix",
                    "End Address" to bigToIpv6Str(endBig),
                    "Scope" to scope,
                    "Global Role" to allocRole,
                    "Global Breakdown" to breakdown,
                    "Total /64 Subnets" to slash64s
                )

                val subnets = mutableListOf<AndroidSubnetRow>()
                var chosenSplit: Int? = null
                var totalChildren = BigInteger.ZERO
                if (prefix < 64) {
                    val defaultSplit = when (prefix) {
                        in 0..47 -> 48
                        in 48..55 -> 56
                        in 56..59 -> 60
                        else -> 64
                    }
                    val targetP = splitPrefixOpt?.takeIf { it > prefix && it <= 64 } ?: defaultSplit
                    if (targetP in (prefix + 1)..64) {
                        chosenSplit = targetP
                        val step = BigInteger.ONE.shiftLeft(128 - targetP)
                        totalChildren = BigInteger.ONE.shiftLeft(targetP - prefix)
                        val count = totalChildren.min(BigInteger.valueOf(64)).toInt()
                        val perSub64 = BigInteger.ONE.shiftLeft(64 - targetP)
                        val capStr = if (targetP == 64) "1 × /64 (SLAAC)" else "$perSub64 × /64"
                        for (idx in 0 until count) {
                            val sNet = netBig.add(step.multiply(BigInteger.valueOf(idx.toLong())))
                            val sEnd = sNet.add(step).subtract(BigInteger.ONE)
                            val sNetStr = bigToIpv6Str(sNet)
                            val sEndStr = bigToIpv6Str(sEnd)
                            subnets.add(
                                AndroidSubnetRow(
                                    cidr = "$sNetStr/$targetP",
                                    range = "$sNetStr — $sEndStr",
                                    broadcast = sEndStr,
                                    capacity = capStr
                                )
                            )
                        }
                    }
                }

                val formatted = buildString {
                    append("=== IPv6 Calculator: ${addr.hostAddress}/$prefix ===\n")
                    rows.forEach { (k, v) -> append(String.format(Locale.US, "%-17s: %s\n", k, v)) }
                    if (subnets.isNotEmpty()) {
                        append("\nIPv6 Sub-Subnet Split (/$chosenSplit — $totalChildren total, menampilkan ${subnets.size} pertama):\n")
                        subnets.forEachIndexed { i, s ->
                            append(String.format(Locale.US, "%3d. %-26s %s  [%s]\n", i + 1, s.cidr, s.range, s.capacity))
                        }
                    }
                }
                AndroidIpCalcResult(
                    ok = true,
                    input = trimmed,
                    family = "IPv6",
                    prefix = prefix,
                    splitPrefix = chosenSplit,
                    rows = rows,
                    subnets = subnets,
                    formatted = formatted
                )
            } else {
                AndroidIpCalcResult(ok = false, error = "Format IP tidak dikenal")
            }
        } catch (e: Exception) {
            AndroidIpCalcResult(ok = false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * Parse target string with optional port:
     * - 103.250.11.168:22020 -> ("103.250.11.168", 22020)
     * - [2607:f8b0::2]:80    -> ("2607:f8b0::2", 80)
     * - example.com:443      -> ("example.com", 443)
     * - 2607:f8b0::2         -> ("2607:f8b0::2", null)
     */
    fun parseHostPort(raw: String): Pair<String, Int?> {
        val trimmed = raw.trim()
        if (trimmed.startsWith('[')) {
            val end = trimmed.indexOf(']')
            if (end > 1) {
                val host = trimmed.substring(1, end)
                val after = trimmed.substring(end + 1)
                if (after.startsWith(':')) {
                    val p = after.substring(1).toIntOrNull()
                    if (p != null && p in 1..65535) return host to p
                }
                return host to null
            }
        }
        val lastColon = trimmed.lastIndexOf(':')
        if (lastColon > 0 && trimmed.indexOf(':') == lastColon) {
            val p = trimmed.substring(lastColon + 1).toIntOrNull()
            if (p != null && p in 1..65535) {
                return trimmed.substring(0, lastColon) to p
            }
        }
        return trimmed to null
    }

    fun runTcpTest(
        targetRaw: String,
        forceV6: Boolean = false,
        count: Int = 4,
        timeoutMs: Int = 2000
    ): String {
        val trimmed = targetRaw.trim()
        if (trimmed.isEmpty()) return "Error: Target kosong (contoh: 103.250.11.168:22020)"
        val (host, parsedPort) = parseHostPort(trimmed)
        val port = parsedPort ?: 80

        return try {
            val addrs = InetAddress.getAllByName(host)
            val chosen = if (forceV6) {
                addrs.firstOrNull { it is Inet6Address }
                    ?: return "Error: Tidak ditemukan alamat IPv6 untuk '$host'"
            } else {
                addrs.firstOrNull()
                    ?: return "Error: Gagal resolve '$host'"
            }
            val ipText = chosen.hostAddress ?: host
            val disp = if (chosen is Inet6Address) "[$ipText]:$port" else "$ipText:$port"

            val sb = StringBuilder()
            sb.append("TCP probe to $host:$port ($disp) — $count probes, timeout ${timeoutMs / 1000.0}s\n")
            var openCnt = 0
            var closedCnt = 0
            var failCnt = 0
            val rtts = mutableListOf<Double>()

            for (seq in 1..count.coerceIn(1, 20)) {
                val t0 = System.nanoTime()
                val sock = Socket()
                try {
                    sock.connect(InetSocketAddress(chosen, port), timeoutMs)
                    val ms = (System.nanoTime() - t0) / 1_000_000.0
                    openCnt++
                    rtts.add(ms)
                    sb.append(String.format(Locale.US, "  seq=%-2d  %-26s  OPEN      time=%.2f ms\n", seq, disp, ms))
                } catch (e: java.net.ConnectException) {
                    val ms = (System.nanoTime() - t0) / 1_000_000.0
                    closedCnt++
                    rtts.add(ms)
                    sb.append(String.format(Locale.US, "  seq=%-2d  %-26s  CLOSED    time=%.2f ms (refused)\n", seq, disp, ms))
                } catch (e: Exception) {
                    val ms = (System.nanoTime() - t0) / 1_000_000.0
                    failCnt++
                    val reason = if (e is java.net.SocketTimeoutException) "timeout" else "unreachable"
                    sb.append(String.format(Locale.US, "  seq=%-2d  %-26s  FILTERED  time=%.2f ms (%s)\n", seq, disp, ms, reason))
                } finally {
                    try { sock.close() } catch (_: Exception) {}
                }
                if (seq < count) {
                    try { Thread.sleep(350) } catch (_: InterruptedException) {}
                }
            }

            val overall = when {
                openCnt > 0 -> "UP (OPEN)"
                closedCnt > 0 -> "HOST UP / PORT CLOSED"
                else -> "DOWN / FILTERED"
            }
            sb.append("\n--- $disp TCP statistics ---\n")
            sb.append("Status: $overall | sent=$count, open=$openCnt, closed=$closedCnt, filtered=$failCnt\n")
            if (rtts.isNotEmpty()) {
                val min = rtts.min()
                val max = rtts.max()
                val avg = rtts.average()
                sb.append(String.format(Locale.US, "RTT: min=%.2f ms, avg=%.2f ms, max=%.2f ms\n", min, avg, max))
            }
            sb.toString()
        } catch (e: Exception) {
            "Error: ${e.message ?: e.javaClass.simpleName}"
        }
    }
}
