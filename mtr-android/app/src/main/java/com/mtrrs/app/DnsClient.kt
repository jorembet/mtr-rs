package com.mtrrs.app

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.random.Random

data class DigRecord(
    val name: String,
    val ttl: Long,
    val rclass: String,
    val rtype: String,
    val rdata: String
)

data class DigTraceStep(
    val serverName: String,
    val serverIp: String,
    val queryTimeMs: Long,
    val wireSize: Int,
    val note: String,
    val records: List<DigRecord>
)

data class DigResult(
    val ok: Boolean = false,
    val error: String = "",
    val status: String = "",
    val server: String = "",
    val transport: String = "UDP",
    val queryTimeMs: Long = 0,
    val wireSize: Int = 0,
    val answers: List<DigRecord> = emptyList(),
    val authorities: List<DigRecord> = emptyList(),
    val additionals: List<DigRecord> = emptyList(),
    val traceSteps: List<DigTraceStep> = emptyList(),
    val formatted: String = ""
)

data class DigQueryParams(
    val domain: String,
    val recordType: String = "A",
    val server: String = "1.1.1.1",
    val port: Int = 53,
    val reverse: Boolean = false,
    val useTcp: Boolean = false,
    val trace: Boolean = false,
    val dnssec: Boolean = false,
    val shortOutput: Boolean = false,
    val ttlUnits: Boolean = false,
    val recurse: Boolean = true,
    val timeoutMs: Int = 3500
)

object DnsClient {
    val RECORD_TYPES = listOf(
        "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "SRV", "CAA", "DS", "DNSKEY", "TLSA", "NAPTR", "ANY"
    )

    private val ROOT_SERVERS = listOf(
        "a.root-servers.net." to "198.41.0.4",
        "b.root-servers.net." to "199.9.14.201",
        "c.root-servers.net." to "192.33.4.12",
        "f.root-servers.net." to "192.5.5.241"
    )

    private fun typeToCode(t: String): Int = when (t.trim().uppercase(Locale.US)) {
        "A" -> 1
        "NS" -> 2
        "CNAME" -> 5
        "SOA" -> 6
        "PTR" -> 12
        "HINFO" -> 13
        "MX" -> 15
        "TXT" -> 16
        "AAAA" -> 28
        "SRV" -> 33
        "NAPTR" -> 35
        "OPT" -> 41
        "DS" -> 43
        "RRSIG" -> 46
        "NSEC" -> 47
        "DNSKEY" -> 48
        "TLSA" -> 52
        "HTTPS" -> 65
        "SPF" -> 99
        "ANY", "*" -> 255
        "CAA" -> 257
        else -> t.uppercase(Locale.US).removePrefix("TYPE").toIntOrNull() ?: 1
    }

    private fun codeToType(code: Int): String = when (code) {
        1 -> "A"
        2 -> "NS"
        5 -> "CNAME"
        6 -> "SOA"
        12 -> "PTR"
        13 -> "HINFO"
        15 -> "MX"
        16 -> "TXT"
        28 -> "AAAA"
        33 -> "SRV"
        35 -> "NAPTR"
        41 -> "OPT"
        43 -> "DS"
        46 -> "RRSIG"
        47 -> "NSEC"
        48 -> "DNSKEY"
        50 -> "NSEC3"
        52 -> "TLSA"
        64 -> "SVCB"
        65 -> "HTTPS"
        99 -> "SPF"
        255 -> "ANY"
        257 -> "CAA"
        else -> "TYPE$code"
    }

    private fun codeToClass(code: Int): String = when (code) {
        1 -> "IN"
        3 -> "CH"
        4 -> "HS"
        else -> "CLASS$code"
    }

    private fun rcodeName(rcode: Int): String = when (rcode) {
        0 -> "NOERROR"
        1 -> "FORMERR"
        2 -> "SERVFAIL"
        3 -> "NXDOMAIN"
        4 -> "NOTIMP"
        5 -> "REFUSED"
        6 -> "YXDOMAIN"
        7 -> "YXRRSET"
        8 -> "NXRRSET"
        9 -> "NOTAUTH"
        10 -> "NOTZONE"
        else -> "RCODE$rcode"
    }

    private fun reverseIpToArpa(ipStr: String): String {
        val addr = InetAddress.getByName(ipStr.trim())
        return when (addr) {
            is Inet4Address -> {
                val b = addr.address
                "${b[3].toInt() and 0xFF}.${b[2].toInt() and 0xFF}.${b[1].toInt() and 0xFF}.${b[0].toInt() and 0xFF}.in-addr.arpa."
            }
            is Inet6Address -> {
                val parts = mutableListOf<String>()
                for (i in addr.address.indices.reversed()) {
                    val v = addr.address[i].toInt() and 0xFF
                    parts.add("%x".format(v and 0x0F))
                    parts.add("%x".format((v ushr 4) and 0x0F))
                }
                parts.joinToString(".") + ".ip6.arpa."
            }
            else -> throw IllegalArgumentException("IP tidak valid: $ipStr")
        }
    }

    private fun encodeName(name: String, out: ByteArrayOutputStream) {
        val trimmed = name.trim()
        if (trimmed.isEmpty() || trimmed == ".") {
            out.write(0)
            return
        }
        val clean = trimmed.trimEnd('.')
        for (label in clean.split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            require(bytes.isNotEmpty() && bytes.size <= 63) { "Label domain tidak valid: $name" }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write((v ushr 8) and 0xFF)
        out.write(v and 0xFF)
    }

    private fun readU16(buf: ByteArray, off: Int): Int =
        ((buf[off].toInt() and 0xFF) shl 8) or (buf[off + 1].toInt() and 0xFF)

    private fun readU32(buf: ByteArray, off: Int): Long =
        ((buf[off].toLong() and 0xFF) shl 24) or
            ((buf[off + 1].toLong() and 0xFF) shl 16) or
            ((buf[off + 2].toLong() and 0xFF) shl 8) or
            (buf[off + 3].toLong() and 0xFF)

    private fun decodeName(buf: ByteArray, startOff: Int): Pair<String, Int> {
        val labels = mutableListOf<String>()
        var off = startOff
        var endOff = startOff
        var jumped = false
        var hops = 0

        while (true) {
            if (off >= buf.size) throw IllegalStateException("Paket DNS terpotong")
            val len = buf[off].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOff = off + 1
                break
            }
            if ((len and 0xC0) == 0xC0) {
                val ptr = ((len and 0x3F) shl 8) or (buf[off + 1].toInt() and 0xFF)
                if (!jumped) {
                    endOff = off + 2
                    jumped = true
                }
                hops++
                if (hops > 64 || ptr >= buf.size) throw IllegalStateException("Pointer DNS tidak valid")
                off = ptr
            } else {
                off += 1
                labels.add(String(buf, off, len, Charsets.UTF_8))
                off += len
                if (!jumped) endOff = off
            }
        }
        val fqdn = if (labels.isEmpty()) "." else labels.joinToString(".") + "."
        return fqdn to endOff
    }

    private fun bytesToHex(buf: ByteArray, off: Int, len: Int): String {
        val sb = StringBuilder(len * 2)
        for (i in off until off + len) {
            sb.append("%02X".format(buf[i].toInt() and 0xFF))
        }
        return sb.toString()
    }

    private fun base64Encode(buf: ByteArray, off: Int, len: Int): String {
        val table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val sb = StringBuilder(((len + 2) / 3) * 4)
        var i = off
        val end = off + len
        while (i < end) {
            val b0 = buf[i].toInt() and 0xFF
            val has1 = i + 1 < end
            val has2 = i + 2 < end
            val b1 = if (has1) buf[i + 1].toInt() and 0xFF else 0
            val b2 = if (has2) buf[i + 2].toInt() and 0xFF else 0
            val n = (b0 shl 16) or (b1 shl 8) or b2
            sb.append(table[(n ushr 18) and 0x3F])
            sb.append(table[(n ushr 12) and 0x3F])
            sb.append(if (has1) table[(n ushr 6) and 0x3F] else '=')
            sb.append(if (has2) table[n and 0x3F] else '=')
            i += 3
        }
        return sb.toString()
    }

    private fun decodeRdata(buf: ByteArray, rtype: Int, off: Int, rdlen: Int): String {
        val end = off + rdlen
        return when (rtype) {
            1 -> if (rdlen == 4) {
                "${buf[off].toInt() and 0xFF}.${buf[off + 1].toInt() and 0xFF}.${buf[off + 2].toInt() and 0xFF}.${buf[off + 3].toInt() and 0xFF}"
            } else "\\# $rdlen ${bytesToHex(buf, off, rdlen)}"

            28 -> if (rdlen == 16) {
                InetAddress.getByAddress(buf.copyOfRange(off, end)).hostAddress ?: ""
            } else "\\# $rdlen ${bytesToHex(buf, off, rdlen)}"

            2, 5, 12 -> decodeName(buf, off).first

            15 -> {
                val pref = readU16(buf, off)
                val exch = decodeName(buf, off + 2).first
                "$pref $exch"
            }

            16, 99 -> {
                val parts = mutableListOf<String>()
                var p = off
                while (p < end) {
                    val l = buf[p].toInt() and 0xFF
                    p += 1
                    val s = String(buf, p, minOf(l, end - p), Charsets.UTF_8)
                    parts.add("\"$s\"")
                    p += l
                }
                parts.joinToString(" ")
            }

            6 -> {
                val (mname, p1) = decodeName(buf, off)
                val (rname, p2) = decodeName(buf, p1)
                val serial = readU32(buf, p2)
                val refresh = readU32(buf, p2 + 4)
                val retry = readU32(buf, p2 + 8)
                val expire = readU32(buf, p2 + 12)
                val minimum = readU32(buf, p2 + 16)
                "$mname $rname $serial $refresh $retry $expire $minimum"
            }

            33 -> {
                val prio = readU16(buf, off)
                val weight = readU16(buf, off + 2)
                val port = readU16(buf, off + 4)
                val target = decodeName(buf, off + 6).first
                "$prio $weight $port $target"
            }

            257 -> {
                val flags = buf[off].toInt() and 0xFF
                val tagLen = buf[off + 1].toInt() and 0xFF
                val tag = String(buf, off + 2, tagLen, Charsets.UTF_8)
                val value = String(buf, off + 2 + tagLen, rdlen - 2 - tagLen, Charsets.UTF_8)
                "$flags $tag \"$value\""
            }

            43 -> {
                val tag = readU16(buf, off)
                val alg = buf[off + 2].toInt() and 0xFF
                val dt = buf[off + 3].toInt() and 0xFF
                "$tag $alg $dt ${bytesToHex(buf, off + 4, rdlen - 4)}"
            }

            48 -> {
                val flags = readU16(buf, off)
                val proto = buf[off + 2].toInt() and 0xFF
                val alg = buf[off + 3].toInt() and 0xFF
                "$flags $proto $alg ${base64Encode(buf, off + 4, rdlen - 4)}"
            }

            52 -> {
                val usage = buf[off].toInt() and 0xFF
                val sel = buf[off + 1].toInt() and 0xFF
                val mt = buf[off + 2].toInt() and 0xFF
                "$usage $sel $mt ${bytesToHex(buf, off + 3, rdlen - 3)}"
            }

            else -> "\\# $rdlen ${bytesToHex(buf, off, rdlen)}"
        }
    }

    private data class ParsedMsg(
        val id: Int,
        val flagsStr: String,
        val aa: Boolean,
        val tc: Boolean,
        val rcode: Int,
        val answers: List<DigRecord>,
        val authorities: List<DigRecord>,
        val additionals: List<DigRecord>,
        val ednsLine: String?,
        val wireSize: Int
    )

    private fun buildQuery(qname: String, qtype: Int, recurse: Boolean, dnssec: Boolean): Pair<Int, ByteArray> {
        val id = Random.nextInt(1, 65535)
        var flags = 0
        if (recurse) flags = flags or 0x0100
        if (dnssec) flags = flags or 0x0020

        val out = ByteArrayOutputStream(64)
        writeU16(out, id)
        writeU16(out, flags)
        writeU16(out, 1) // QDCOUNT
        writeU16(out, 0) // ANCOUNT
        writeU16(out, 0) // NSCOUNT
        writeU16(out, 1) // ARCOUNT (EDNS0)
        encodeName(qname, out)
        writeU16(out, qtype)
        writeU16(out, 1) // IN

        // EDNS0 OPT
        out.write(0)
        writeU16(out, 41)
        writeU16(out, 4096)
        out.write(0)
        out.write(0)
        writeU16(out, if (dnssec) 0x8000 else 0)
        writeU16(out, 0)
        return id to out.toByteArray()
    }

    private fun parseResponse(buf: ByteArray): ParsedMsg {
        val id = readU16(buf, 0)
        val flags = readU16(buf, 2)
        val qd = readU16(buf, 4)
        val an = readU16(buf, 6)
        val ns = readU16(buf, 8)
        val ar = readU16(buf, 10)

        val flagParts = mutableListOf<String>()
        if ((flags and 0x8000) != 0) flagParts.add("qr")
        val aa = (flags and 0x0400) != 0
        if (aa) flagParts.add("aa")
        val tc = (flags and 0x0200) != 0
        if (tc) flagParts.add("tc")
        if ((flags and 0x0100) != 0) flagParts.add("rd")
        if ((flags and 0x0080) != 0) flagParts.add("ra")
        if ((flags and 0x0020) != 0) flagParts.add("ad")
        if ((flags and 0x0010) != 0) flagParts.add("cd")
        val rcode = flags and 0x000F

        var off = 12
        repeat(qd) {
            val (_, next) = decodeName(buf, off)
            off = next + 4
        }

        var ednsLine: String? = null
        fun readSection(count: Int): List<DigRecord> {
            val list = mutableListOf<DigRecord>()
            repeat(count) {
                val (name, next) = decodeName(buf, off)
                val rtype = readU16(buf, next)
                val rclass = readU16(buf, next + 2)
                val ttl = readU32(buf, next + 4)
                val rdlen = readU16(buf, next + 8)
                val rdataOff = next + 10
                off = rdataOff + rdlen
                if (rtype == 41) {
                    val ver = ((ttl ushr 16) and 0xFF).toInt()
                    val doBit = (ttl and 0x8000) != 0L
                    ednsLine = "; EDNS: version: $ver, flags:${if (doBit) " do" else ""}; udp: $rclass"
                } else {
                    val rdata = decodeRdata(buf, rtype, rdataOff, rdlen)
                    list.add(DigRecord(name, ttl, codeToClass(rclass), codeToType(rtype), rdata))
                }
            }
            return list
        }

        val answers = readSection(an)
        val authorities = readSection(ns)
        val additionals = readSection(ar)

        return ParsedMsg(id, flagParts.joinToString(" "), aa, tc, rcode, answers, authorities, additionals, ednsLine, buf.size)
    }

    private fun sendUdp(host: InetAddress, port: Int, query: ByteArray, timeoutMs: Int): ByteArray {
        DatagramSocket().use { sock ->
            sock.soTimeout = timeoutMs
            sock.send(DatagramPacket(query, query.size, host, port))
            val recvBuf = ByteArray(4096)
            val pkt = DatagramPacket(recvBuf, recvBuf.size)
            sock.receive(pkt)
            return recvBuf.copyOf(pkt.length)
        }
    }

    private fun sendTcp(host: InetAddress, port: Int, query: ByteArray, timeoutMs: Int): ByteArray {
        Socket().use { sock ->
            sock.connect(InetSocketAddress(host, port), timeoutMs)
            sock.soTimeout = timeoutMs
            val dos = DataOutputStream(sock.getOutputStream())
            dos.writeShort(query.size)
            dos.write(query)
            dos.flush()
            val dis = DataInputStream(sock.getInputStream())
            val len = dis.readUnsignedShort()
            val resp = ByteArray(len)
            dis.readFully(resp)
            return resp
        }
    }

    private fun formatTtl(ttl: Long, units: Boolean): String {
        if (!units) return ttl.toString()
        var rem = ttl
        val d = rem / 86400; rem %= 86400
        val h = rem / 3600; rem %= 3600
        val m = rem / 60; val s = rem % 60
        return buildString {
            if (d > 0) append("${d}d")
            if (h > 0) append("${h}h")
            if (m > 0) append("${m}m")
            if (s > 0 || isEmpty()) append("${s}s")
        }
    }

    private fun formatRr(r: DigRecord, ttlUnits: Boolean): String =
        String.format(Locale.US, "%-26s %-7s %-3s %-7s %s", r.name, formatTtl(r.ttl, ttlUnits), r.rclass, r.rtype, r.rdata)

    private fun queryOnce(
        serverIp: InetAddress,
        port: Int,
        qname: String,
        qtype: Int,
        recurse: Boolean,
        dnssec: Boolean,
        useTcp: Boolean,
        timeoutMs: Int
    ): Triple<ParsedMsg, String, Long> {
        val (_, pkt) = buildQuery(qname, qtype, recurse, dnssec)
        val t0 = System.currentTimeMillis()
        var transport = if (useTcp) "TCP" else "UDP"
        var raw = if (useTcp) sendTcp(serverIp, port, pkt, timeoutMs) else sendUdp(serverIp, port, pkt, timeoutMs)
        var msg = parseResponse(raw)
        if (!useTcp && msg.tc) {
            raw = sendTcp(serverIp, port, pkt, timeoutMs)
            msg = parseResponse(raw)
            transport = "TCP"
        }
        val elapsed = (System.currentTimeMillis() - t0).coerceAtLeast(1)
        return Triple(msg, transport, elapsed)
    }

    fun execute(params: DigQueryParams): DigResult {
        return try {
            val qname = if (params.reverse) reverseIpToArpa(params.domain) else params.domain.trim().ifEmpty { "." }
            val qtypeCode = if (params.reverse) 12 else typeToCode(params.recordType)
            val qtypeStr = codeToType(qtypeCode)
            val serverStr = params.server.trim().removePrefix("@").ifEmpty { "1.1.1.1" }
            val serverAddr = InetAddress.getByName(serverStr)

            if (params.trace) {
                val steps = mutableListOf<DigTraceStep>()
                val sb = StringBuilder()
                sb.append("; <<>> mtr-rs dig <<>> $qname $qtypeStr +trace\n\n")

                var curName = ROOT_SERVERS[0].first
                var curIp = InetAddress.getByName(ROOT_SERVERS[0].second)

                for (depth in 0 until 10) {
                    val (msg, _, ms) = queryOnce(curIp, 53, qname, qtypeCode, false, params.dnssec, params.useTcp, params.timeoutMs)
                    val shown = if (msg.answers.isNotEmpty()) msg.answers else msg.authorities
                    for (r in shown) sb.append(formatRr(r, params.ttlUnits)).append('\n')
                    sb.append(";; Received ${msg.wireSize} bytes from ${curIp.hostAddress}#53($curName) in $ms ms\n\n")
                    steps.add(
                        DigTraceStep(
                            serverName = curName,
                            serverIp = curIp.hostAddress ?: "",
                            queryTimeMs = ms,
                            wireSize = msg.wireSize,
                            note = if (msg.answers.isNotEmpty()) "Authoritative Answer" else "Referral (${rcodeName(msg.rcode)})",
                            records = shown
                        )
                    )
                    if (msg.answers.isNotEmpty() || msg.aa || msg.rcode != 0) break
                    val nextNs = msg.authorities.firstOrNull { it.rtype == "NS" }?.rdata ?: break
                    val glue = msg.additionals.firstOrNull { it.name.equals(nextNs, ignoreCase = true) && it.rtype == "A" }?.rdata
                    curName = nextNs
                    curIp = InetAddress.getByName(glue ?: nextNs.trimEnd('.'))
                }

                return DigResult(
                    ok = true,
                    status = "TRACE (${steps.size} steps)",
                    server = serverStr,
                    transport = if (params.useTcp) "TCP" else "UDP",
                    queryTimeMs = steps.sumOf { it.queryTimeMs },
                    wireSize = steps.lastOrNull()?.wireSize ?: 0,
                    traceSteps = steps,
                    formatted = sb.toString()
                )
            }

            val (msg, transport, ms) = queryOnce(
                serverAddr, params.port, qname, qtypeCode,
                params.recurse, params.dnssec, params.useTcp, params.timeoutMs
            )

            val formatted = if (params.shortOutput) {
                msg.answers.joinToString("\n") { it.rdata }
            } else {
                val ts = SimpleDateFormat("EEE MMM dd HH:mm:ss z yyyy", Locale.US).format(Date())
                buildString {
                    append("; <<>> mtr-rs dig <<>> $qname $qtypeStr\n")
                    append(";; ->>HEADER<<- opcode: QUERY, status: ${rcodeName(msg.rcode)}, id: ${msg.id}\n")
                    append(";; flags: ${msg.flagsStr}; QUERY: 1, ANSWER: ${msg.answers.size}, AUTHORITY: ${msg.authorities.size}, ADDITIONAL: ${msg.additionals.size}\n\n")
                    if (msg.ednsLine != null) {
                        append(";; OPT PSEUDOSECTION:\n${msg.ednsLine}\n")
                    }
                    append(";; QUESTION SECTION:\n;%-25s IN  %s\n\n".format(Locale.US, qname.trimEnd('.') + ".", qtypeStr))
                    if (msg.answers.isNotEmpty()) {
                        append(";; ANSWER SECTION:\n")
                        msg.answers.forEach { append(formatRr(it, params.ttlUnits)).append('\n') }
                        append('\n')
                    }
                    if (msg.authorities.isNotEmpty()) {
                        append(";; AUTHORITY SECTION:\n")
                        msg.authorities.forEach { append(formatRr(it, params.ttlUnits)).append('\n') }
                        append('\n')
                    }
                    if (msg.additionals.isNotEmpty()) {
                        append(";; ADDITIONAL SECTION:\n")
                        msg.additionals.forEach { append(formatRr(it, params.ttlUnits)).append('\n') }
                        append('\n')
                    }
                    append(";; Query time: $ms msec\n")
                    append(";; SERVER: ${serverAddr.hostAddress}#${params.port}($serverStr) ($transport)\n")
                    append(";; WHEN: $ts\n")
                    append(";; MSG SIZE  rcvd: ${msg.wireSize}\n")
                }
            }

            DigResult(
                ok = true,
                status = rcodeName(msg.rcode),
                server = "${serverAddr.hostAddress}#${params.port}",
                transport = transport,
                queryTimeMs = ms,
                wireSize = msg.wireSize,
                answers = msg.answers,
                authorities = msg.authorities,
                additionals = msg.additionals,
                formatted = formatted
            )
        } catch (e: Exception) {
            DigResult(
                ok = false,
                error = e.message ?: e.javaClass.simpleName
            )
        }
    }
}
