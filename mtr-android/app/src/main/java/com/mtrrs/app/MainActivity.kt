package com.mtrrs.app

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val TermBg = Color(0xFF16181F)
private val TopBarBg = Color(0xFF1E212B)
private val InputBg = Color(0xFF12141A)
private val BorderSubtle = Color(0xFF2E3342)
private val AccentCyan = Color(0xFF8BE9FD)
private val AccentGreen = Color(0xFF50FA7B)
private val AccentYellow = Color(0xFFF1FA8C)
private val AccentRed = Color(0xFFFF5555)
private val TextPrimary = Color(0xFFEAECEF)
private val TextMuted = Color(0xFF7D8599)

private const val PREFS_NAME = "mtr_rs_prefs"
private const val KEY_HISTORY = "host_history"
private const val KEY_LAST_HOST = "last_host"
private const val KEY_IP_MODE = "ip_mode"
private const val KEY_DNS = "resolve_dns"
private const val KEY_SHOW_IPS = "show_ips"
private const val KEY_SHOW_ASN = "show_asn"
private const val MAX_HISTORY = 15

private object HostStore {
    fun loadHistory(ctx: Context): List<String> {
        val raw = ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_HISTORY, null) ?: return listOf("fb.com", "1.1.1.1", "8.8.8.8")
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { i ->
                arr.optString(i).trim().takeIf { it.isNotEmpty() }
            }
        } catch (_: Exception) {
            listOf("fb.com", "1.1.1.1", "8.8.8.8")
        }
    }

    fun saveHistory(ctx: Context, list: List<String>) {
        val arr = JSONArray()
        list.take(MAX_HISTORY).forEach { arr.put(it) }
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_HISTORY, arr.toString())
            .apply()
    }

    fun addHost(ctx: Context, host: String, current: List<String>): List<String> {
        val clean = host.trim()
        if (clean.isEmpty()) return current
        val updated = (listOf(clean) + current.filterNot { it.equals(clean, ignoreCase = true) })
            .take(MAX_HISTORY)
        saveHistory(ctx, updated)
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_LAST_HOST, clean)
            .apply()
        return updated
    }

    fun removeHost(ctx: Context, host: String, current: List<String>): List<String> {
        val updated = current.filterNot { it == host }
        saveHistory(ctx, updated)
        return updated
    }

    fun loadLastHost(ctx: Context): String =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_LAST_HOST, "fb.com") ?: "fb.com"

    fun loadIpMode(ctx: Context): Int =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_IP_MODE, 0)

    fun loadDns(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_DNS, true)

    fun loadShowIps(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_SHOW_IPS, false)

    fun loadShowAsn(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_SHOW_ASN, false)

    fun saveOptions(ctx: Context, ipMode: Int, dns: Boolean, showIps: Boolean, showAsn: Boolean) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putInt(KEY_IP_MODE, ipMode)
            .putBoolean(KEY_DNS, dns)
            .putBoolean(KEY_SHOW_IPS, showIps)
            .putBoolean(KEY_SHOW_ASN, showAsn)
            .apply()
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = TermBg,
                    surface = TopBarBg,
                    primary = AccentCyan,
                    onPrimary = Color.Black,
                    onBackground = TextPrimary,
                    onSurface = TextPrimary
                )
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = TermBg
                ) {
                    MtrTerminalScreen()
                }
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        MtrBridge.stop()
    }
}

@Composable
fun MtrTerminalScreen() {
    val ctx = LocalContext.current

    var target by remember { mutableStateOf(HostStore.loadLastHost(ctx)) }
    var history by remember { mutableStateOf(HostStore.loadHistory(ctx)) }
    var ipMode by remember { mutableIntStateOf(HostStore.loadIpMode(ctx)) }
    var resolveDns by remember { mutableStateOf(HostStore.loadDns(ctx)) }
    var showIps by remember { mutableStateOf(HostStore.loadShowIps(ctx)) }
    var showAsn by remember { mutableStateOf(HostStore.loadShowAsn(ctx)) }
    var errorMsg by remember { mutableStateOf(MtrBridge.initError()) }
    var snapshot by remember { mutableStateOf(MtrSnapshot()) }
    var clockStr by remember { mutableStateOf(currentIsoTime()) }

    val scope = rememberCoroutineScope()
    val hScroll = rememberScrollState()

    LaunchedEffect(Unit) {
        while (true) {
            snapshot = withContext(Dispatchers.IO) { MtrBridge.getSnapshot() }
            clockStr = currentIsoTime()
            delay(250)
        }
    }

    fun startTrace(hostOverride: String? = null) {
        val host = (hostOverride ?: target).trim()
        if (host.isEmpty()) {
            errorMsg = "Target host tidak boleh kosong"
            return
        }
        target = host
        history = HostStore.addHost(ctx, host, history)
        HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
        errorMsg = null
        scope.launch {
            val err = withContext(Dispatchers.IO) {
                MtrBridge.start(host, ipMode, 30, resolveDns, showIps, showAsn)
            }
            if (err.isNotEmpty()) {
                errorMsg = err
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(TermBg)
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        // Compact Top Control Bar
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(TopBarBg)
                .padding(horizontal = 8.dp, vertical = 6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(34.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(InputBg)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                        .padding(horizontal = 8.dp),
                    contentAlignment = Alignment.CenterStart
                ) {
                    if (target.isEmpty()) {
                        Text(
                            text = "Host / IP (mis. fb.com)",
                            color = TextMuted,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    BasicTextField(
                        value = target,
                        onValueChange = { target = it },
                        singleLine = true,
                        cursorBrush = SolidColor(AccentCyan),
                        textStyle = TextStyle(
                            color = TextPrimary,
                            fontSize = 13.sp,
                            fontFamily = FontFamily.Monospace
                        ),
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                        keyboardActions = KeyboardActions(onGo = { startTrace() }),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                CompactActionBtn(
                    label = if (snapshot.running) "Stop" else "Start",
                    bg = if (snapshot.running) AccentRed else AccentGreen,
                    fg = Color.Black,
                    onClick = {
                        if (snapshot.running) {
                            scope.launch(Dispatchers.IO) { MtrBridge.stop() }
                        } else {
                            startTrace()
                        }
                    }
                )
            }

            // Saved / Recent Hosts quick-pick bar
            if (history.isNotEmpty()) {
                Spacer(modifier = Modifier.height(5.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    history.forEach { savedHost ->
                        val isCurrent = savedHost.equals(target.trim(), ignoreCase = true)
                        Row(
                            modifier = Modifier
                                .clip(RoundedCornerShape(4.dp))
                                .background(if (isCurrent) Color(0xFF283244) else InputBg)
                                .border(
                                    1.dp,
                                    if (isCurrent) AccentCyan else BorderSubtle,
                                    RoundedCornerShape(4.dp)
                                )
                                .clickable { startTrace(savedHost) }
                                .padding(start = 7.dp, end = 4.dp, top = 2.dp, bottom = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = savedHost,
                                color = if (isCurrent) AccentCyan else TextPrimary,
                                fontSize = 10.sp,
                                fontFamily = FontFamily.Monospace
                            )
                            Text(
                                text = "×",
                                color = TextMuted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                modifier = Modifier
                                    .clickable {
                                        history = HostStore.removeHost(ctx, savedHost, history)
                                    }
                                    .padding(horizontal = 2.dp)
                            )
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(5.dp))

            // Tight single-row option & action pills (fits cleanly without clipping)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                MiniTogglePill("Auto", ipMode == 0) {
                    ipMode = 0
                    HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
                }
                MiniTogglePill("v4", ipMode == 4) {
                    ipMode = 4
                    HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
                }
                MiniTogglePill("v6", ipMode == 6) {
                    ipMode = 6
                    HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
                }

                Text("|", color = BorderSubtle, fontSize = 11.sp, fontFamily = FontFamily.Monospace)

                MiniTogglePill("DNS", resolveDns) {
                    resolveDns = !resolveDns
                    MtrBridge.setFlags(resolveDns, showIps, showAsn)
                    HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
                }
                MiniTogglePill("IP", showIps) {
                    showIps = !showIps
                    MtrBridge.setFlags(resolveDns, showIps, showAsn)
                    HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
                }
                MiniTogglePill("ASN", showAsn) {
                    showAsn = !showAsn
                    MtrBridge.setFlags(resolveDns, showIps, showAsn)
                    HostStore.saveOptions(ctx, ipMode, resolveDns, showIps, showAsn)
                }

                if (snapshot.running) {
                    Text("|", color = BorderSubtle, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    MiniTogglePill(
                        label = if (snapshot.paused) "Resume" else "Pause",
                        active = snapshot.paused,
                        activeBg = AccentYellow
                    ) {
                        scope.launch(Dispatchers.IO) { MtrBridge.togglePause() }
                    }
                    MiniTogglePill("Reset", false) {
                        scope.launch(Dispatchers.IO) { MtrBridge.reset() }
                    }
                }
            }
        }

        // Error banner
        if (!errorMsg.isNullOrBlank()) {
            Text(
                text = errorMsg!!,
                color = AccentRed,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0x33FF5555))
                    .padding(horizontal = 8.dp, vertical = 5.dp)
            )
        }

        // Classic MTR Terminal Header
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 4.dp)
        ) {
            Text(
                text = "My traceroute  [v0.2.0]",
                color = TextPrimary,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth()
            )
            val targetLabel = if (snapshot.targetHost.isNotEmpty()) {
                val pausedTag = if (snapshot.paused) " [PAUSED]" else ""
                "${snapshot.localIp} -> ${snapshot.targetHost}$pausedTag"
            } else {
                "Pilih host tersimpan atau ketik target lalu Start"
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = targetLabel,
                    color = TextPrimary,
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text(
                    text = clockStr,
                    color = TextMuted,
                    fontSize = 9.5.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }

        // Dynamic host column width so there is NO huge blank space between Host and Loss%,
        // and all 7 stat columns (Loss%, Snt, Last, Avg, Best, Wrst, StDev) fit cleanly on portrait!
        val longestHost = remember(snapshot.hops, showAsn, showIps) {
            snapshot.hops
                .filter { !it.waiting }
                .maxOfOrNull { formatRawHost(it).length + 4 } // +4 for "10. "
                ?: 19
        }
        val maxCap = if (showAsn || showIps) 34 else 24
        val hostColWidth = longestHost.coerceIn(18, maxCap)

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .horizontalScroll(hScroll)
                .padding(horizontal = 6.dp)
        ) {
            Column(modifier = Modifier.fillMaxHeight()) {
                // Group header aligned over Packets (Loss%+Snt) and Pings (Last..StDev)
                val groupHeader = " ".repeat(hostColWidth + 2) +
                    "  Packets             Pings"
                Text(
                    text = groupHeader,
                    color = TextPrimary,
                    fontSize = 9.5.sp,
                    lineHeight = 13.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    softWrap = false
                )

                // Column header: Host  Loss%  Snt  Last   Avg  Best  Wrst StDev
                val colHeader = String.format(
                    Locale.US,
                    " %-${hostColWidth}s %6s %4s %5s %5s %5s %5s %5s",
                    "Host",
                    "Loss%",
                    "Snt",
                    "Last",
                    "Avg",
                    "Best",
                    "Wrst",
                    "StDev"
                )
                Text(
                    text = colHeader,
                    color = TextPrimary,
                    fontSize = 9.5.sp,
                    lineHeight = 13.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace,
                    softWrap = false
                )

                Spacer(modifier = Modifier.height(2.dp))

                LazyColumn(
                    modifier = Modifier.fillMaxHeight(),
                    contentPadding = PaddingValues(bottom = 10.dp)
                ) {
                    items(snapshot.hops, key = { it.ttl }) { hop ->
                        MtrTerminalRow(hop = hop, hostColWidth = hostColWidth)
                    }
                }
            }
        }

        // Slim bottom status line
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(TopBarBg)
                .padding(horizontal = 8.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            val backendText = if (snapshot.backend.isNotEmpty()) {
                "Backend: ${snapshot.backend} | Target: ${snapshot.targetIp}"
            } else {
                "Rust Native MTR"
            }
            Text(
                text = backendText,
                color = TextMuted,
                fontSize = 9.5.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (snapshot.running) {
                Text(
                    text = "Cycles: ${snapshot.cycles}",
                    color = if (snapshot.paused) AccentYellow else AccentGreen,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

private fun formatRawHost(hop: HopRow): String {
    return if (hop.waiting) {
        "(waiting for reply)"
    } else if (!hop.asn.isNullOrBlank()) {
        String.format(Locale.US, "%-8s %s", hop.asn, hop.host)
    } else {
        hop.host
    }
}

@Composable
private fun MtrTerminalRow(hop: HopRow, hostColWidth: Int) {
    val prefix = String.format(Locale.US, "%2d. ", hop.ttl)
    val maxHostLen = (hostColWidth - prefix.length + 1).coerceAtLeast(10)

    val rawHost = formatRawHost(hop)
    val hostTrunc = if (rawHost.length > maxHostLen) {
        rawHost.substring(0, maxHostLen)
    } else {
        rawHost
    }

    val lineText = if (hop.waiting) {
        "$prefix$hostTrunc"
    } else {
        String.format(
            Locale.US,
            "%s%-${maxHostLen}s %5.1f%% %4d %5.1f %5.1f %5.1f %5.1f %5.1f",
            prefix,
            hostTrunc,
            hop.lossPct,
            hop.sent,
            hop.lastMs,
            hop.avgMs,
            hop.bestMs,
            hop.worstMs,
            hop.stdevMs
        )
    }

    val rowColor = when {
        hop.waiting -> TextMuted
        hop.lossPct >= 50.0 && hop.sent > 0 -> AccentRed
        hop.lossPct > 0.0 -> AccentYellow
        else -> TextPrimary
    }

    Text(
        text = lineText,
        color = rowColor,
        fontSize = 9.5.sp,
        lineHeight = 14.sp,
        fontFamily = FontFamily.Monospace,
        softWrap = false,
        modifier = Modifier.padding(vertical = 0.5.dp)
    )
}

@Composable
private fun CompactActionBtn(
    label: String,
    bg: Color,
    fg: Color,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .height(34.dp)
            .clip(RoundedCornerShape(6.dp))
            .background(bg)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = fg,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
    }
}

@Composable
private fun MiniTogglePill(
    label: String,
    active: Boolean,
    activeBg: Color = AccentCyan,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(if (active) activeBg else InputBg)
            .border(1.dp, if (active) activeBg else BorderSubtle, RoundedCornerShape(4.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 3.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = if (active) Color.Black else TextMuted,
            fontSize = 10.sp,
            fontWeight = if (active) FontWeight.Bold else FontWeight.Normal,
            fontFamily = FontFamily.Monospace
        )
    }
}

private fun currentIsoTime(): String {
    val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ssZ", Locale.US)
    return fmt.format(Date())
}
