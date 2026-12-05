package com.mtrrs.app

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Density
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
import java.util.concurrent.atomic.AtomicBoolean

private var TermBg by mutableStateOf(Color(0xFF16181F))
private var TopBarBg by mutableStateOf(Color(0xFF1E212B))
private var InputBg by mutableStateOf(Color(0xFF12141A))
private var CardBg by mutableStateOf(Color(0xFF1B1E27))
private var BorderSubtle by mutableStateOf(Color(0xFF2E3342))
private var AccentCyan by mutableStateOf(Color(0xFF8BE9FD))
private var AccentGreen by mutableStateOf(Color(0xFF50FA7B))
private var AccentYellow by mutableStateOf(Color(0xFFF1FA8C))
private var AccentRed by mutableStateOf(Color(0xFFFF5555))
private var TextPrimary by mutableStateOf(Color(0xFFEAECEF))
private var TextMuted by mutableStateOf(Color(0xFF7D8599))
private var IsDarkTheme by mutableStateOf(true)
private var SparkThemeIdx by mutableIntStateOf(0)
private var SpikeThresholdMs by mutableIntStateOf(50)

private val ACCENT_NAMES = listOf("Cyan", "Emerald", "Amber", "Purple", "Rose", "Blue")
private val ACCENT_DARK = listOf(
    Color(0xFF8BE9FD), Color(0xFF50FA7B), Color(0xFFFFB86C),
    Color(0xFFBD93F9), Color(0xFFFF79C6), Color(0xFF60A5FA)
)
private val ACCENT_LIGHT = listOf(
    Color(0xFF0077B6), Color(0xFF15803D), Color(0xFFC2410C),
    Color(0xFF6D28D9), Color(0xFFBE185D), Color(0xFF1D4ED8)
)
private val SPARK_THEME_NAMES = listOf("Traffic", "Ocean", "Neon", "Mono")

private fun applyAppTheme(darkMode: Boolean, accentIdx: Int) {
    val idx = accentIdx.coerceIn(0, ACCENT_DARK.lastIndex)
    IsDarkTheme = darkMode
    if (darkMode) {
        TermBg = Color(0xFF16181F)
        TopBarBg = Color(0xFF1E212B)
        InputBg = Color(0xFF12141A)
        CardBg = Color(0xFF1B1E27)
        BorderSubtle = Color(0xFF2E3342)
        AccentCyan = ACCENT_DARK[idx]
        AccentGreen = Color(0xFF50FA7B)
        AccentYellow = Color(0xFFF1FA8C)
        AccentRed = Color(0xFFFF5555)
        TextPrimary = Color(0xFFEAECEF)
        TextMuted = Color(0xFF7D8599)
    } else {
        TermBg = Color(0xFFF5F7FA)
        TopBarBg = Color(0xFFE8EDF5)
        InputBg = Color(0xFFFFFFFF)
        CardBg = Color(0xFFFFFFFF)
        BorderSubtle = Color(0xFFCBD5E1)
        AccentCyan = ACCENT_LIGHT[idx]
        AccentGreen = Color(0xFF15803D)
        AccentYellow = Color(0xFFB45309)
        AccentRed = Color(0xFFDC2626)
        TextPrimary = Color(0xFF0F172A)
        TextMuted = Color(0xFF64748B)
    }
}

private const val PREFS_NAME = "mtr_rs_prefs"
private const val KEY_HISTORY = "host_history"
private const val KEY_LAST_HOST = "last_host"
private const val KEY_IP_MODE = "ip_mode"
private const val KEY_DNS = "resolve_dns"
private const val KEY_SHOW_IPS = "show_ips"
private const val KEY_SHOW_ASN = "show_asn"
private const val KEY_FONT_SCALE = "font_scale"
private const val KEY_DARK_MODE = "dark_mode"
private const val KEY_ACCENT_IDX = "accent_idx"
private const val KEY_SPARK_THEME = "spark_theme_idx"
private const val KEY_SPIKE_THRESHOLD = "spike_threshold"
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

    fun loadFontScale(ctx: Context): Float =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getFloat(KEY_FONT_SCALE, 1.0f).coerceIn(0.8f, 1.6f)

    fun saveFontScale(ctx: Context, scale: Float) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit().putFloat(KEY_FONT_SCALE, scale.coerceIn(0.8f, 1.6f)).apply()
    }

    fun loadDarkMode(ctx: Context): Boolean =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getBoolean(KEY_DARK_MODE, true)

    fun loadAccentIdx(ctx: Context): Int =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_ACCENT_IDX, 0)

    fun loadSparkTheme(ctx: Context): Int =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_SPARK_THEME, 0)

    fun loadSpikeThreshold(ctx: Context): Int =
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).getInt(KEY_SPIKE_THRESHOLD, 50)

    fun saveThemePrefs(ctx: Context, dark: Boolean, accent: Int, spark: Int, spikeMs: Int) {
        ctx.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_DARK_MODE, dark)
            .putInt(KEY_ACCENT_IDX, accent)
            .putInt(KEY_SPARK_THEME, spark)
            .putInt(KEY_SPIKE_THRESHOLD, spikeMs)
            .apply()
    }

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
        applyAppTheme(HostStore.loadDarkMode(this), HostStore.loadAccentIdx(this))
        SparkThemeIdx = HostStore.loadSparkTheme(this)
        SpikeThresholdMs = HostStore.loadSpikeThreshold(this)
        setContent {
            MaterialTheme(
                colorScheme = if (IsDarkTheme) {
                    darkColorScheme(
                        background = TermBg,
                        surface = TopBarBg,
                        primary = AccentCyan,
                        onPrimary = Color.Black,
                        onBackground = TextPrimary,
                        onSurface = TextPrimary
                    )
                } else {
                    lightColorScheme(
                        background = TermBg,
                        surface = TopBarBg,
                        primary = AccentCyan,
                        onPrimary = Color.White,
                        onBackground = TextPrimary,
                        onSurface = TextPrimary
                    )
                }
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = TermBg
                ) {
                    MainAppScreen()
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
fun MainAppScreen() {
    val ctx = LocalContext.current
    val baseDensity = LocalDensity.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var activeTab by remember { mutableIntStateOf(0) } // 0 = MTR, 1 = DIG, 2 = NMAP, 3 = TOOLS
    var userFontScale by remember { mutableFloatStateOf(HostStore.loadFontScale(ctx)) }
    var darkMode by remember { mutableStateOf(HostStore.loadDarkMode(ctx)) }
    var accentIdx by remember { mutableIntStateOf(HostStore.loadAccentIdx(ctx)) }
    var sparkTheme by remember { mutableIntStateOf(HostStore.loadSparkTheme(ctx)) }
    var spikeThresh by remember { mutableIntStateOf(HostStore.loadSpikeThreshold(ctx)) }

    var showSettings by remember { mutableStateOf(false) }
    var showHelp by remember { mutableStateOf(false) }
    var showDoctor by remember { mutableStateOf(false) }
    var doctorRunning by remember { mutableStateOf(false) }
    var doctorText by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(TermBg)
            .statusBarsPadding()
            .navigationBarsPadding()
    ) {
        // Top Mode Switcher Bar + Compact Settings Button (⚙)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(InputBg)
                .padding(horizontal = 8.dp, vertical = 5.dp),
            horizontalArrangement = Arrangement.spacedBy(5.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            listOf("MTR", "DIG", "NMAP", "TOOLS").forEachIndexed { idx, title ->
                val selected = activeTab == idx
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .height(30.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(if (selected) AccentCyan else TopBarBg)
                        .border(
                            1.dp,
                            if (selected) AccentCyan else BorderSubtle,
                            RoundedCornerShape(6.dp)
                        )
                        .clickable { activeTab = idx },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = title,
                        color = if (selected) (if (IsDarkTheme) Color.Black else Color.White) else TextPrimary,
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }

            // Compact Help (?) button
            Box(
                modifier = Modifier
                    .height(30.dp)
                    .clip(RoundedCornerShape(6.dp))
                    .background(TopBarBg)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                    .clickable { showHelp = true }
                    .padding(horizontal = 8.dp),
                contentAlignment = Alignment.Center
            ) {
                Text("?", color = AccentYellow, fontSize = 13.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
            }

            // Compact Settings / Theme / Font / Doctor modal trigger
            Box(
                modifier = Modifier
                    .height(30.dp)
                    .clip(RoundedCornerShape(6.dp))
                    .background(TopBarBg)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                    .clickable { showSettings = true }
                    .padding(horizontal = 9.dp),
                contentAlignment = Alignment.Center
            ) {
                Text("⚙", color = AccentCyan, fontSize = 13.sp, fontWeight = FontWeight.Bold)
            }
        }
        HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

        CompositionLocalProvider(
            LocalDensity provides Density(
                density = baseDensity.density,
                fontScale = baseDensity.fontScale * userFontScale
            )
        ) {
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                when (activeTab) {
                    0 -> MtrTerminalScreen()
                    1 -> DigTerminalScreen()
                    2 -> NmapTerminalScreen()
                    else -> ToolsTerminalScreen()
                }
            }
        }
    }

    // Settings, Theme, Font Zoom & Doctor Dialog
    if (showSettings) {
        AlertDialog(
            onDismissRequest = { showSettings = false },
            containerColor = TopBarBg,
            titleContentColor = TextPrimary,
            textContentColor = TextPrimary,
            title = {
                Text("Tampilan & Diagnostik", fontSize = 14.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    // Dark / Light Mode
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Mode Tema", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = TextMuted)
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            MiniTogglePill("Dark", darkMode, AccentCyan) {
                                darkMode = true
                                applyAppTheme(true, accentIdx)
                                HostStore.saveThemePrefs(ctx, true, accentIdx, sparkTheme, spikeThresh)
                            }
                            MiniTogglePill("Light", !darkMode, AccentCyan) {
                                darkMode = false
                                applyAppTheme(false, accentIdx)
                                HostStore.saveThemePrefs(ctx, false, accentIdx, sparkTheme, spikeThresh)
                            }
                        }
                    }

                    // Accent Color
                    Text("Warna Aksen", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = TextMuted)
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        ACCENT_NAMES.forEachIndexed { idx, name ->
                            val swatch = if (darkMode) ACCENT_DARK[idx] else ACCENT_LIGHT[idx]
                            MiniTogglePill(name, accentIdx == idx, swatch) {
                                accentIdx = idx
                                applyAppTheme(darkMode, idx)
                                HostStore.saveThemePrefs(ctx, darkMode, idx, sparkTheme, spikeThresh)
                            }
                        }
                    }

                    // Sparkline Palette
                    Text("Palet Sparkline", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = TextMuted)
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        SPARK_THEME_NAMES.forEachIndexed { idx, name ->
                            MiniTogglePill(name, sparkTheme == idx, AccentCyan) {
                                sparkTheme = idx
                                SparkThemeIdx = idx
                                HostStore.saveThemePrefs(ctx, darkMode, accentIdx, idx, spikeThresh)
                            }
                        }
                    }

                    // Font Size Zoom
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Ukuran Teks", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = TextMuted)
                        Row(horizontalArrangement = Arrangement.spacedBy(5.dp), verticalAlignment = Alignment.CenterVertically) {
                            MiniTogglePill("A-", false) {
                                val next = (userFontScale - 0.1f).coerceIn(0.8f, 1.6f)
                                userFontScale = next
                                HostStore.saveFontScale(ctx, next)
                            }
                            Text(
                                text = "${(userFontScale * 100).toInt()}%",
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = AccentCyan
                            )
                            MiniTogglePill("A+", false) {
                                val next = (userFontScale + 0.1f).coerceIn(0.8f, 1.6f)
                                userFontScale = next
                                HostStore.saveFontScale(ctx, next)
                            }
                        }
                    }

                    // Latency Spike Threshold
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Ambang Spike", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = TextMuted)
                        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            listOf(30, 50, 100).forEach { ms ->
                                MiniTogglePill("${ms}ms", spikeThresh == ms, AccentYellow) {
                                    spikeThresh = ms
                                    SpikeThresholdMs = ms
                                    HostStore.saveThemePrefs(ctx, darkMode, accentIdx, sparkTheme, ms)
                                }
                            }
                        }
                    }

                    HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

                    // Doctor Mode Self-Check trigger
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(6.dp))
                            .background(AccentGreen)
                            .clickable {
                                showSettings = false
                                showDoctor = true
                                doctorRunning = true
                                doctorText = "Menjalankan Doctor self-check..."
                                scope.launch {
                                    val targetHost = HostStore.loadLastHost(ctx)
                                    val rep = withContext(Dispatchers.IO) {
                                        MtrAnalytics.runDoctor(ctx, targetHost)
                                    }
                                    doctorText = rep
                                    doctorRunning = false
                                }
                            }
                            .padding(vertical = 8.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            text = "Jalankan Doctor Mode (Self-Check)",
                            color = Color.Black,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showSettings = false }) {
                    Text("Tutup", color = AccentCyan, fontFamily = FontFamily.Monospace)
                }
            }
        )
    }

    // Doctor Mode Result Dialog
    if (showDoctor) {
        AlertDialog(
            onDismissRequest = { showDoctor = false },
            containerColor = TopBarBg,
            titleContentColor = TextPrimary,
            textContentColor = TextPrimary,
            title = {
                Text("Doctor Mode Self-Check", fontSize = 13.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
            },
            text = {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .clip(RoundedCornerShape(6.dp))
                        .background(InputBg)
                        .padding(8.dp)
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = doctorText,
                        color = if (doctorRunning) AccentCyan else TextPrimary,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        lineHeight = 14.sp
                    )
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    clipboard.setText(AnnotatedString(doctorText))
                }) {
                    Text("COPY", color = AccentGreen, fontFamily = FontFamily.Monospace)
                }
            },
            confirmButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    TextButton(onClick = {
                        MtrAnalytics.shareText(ctx, "mtr-rs Doctor Report", doctorText)
                    }) {
                        Text("SHARE", color = AccentCyan, fontFamily = FontFamily.Monospace)
                    }
                    TextButton(onClick = { showDoctor = false }) {
                        Text("Tutup", color = TextMuted, fontFamily = FontFamily.Monospace)
                    }
                }
            }
        )
    }

    // Help / Query Format Guide Dialog
    if (showHelp) {
        val helpEntries = listOf(
            Triple(
                "mtr IP | HOST",
                listOf("1.1.1.1", "example.com", "103.250.11.168:22020"),
                "Tab MTR: Traceroute & monitoring latency/loss/jitter real-time (IPv4/IPv6). Jika memakai format IP:PORT (mis. 103.250.11.168:22020), otomatis cek status port TCP (OPEN/CLOSED/FILTERED) sambil menjalankan MTR."
            ),
            Triple(
                "tcp IP:PORT  |  tcp6 HOST:PORT",
                listOf("103.250.11.168:22020", "[2607:f8b0::2]:80", "example.com:443", "example.com"),
                "Tab TOOLS -> TCP: Tes aksesibilitas & latency port TCP. PORT boleh dikosongkan (default 80). Aktifkan toggle IPv6 untuk memaksa IPv6 (setara tcp6)."
            ),
            Triple(
                "dig HOST [TYPE] [@NAMESERVER]",
                listOf("example.com A", "example.com AAAA", "1.1.1.1 PTR", "cloudflare.com MX"),
                "Tab DIG: DNS record lookup (A, AAAA, CNAME, TXT, MX, NS, PTR, CAA, SOA, SRV, DNSKEY, ANY) dengan dukungan custom resolver, +tcp, +dnssec, dan +trace."
            ),
            Triple(
                "nmap TARGET  (Port Scanner)",
                listOf("103.250.11.168 (port 22020)", "example.com (Top 100)", "192.168.1.0/24"),
                "Tab NMAP: Pemindaian port TCP Connect & banner grabbing (-sV) tanpa root."
            ),
            Triple(
                "ssl | route | whois | ipcalc",
                listOf("SSL: cloudflare.com:443", "WHOIS: 103.250.11.168", "IPCALC: 192.168.1.0/24"),
                "Tab TOOLS: Inspeksi sertifikat SSL/TLS, tabel routing lokal, query WHOIS domain/IP/ASN, dan kalkulator subnet CIDR."
            )
        )
        AlertDialog(
            onDismissRequest = { showHelp = false },
            containerColor = CardBg,
            titleContentColor = AccentCyan,
            textContentColor = TextPrimary,
            title = {
                Text(
                    "Help — Format Query & Panduan",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 420.dp)
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        "Query format: <COMMAND> <SUBJECT>",
                        color = AccentYellow,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        fontFamily = FontFamily.Monospace
                    )
                    helpEntries.forEach { (query, examples, desc) ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(InputBg)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                                .padding(8.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            Text("QUERY: $query", color = AccentCyan, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            Text("EXAMPLES:", color = TextMuted, fontSize = 9.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            examples.forEach { ex ->
                                Text("  $ex", color = AccentGreen, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                            }
                            Text("DESCRIPTION:", color = TextMuted, fontSize = 9.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            Text(desc, color = TextPrimary, fontSize = 10.sp, lineHeight = 14.sp)
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showHelp = false }) {
                    Text("Tutup", color = AccentCyan, fontFamily = FontFamily.Monospace)
                }
            }
        )
    }
}

@Composable
fun MtrTerminalScreen() {
    val ctx = LocalContext.current
    val clipboard = LocalClipboardManager.current

    var target by remember { mutableStateOf(HostStore.loadLastHost(ctx)) }
    var history by remember { mutableStateOf(HostStore.loadHistory(ctx)) }
    var ipMode by remember { mutableIntStateOf(HostStore.loadIpMode(ctx)) }
    var resolveDns by remember { mutableStateOf(HostStore.loadDns(ctx)) }
    var showIps by remember { mutableStateOf(HostStore.loadShowIps(ctx)) }
    var showAsn by remember { mutableStateOf(HostStore.loadShowAsn(ctx)) }
    var errorMsg by remember { mutableStateOf(MtrBridge.initError()) }
    var snapshot by remember { mutableStateOf(MtrSnapshot()) }
    var extrasMap by remember { mutableStateOf<Map<Int, HopExtraMetrics>>(emptyMap()) }
    var clockStr by remember { mutableStateOf(currentIsoTime()) }
    var netSummary by remember { mutableStateOf(MtrAnalytics.getNetworkSummary(ctx)) }

    // Record / Replay & Export & Expand states
    val tracker = remember { MtrMetricsTracker() }
    var replayMode by remember { mutableStateOf(false) }
    var hasSavedRecord by remember { mutableStateOf(MtrAnalytics.hasRecord(ctx)) }
    var statusToast by remember { mutableStateOf<String?>(null) }
    var showExportDialog by remember { mutableStateOf(false) }
    var expandedTtl by remember { mutableStateOf<Int?>(null) }
    var showSparkline by remember { mutableStateOf(true) }

    val scope = rememberCoroutineScope()
    val hScroll = rememberScrollState()

    LaunchedEffect(Unit) {
        var tick = 0
        while (true) {
            if (!replayMode) {
                val snap = withContext(Dispatchers.IO) { MtrBridge.getSnapshot() }
                snapshot = snap
                extrasMap = tracker.update(snap)
            }
            clockStr = currentIsoTime()
            if (tick % 12 == 0) {
                netSummary = MtrAnalytics.getNetworkSummary(ctx)
            }
            tick++
            delay(250)
        }
    }

    fun startTrace(hostOverride: String? = null) {
        val rawInput = (hostOverride ?: target).trim()
        if (rawInput.isEmpty()) {
            errorMsg = "Target host tidak boleh kosong"
            return
        }
        val (host, parsedPort) = NetTools.parseHostPort(rawInput)
        replayMode = false
        statusToast = if (parsedPort != null) "TCP :$parsedPort checking..." else null
        expandedTtl = null
        tracker.reset()
        extrasMap = emptyMap()
        target = rawInput
        history = HostStore.addHost(ctx, rawInput, history)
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
        if (parsedPort != null) {
            scope.launch {
                val tcpSummary = withContext(Dispatchers.IO) {
                    NetTools.runTcpTest(rawInput, forceV6 = (ipMode == 2), count = 1, timeoutMs = 2000)
                }
                val statusLine = tcpSummary.lineSequence()
                    .firstOrNull { it.trim().startsWith("seq=1") || it.startsWith("Status:") || it.startsWith("Error:") }
                    ?.trim() ?: "TCP :$parsedPort selesai"
                statusToast = "TCP :$parsedPort -> $statusLine"
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(TermBg)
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
                    label = if (snapshot.running && !replayMode) "Stop" else "Start",
                    bg = if (snapshot.running && !replayMode) AccentRed else AccentGreen,
                    fg = Color.Black,
                    onClick = {
                        if (snapshot.running && !replayMode) {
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
                                .background(if (isCurrent) CardBg else InputBg)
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
                MiniTogglePill("SPARK", showSparkline, AccentGreen) {
                    showSparkline = !showSparkline
                }

                Text("|", color = BorderSubtle, fontSize = 11.sp, fontFamily = FontFamily.Monospace)

                if (snapshot.hops.isNotEmpty()) {
                    MiniTogglePill("REC", false, AccentRed) {
                        MtrAnalytics.saveRecord(ctx, snapshot, extrasMap)
                        hasSavedRecord = true
                        statusToast = "Sesi direkam (${snapshot.hops.size} hop)"
                    }
                    MiniTogglePill("EXPORT", false, AccentCyan) {
                        showExportDialog = true
                    }
                }
                if (hasSavedRecord) {
                    MiniTogglePill(
                        label = if (replayMode) "EXIT REPLAY" else "REPLAY",
                        active = replayMode,
                        activeBg = AccentYellow
                    ) {
                        if (replayMode) {
                            replayMode = false
                            statusToast = null
                        } else {
                            val loaded = MtrAnalytics.loadReplay(ctx)
                            if (loaded != null) {
                                replayMode = true
                                snapshot = loaded.first
                                extrasMap = loaded.second
                                statusToast = "Mode Replay Offline"
                            }
                        }
                    }
                }

                if (snapshot.running && !replayMode) {
                    Text("|", color = BorderSubtle, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                    MiniTogglePill(
                        label = if (snapshot.paused) "Resume" else "Pause",
                        active = snapshot.paused,
                        activeBg = AccentYellow
                    ) {
                        scope.launch(Dispatchers.IO) { MtrBridge.togglePause() }
                    }
                    MiniTogglePill("Reset", false) {
                        tracker.reset()
                        extrasMap = emptyMap()
                        scope.launch(Dispatchers.IO) { MtrBridge.reset() }
                    }
                }
            }
        }

        // Error or status banner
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
        } else if (!statusToast.isNullOrBlank()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(CardBg)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = statusToast!!,
                    color = AccentCyan,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "×",
                    color = TextMuted,
                    fontSize = 12.sp,
                    modifier = Modifier.clickable { statusToast = null }.padding(horizontal = 4.dp)
                )
            }
        }

        // Classic MTR Terminal Header + Wi-Fi/Link Info
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 6.dp, vertical = 4.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "My traceroute [v0.2.0]",
                    color = TextPrimary,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = netSummary,
                    color = AccentCyan,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
            val targetLabel = if (snapshot.targetHost.isNotEmpty()) {
                val tag = when {
                    replayMode -> " [REPLAY]"
                    snapshot.paused -> " [PAUSED]"
                    else -> ""
                }
                "${snapshot.localIp} -> ${snapshot.targetHost}$tag"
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

        // Dynamic host column width so all stat columns fit cleanly on portrait
        val longestHost = remember(snapshot.hops, showAsn, showIps) {
            snapshot.hops
                .filter { !it.waiting }
                .maxOfOrNull { formatRawHost(it).length + 4 }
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
                    contentPadding = PaddingValues(bottom = 12.dp)
                ) {
                    itemsIndexed(snapshot.hops, key = { _, it -> it.ttl }) { idx, hop ->
                        val delta = MtrAnalytics.hopLatencyDelta(snapshot.hops, idx)
                        val isSpike = delta != null && delta >= SpikeThresholdMs.toDouble()
                        val lossDiag = MtrAnalytics.diagnoseLoss(snapshot.hops, idx)
                        val extra = extrasMap[hop.ttl] ?: HopExtraMetrics()
                        MtrTerminalRow(
                            hop = hop,
                            hostColWidth = hostColWidth,
                            extra = extra,
                            spikeDelta = if (isSpike) delta else null,
                            lossDiag = lossDiag,
                            showSparkline = showSparkline,
                            expanded = expandedTtl == hop.ttl,
                            onToggleExpand = {
                                expandedTtl = if (expandedTtl == hop.ttl) null else hop.ttl
                            }
                        )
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
                "Backend: ${snapshot.backend} | Tap hop = EMA/Jitter"
            } else {
                "Rust Native MTR • Tap hop utk detail EMA & Jitter"
            }
            Text(
                text = backendText,
                color = TextMuted,
                fontSize = 9.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            if (snapshot.running || replayMode) {
                Text(
                    text = "Cycles: ${snapshot.cycles}",
                    color = if (snapshot.paused || replayMode) AccentYellow else AccentGreen,
                    fontSize = 9.5.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }

    // Export Report Dialog (TXT / CSV / JSON / HTML -> Copy or Share)
    if (showExportDialog) {
        AlertDialog(
            onDismissRequest = { showExportDialog = false },
            containerColor = TopBarBg,
            titleContentColor = TextPrimary,
            textContentColor = TextPrimary,
            title = {
                Text("Ekspor Laporan MTR", fontSize = 14.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "Pilih format untuk disalin (Copy) atau dibagikan (Share):",
                        color = TextMuted,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace
                    )
                    listOf(
                        "TXT" to { MtrAnalytics.buildTextReport(snapshot, extrasMap) },
                        "CSV" to { MtrAnalytics.buildCsvReport(snapshot, extrasMap) },
                        "JSON" to { MtrAnalytics.buildJsonReport(snapshot, extrasMap) },
                        "HTML" to { MtrAnalytics.buildHtmlReport(snapshot, extrasMap) }
                    ).forEach { (fmt, builder) ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(InputBg)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(fmt, color = TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                MiniTogglePill("COPY", true, AccentGreen) {
                                    clipboard.setText(AnnotatedString(builder()))
                                    statusToast = "Laporan $fmt disalin ke clipboard"
                                    showExportDialog = false
                                }
                                MiniTogglePill("SHARE", true, AccentCyan) {
                                    MtrAnalytics.shareText(ctx, "mtr-rs Report (${snapshot.targetHost}) [$fmt]", builder())
                                    showExportDialog = false
                                }
                            }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showExportDialog = false }) {
                    Text("Tutup", color = AccentCyan, fontFamily = FontFamily.Monospace)
                }
            }
        )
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

private fun sparkBarColor(rttMs: Double?, themeIdx: Int): Color {
    if (rttMs == null) return AccentRed
    return when (themeIdx) {
        1 -> when { // Ocean
            rttMs < 40.0 -> Color(0xFF2DD4BF)
            rttMs < 120.0 -> Color(0xFF38BDF8)
            else -> Color(0xFF818CF8)
        }
        2 -> when { // Neon
            rttMs < 40.0 -> Color(0xFFA3E635)
            rttMs < 120.0 -> Color(0xFFE879F9)
            else -> Color(0xFFFB7185)
        }
        3 -> when { // Mono
            rttMs < 40.0 -> AccentCyan.copy(alpha = 0.55f)
            rttMs < 120.0 -> AccentCyan.copy(alpha = 0.85f)
            else -> AccentCyan
        }
        else -> when { // Traffic
            rttMs < 40.0 -> AccentGreen
            rttMs < 120.0 -> AccentYellow
            else -> AccentRed
        }
    }
}

@Composable
private fun MtrTerminalRow(
    hop: HopRow,
    hostColWidth: Int,
    extra: HopExtraMetrics,
    spikeDelta: Double?,
    lossDiag: AndroidLossDiag,
    showSparkline: Boolean,
    expanded: Boolean,
    onToggleExpand: () -> Unit
) {
    val prefix = String.format(Locale.US, "%2d. ", hop.ttl)
    val maxHostLen = (hostColWidth - prefix.length + 1).coerceAtLeast(10)

    val rawHost = formatRawHost(hop)
    val hostTrunc = if (rawHost.length > maxHostLen) {
        rawHost.substring(0, maxHostLen)
    } else {
        rawHost
    }

    val badge = buildString {
        if (spikeDelta != null) append(" ⚠+${spikeDelta.toInt()}ms")
        when (lossDiag) {
            AndroidLossDiag.RATE_LIMITED -> append(" ℹRL")
            AndroidLossDiag.ACTUAL_LOSS -> append(" ⚠LOSS")
            AndroidLossDiag.CLEAN -> {}
        }
    }

    val lineText = if (hop.waiting) {
        "$prefix$hostTrunc"
    } else {
        String.format(
            Locale.US,
            "%s%-${maxHostLen}s %5.1f%% %4d %5.1f %5.1f %5.1f %5.1f %5.1f%s",
            prefix,
            hostTrunc,
            hop.lossPct,
            hop.sent,
            hop.lastMs,
            hop.avgMs,
            hop.bestMs,
            hop.worstMs,
            hop.stdevMs,
            badge
        )
    }

    val rowColor = when {
        hop.waiting -> TextMuted
        lossDiag == AndroidLossDiag.ACTUAL_LOSS && hop.lossPct >= 50.0 -> AccentRed
        spikeDelta != null || hop.lossPct > 0.0 -> AccentYellow
        else -> TextPrimary
    }

    val rowBg = when {
        spikeDelta != null -> AccentRed.copy(alpha = 0.13f)
        expanded -> CardBg
        else -> Color.Transparent
    }

    Column(
        modifier = Modifier
            .background(rowBg)
            .clickable { onToggleExpand() }
            .padding(vertical = 1.dp)
    ) {
        Text(
            text = lineText,
            color = rowColor,
            fontSize = 9.5.sp,
            lineHeight = 14.sp,
            fontFamily = FontFamily.Monospace,
            softWrap = false
        )

        // Compact PingPlotter-style Sparkline Canvas below each active hop
        if (showSparkline && !hop.waiting && extra.samples.isNotEmpty()) {
            val samples = extra.samples.takeLast(44)
            val maxV = (samples.filterNotNull().maxOrNull() ?: 20.0).coerceAtLeast(20.0)
            Canvas(
                modifier = Modifier
                    .padding(start = 18.dp, top = 1.dp, bottom = 2.dp)
                    .width(264.dp)
                    .height(10.dp)
            ) {
                val barW = 4.dp.toPx()
                val gap = 2.dp.toPx()
                samples.forEachIndexed { i, v ->
                    val x = i * (barW + gap)
                    if (x + barW > size.width) return@forEachIndexed
                    val hFrac = if (v == null) 1.0f else (v / maxV).toFloat().coerceIn(0.18f, 1.0f)
                    val barH = size.height * hFrac
                    drawRect(
                        color = sparkBarColor(v, SparkThemeIdx),
                        topLeft = Offset(x, size.height - barH),
                        size = Size(barW, barH)
                    )
                }
            }
        }

        // Tap-to-expand deep metrics (EMA, Jint, Javg, Jmax + Diagnosis note)
        if (expanded && !hop.waiting) {
            Column(
                modifier = Modifier
                    .padding(start = 18.dp, top = 2.dp, bottom = 4.dp)
                    .clip(RoundedCornerShape(4.dp))
                    .background(InputBg)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(4.dp))
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = String.format(
                        Locale.US,
                        "EMA: %.1fms  |  Jint: %.1fms  |  Javg: %.1fms  |  Jmax: %.1fms",
                        extra.emaMs, extra.jintMs, extra.javgMs, extra.jmaxMs
                    ),
                    color = AccentCyan,
                    fontSize = 9.sp,
                    fontFamily = FontFamily.Monospace,
                    softWrap = false
                )
                if (spikeDelta != null) {
                    Text(
                        text = String.format(Locale.US, "⚠ Latency Spike: +%.1f ms dibanding hop sebelumnya.", spikeDelta),
                        color = AccentRed,
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        softWrap = false
                    )
                }
                when (lossDiag) {
                    AndroidLossDiag.RATE_LIMITED -> Text(
                        text = "ℹ ICMP Rate Limiting: Loss di hop tengah, hop tujuan tetap lancar (bukan gangguan nyata).",
                        color = AccentYellow,
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        softWrap = false
                    )
                    AndroidLossDiag.ACTUAL_LOSS -> Text(
                        text = "⚠ Actual Packet Loss: Gangguan berlanjut hingga hop tujuan.",
                        color = AccentRed,
                        fontSize = 9.sp,
                        fontFamily = FontFamily.Monospace,
                        softWrap = false
                    )
                    AndroidLossDiag.CLEAN -> {}
                }
            }
        }
    }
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

@Composable
fun DigTerminalScreen() {
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var domain by remember { mutableStateOf("google.com") }
    var recordType by remember { mutableStateOf("A") }
    var server by remember { mutableStateOf("1.1.1.1") }
    var reverseMode by remember { mutableStateOf(false) }
    var useTcp by remember { mutableStateOf(false) }
    var traceMode by remember { mutableStateOf(false) }
    var dnssec by remember { mutableStateOf(false) }
    var shortMode by remember { mutableStateOf(false) }
    var ttlUnits by remember { mutableStateOf(false) }
    var rawView by remember { mutableStateOf(false) }
    var querying by remember { mutableStateOf(false) }
    var copiedNotice by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<DigResult?>(null) }

    fun runQuery() {
        val q = domain.trim()
        if (q.isEmpty() || querying) return
        querying = true
        copiedNotice = false
        val params = DigQueryParams(
            domain = q,
            recordType = recordType,
            server = server.trim().ifEmpty { "1.1.1.1" },
            reverse = reverseMode,
            useTcp = useTcp,
            trace = traceMode,
            dnssec = dnssec,
            shortOutput = shortMode,
            ttlUnits = ttlUnits
        )
        scope.launch {
            val res = withContext(Dispatchers.IO) { MtrBridge.digQuery(params) }
            result = res
            querying = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(TermBg)
    ) {
        // Top Dig Controls
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(TopBarBg)
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            // Row 1: Domain/IP input + Query button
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
                    if (domain.isEmpty()) {
                        Text(
                            text = if (reverseMode) "IP (mis. 8.8.8.8)" else "Domain (mis. google.com)",
                            color = TextMuted,
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                    BasicTextField(
                        value = domain,
                        onValueChange = { domain = it },
                        singleLine = true,
                        cursorBrush = SolidColor(AccentCyan),
                        textStyle = TextStyle(
                            color = TextPrimary,
                            fontSize = 13.sp,
                            fontFamily = FontFamily.Monospace
                        ),
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                        keyboardActions = KeyboardActions(onGo = { runQuery() }),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                CompactActionBtn(
                    label = if (querying) "..." else "DIG",
                    bg = AccentGreen,
                    fg = Color.Black,
                    onClick = { runQuery() }
                )
            }

            // Row 2: DNS Server input + presets
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                Text(
                    text = "@DNS:",
                    color = TextMuted,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace
                )
                Box(
                    modifier = Modifier
                        .width(108.dp)
                        .height(26.dp)
                        .clip(RoundedCornerShape(4.dp))
                        .background(InputBg)
                        .border(1.dp, BorderSubtle, RoundedCornerShape(4.dp))
                        .padding(horizontal = 6.dp),
                    contentAlignment = Alignment.CenterStart
                ) {
                    BasicTextField(
                        value = server,
                        onValueChange = { server = it },
                        singleLine = true,
                        cursorBrush = SolidColor(AccentCyan),
                        textStyle = TextStyle(
                            color = AccentCyan,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
                listOf("1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222").forEach { preset ->
                    MiniTogglePill(
                        label = preset,
                        active = server == preset,
                        activeBg = AccentCyan,
                        onClick = { server = preset }
                    )
                }
            }

            // Row 3: Record type pills
            if (!reverseMode) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    DnsClient.RECORD_TYPES.forEach { rt ->
                        MiniTogglePill(
                            label = rt,
                            active = recordType == rt,
                            activeBg = AccentYellow,
                            onClick = { recordType = rt }
                        )
                    }
                }
            }

            // Row 4: Dig flags + view & copy
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                MiniTogglePill("-x REV", reverseMode, AccentCyan) { reverseMode = !reverseMode }
                MiniTogglePill("+tcp", useTcp, AccentCyan) { useTcp = !useTcp }
                MiniTogglePill("+trace", traceMode, AccentCyan) { traceMode = !traceMode }
                MiniTogglePill("+dnssec", dnssec, AccentCyan) { dnssec = !dnssec }
                MiniTogglePill("+short", shortMode, AccentCyan) { shortMode = !shortMode }
                MiniTogglePill("+ttlunits", ttlUnits, AccentCyan) { ttlUnits = !ttlUnits }
                MiniTogglePill(if (rawView) "RAW" else "TABLE", rawView, AccentGreen) { rawView = !rawView }
                if (result?.formatted?.isNotEmpty() == true) {
                    MiniTogglePill(if (copiedNotice) "COPIED" else "COPY", copiedNotice, AccentGreen) {
                        clipboard.setText(AnnotatedString(result?.formatted ?: ""))
                        copiedNotice = true
                    }
                }
            }
        }

        HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

        // Result area
        val res = result
        if (querying) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    text = "Querying DNS ${domain.trim()} ($recordType) @${server.ifEmpty { "1.1.1.1" }}...",
                    color = AccentCyan,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        } else if (res == null) {
            Box(modifier = Modifier.fillMaxSize().padding(16.dp), contentAlignment = Alignment.Center) {
                Text(
                    text = "Masukkan domain atau IP, pilih tipe record (A, AAAA, MX, NS, TXT, SOA, SRV, CAA, dll.) lalu tekan DIG.",
                    color = TextMuted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    textAlign = TextAlign.Center
                )
            }
        } else if (!res.ok) {
            Box(modifier = Modifier.fillMaxSize().padding(12.dp)) {
                Text(
                    text = "ERROR: ${res.error}",
                    color = AccentRed,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        } else {
            // Summary line
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(CardBg)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = res.status,
                    color = if (res.status == "NOERROR" || res.status.startsWith("TRACE")) AccentGreen else AccentRed,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = "${res.server} (${res.transport}) • ${res.queryTimeMs}ms • ${res.wireSize}B",
                    color = TextMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            if (rawView || shortMode) {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .horizontalScroll(rememberScrollState())
                        .padding(8.dp)
                ) {
                    item {
                        Text(
                            text = res.formatted,
                            color = TextPrimary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 16.sp
                        )
                    }
                }
            } else if (res.traceSteps.isNotEmpty()) {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(res.traceSteps) { step ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(TopBarBg)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                                .padding(8.dp)
                        ) {
                            Text(
                                text = "${step.serverName} (${step.serverIp}) • ${step.queryTimeMs}ms • ${step.note}",
                                color = AccentCyan,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                            Spacer(Modifier.height(4.dp))
                            step.records.forEach { r ->
                                DigRecordRow(r)
                            }
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (res.answers.isNotEmpty()) {
                        item {
                            Text(
                                text = ";; ANSWER SECTION (${res.answers.size})",
                                color = AccentGreen,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        items(res.answers) { r -> DigRecordRow(r) }
                    } else {
                        item {
                            Text(
                                text = ";; Tidak ada record pada ANSWER SECTION.",
                                color = TextMuted,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    if (res.authorities.isNotEmpty()) {
                        item {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = ";; AUTHORITY SECTION (${res.authorities.size})",
                                color = AccentYellow,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        items(res.authorities) { r -> DigRecordRow(r) }
                    }
                    if (res.additionals.isNotEmpty()) {
                        item {
                            Spacer(Modifier.height(6.dp))
                            Text(
                                text = ";; ADDITIONAL SECTION (${res.additionals.size})",
                                color = AccentCyan,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                        items(res.additionals) { r -> DigRecordRow(r) }
                    }
                }
            }
        }
    }
}

@Composable
private fun DigRecordRow(r: DigRecord) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(4.dp))
            .background(CardBg)
            .padding(horizontal = 8.dp, vertical = 5.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = r.name,
                color = TextPrimary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Text(
                text = "${r.rtype}  TTL:${r.ttl}",
                color = AccentCyan,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace
            )
        }
        Spacer(Modifier.height(2.dp))
        Text(
            text = r.rdata,
            color = AccentGreen,
            fontSize = 12.sp,
            fontFamily = FontFamily.Monospace
        )
    }
}

@Composable
fun NmapTerminalScreen() {
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var target by remember { mutableStateOf("1.1.1.1") }
    var portSpec by remember { mutableStateOf("top100") }
    var serviceVersion by remember { mutableStateOf(true) }
    var pingScan by remember { mutableStateOf(false) }
    var openOnly by remember { mutableStateOf(false) }
    var scanUdp by remember { mutableStateOf(false) }
    var scriptScan by remember { mutableStateOf(false) }
    var osDetect by remember { mutableStateOf(false) }
    var showReason by remember { mutableStateOf(true) }
    var rawView by remember { mutableStateOf(false) }
    var scanning by remember { mutableStateOf(false) }
    var progDone by remember { mutableIntStateOf(0) }
    var progTotal by remember { mutableIntStateOf(1) }
    var copiedNotice by remember { mutableStateOf(false) }
    var report by remember { mutableStateOf<NmapReport?>(null) }
    val cancelFlag = remember { AtomicBoolean(false) }

    fun startScan() {
        val t = target.trim()
        if (t.isEmpty() || scanning) return
        cancelFlag.set(false)
        scanning = true
        copiedNotice = false
        progDone = 0
        progTotal = 1
        val params = NmapParams(
            target = t,
            portSpec = portSpec.trim().ifEmpty { "top100" },
            pingScan = pingScan,
            serviceVersion = serviceVersion,
            openOnly = openOnly,
            scanUdp = scanUdp,
            scriptScan = scriptScan,
            osDetect = osDetect,
            showReason = showReason
        )
        scope.launch {
            val rep = withContext(Dispatchers.IO) {
                NmapScanner.scan(params, cancelFlag) { d, tot ->
                    progDone = d
                    progTotal = tot
                }
            }
            report = rep
            scanning = false
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(TermBg)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(TopBarBg)
                .padding(horizontal = 8.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp)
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
                            text = "IP / Host / CIDR (192.168.1.0/24)",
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
                        keyboardActions = KeyboardActions(onGo = { startScan() }),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (scanning) {
                    CompactActionBtn("STOP", AccentRed, Color.White) {
                        cancelFlag.set(true)
                    }
                } else {
                    CompactActionBtn("SCAN", AccentGreen, Color.Black) {
                        startScan()
                    }
                }
            }

            if (!pingScan) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp)
                ) {
                    Text("PORTS:", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                    Box(
                        modifier = Modifier
                            .width(108.dp)
                            .height(26.dp)
                            .clip(RoundedCornerShape(4.dp))
                            .background(InputBg)
                            .border(1.dp, BorderSubtle, RoundedCornerShape(4.dp))
                            .padding(horizontal = 6.dp),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        BasicTextField(
                            value = portSpec,
                            onValueChange = { portSpec = it },
                            singleLine = true,
                            cursorBrush = SolidColor(AccentCyan),
                            textStyle = TextStyle(
                                color = AccentYellow,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            ),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    listOf(
                        "TOP100" to "top100",
                        "FAST" to "top30",
                        "WEB" to "80,443,8000,8080,8443",
                        "INFRA" to "22,53,80,443,3306,5432,6379"
                    ).forEach { (lbl, v) ->
                        MiniTogglePill(lbl, portSpec == v, AccentYellow) { portSpec = v }
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                MiniTogglePill("-sV BANNER", serviceVersion, AccentCyan) { serviceVersion = !serviceVersion }
                MiniTogglePill("-sC SCRIPT", scriptScan, AccentCyan) { scriptScan = !scriptScan }
                MiniTogglePill("-O OS", osDetect, AccentCyan) { osDetect = !osDetect }
                MiniTogglePill("-sU UDP", scanUdp, AccentYellow) { scanUdp = !scanUdp }
                MiniTogglePill("-sn PING", pingScan, AccentCyan) { pingScan = !pingScan }
                MiniTogglePill("--open", openOnly, AccentCyan) { openOnly = !openOnly }
                MiniTogglePill("--reason", showReason, AccentCyan) { showReason = !showReason }
                MiniTogglePill(if (rawView) "RAW" else "TABLE", rawView, AccentGreen) { rawView = !rawView }
                if (report?.formatted?.isNotEmpty() == true) {
                    MiniTogglePill(if (copiedNotice) "COPIED" else "COPY", copiedNotice, AccentGreen) {
                        clipboard.setText(AnnotatedString(report?.formatted ?: ""))
                        copiedNotice = true
                    }
                }
            }
        }

        HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

        val rep = report
        if (scanning) {
            val pct = ((progDone * 100) / progTotal.coerceAtLeast(1)).coerceIn(0, 100)
            Column(
                modifier = Modifier.fillMaxSize().padding(24.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(
                    text = "Scanning ${target.trim()} ($progDone / $progTotal — $pct%)...",
                    color = AccentCyan,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace
                )
                Spacer(Modifier.height(10.dp))
                LinearProgressIndicator(
                    progress = { progDone.toFloat() / progTotal.coerceAtLeast(1).toFloat() },
                    modifier = Modifier.fillMaxWidth(0.8f).height(6.dp),
                    color = AccentGreen,
                    trackColor = BorderSubtle
                )
            }
        } else if (rep == null) {
            Box(modifier = Modifier.fillMaxSize().padding(16.dp), contentAlignment = Alignment.Center) {
                Text(
                    text = "Masukkan target (IP, hostname, CIDR /24, atau 192.168.1.1-50), pilih port, lalu tekan SCAN.",
                    color = TextMuted,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    textAlign = TextAlign.Center
                )
            }
        } else if (!rep.ok) {
            Box(modifier = Modifier.fillMaxSize().padding(12.dp)) {
                Text("ERROR: ${rep.error}", color = AccentRed, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
            }
        } else {
            val upCount = rep.hosts.count { it.isUp }
            val openCount = rep.hosts.sumOf { h -> h.ports.count { it.state == "open" } }
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(CardBg)
                    .padding(horizontal = 8.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Text(
                    text = if (rep.cancelled) "STOPPED" else "DONE",
                    color = if (rep.cancelled) AccentYellow else AccentGreen,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = String.format(Locale.US, "Hosts: %d (%d up) • Open: %d • %.2fs", rep.hosts.size, upCount, openCount, rep.elapsedSecs),
                    color = TextMuted,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace
                )
            }

            if (rawView) {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxSize()
                        .horizontalScroll(rememberScrollState())
                        .padding(8.dp)
                ) {
                    item {
                        Text(
                            text = rep.formatted,
                            color = TextPrimary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 16.sp
                        )
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize().padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(rep.hosts.filter { !pingScan || it.isUp }) { h ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(TopBarBg)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                                .padding(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(
                                    text = if (h.target != h.ip) "${h.target} (${h.ip})" else h.ip,
                                    color = AccentCyan,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace
                                )
                                Text(
                                    text = if (h.isUp) "UP" else "DOWN",
                                    color = if (h.isUp) AccentGreen else AccentRed,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            if (!h.osGuess.isNullOrEmpty()) {
                                Text(
                                    text = "OS (heuristic): ${h.osGuess}",
                                    color = AccentYellow,
                                    fontSize = 10.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            h.ports.forEach { p ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(4.dp))
                                        .background(TermBg)
                                        .padding(horizontal = 6.dp, vertical = 4.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(
                                        text = "${p.port}/${p.proto}  ${p.service}" + if (showReason && p.reason.isNotEmpty()) " (${p.reason})" else "",
                                        color = TextPrimary,
                                        fontSize = 11.sp,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text(
                                        text = p.state.uppercase(Locale.US),
                                        color = when (p.state) {
                                            "open" -> AccentGreen
                                            "closed" -> AccentRed
                                            else -> AccentYellow
                                        },
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                                if (p.version.isNotEmpty()) {
                                    Text(
                                        text = "  ${p.version}",
                                        color = TextMuted,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                                p.scriptNotes.forEach { note ->
                                    Text(
                                        text = "  |_ $note",
                                        color = AccentCyan,
                                        fontSize = 9.5.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun ToolsTerminalScreen() {
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    var subTab by remember { mutableIntStateOf(0) } // 0=SSL, 1=ROUTE, 2=WHOIS, 3=IPCALC, 4=TCP

    // TCP Port Test state
    var tcpTarget by remember { mutableStateOf("103.250.11.168:22020") }
    var tcpForceV6 by remember { mutableStateOf(false) }
    var tcpLoading by remember { mutableStateOf(false) }
    var tcpOutput by remember { mutableStateOf("") }

    // SSL state
    var sslHost by remember { mutableStateOf("cloudflare.com") }
    var sslPort by remember { mutableStateOf("443") }
    var sslLoading by remember { mutableStateOf(false) }
    var sslResult by remember { mutableStateOf<AndroidTlsResult?>(null) }

    // Route state
    var routeTable by remember { mutableStateOf(NetTools.getRoutingTable()) }
    var routeFilter by remember { mutableStateOf("ALL") }

    // WHOIS state
    var whoisQuery by remember { mutableStateOf("1.1.1.1") }
    var whoisLoading by remember { mutableStateOf(false) }
    var whoisResult by remember { mutableStateOf<AndroidWhoisResult?>(null) }

    // IP Calc state
    var ipInput by remember { mutableStateOf("192.168.1.10/24") }
    var ipSplit by remember { mutableIntStateOf(29) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(TermBg)
    ) {
        // Sub-tool selector bar
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(TopBarBg)
                .padding(horizontal = 8.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(5.dp)
        ) {
            listOf("SSL/TLS", "ROUTE", "WHOIS", "IPCALC", "TCP").forEachIndexed { idx, lbl ->
                MiniTogglePill(
                    label = lbl,
                    active = subTab == idx,
                    activeBg = AccentCyan,
                    onClick = {
                        subTab = idx
                        if (idx == 1) routeTable = NetTools.getRoutingTable()
                    }
                )
            }
        }
        HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

        when (subTab) {
            0 -> {
                // SSL / TLS Analyzer
                fun runSsl() {
                    val h = sslHost.trim()
                    if (h.isEmpty() || sslLoading) return
                    val p = sslPort.trim().toIntOrNull()?.coerceIn(1, 65535) ?: 443
                    sslLoading = true
                    scope.launch {
                        sslResult = withContext(Dispatchers.IO) { NetTools.analyzeTls(h, p) }
                        sslLoading = false
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(TopBarBg)
                        .padding(horizontal = 8.dp, vertical = 6.dp),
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
                        BasicTextField(
                            value = sslHost,
                            onValueChange = { sslHost = it },
                            singleLine = true,
                            cursorBrush = SolidColor(AccentCyan),
                            textStyle = TextStyle(color = TextPrimary, fontSize = 12.sp, fontFamily = FontFamily.Monospace),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                            keyboardActions = KeyboardActions(onGo = { runSsl() }),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    Box(
                        modifier = Modifier
                            .width(56.dp)
                            .height(34.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(InputBg)
                            .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                            .padding(horizontal = 6.dp),
                        contentAlignment = Alignment.CenterStart
                    ) {
                        BasicTextField(
                            value = sslPort,
                            onValueChange = { sslPort = it },
                            singleLine = true,
                            cursorBrush = SolidColor(AccentCyan),
                            textStyle = TextStyle(color = AccentYellow, fontSize = 12.sp, fontFamily = FontFamily.Monospace),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    CompactActionBtn(if (sslLoading) "..." else "CHECK", AccentGreen, Color.Black) { runSsl() }
                }
                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

                val res = sslResult
                if (sslLoading) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("TLS Handshake ke $sslHost:$sslPort...", color = AccentCyan, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    }
                } else if (res == null) {
                    Box(Modifier.fillMaxSize().padding(16.dp), contentAlignment = Alignment.Center) {
                        Text("Masukkan domain & port lalu tekan CHECK untuk menganalisis sertifikat SSL/TLS.", color = TextMuted, fontSize = 12.sp, fontFamily = FontFamily.Monospace, textAlign = TextAlign.Center)
                    }
                } else if (!res.ok) {
                    Text("ERROR: ${res.error}", color = AccentRed, fontSize = 12.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(12.dp))
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth().background(CardBg).padding(horizontal = 8.dp, vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "${res.protocol} • ${String.format(Locale.US, "%.1fms", res.handshakeMs)} • ${res.ip}",
                            color = AccentGreen,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                        MiniTogglePill("COPY", false, AccentGreen) {
                            clipboard.setText(AnnotatedString(res.formatted))
                        }
                    }
                    LazyColumn(
                        modifier = Modifier.fillMaxSize().padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        item {
                            Text("Cipher: ${res.cipherSuite}", color = AccentCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                        items(res.certs.indices.toList()) { idx ->
                            val c = res.certs[idx]
                            val statusCol = when {
                                c.daysRemaining < 0 -> AccentRed
                                c.daysRemaining <= 30 -> AccentYellow
                                else -> AccentGreen
                            }
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(TopBarBg)
                                    .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                                    .padding(8.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp)
                            ) {
                                Text(
                                    text = "[${idx + 1}] ${if (idx == 0) "Leaf" else "Intermediate"} • ${c.daysRemaining}d left",
                                    color = statusCol,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace
                                )
                                Text("Subj: ${c.subject}", color = TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                Text("Iss : ${c.issuer}", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                Text("From: ${c.notBefore}", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                Text("To  : ${c.notAfter}", color = TextPrimary, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                Text("Key : ${c.pubKeyAlg} | Sig: ${c.sigAlg}", color = AccentCyan, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                if (c.sans.isNotEmpty()) {
                                    Text("SANs: ${c.sans.joinToString(", ")}", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                }
                            }
                        }
                    }
                }
            }
            1 -> {
                // Routing Table by Interface
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(TopBarBg)
                        .horizontalScroll(rememberScrollState())
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    MiniTogglePill("REFRESH", false, AccentGreen) { routeTable = NetTools.getRoutingTable() }
                    MiniTogglePill("COPY", false, AccentGreen) { clipboard.setText(AnnotatedString(routeTable.formatted)) }
                    MiniTogglePill("ALL", routeFilter == "ALL", AccentCyan) { routeFilter = "ALL" }
                    routeTable.byInterface.keys.forEach { iface ->
                        MiniTogglePill(iface, routeFilter == iface, AccentYellow) { routeFilter = iface }
                    }
                }
                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)
                LazyColumn(
                    modifier = Modifier.fillMaxSize().padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val entries = routeTable.byInterface.entries.filter { routeFilter == "ALL" || it.key == routeFilter }
                    items(entries.toList()) { (iface, routes) ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(6.dp))
                                .background(TopBarBg)
                                .border(1.dp, BorderSubtle, RoundedCornerShape(6.dp))
                                .padding(8.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text("Interface: $iface (${routes.size})", color = AccentCyan, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                            routes.forEach { r ->
                                Column(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(4.dp))
                                        .background(InputBg)
                                        .padding(6.dp)
                                ) {
                                    Text("${r.family}  ${r.destination}", color = AccentGreen, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                    Text("gw: ${r.gateway}  mask: ${r.netmask}  metric: ${r.metric}  ${r.flags}", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                }
                            }
                        }
                    }
                }
            }
            2 -> {
                // WHOIS
                fun runWhois() {
                    val q = whoisQuery.trim()
                    if (q.isEmpty() || whoisLoading) return
                    whoisLoading = true
                    scope.launch {
                        whoisResult = withContext(Dispatchers.IO) { NetTools.queryWhois(q) }
                        whoisLoading = false
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(TopBarBg)
                        .padding(horizontal = 8.dp, vertical = 6.dp),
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
                        BasicTextField(
                            value = whoisQuery,
                            onValueChange = { whoisQuery = it },
                            singleLine = true,
                            cursorBrush = SolidColor(AccentCyan),
                            textStyle = TextStyle(color = TextPrimary, fontSize = 12.sp, fontFamily = FontFamily.Monospace),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                            keyboardActions = KeyboardActions(onGo = { runWhois() }),
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                    CompactActionBtn(if (whoisLoading) "..." else "WHOIS", AccentGreen, Color.Black) { runWhois() }
                }
                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

                val res = whoisResult
                if (whoisLoading) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("Query WHOIS untuk $whoisQuery...", color = AccentCyan, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    }
                } else if (res == null) {
                    Box(Modifier.fillMaxSize().padding(16.dp), contentAlignment = Alignment.Center) {
                        Text("Masukkan domain, IP, atau ASN lalu tekan WHOIS.", color = TextMuted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                    }
                } else if (!res.ok) {
                    Text("ERROR: ${res.error}", color = AccentRed, fontSize = 12.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(12.dp))
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth().background(CardBg).padding(horizontal = 8.dp, vertical = 4.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(res.servers.joinToString(" -> "), color = AccentCyan, fontSize = 10.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        MiniTogglePill("COPY", false, AccentGreen) { clipboard.setText(AnnotatedString(res.raw)) }
                    }
                    LazyColumn(modifier = Modifier.fillMaxSize().padding(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (res.summary.isNotEmpty()) {
                            item {
                                Column(
                                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(6.dp)).background(TopBarBg).border(1.dp, BorderSubtle, RoundedCornerShape(6.dp)).padding(8.dp)
                                ) {
                                    res.summary.forEach { (k, v) ->
                                        Text("$k: $v", color = TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                    }
                                }
                            }
                        }
                        item {
                            Text(res.raw, color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace, lineHeight = 14.sp)
                        }
                    }
                }
            }
            4 -> {
                // TCP / TCP6 Port Accessibility Test
                fun runTcp() {
                    val t = tcpTarget.trim()
                    if (t.isEmpty() || tcpLoading) return
                    tcpLoading = true
                    scope.launch {
                        tcpOutput = withContext(Dispatchers.IO) {
                            NetTools.runTcpTest(t, forceV6 = tcpForceV6, count = 4, timeoutMs = 2000)
                        }
                        tcpLoading = false
                    }
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(TopBarBg)
                        .padding(horizontal = 8.dp, vertical = 6.dp),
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
                        BasicTextField(
                            value = tcpTarget,
                            onValueChange = { tcpTarget = it },
                            singleLine = true,
                            textStyle = TextStyle(color = TextPrimary, fontSize = 12.sp, fontFamily = FontFamily.Monospace),
                            cursorBrush = SolidColor(AccentCyan),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Go),
                            keyboardActions = KeyboardActions(onGo = { runTcp() }),
                            modifier = Modifier.fillMaxWidth(),
                            decorationBox = { inner ->
                                if (tcpTarget.isEmpty()) {
                                    Text("IP:PORT / host:port (default :80)", color = TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                }
                                inner()
                            }
                        )
                    }
                    MiniTogglePill(
                        label = if (tcpForceV6) "TCP6" else "TCP",
                        active = tcpForceV6,
                        activeBg = AccentYellow,
                        onClick = { tcpForceV6 = !tcpForceV6 }
                    )
                    Box(
                        modifier = Modifier
                            .height(34.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(if (tcpLoading) BorderSubtle else AccentGreen)
                            .clickable(enabled = !tcpLoading) { runTcp() }
                            .padding(horizontal = 12.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Text(
                            if (tcpLoading) "..." else "TEST",
                            color = if (IsDarkTheme) Color.Black else Color.White,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (tcpOutput.isEmpty()) {
                        Text(
                            "Masukkan IP:PORT atau HOST:PORT lalu tekan TEST.\nContoh:\n  103.250.11.168:22020\n  [2607:f8b0::2]:80\n  example.com:443\n  example.com (default port 80)\nAktifkan toggle TCP6 untuk paksa IPv6.",
                            color = TextMuted,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 16.sp
                        )
                    } else {
                        Text(
                            tcpOutput,
                            color = TextPrimary,
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            lineHeight = 16.sp
                        )
                        TextButton(onClick = { clipboard.setText(AnnotatedString(tcpOutput)) }) {
                            Text("COPY OUTPUT", color = AccentCyan, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        }
                    }
                }
            }
            else -> {
                // IP Calculator with Sub-Subnet Split up to /29 & /30
                val calc = remember(ipInput, ipSplit) { NetTools.calculateIp(ipInput, ipSplit) }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(TopBarBg)
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(5.dp)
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
                            BasicTextField(
                                value = ipInput,
                                onValueChange = { ipInput = it },
                                singleLine = true,
                                cursorBrush = SolidColor(AccentCyan),
                                textStyle = TextStyle(color = TextPrimary, fontSize = 13.sp, fontFamily = FontFamily.Monospace),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                        if (calc.ok) {
                            CompactActionBtn("COPY", AccentGreen, Color.Black) {
                                clipboard.setText(AnnotatedString(calc.formatted))
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        val isV6 = ipInput.contains(':')
                        Text("SPLIT:", color = TextMuted, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                        val splitChoices = if (isV6) listOf(36, 40, 44, 48, 52, 56, 60, 64) else listOf(25, 26, 27, 28, 29, 30)
                        splitChoices.forEach { sp ->
                            MiniTogglePill("/$sp", ipSplit == sp, AccentYellow) { ipSplit = sp }
                        }
                        listOf("192.168.1.10/24", "10.0.0.1/16", "2001:db8::/32", "2001:db8:abcd::/48", "2001:db8:abcd:1200::/56").forEach { pre ->
                            MiniTogglePill(pre, ipInput == pre, AccentCyan) {
                                ipInput = pre
                                ipSplit = when {
                                    pre.endsWith("/32") -> 48
                                    pre.endsWith("/48") -> 56
                                    pre.contains(':') -> 64
                                    else -> 29
                                }
                            }
                        }
                    }
                }
                HorizontalDivider(color = BorderSubtle, thickness = 1.dp)

                if (!calc.ok) {
                    Text(calc.error, color = AccentYellow, fontSize = 12.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(12.dp))
                } else {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize().padding(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        item {
                            Column(
                                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(6.dp)).background(TopBarBg).border(1.dp, BorderSubtle, RoundedCornerShape(6.dp)).padding(8.dp),
                                verticalArrangement = Arrangement.spacedBy(3.dp)
                            ) {
                                Text("${calc.family} Subnet Details — ${calc.input}", color = AccentCyan, fontSize = 12.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                calc.rows.forEach { (k, v) ->
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text(k, color = TextMuted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                        Text(v, color = TextPrimary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                    }
                                }
                            }
                        }
                        if (calc.subnets.isNotEmpty()) {
                            item {
                                Spacer(Modifier.height(4.dp))
                                Text(
                                    text = "Sub-Subnet Split (/${calc.splitPrefix ?: calc.prefix} — ${calc.subnets.size} subnets)",
                                    color = AccentYellow,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            items(calc.subnets.indices.toList()) { i ->
                                val s = calc.subnets[i]
                                Column(
                                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)).background(CardBg).padding(horizontal = 8.dp, vertical = 5.dp)
                                ) {
                                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                        Text("${i + 1}. ${s.cidr}", color = AccentCyan, fontSize = 11.sp, fontWeight = FontWeight.Bold, fontFamily = FontFamily.Monospace)
                                        Text(s.capacity, color = AccentGreen, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                                    }
                                    Text(
                                        text = if (calc.family == "IPv6") s.range else "${s.range}  (bcast: ${s.broadcast})",
                                        color = TextPrimary,
                                        fontSize = 10.sp,
                                        fontFamily = FontFamily.Monospace
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
