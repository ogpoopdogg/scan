package com.ogpoopdogg.scan

import android.content.Context
import java.io.File
import java.util.zip.ZipFile

/**
 * Looks INSIDE app code (classes*.dex, native libraries, assets) for patterns
 * used by remote-control trojans, SMS stealers, stalkerware and droppers.
 * Mirrors the desktop YARA heuristics. A hit means "look closer", not proof.
 */
object CodeInspector {
    private class Rule(val name: String, val sev: Severity, val desc: String,
                       val all: List<String> = emptyList(), val anyGroups: List<List<String>> = emptyList(),
                       val dexOnly: Boolean = true)

    private val RULES = listOf(
        Rule("remote_control", Severity.HIGH,
            "Accessibility gestures + screen capture + overlays: the remote-control combination used by banking trojans",
            anyGroups = listOf(listOf("dispatchGesture", "performGlobalAction"),
                listOf("createVirtualDisplay", "MediaProjection"),
                listOf("canDrawOverlays", "android.settings.action.MANAGE_OVERLAY_PERMISSION"))),
        Rule("sms_theft", Severity.HIGH, "Reads incoming SMS and hides or forwards it (one-time-code theft)",
            all = listOf("android.provider.Telephony.SMS_RECEIVED", "getMessageBody"),
            anyGroups = listOf(listOf("abortBroadcast", "sendTextMessage"))),
        Rule("hides_icon", Severity.MEDIUM, "Hides its own app icon at runtime (stalkerware trick)",
            all = listOf("setComponentEnabledSetting", "android.intent.category.LAUNCHER")),
        Rule("dynamic_code", Severity.MEDIUM, "Downloads or decrypts extra code and loads it at runtime (dropper)",
            all = listOf("javax/crypto/Cipher"),
            anyGroups = listOf(listOf("dalvik/system/DexClassLoader", "dalvik/system/InMemoryDexClassLoader"),
                listOf("java/net/HttpURLConnection", "okhttp3/"))),
        Rule("keylogging", Severity.HIGH, "Reads screen text through Accessibility and sends it out by SMS or Telegram bot",
            all = listOf("onAccessibilityEvent", "getText"),
            anyGroups = listOf(listOf("api.telegram.org", "sendTextMessage"))),
        Rule("root_tools", Severity.HIGH, "References su and turning SELinux off (root exploit tooling)",
            all = listOf("setenforce 0"), anyGroups = listOf(listOf("/system/xbin/su", "/system/bin/su")), dexOnly = false),
        Rule("device_admin_lock", Severity.MEDIUM, "Can lock or wipe the phone through device admin (ransomware pattern)",
            all = listOf("lockNow"), anyGroups = listOf(listOf("wipeData", "resetPassword"))),
        Rule("eicar", Severity.HIGH, "EICAR anti-malware test string (proves scanning works)",
            all = listOf("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"), dexOnly = false),
    )
    private const val MAX_ENTRY = 64L shl 20

    /** Returns (rule descriptions matched, notes such as embedded APKs). Cached by key. */
    fun inspect(ctx: Context, apk: File, cacheKey: String?): List<Pair<Severity, String>> {
        val prefs = ctx.getSharedPreferences("code_inspect_v1", Context.MODE_PRIVATE)
        cacheKey?.let { k -> prefs.getString(k, null)?.let { return decode(it) } }
        val dexBlobs = ArrayList<ByteArray>()
        val otherBlobs = ArrayList<ByteArray>()
        val notes = ArrayList<Pair<Severity, String>>()
        try {
            ZipFile(apk).use { z ->
                for (e in z.entries()) {
                    val n = e.name
                    if (e.size > MAX_ENTRY) continue
                    when {
                        n.matches(Regex("classes\\d*\\.dex")) -> dexBlobs += z.getInputStream(e).use { it.readBytes() }
                        n.startsWith("lib/") && n.endsWith(".so") -> otherBlobs += z.getInputStream(e).use { it.readBytes() }
                        n.startsWith("assets/") || n.startsWith("res/raw/") -> {
                            val head = z.getInputStream(e).use { s -> ByteArray(4).also { s.read(it) } }
                            when {
                                head.startsWith("dex\n") -> notes += Severity.MEDIUM to "Hidden extra code file inside the app: $n"
                                head.startsWith("PK\u0003\u0004") && (n.endsWith(".apk") || n.endsWith(".jar") || n.endsWith(".dex") || !n.contains('.'))
                                    -> notes += Severity.MEDIUM to "App carries another app/archive inside it: $n (dropper pattern)"
                                head.startsWith("\u007fELF") && !n.endsWith(".so") -> notes += Severity.MEDIUM to "Executable program hidden in assets: $n"
                            }
                            if (e.size < (8L shl 20)) otherBlobs += z.getInputStream(e).use { it.readBytes() }
                        }
                    }
                }
            }
        } catch (e: Exception) {
            return listOf(Severity.LOW to "Could not open app file: ${e.javaClass.simpleName}")
        }
        val hits = ArrayList<Pair<Severity, String>>(notes)
        for (r in RULES) {
            val blobs = if (r.dexOnly) dexBlobs else dexBlobs + otherBlobs
            if (blobs.isEmpty()) continue
            val has = { s: String -> val b = s.toByteArray(Charsets.ISO_8859_1); blobs.any { indexOf(it, b) >= 0 } }
            if (r.all.all(has) && r.anyGroups.all { g -> g.any(has) }) hits += r.sev to r.desc
        }
        cacheKey?.let { prefs.edit().putString(it, encode(hits)).apply() }
        return hits
    }

    private fun ByteArray.startsWith(s: String) = s.length <= size && s.indices.all { this[it] == s[it].code.toByte() }

    private fun indexOf(h: ByteArray, n: ByteArray): Int {
        if (n.isEmpty() || h.size < n.size) return -1
        val first = n[0]
        var i = 0
        val last = h.size - n.size
        outer@ while (i <= last) {
            if (h[i] != first) { i++; continue }
            for (j in 1 until n.size) if (h[i + j] != n[j]) { i++; continue@outer }
            return i
        }
        return -1
    }

    private fun encode(l: List<Pair<Severity, String>>) = l.joinToString("\u0001") { "${it.first.name}\u0002${it.second}" }
    private fun decode(s: String) = if (s.isEmpty()) emptyList() else s.split("\u0001").map {
        val (a, b) = it.split("\u0002", limit = 2); Severity.valueOf(a) to b
    }
}
