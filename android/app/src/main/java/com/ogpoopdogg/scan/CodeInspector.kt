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
        Rule("sms_theft", Severity.HIGH, "Reads incoming SMS and hides it or sends it to a Telegram bot (one-time-code theft)",
            all = listOf("android.provider.Telephony.SMS_RECEIVED", "getMessageBody"),
            anyGroups = listOf(listOf("abortBroadcast", "api.telegram.org"))),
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
    private const val MAX_ASSET = 16L shl 20      // skip huge media assets
    private const val MAX_TOTAL = 512L shl 20     // stop after this many bytes per app

    /** All needles, matched in one streaming pass with Aho-Corasick (constant memory). */
    private val NEEDLES: List<String> = RULES.flatMap { it.all + it.anyGroups.flatten() }.distinct()
    private val AUTOMATON = Automaton(NEEDLES.map { it.toByteArray(Charsets.ISO_8859_1) })

    /** Returns (severity, description) for every rule matched. Cached by key. */
    fun inspect(ctx: Context, apk: File, cacheKey: String?): List<Pair<Severity, String>> {
        val prefs = ctx.getSharedPreferences("code_inspect_v3", Context.MODE_PRIVATE)
        cacheKey?.let { k -> prefs.getString(k, null)?.let { return decode(it) } }
        val inDex = BooleanArray(NEEDLES.size)
        val inAny = BooleanArray(NEEDLES.size)
        val notes = ArrayList<Pair<Severity, String>>()
        var total = 0L
        val buf = ByteArray(1 shl 16)
        try {
            ZipFile(apk).use { z ->
                for (e in z.entries()) {
                    if (total > MAX_TOTAL) break
                    val n = e.name
                    val isDex = n.matches(Regex("classes\\d*\\.dex"))
                    val isLib = n.startsWith("lib/") && n.endsWith(".so")
                    val isAsset = n.startsWith("assets/") || n.startsWith("res/raw/")
                    if (!isDex && !isLib && !isAsset) continue
                    if (isAsset && e.size > MAX_ASSET) continue
                    z.getInputStream(e).use { s ->
                        var state = 0
                        var first = true
                        while (true) {
                            val r = s.read(buf)
                            if (r < 0) break
                            if (first && isAsset && r >= 4) {
                                first = false
                                when {
                                    buf.startsWith("dex\n") -> notes += Severity.MEDIUM to "Hidden extra code file inside the app: $n"
                                    buf.startsWith("PK\u0003\u0004") && (n.endsWith(".apk") || n.endsWith(".jar") || n.endsWith(".dex") || !n.substringAfterLast('/').contains('.'))
                                        -> notes += Severity.MEDIUM to "App carries another app or archive inside it: $n (dropper pattern)"
                                    buf.startsWith("\u007fELF") -> notes += Severity.MEDIUM to "Executable program hidden in assets: $n"
                                }
                            }
                            total += r
                            state = AUTOMATON.feed(state, buf, r) { idx ->
                                inAny[idx] = true
                                if (isDex) inDex[idx] = true
                            }
                        }
                    }
                }
            }
        } catch (t: Throwable) {
            return listOf(Severity.LOW to "Could not inspect app file: ${t.javaClass.simpleName}")
        }
        val hits = ArrayList<Pair<Severity, String>>(notes.distinct())
        for (r in RULES) {
            val found = if (r.dexOnly) inDex else inAny
            val has = { str: String -> found[NEEDLES.indexOf(str)] }
            if (r.all.all(has) && r.anyGroups.all { g -> g.any(has) }) hits += r.sev to r.desc
        }
        cacheKey?.let { prefs.edit().putString(it, encode(hits)).apply() }
        return hits
    }

    private fun ByteArray.startsWith(s: String) = s.length <= size && s.indices.all { this[it] == s[it].code.toByte() }

    /** Byte-level Aho-Corasick automaton with a full transition table. */
    private class Automaton(needles: List<ByteArray>) {
        private val next = ArrayList<IntArray>()
        private val out = ArrayList<MutableList<Int>>()
        init {
            next.add(IntArray(256) { -1 }); out.add(ArrayList())
            for ((i, n) in needles.withIndex()) {
                var st = 0
                for (b in n) {
                    val c = b.toInt() and 0xff
                    if (next[st][c] < 0) { next.add(IntArray(256) { -1 }); out.add(ArrayList()); next[st][c] = next.size - 1 }
                    st = next[st][c]
                }
                out[st].add(i)
            }
            val fail = IntArray(next.size)
            val queue = ArrayDeque<Int>()
            for (c in 0 until 256) {
                val t = next[0][c]
                if (t < 0) next[0][c] = 0 else { fail[t] = 0; queue.add(t) }
            }
            while (queue.isNotEmpty()) {
                val st = queue.removeFirst()
                out[st].addAll(out[fail[st]])
                for (c in 0 until 256) {
                    val t = next[st][c]
                    if (t < 0) next[st][c] = next[fail[st]][c]
                    else { fail[t] = next[fail[st]][c]; queue.add(t) }
                }
            }
        }

        fun feed(start: Int, buf: ByteArray, len: Int, hit: (Int) -> Unit): Int {
            var st = start
            for (i in 0 until len) {
                st = next[st][buf[i].toInt() and 0xff]
                val o = out[st]
                if (o.isNotEmpty()) for (k in o) hit(k)
            }
            return st
        }
    }

    private fun encode(l: List<Pair<Severity, String>>) = l.joinToString("\u0001") { "${it.first.name}\u0002${it.second}" }
    private fun decode(s: String) = if (s.isEmpty()) emptyList() else s.split("\u0001").map {
        val (a, b) = it.split("\u0002", limit = 2); Severity.valueOf(a) to b
    }
}
