package com.ogpoopdogg.scan

import android.content.Context
import android.util.Base64
import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.time.Instant
import java.time.temporal.ChronoUnit

/** An indicator: which feed it came from and what it is. */
data class Ioc(val name: String, val type: String, val source: String)

/**
 * Detection feeds. Primary source: the signed bundle that this project's GitHub
 * Actions rebuild daily (Echap stalkerware + MVT spyware + MalwareBazaar).
 * The bundle is only used if its Ed25519 signature verifies with [PUBLIC_KEY].
 * Fallback: the Echap stalkerware STIX2 file straight from GitHub.
 */
class Feeds private constructor(
    val packages: Map<String, Ioc>,
    val certs: Map<String, Ioc>,
    val hashes: Map<String, Ioc>,
    val domains: Map<String, Ioc>,
    val generated: String?,
    val origin: String,
) {
    fun ageDays(): Long? = try {
        generated?.let { ChronoUnit.DAYS.between(Instant.parse(it), Instant.now()) }
    } catch (e: Exception) { null }

    fun domainMatch(host: String): Ioc? {
        val parts = host.lowercase().trimEnd('.').split('.')
        for (i in 0 until parts.size - 1) {
            domains[parts.subList(i, parts.size).joinToString(".")]?.let { return it }
        }
        return null
    }

    fun summary() = "${packages.size} packages, ${certs.size} certificates, " +
        "${hashes.size} file hashes, ${domains.size} domains ($origin, ${generated ?: "unknown date"})"

    companion object {
        const val BUNDLE_URL = "https://github.com/ogpoopdogg/scan/releases/download/feeds-latest/bundle.json"
        const val ECHAP_URL = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/stalkerware.stix2"
        const val PUBLIC_KEY = "i8asUi6lo45aiLU7JY1o1T2ru4HIO9jteIOqXaw9jS4="

        @Volatile private var cached: Feeds? = null

        fun http(url: String, maxBytes: Int = 32 shl 20): ByteArray {
            var u = URL(url)
            repeat(5) {
                val c = u.openConnection() as HttpURLConnection
                c.instanceFollowRedirects = false
                c.connectTimeout = 15000; c.readTimeout = 30000
                c.setRequestProperty("User-Agent", "ScanApp/1.0")
                val code = c.responseCode
                if (code in 300..399) {
                    val next = URL(u, c.getHeaderField("Location"))
                    require(next.protocol == "https") { "refusing non-HTTPS redirect" }
                    u = next; c.disconnect(); return@repeat
                }
                require(code == 200) { "HTTP $code for $u" }
                c.inputStream.use { s ->
                    val out = java.io.ByteArrayOutputStream()
                    val buf = ByteArray(65536)
                    while (true) {
                        val n = s.read(buf); if (n < 0) break
                        out.write(buf, 0, n)
                        require(out.size() <= maxBytes) { "download too large" }
                    }
                    return out.toByteArray()
                }
            }
            error("too many redirects")
        }

        fun verify(data: ByteArray, sigB64: String): Boolean = try {
            val pk = Base64.decode(PUBLIC_KEY, Base64.DEFAULT)
            val sig = Base64.decode(sigB64.trim(), Base64.DEFAULT)
            pk.size == Ed25519.PUBLIC_KEY_SIZE && sig.size == Ed25519.SIGNATURE_SIZE &&
                Ed25519.verify(sig, 0, pk, 0, data, 0, data.size)
        } catch (e: Exception) { false }

        private fun dir(ctx: Context) = File(ctx.filesDir, "feeds").apply { mkdirs() }

        /** Download fresh feeds. Returns a log line describing what happened. */
        fun update(ctx: Context): String {
            val d = dir(ctx)
            try {
                val data = http(BUNDLE_URL)
                val sig = String(http("$BUNDLE_URL.sig", 4096))
                if (verify(data, sig)) {
                    File(d, "bundle.json").writeBytes(data)
                    File(d, "origin").writeText("signed")
                    cached = null
                    return "Signed feed bundle downloaded and verified."
                }
                // fall through to direct source
            } catch (e: Exception) { /* fall back */ }
            val stix = http(ECHAP_URL)
            File(d, "bundle.json").writeText(fromStix(String(stix)).toString())
            File(d, "origin").writeText("direct (Echap only)")
            cached = null
            return "Signed bundle unavailable or invalid; loaded Echap stalkerware feed directly."
        }

        /** Convert a STIX2 file into our bundle JSON shape. */
        fun fromStix(text: String): JSONObject {
            val re = Regex("""\[([\w:.\-]+)\s*=\s*'([^']+)'\]""")
            val map = mapOf("app:id" to "packages", "app:cert.sha1" to "certs_sha1",
                "file:hashes.sha256" to "sha256", "domain-name:value" to "domains")
            val out = JSONObject().put("format", 1).put("generated", Instant.now().toString().substringBefore('.') + "Z")
            map.values.forEach { out.put(it, JSONObject()) }
            val objs = JSONObject(text).getJSONArray("objects")
            for (i in 0 until objs.length()) {
                val o = objs.getJSONObject(i)
                if (o.optString("type") != "indicator") continue
                for (m in re.findAll(o.optString("pattern"))) {
                    val table = map[m.groupValues[1]] ?: continue
                    val v = if (table == "certs_sha1") m.groupValues[2].uppercase() else m.groupValues[2].lowercase()
                    out.getJSONObject(table).put(v, JSONObject().put("name", o.optString("name", "stalkerware"))
                        .put("type", "stalkerware").put("source", "Echap stalkerware-indicators"))
                }
            }
            return out
        }

        fun load(ctx: Context): Feeds? {
            cached?.let { return it }
            val f = File(dir(ctx), "bundle.json")
            if (!f.exists()) return null
            val origin = File(dir(ctx), "origin").takeIf { it.exists() }?.readText() ?: "unknown"
            val j = JSONObject(f.readText())
            fun table(k: String): Map<String, Ioc> {
                val t = j.optJSONObject(k) ?: return emptyMap()
                val m = HashMap<String, Ioc>(t.length() * 2)
                for (key in t.keys()) {
                    val v = t.getJSONObject(key)
                    m[key] = Ioc(v.optString("name"), v.optString("type"), v.optString("source"))
                }
                return m
            }
            return Feeds(table("packages"), table("certs_sha1"), table("sha256"), table("domains"),
                j.optString("generated").ifEmpty { null }, origin).also { cached = it }
        }
    }
}
