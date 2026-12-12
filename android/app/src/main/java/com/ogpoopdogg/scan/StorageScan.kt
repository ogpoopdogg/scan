package com.ogpoopdogg.scan

import android.content.Context
import android.os.Environment
import java.io.File
import java.security.MessageDigest

/**
 * Whole shared-storage scan (needs "All files access"). Finds APKs, dex files
 * and executables dropped in Downloads or hidden folders, fingerprints them
 * against the feeds and inspects APK code. Android still blocks other apps'
 * private folders (Android/data, Android/obb) even with this permission.
 */
object StorageScan {
    private const val MAX_HASH = 200L shl 20

    fun allowed() = Environment.isExternalStorageManager()

    fun run(ctx: Context, feeds: Feeds?, progress: (String) -> Unit): List<Finding> {
        if (!allowed()) return listOf(Finding(Severity.LOW, "storage.no_access", "Storage scan skipped",
            "Grant All files access (button at the top) so Scan can check Downloads and all shared storage."))
        val root = Environment.getExternalStorageDirectory()
        val skip = setOf(File(root, "Android/data").absolutePath, File(root, "Android/obb").absolutePath)
        val out = ArrayList<Finding>()
        var files = 0
        var executables = 0
        val stack = ArrayDeque<File>().apply { add(root) }
        while (stack.isNotEmpty()) {
            val dir = stack.removeLast()
            val kids = try { dir.listFiles() } catch (e: Exception) { null } ?: continue
            for (f in kids) {
                if (f.isDirectory) { if (f.absolutePath !in skip) stack.add(f); continue }
                files++
                if (files % 500 == 0) progress("Scanning storage: $files files")
                val kind = kind(f) ?: continue
                executables++
                if (kind == "APK" && isSelf(ctx, f)) continue   // our own installer contains the patterns we search for
                val rel = f.absolutePath.removePrefix(root.absolutePath + "/")
                val hidden = rel.split('/').dropLast(1).any { it.startsWith(".") }
                val hash = if (f.length() <= MAX_HASH) sha256(f) else null
                val hit = hash?.let { feeds?.hashes?.get(it) }
                if (hit != null) {
                    out += Finding(Severity.HIGH, "storage.ioc_hash", "Known malicious file in storage: $rel",
                        "SHA-256 $hash = ${hit.name} (${hit.source}). Delete it with My Files.")
                    continue
                }
                val code = if (kind == "APK") CodeInspector.inspect(ctx, f, hash?.let { "file:$it" }) else emptyList()
                val worst = code.maxOfOrNull { it.first }
                val sev = when {
                    worst == Severity.HIGH -> Severity.HIGH
                    kind == "ELF program" || hidden || worst == Severity.MEDIUM -> Severity.MEDIUM
                    else -> Severity.LOW
                }
                val why = buildList {
                    add("$kind file${if (hidden) " in a hidden folder" else ""}")
                    code.forEach { add(it.second) }
                    if (hash != null) add("SHA-256 $hash")
                }
                out += Finding(sev, "storage.executable", "${kind} in storage: $rel", why.joinToString("; "))
            }
        }
        out += Finding(Severity.INFO, "storage.summary", "Storage scanned: $files files, $executables app or program files",
            "Other apps' private folders (Android/data, Android/obb) can't be read by any app without root.")
        return out
    }

    private fun kind(f: File): String? {
        val head = ByteArray(4)
        val n = try { f.inputStream().use { it.read(head) } } catch (e: Exception) { return null }
        if (n < 4) return null
        val name = f.name.lowercase()
        return when {
            head[0] == 'd'.code.toByte() && head[1] == 'e'.code.toByte() && head[2] == 'x'.code.toByte() && head[3] == '\n'.code.toByte() -> "Dex code"
            head[0] == 0x7f.toByte() && head[1] == 'E'.code.toByte() && head[2] == 'L'.code.toByte() && head[3] == 'F'.code.toByte() -> "ELF program"
            head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte() && head[2] == 3.toByte() && head[3] == 4.toByte() &&
                (name.endsWith(".apk") || name.endsWith(".apks") || name.endsWith(".xapk") || isApk(f)) -> "APK"
            else -> null
        }
    }

    private fun isSelf(ctx: Context, f: File): Boolean = try {
        ctx.packageManager.getPackageArchiveInfo(f.absolutePath,
            android.content.pm.PackageManager.PackageInfoFlags.of(0L))?.packageName == ctx.packageName
    } catch (e: Exception) { false }

    private fun isApk(f: File): Boolean = try {
        if (f.length() > MAX_HASH) false
        else java.util.zip.ZipFile(f).use { it.getEntry("AndroidManifest.xml") != null && it.getEntry("classes.dex") != null }
    } catch (e: Exception) { false }

    private fun sha256(f: File): String? = try {
        val md = MessageDigest.getInstance("SHA-256")
        f.inputStream().use { s -> val b = ByteArray(1 shl 16); while (true) { val n = s.read(b); if (n < 0) break; md.update(b, 0, n) } }
        md.digest().joinToString("") { "%02x".format(it) }
    } catch (e: Exception) { null }
}
