package com.ogpoopdogg.scan

import android.content.Context
import android.os.Build
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Remembers the previous scan and reports what is new. */
object Baseline {
    private val WATCH = linkedMapOf(
        "accessibility" to (Severity.HIGH to "New Accessibility service"),
        "device_admins" to (Severity.HIGH to "New device administrator"),
        "notification_listeners" to (Severity.MEDIUM to "New notification reader"),
        "sideloaded" to (Severity.MEDIUM to "New sideloaded app"),
        "apps" to (Severity.INFO to "New app"),
    )

    fun compareAndSave(ctx: Context, snap: Map<String, Set<String>>): List<Finding> {
        val file = File(ctx.filesDir, "baseline.json")
        val out = ArrayList<Finding>()
        val patch = Build.VERSION.SECURITY_PATCH
        if (file.exists()) {
            val old = JSONObject(file.readText())
            for ((key, v) in WATCH) {
                val before = old.optJSONArray(key)?.let { a -> (0 until a.length()).map { a.getString(it) }.toSet() } ?: emptySet()
                val added = (snap[key] ?: emptySet()) - before
                for (item in added.sorted()) {
                    if (key == "apps" && item in (snap["sideloaded"] ?: emptySet())) continue
                    out += Finding(v.first, "baseline.change", "${v.second} since last scan: $item",
                        "Last scan: ${old.optString("_time")}", item)
                }
            }
            val oldPatch = old.optString("security_patch")
            if (oldPatch.isNotEmpty() && patch < oldPatch) out += Finding(Severity.HIGH, "baseline.downgrade",
                "Security patch level went BACKWARDS", "$oldPatch -> $patch: older firmware was flashed.")
            val oldFp = old.optString("fingerprint")
            if (oldFp.isNotEmpty() && oldFp != Build.FINGERPRINT) out += Finding(Severity.INFO, "baseline.firmware",
                "Firmware changed since last scan", "$oldFp -> ${Build.FINGERPRINT}")
        } else {
            out += Finding(Severity.INFO, "baseline.first", "First scan saved as the baseline",
                "Future scans will flag anything new compared with today.")
        }
        val j = JSONObject()
        snap.forEach { (k, v) -> j.put(k, JSONArray(v.sorted())) }
        j.put("security_patch", patch).put("fingerprint", Build.FINGERPRINT)
            .put("_time", java.time.LocalDateTime.now().withNano(0).toString())
        file.writeText(j.toString())
        return out
    }
}
