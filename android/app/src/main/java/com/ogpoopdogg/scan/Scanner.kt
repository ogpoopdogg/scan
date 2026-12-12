package com.ogpoopdogg.scan

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/** Runs every check and stores the latest report. */
object Scanner {
    data class Report(val time: String, val feeds: String, val findings: List<Finding>)

    /** [deep] = code inspection, fingerprint every app, whole-storage scan. */
    fun scan(ctx: Context, updateFeeds: Boolean, deep: Boolean = true, progress: (String) -> Unit = {}): Report {
        val started = System.currentTimeMillis()
        val findings = ArrayList<Finding>()
        var feeds = Feeds.load(ctx)
        if (updateFeeds || feeds == null || (feeds.ageDays() ?: 99) >= 1) {
            progress("Updating detection feeds...")
            try { progress(Feeds.update(ctx)); feeds = Feeds.load(ctx) } catch (e: Exception) {
                findings += Finding(Severity.MEDIUM, "feeds.update", "Could not update detection feeds", e.toString())
            }
        }
        if (feeds == null) findings += Finding(Severity.MEDIUM, "feeds.missing", "No detection feeds loaded",
            "Only behaviour checks ran. Connect to the internet and scan again.")
        else if ((feeds.ageDays() ?: 0) > 7) findings += Finding(Severity.MEDIUM, "feeds.stale",
            "Detection feeds are ${feeds.ageDays()} days old")
        else if (!feeds.origin.startsWith("signed")) findings += Finding(Severity.LOW, "feeds.unsigned",
            "Using unsigned fallback feed", feeds.origin)

        progress("Checking firmware and settings...")
        findings += DeviceChecks.run(ctx, feeds)
        progress("Hardware attestation...")
        findings += Attestation.findings(Attestation.run(ctx))
        val apps = AppChecks(ctx, feeds)
        findings += apps.run(deepHash = deep, progress = progress)
        val sideloaded = apps.snapshot["sideloaded"] ?: emptySet()
        findings += CapabilityChecks(ctx).run(sideloaded, progress)
        progress("Checking certificates and takeover settings...")
        findings += SystemChecks.run(ctx, sideloaded)
        if (deep) findings += StorageScan.run(ctx, feeds, progress)
        findings += DnsMonitorService.hitsAsFindings(ctx)
        findings += Baseline.compareAndSave(ctx, apps.snapshot)

        val secs = (System.currentTimeMillis() - started) / 1000
        findings += Finding(Severity.INFO, "scan.summary", "${if (deep) "Deep" else "Quick"} scan finished in ${secs}s",
            "Checks: firmware and boot, hardware attestation, settings, apps, remote-control capability, " +
                (if (deep) "app code, fingerprints of every app, shared storage, " else "") +
                "certificates, takeover settings, DNS monitor log, changes since last scan.")
        val report = Report(java.time.LocalDateTime.now().withNano(0).toString(),
            feeds?.summary() ?: "none", findings.sortedByDescending { it.severity.ordinal })
        save(ctx, report)
        return report
    }

    private fun save(ctx: Context, r: Report) {
        val arr = JSONArray(); r.findings.forEach { arr.put(it.toJson()) }
        File(ctx.filesDir, "last_report.json").writeText(
            JSONObject().put("time", r.time).put("feeds", r.feeds).put("findings", arr).toString())
    }

    fun last(ctx: Context): Report? {
        val f = File(ctx.filesDir, "last_report.json")
        if (!f.exists()) return null
        val j = JSONObject(f.readText())
        val a = j.getJSONArray("findings")
        return Report(j.getString("time"), j.getString("feeds"), (0 until a.length()).map { Finding.fromJson(a.getJSONObject(it)) })
    }
}
