package com.ogpoopdogg.scan

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import java.io.File
import java.time.LocalDate
import java.time.temporal.ChronoUnit

/** System, firmware and network settings visible to a normal app. */
object DeviceChecks {
    private val SU = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
        "/system/sbin/su", "/vendor/bin/su", "/data/local/su", "/data/local/xbin/su", "/data/local/bin/su")

    fun run(ctx: Context, feeds: Feeds?): List<Finding> {
        val f = ArrayList<Finding>()
        f += Finding(Severity.INFO, "firmware.device", "${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE}",
            Build.FINGERPRINT)

        val patch = Build.VERSION.SECURITY_PATCH
        try {
            val age = ChronoUnit.DAYS.between(LocalDate.parse(patch), LocalDate.now())
            val sev = when { age > 180 -> Severity.HIGH; age > 90 -> Severity.MEDIUM; else -> Severity.INFO }
            f += Finding(sev, "firmware.patch_level", "Security patch $patch ($age days old)",
                "Check Settings > Software update. Samsung bulletin: security.samsungmobile.com")
        } catch (e: Exception) {
            f += Finding(Severity.MEDIUM, "firmware.patch_level", "Security patch level unreadable", patch)
        }
        if (Build.TAGS != "release-keys") f += Finding(Severity.HIGH, "firmware.build_tags",
            "Build signed with '${Build.TAGS}'", "Stock firmware uses release-keys.")
        if (Build.TYPE != "user") f += Finding(Severity.HIGH, "firmware.build_type", "Build type '${Build.TYPE}'",
            "Retail firmware is 'user'.")
        val su = SU.filter { File(it).exists() }
        if (su.isNotEmpty()) f += Finding(Severity.HIGH, "firmware.root", "su binary present", su.joinToString())

        val cr = ctx.contentResolver
        if (Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1)
            f += Finding(Severity.LOW, "settings.developer", "Developer options are on",
                "Turn them off unless you need them. Banking trojans ask victims to enable them.")
        if (Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1)
            f += Finding(Severity.MEDIUM, "settings.adb", "USB debugging is on",
                "Anyone with your unlocked phone and a cable can install apps. Turn it off after scanning.")
        try {
            if (Settings.Global.getInt(cr, "adb_wifi_enabled", 0) == 1)
                f += Finding(Severity.HIGH, "settings.adb_wifi", "Wireless debugging is on",
                    "RatHat-style malware abuses Wireless debugging for shell access. Turn it off.")
        } catch (_: Exception) {}

        val cm = ctx.getSystemService(ConnectivityManager::class.java)
        cm.defaultProxy?.let { p ->
            if (!p.host.isNullOrEmpty()) {
                val hit = feeds?.domainMatch(p.host)
                f += Finding(if (hit != null) Severity.HIGH else Severity.MEDIUM, "network.proxy",
                    "Global HTTP proxy: ${p.host}:${p.port}",
                    "Web traffic is routed through this host." + (hit?.let { " Matches ${it.name} (${it.source})." } ?: ""))
            }
        }
        val net = cm.activeNetwork
        val lp = net?.let { cm.getLinkProperties(it) }
        val caps = net?.let { cm.getNetworkCapabilities(it) }
        lp?.privateDnsServerName?.let { host ->
            val hit = feeds?.domainMatch(host)
            f += Finding(if (hit != null) Severity.HIGH else Severity.INFO, "network.private_dns", "Private DNS: $host",
                hit?.let { "Matches ${it.name} (${it.source})." } ?: "All DNS lookups go to this provider.")
        }
        if (caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true && !DnsMonitorService.running)
            f += Finding(Severity.MEDIUM, "network.vpn", "A VPN is active",
                "A VPN app sees all your traffic. Make sure it's one you installed and trust.")
        return f
    }
}
