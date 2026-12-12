package com.ogpoopdogg.scan

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.AppOpsManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.view.accessibility.AccessibilityManager
import android.view.inputmethod.InputMethodManager

/**
 * Remote-control and takeover CAPABILITY of every user app, whether or not the
 * access is switched on yet: what the app is able to do once a victim taps
 * "Allow". This is how 2026 banking trojans and stalkerware take over phones
 * (Accessibility + overlays + install rights, per Point Wild's Q3 2026 report).
 */
class CapabilityChecks(private val ctx: Context) {
    private val pm = ctx.packageManager
    private val ops = ctx.getSystemService(AppOpsManager::class.java)

    private fun opAllowed(op: String, ai: ApplicationInfo): Boolean = try {
        ops.unsafeCheckOpNoThrow(op, ai.uid, ai.packageName) == AppOpsManager.MODE_ALLOWED
    } catch (e: Exception) { false }

    private fun receivers(action: String): Set<String> = try {
        pm.queryBroadcastReceivers(Intent(action), PackageManager.ResolveInfoFlags.of(0L))
            .map { it.activityInfo.packageName }.toSet()
    } catch (e: Exception) { emptySet() }

    fun run(sideloaded: Set<String>, progress: (String) -> Unit): List<Finding> {
        val out = ArrayList<Finding>()
        val am = ctx.getSystemService(AccessibilityManager::class.java)
        // Accessibility services that are INSTALLED (not only enabled), with what each can do.
        val a11yCaps = HashMap<String, MutableSet<String>>()
        for (s in am.installedAccessibilityServiceList) {
            val pkg = s.resolveInfo?.serviceInfo?.packageName ?: continue
            val c = s.capabilities
            val set = a11yCaps.getOrPut(pkg) { HashSet() }
            if (c and AccessibilityServiceInfo.CAPABILITY_CAN_PERFORM_GESTURES != 0) set += "perform taps and gestures"
            if (c and AccessibilityServiceInfo.CAPABILITY_CAN_RETRIEVE_WINDOW_CONTENT != 0) set += "read everything on screen"
            if (c and AccessibilityServiceInfo.CAPABILITY_CAN_TAKE_SCREENSHOT != 0) set += "take screenshots"
            if (set.isEmpty()) set += "Accessibility service"
        }
        val keyboards = try {
            ctx.getSystemService(InputMethodManager::class.java).enabledInputMethodList.map { it.packageName }.toSet()
        } catch (e: Exception) { emptySet() }
        val bootStart = receivers(Intent.ACTION_BOOT_COMPLETED)
        val smsReaders = receivers("android.provider.Telephony.SMS_RECEIVED")

        val flags = PackageManager.GET_SERVICES.toLong() or PackageManager.GET_RECEIVERS.toLong()
        val apps = pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags))
            .filter { (it.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM == 0 && it.packageName != ctx.packageName }

        for ((i, p) in apps.withIndex()) {
            progress("Checking remote-control capability ${i + 1}/${apps.size}")
            val ai = p.applicationInfo ?: continue
            val pkg = p.packageName
            val caps = ArrayList<String>()
            var score = 0
            a11yCaps[pkg]?.let { caps += "Accessibility: " + it.joinToString(", "); score += if ("perform taps and gestures" in it) 3 else 2 }
            if (opAllowed(AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai)) { caps += "draw over other apps (fake login screens)"; score += 2 }
            if (opAllowed("android:request_install_packages", ai)) { caps += "install other apps"; score += 2 }
            if (opAllowed(AppOpsManager.OPSTR_GET_USAGE_STATS, ai)) { caps += "see which apps you use"; score += 1 }
            if (opAllowed(AppOpsManager.OPSTR_MOCK_LOCATION, ai)) { caps += "fake your location"; score += 1 }
            if (opAllowed("android:project_media", ai)) { caps += "allowed to record the screen"; score += 2 }
            if (pkg in keyboards) { caps += "is an enabled keyboard (sees everything you type)"; score += 3 }
            if (pkg in smsReaders) { caps += "receives incoming SMS (can steal one-time codes)"; score += 2 }
            if (pkg in bootStart) { caps += "starts automatically at boot"; score += 1 }
            declaredBindings(p).forEach { caps += it; score += 1 }
            if (caps.isEmpty()) continue
            val side = pkg in sideloaded
            if (side) score += 2
            val sev = when {
                score >= 8 -> Severity.HIGH
                score >= 5 -> Severity.MEDIUM
                score >= 3 -> Severity.LOW
                else -> Severity.INFO
            }
            val label = pm.getApplicationLabel(ai).toString()
            out += Finding(sev, "capability.remote_control", "$label could control or spy on the phone",
                "$pkg${if (side) " (sideloaded)" else ""} can: " + caps.joinToString("; "), pkg)
        }
        return out
    }

    /** Powerful system bindings an app DECLARES (it would need you to switch them on). */
    private fun declaredBindings(p: PackageInfo): List<String> {
        val out = LinkedHashSet<String>()
        p.services?.forEach {
            when (it.permission) {
                "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" -> out += "declares a notification reader"
                "android.permission.BIND_VPN_SERVICE" -> out += "declares a VPN (could route your traffic)"
                "android.permission.BIND_DEVICE_ADMIN" -> out += "declares device-admin control"
            }
        }
        p.receivers?.forEach {
            if (it.permission == "android.permission.BIND_DEVICE_ADMIN") out += "declares device-admin control (lock/wipe)"
        }
        return out.toList()
    }
}
