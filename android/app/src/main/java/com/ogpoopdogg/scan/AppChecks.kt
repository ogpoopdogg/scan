package com.ogpoopdogg.scan

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import java.io.File
import java.security.MessageDigest

/** Installed-app checks that a normal (unrooted) app is allowed to perform. */
class AppChecks(private val ctx: Context, private val feeds: Feeds?) {

    private val pm = ctx.packageManager

    companion object {
        val TRUSTED_INSTALLERS = mapOf(
            "com.android.vending" to "Google Play",
            "com.sec.android.app.samsungapps" to "Galaxy Store",
        )
        val SURVEILLANCE = setOf(
            "android.permission.READ_SMS", "android.permission.RECEIVE_SMS", "android.permission.SEND_SMS",
            "android.permission.READ_CALL_LOG", "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
            "android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_BACKGROUND_LOCATION",
            "android.permission.READ_CONTACTS", "android.permission.READ_PHONE_STATE",
            "android.permission.READ_MEDIA_IMAGES", "android.permission.MANAGE_EXTERNAL_STORAGE",
        )
    }

    /** Snapshot used for change detection between scans. */
    val snapshot = HashMap<String, Set<String>>()

    fun run(deepHash: Boolean, progress: (String) -> Unit): List<Finding> {
        val out = ArrayList<Finding>()
        val flags = PackageManager.GET_PERMISSIONS.toLong() or PackageManager.GET_SIGNING_CERTIFICATES.toLong()
        val pkgs: List<PackageInfo> = pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags))
        val launchable = pm.queryIntentActivities(
            Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER),
            PackageManager.ResolveInfoFlags.of(0L)
        ).map { it.activityInfo.packageName }.toSet()

        val am = ctx.getSystemService(AccessibilityManager::class.java)
        val a11y = am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)
        val admins = dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
        val notif = try {
            (Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners") ?: "")
                .split(':').mapNotNull { it.substringBefore('/', "").ifEmpty { null } }.toSet()
        } catch (e: SecurityException) { emptySet() }

        val userApps = pkgs.filter { (it.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM == 0 }
        out += Finding(Severity.INFO, "apps.inventory", "${pkgs.size} packages installed, ${userApps.size} user-installed")

        val sideloaded = HashSet<String>()
        for ((i, p) in pkgs.withIndex()) {
            val pkg = p.packageName
            if (pkg == ctx.packageName) continue
            feeds?.packages?.get(pkg)?.let {
                out += Finding(Severity.HIGH, "apps.ioc_package", "Known ${it.type} app: $pkg",
                    "Matches '${it.name}' in ${it.source}. If someone may be monitoring you, read " +
                        "stopstalkerware.org before removing it: removal can alert them.", pkg)
            }
            for (sha1 in certSha1s(p)) feeds?.certs?.get(sha1)?.let {
                out += Finding(Severity.HIGH, "apps.ioc_cert", "Signed with a known ${it.type} key: $pkg",
                    "Certificate SHA-1 $sha1 = ${it.name} (${it.source})", pkg)
            }
        }

        for ((i, p) in userApps.withIndex()) {
            val pkg = p.packageName
            if (pkg == ctx.packageName) continue
            progress("Checking apps ${i + 1}/${userApps.size}")
            val reasons = ArrayList<String>()
            var score = 0
            val installer = try { pm.getInstallSourceInfo(pkg).installingPackageName } catch (e: Exception) { null }
            val store = TRUSTED_INSTALLERS[installer]
            if (store == null) { reasons += "sideloaded (installer=${installer ?: "unknown"})"; score += 1; sideloaded += pkg }
            if (pkg !in launchable) { reasons += "no launcher icon (hidden)"; score += 2 }
            if (pkg in a11y) { reasons += "Accessibility service ON (can read the screen and tap for you)"; score += 2 }
            if (pkg in admins) { reasons += "device administrator"; score += 2 }
            if (pkg in notif) { reasons += "reads all notifications"; score += 1 }
            try { if (dpm.isDeviceOwnerApp(pkg)) { reasons += "DEVICE OWNER (full management control)"; score += 3 } } catch (_: Exception) {}
            val granted = grantedPerms(p) intersect SURVEILLANCE
            if (granted.size >= 4) {
                reasons += "${granted.size} surveillance permissions: " + granted.joinToString { it.substringAfterLast('.') }
                score += if (store != null) 1 else 2
            }
            if (deepHash) {
                // Look inside the app's code for remote-control / spyware patterns.
                val ai = p.applicationInfo
                if (ai?.sourceDir != null) {
                    val hits = CodeInspector.inspect(ctx, File(ai.sourceDir), "${pkg}@${p.lastUpdateTime}")
                    if (store == null) {
                        for ((sev, desc) in hits) {
                            out += Finding(sev, "apps.code", "Suspicious code in ${appLabel(p)}", "$pkg (sideloaded): $desc", pkg)
                        }
                        if (hits.any { it.first == Severity.HIGH }) score += 2
                    } else if (hits.isNotEmpty()) {
                        // Store apps (banking, wallets, messaging) legitimately use many of these APIs.
                        out += Finding(Severity.LOW, "apps.code_store", "${appLabel(p)} uses functions malware also uses",
                            "$pkg, installed from $store, so this is very likely legitimate: " +
                                hits.joinToString("; ") { it.second }, pkg)
                    }
                }
            }
            val sev = when {
                score >= 5 -> Severity.HIGH
                score >= 3 -> Severity.MEDIUM
                score >= 1 -> Severity.LOW
                else -> null
            } ?: continue
            out += Finding(sev, "apps.risk", appLabel(p), "$pkg: " + reasons.joinToString("; "), pkg)
        }

        if (deepHash) {
            // Fingerprint EVERY package, preinstalled ones included (cached by update time).
            for ((i, p) in pkgs.withIndex()) {
                progress("Fingerprinting apps ${i + 1}/${pkgs.size}")
                for (h in apkHashes(p)) feeds?.hashes?.get(h)?.let {
                    out += Finding(Severity.HIGH, "apps.ioc_hash", "Known malicious APK: ${p.packageName}",
                        "SHA-256 $h = ${it.name} (${it.source})", p.packageName)
                }
            }
        }

        snapshot["apps"] = userApps.map { it.packageName }.toSet()
        snapshot["sideloaded"] = sideloaded
        snapshot["accessibility"] = a11y
        snapshot["device_admins"] = admins
        snapshot["notification_listeners"] = notif
        return out
    }

    private fun appLabel(p: PackageInfo) =
        p.applicationInfo?.let { pm.getApplicationLabel(it).toString() } ?: p.packageName

    private fun grantedPerms(p: PackageInfo): Set<String> {
        val names = p.requestedPermissions ?: return emptySet()
        val fl = p.requestedPermissionsFlags ?: return emptySet()
        return names.indices.filter { fl[it] and PackageInfo.REQUESTED_PERMISSION_GRANTED != 0 }
            .map { names[it] }.toSet()
    }

    private fun certSha1s(p: PackageInfo): List<String> {
        val si = p.signingInfo ?: return emptyList()
        val sigs = if (si.hasMultipleSigners()) si.apkContentsSigners else si.signingCertificateHistory
        val md = MessageDigest.getInstance("SHA-1")
        return sigs?.map { md.digest(it.toByteArray()).joinToString("") { b -> "%02X".format(b) } } ?: emptyList()
    }

    /** SHA-256 of the app's APK files, cached by last-update time so repeat scans are fast. */
    private fun apkHashes(p: PackageInfo): List<String> {
        val ai = p.applicationInfo ?: return emptyList()
        val prefs = ctx.getSharedPreferences("apk_hashes", Context.MODE_PRIVATE)
        val key = "${p.packageName}@${p.lastUpdateTime}"
        prefs.getString(key, null)?.let { return it.split(',').filter { s -> s.isNotEmpty() } }
        val files = listOfNotNull(ai.sourceDir) + (ai.splitSourceDirs?.toList() ?: emptyList())
        val hashes = files.mapNotNull { path ->
            try {
                val md = MessageDigest.getInstance("SHA-256")
                File(path).inputStream().use { s ->
                    val buf = ByteArray(1 shl 16)
                    while (true) { val n = s.read(buf); if (n < 0) break; md.update(buf, 0, n) }
                }
                md.digest().joinToString("") { "%02x".format(it) }
            } catch (e: Exception) { null }
        }
        prefs.edit().putString(key, hashes.joinToString(",")).apply()
        return hashes
    }
}
