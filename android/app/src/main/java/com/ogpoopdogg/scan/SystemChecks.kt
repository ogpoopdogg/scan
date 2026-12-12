package com.ogpoopdogg.scan

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.UserManager
import android.provider.Settings
import android.provider.Telephony
import android.telecom.TelecomManager
import java.security.KeyStore
import java.security.cert.X509Certificate

/** Interception and takeover settings that are not tied to one app. */
object SystemChecks {

    fun run(ctx: Context, sideloaded: Set<String>): List<Finding> {
        val f = ArrayList<Finding>()
        val pm = ctx.packageManager

        // 1) User-installed CA certificates: these let someone decrypt your HTTPS traffic.
        try {
            val ks = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
            val user = ks.aliases().toList().filter { it.startsWith("user:") }
            for (a in user) {
                val c = ks.getCertificate(a) as? X509Certificate
                f += Finding(Severity.HIGH, "intercept.user_ca", "User-installed security certificate: ${c?.subjectX500Principal?.name ?: a}",
                    "A certificate you (or someone with your phone) installed can be used to read encrypted traffic. " +
                        "Remove it in Settings > Security and privacy > More security settings > View security certificates > User, unless your work installed it.")
            }
            if (user.isEmpty()) f += Finding(Severity.INFO, "intercept.user_ca", "No user-installed security certificates")
        } catch (e: Exception) {
            f += Finding(Severity.LOW, "intercept.user_ca", "Could not read the certificate store", e.javaClass.simpleName)
        }

        // 2) Work profile / management.
        try {
            val profiles = ctx.getSystemService(UserManager::class.java).userProfiles.size
            if (profiles > 1) f += Finding(Severity.MEDIUM, "takeover.work_profile", "A work profile exists on this phone",
                "Its admin can manage apps and data inside it. Expected only if your employer set it up.")
        } catch (_: Exception) {}
        val dpm = ctx.getSystemService(DevicePolicyManager::class.java)

        // 3) Default apps that see sensitive data.
        fun judge(role: String, pkg: String?, what: String) {
            if (pkg.isNullOrEmpty()) return
            val ai = try { pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0L)) } catch (e: Exception) { null }
            val system = ai != null && ai.flags and ApplicationInfo.FLAG_SYSTEM != 0
            if (system) return
            val sev = if (pkg in sideloaded) Severity.HIGH else Severity.LOW
            f += Finding(sev, "takeover.default_app", "Non-system default $role: $pkg",
                "It $what.${if (pkg in sideloaded) " It was sideloaded." else ""}", pkg)
        }
        judge("SMS app", try { Telephony.Sms.getDefaultSmsPackage(ctx) } catch (e: Exception) { null }, "reads and sends all your texts")
        judge("phone app", try { ctx.getSystemService(TelecomManager::class.java).defaultDialerPackage } catch (e: Exception) { null }, "handles all your calls")
        judge("home screen", pm.resolveActivity(Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME),
            PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()))?.activityInfo?.packageName, "controls what you see when you unlock")
        judge("assistant", try { Settings.Secure.getString(ctx.contentResolver, "assistant")?.substringBefore('/') } catch (e: Exception) { null },
            "can read your screen when invoked")

        // 4) Screen lock.
        if (!ctx.getSystemService(KeyguardManager::class.java).isDeviceSecure)
            f += Finding(Severity.MEDIUM, "takeover.no_lock", "No secure screen lock",
                "Anyone holding the phone can install spyware in minutes. Set a PIN, password or pattern.")

        // 5) Device admin apps that are system-level management agents are fine; third-party ones were scored in app checks.
        try {
            dpm.activeAdmins?.forEach { cn ->
                if (dpm.isProfileOwnerApp(cn.packageName)) f += Finding(Severity.MEDIUM, "takeover.profile_owner",
                    "Profile owner: ${cn.packageName}", "This app manages a work profile.", cn.packageName)
            }
        } catch (_: Exception) {}
        return f
    }
}
