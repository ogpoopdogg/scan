package com.ogpoopdogg.scan

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import java.util.concurrent.Executors

class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var list: LinearLayout
    private lateinit var scanBtn: Button
    private lateinit var storageBtn: Button
    private val bg = Executors.newSingleThreadExecutor()
    private val prefs by lazy { getSharedPreferences("settings", MODE_PRIVATE) }
    private val dp by lazy { resources.displayMetrics.density }

    companion object { private const val REQ_VPN = 7 }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        installCrashLogger()
        val pad = (16 * dp).toInt()
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }

        root.addView(TextView(this).apply {
            text = "Scan"; textSize = 26f; setTypeface(typeface, Typeface.BOLD)
        })
        root.addView(TextView(this).apply {
            text = "Detection only. Nothing is removed without you confirming in Android's own screens. " +
                "A clean result means nothing known was found, not that the phone is proven safe."
            textSize = 13f
        })
        status = TextView(this).apply { textSize = 13f; setPadding(0, pad / 2, 0, pad / 2) }
        root.addView(status)

        scanBtn = Button(this).apply { text = "Deep scan (everything, takes minutes)"; setOnClickListener { runScan(false, true) } }
        root.addView(scanBtn)
        root.addView(Button(this).apply { text = "Quick scan"; setOnClickListener { runScan(false, false) } })
        root.addView(Button(this).apply { text = "Update feeds, then deep scan"; setOnClickListener { runScan(true, true) } })
        storageBtn = Button(this).apply {
            text = "Allow storage scan (All files access)"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
            }
        }
        root.addView(storageBtn)

        root.addView(Switch(this).apply {
            text = "Scan automatically every day"
            isChecked = prefs.getBoolean("daily", true)
            setOnCheckedChangeListener { _, on -> prefs.edit().putBoolean("daily", on).apply(); ScanWorker.schedule(this@MainActivity, on) }
        })
        root.addView(Switch(this).apply {
            text = "DNS monitor: block known spyware and malware servers (uses the VPN slot)"
            isChecked = DnsMonitorService.running
            setOnCheckedChangeListener { _, on -> toggleDns(on) }
        })

        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, pad, 0, 0) }
        root.addView(list)
        setContentView(ScrollView(this).apply { addView(root) })

        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        ScanWorker.schedule(this, prefs.getBoolean("daily", true))
        Scanner.last(this)?.let { show(it) } ?: run { status.text = "No scan yet. Tap Deep scan." }
        crashFile().takeIf { it.exists() }?.let {
            list.addView(TextView(this).apply {
                text = "The app crashed last time. Details (please send these):\n" + it.readText().take(1500)
                setTextColor(Color.rgb(198, 40, 40)); textSize = 12f
                setTextIsSelectable(true)
            }, 0)
            it.delete()
        }
    }

    override fun onResume() {
        super.onResume()
        storageBtn.visibility = if (StorageScan.allowed()) View.GONE else View.VISIBLE
    }

    private fun runScan(update: Boolean, deep: Boolean) {
        scanBtn.isEnabled = false
        bg.execute {
            val r = try { Scanner.scan(this, update, deep) { msg -> runOnUiThread { status.text = msg } } }
                    catch (e: Throwable) { runOnUiThread { status.text = "Scan failed: $e"; scanBtn.isEnabled = true }; return@execute }
            runOnUiThread { show(r); scanBtn.isEnabled = true }
        }
    }

    private fun show(r: Scanner.Report) {
        val c = r.findings.groupingBy { it.severity }.eachCount()
        status.text = "Last scan ${r.time}\nHigh ${c[Severity.HIGH] ?: 0} · Medium ${c[Severity.MEDIUM] ?: 0} · " +
            "Low ${c[Severity.LOW] ?: 0} · Info ${c[Severity.INFO] ?: 0}\nFeeds: ${r.feeds}"
        list.removeAllViews()
        for (f in r.findings) list.addView(card(f))
    }

    private fun card(f: Finding): View {
        val pad = (12 * dp).toInt()
        val color = when (f.severity) {
            Severity.HIGH -> Color.rgb(198, 40, 40); Severity.MEDIUM -> Color.rgb(239, 108, 0)
            Severity.LOW -> Color.rgb(2, 119, 189); Severity.INFO -> Color.GRAY
        }
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, pad) }
        box.addView(TextView(this).apply {
            text = "${f.severity.name}  ${f.title}"; setTextColor(color); setTypeface(typeface, Typeface.BOLD)
        })
        if (f.detail.isNotEmpty()) box.addView(TextView(this).apply { text = f.detail; textSize = 13f })
        f.pkg?.takeIf { it.contains('.') && f.severity >= Severity.LOW }?.let { pkg ->
            val row = LinearLayout(this).apply { orientation = LinearLayout.HORIZONTAL }
            row.addView(Button(this).apply {
                text = "App info"
                setOnClickListener { startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))) }
            })
            row.addView(Button(this).apply {
                text = "Uninstall"
                setOnClickListener {
                    @Suppress("DEPRECATION")
                    startActivity(Intent(Intent.ACTION_DELETE, Uri.parse("package:$pkg")))
                }
            })
            box.addView(row)
        }
        return box
    }

    private fun crashFile() = java.io.File(filesDir, "last_crash.txt")

    /** Save any crash to a file so it can be shown (and reported) on the next launch. */
    private fun installCrashLogger() {
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { t, e ->
            try {
                crashFile().writeText("${java.time.LocalDateTime.now()} on thread ${t.name}\n" + android.util.Log.getStackTraceString(e))
            } catch (_: Throwable) {}
            previous?.uncaughtException(t, e)
        }
    }

    private fun toggleDns(on: Boolean) {
        if (!on) { startService(Intent(this, DnsMonitorService::class.java).setAction(DnsMonitorService.ACTION_STOP)); return }
        val consent = VpnService.prepare(this)
        @Suppress("DEPRECATION")
        if (consent != null) startActivityForResult(consent, REQ_VPN) else startDns()
    }

    private fun startDns() { startService(Intent(this, DnsMonitorService::class.java)) }

    @Deprecated("Activity result API needs androidx; this app avoids extra dependencies")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        @Suppress("DEPRECATION")
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) startDns()
    }
}
