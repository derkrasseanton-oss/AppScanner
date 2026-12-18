package de.appscanner

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.widget.Button
import android.widget.CheckBox
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.io.File
import java.security.MessageDigest

class MainActivity : Activity() {

    // Berechtigungen, die Schadsoftware häufig missbraucht, mit Gewichtung
    private val riskyPermissions = mapOf(
        "android.permission.READ_SMS" to (3 to "SMS lesen"),
        "android.permission.RECEIVE_SMS" to (3 to "SMS empfangen"),
        "android.permission.SEND_SMS" to (3 to "SMS senden"),
        "android.permission.SYSTEM_ALERT_WINDOW" to (3 to "Über anderen Apps anzeigen"),
        "android.permission.REQUEST_INSTALL_PACKAGES" to (2 to "Apps installieren"),
        "android.permission.READ_CALL_LOG" to (2 to "Anrufliste lesen"),
        "android.permission.PROCESS_OUTGOING_CALLS" to (2 to "Anrufe umleiten"),
        "android.permission.READ_CONTACTS" to (1 to "Kontakte lesen"),
        "android.permission.RECORD_AUDIO" to (1 to "Mikrofon"),
        "android.permission.CAMERA" to (1 to "Kamera"),
        "android.permission.ACCESS_FINE_LOCATION" to (1 to "Genauer Standort"),
        "android.permission.ACCESS_BACKGROUND_LOCATION" to (2 to "Standort im Hintergrund"),
        "android.permission.READ_PHONE_STATE" to (1 to "Telefonstatus"),
        "android.permission.QUERY_ALL_PACKAGES" to (1 to "Alle Apps sehen"),
        "android.permission.BIND_DEVICE_ADMIN" to (3 to "Geräteadministrator"),
    )

    private lateinit var list: LinearLayout
    private lateinit var status: TextView
    private lateinit var progress: ProgressBar
    private lateinit var showSystem: CheckBox
    private lateinit var scanButton: Button

    data class Result(
        val name: String,
        val pkg: String,
        val score: Int,
        val reasons: List<String>,
        val malwareHit: Boolean,
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 64, 32, 32)
        }
        root.addView(TextView(this).apply {
            text = "App-Scanner"
            textSize = 26f
            setTypeface(null, Typeface.BOLD)
        })
        status = TextView(this).apply {
            text = "Prüft installierte Apps auf riskante Berechtigungen, " +
                "Installationsquelle und bekannte Schadsoftware-Hashes."
            setPadding(0, 16, 0, 16)
        }
        root.addView(status)
        showSystem = CheckBox(this).apply { text = "Auch System-Apps prüfen" }
        root.addView(showSystem)
        scanButton = Button(this).apply {
            text = "Scan starten"
            setOnClickListener { startScan() }
        }
        root.addView(scanButton)
        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            visibility = ProgressBar.GONE
        }
        root.addView(progress)

        list = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(ScrollView(this).apply { addView(list) },
            LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f))

        setContentView(root)
    }

    private fun startScan() {
        scanButton.isEnabled = false
        list.removeAllViews()
        progress.visibility = ProgressBar.VISIBLE
        val includeSystem = showSystem.isChecked

        Thread {
            val blocklist = loadBlocklist()
            val packages = installedPackages().filter {
                val isSystem = (it.applicationInfo?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM != 0
                (includeSystem || !isSystem) && it.packageName != packageName
            }
            runOnUiThread { progress.max = packages.size }

            val results = packages.mapIndexed { i, p ->
                runOnUiThread {
                    progress.progress = i + 1
                    status.text = "Prüfe ${i + 1} von ${packages.size} …"
                }
                analyze(p, blocklist)
            }.sortedWith(compareByDescending<Result> { it.malwareHit }.thenByDescending { it.score })

            runOnUiThread { showResults(results) }
        }.start()
    }

    private fun installedPackages(): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES
        return if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            @Suppress("DEPRECATION")
            packageManager.getInstalledPackages(flags)
        }
    }

    private fun analyze(p: PackageInfo, blocklist: Set<String>): Result {
        val app = p.applicationInfo
        val name = app?.loadLabel(packageManager)?.toString() ?: p.packageName
        val reasons = mutableListOf<String>()
        var score = 0

        // 1. Riskante Berechtigungen
        p.requestedPermissions?.forEach { perm ->
            riskyPermissions[perm]?.let { (weight, label) ->
                score += weight
                reasons += label
            }
        }

        // 2. Bedienungshilfe-Dienst (wird von Banking-Trojanern oft missbraucht)
        val hasAccessibility = p.services?.any {
            it.permission == "android.permission.BIND_ACCESSIBILITY_SERVICE"
        } == true
        if (hasAccessibility) {
            score += 3
            reasons += "Bedienungshilfe-Dienst"
        }

        // 3. Installationsquelle
        val installer = try {
            if (Build.VERSION.SDK_INT >= 30) {
                packageManager.getInstallSourceInfo(p.packageName).installingPackageName
            } else {
                @Suppress("DEPRECATION")
                packageManager.getInstallerPackageName(p.packageName)
            }
        } catch (e: Exception) { null }
        val isSystem = (app?.flags ?: 0) and ApplicationInfo.FLAG_SYSTEM != 0
        val trustedStores = setOf("com.android.vending", "com.sec.android.app.samsungapps",
            "com.huawei.appmarket", "org.fdroid.fdroid")
        if (!isSystem && (installer == null || installer !in trustedStores)) {
            score += 3
            reasons += "Nicht aus einem App-Store installiert"
        }

        // 4. Hash-Abgleich mit der Blockliste
        var malwareHit = false
        if (blocklist.isNotEmpty() && app?.sourceDir != null) {
            val hash = sha256(File(app.sourceDir))
            if (hash != null && hash in blocklist) {
                malwareHit = true
                reasons.add(0, "BEKANNTE SCHADSOFTWARE (Hash-Treffer)")
            }
        }

        return Result(name, p.packageName, score, reasons, malwareHit)
    }

    private fun sha256(file: File): String? = try {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        digest.digest().joinToString("") { "%02x".format(it) }
    } catch (e: Exception) { null }

    private fun loadBlocklist(): Set<String> = try {
        assets.open("blocklist.txt").bufferedReader().readLines()
            .map { it.trim().lowercase() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toSet()
    } catch (e: Exception) { emptySet() }

    private fun showResults(results: List<Result>) {
        progress.visibility = ProgressBar.GONE
        scanButton.isEnabled = true
        val hits = results.count { it.malwareHit }
        val high = results.count { !it.malwareHit && it.score >= 8 }
        status.text = "${results.size} Apps geprüft · $hits Schadsoftware-Treffer · " +
            "$high mit hohem Risiko. Tippe auf eine App, um sie zu öffnen oder zu deinstallieren."

        results.forEach { r ->
            val (label, color) = when {
                r.malwareHit -> "GEFAHR" to Color.rgb(176, 0, 32)
                r.score >= 8 -> "Hoch" to Color.rgb(230, 81, 0)
                r.score >= 4 -> "Mittel" to Color.rgb(200, 150, 0)
                else -> "Niedrig" to Color.rgb(46, 125, 50)
            }
            val card = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(24, 20, 24, 20)
                setOnClickListener { openAppSettings(r.pkg) }
            }
            card.addView(TextView(this).apply {
                text = "${r.name}  ·  $label (${r.score})"
                textSize = 16f
                setTypeface(null, Typeface.BOLD)
                setTextColor(color)
            })
            card.addView(TextView(this).apply {
                text = r.pkg
                textSize = 12f
                setTextColor(Color.GRAY)
            })
            if (r.reasons.isNotEmpty()) {
                card.addView(TextView(this).apply {
                    text = r.reasons.joinToString(" · ")
                    textSize = 13f
                })
            }
            list.addView(card)
            list.addView(TextView(this).apply {
                height = 2
                setBackgroundColor(Color.LTGRAY)
                gravity = Gravity.CENTER
            })
        }
    }

    private fun openAppSettings(pkg: String) {
        startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
            .setData(Uri.parse("package:$pkg")))
    }
}
