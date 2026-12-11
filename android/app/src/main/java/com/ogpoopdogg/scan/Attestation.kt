package com.ogpoopdogg.scan

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Hardware key attestation (AOSP: source.android.com/docs/security/features/keystore/attestation).
 *
 * The phone's secure hardware (TEE or StrongBox) signs a certificate that states
 * the bootloader lock state, verified-boot state and OS patch level. We check
 * that the chain ends at one of Google's published attestation roots (bundled in
 * assets, fetched from android.googleapis.com/attestation/root) and that no
 * certificate in it is on Google's revocation list.
 */
object Attestation {
    private const val OID = "1.3.6.1.4.1.11129.2.1.17"
    private const val TAG_ROOT_OF_TRUST = 704
    private const val TAG_OS_PATCH = 706

    data class Result(
        val securityLevel: String,
        val deviceLocked: Boolean?,
        val bootState: String?,
        val osPatchLevel: Long?,
        val rootTrusted: Boolean,
        val revoked: List<String>,
        val error: String? = null,
    )

    private val LEVELS = mapOf(0L to "Software", 1L to "TrustedEnvironment", 2L to "StrongBox")
    private val BOOT = mapOf(0L to "Verified", 1L to "SelfSigned", 2L to "Unverified", 3L to "Failed")

    fun run(ctx: Context): Result {
        val alias = "scan_attestation"
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        try {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            kpg.initialize(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .build()
            )
            kpg.generateKeyPair()
            val chain = ks.getCertificateChain(alias).map { it as X509Certificate }

            // 1) every certificate is signed by the next one
            for (i in 0 until chain.size - 1) chain[i].verify(chain[i + 1].publicKey)
            // 2) the last one is one of Google's roots
            val rootTrusted = googleRoots(ctx).any { it.publicKey == chain.last().publicKey }
            // 3) revocation list (best effort; needs network)
            val revoked = try {
                val status = JSONObject(String(Feeds.http("https://android.googleapis.com/attestation/status")))
                    .getJSONObject("entries")
                chain.mapNotNull { c ->
                    val serial = c.serialNumber.toString(16).lowercase()
                    if (status.has(serial)) serial else null
                }
            } catch (e: Exception) { emptyList() }

            val ext = chain[0].getExtensionValue(OID) ?: return Result("none", null, null, null, rootTrusted, revoked,
                "No attestation extension on this key")
            val keyDesc = Der.parse(Der.parse(ext).value).children()   // OCTET STRING -> SEQUENCE
            val level = LEVELS[keyDesc[1].int()] ?: "unknown"
            val gotChallenge = keyDesc[4].value
            require(gotChallenge.contentEquals(challenge)) { "attestation challenge mismatch" }
            val hw = keyDesc[7].children()   // hardwareEnforced AuthorizationList
            var locked: Boolean? = null
            var boot: String? = null
            var patch: Long? = null
            for (e in hw) {
                if (e.tagClass != Der.CONTEXT) continue
                when (e.tag) {
                    TAG_ROOT_OF_TRUST -> {
                        val rot = e.inner().children()
                        locked = rot[1].bool()
                        boot = BOOT[rot[2].int()] ?: "unknown"
                    }
                    TAG_OS_PATCH -> patch = e.inner().int()
                }
            }
            return Result(level, locked, boot, patch, rootTrusted, revoked)
        } catch (e: Exception) {
            return Result("error", null, null, null, false, emptyList(), e.toString())
        } finally {
            try { ks.deleteEntry(alias) } catch (_: Exception) {}
        }
    }

    private fun googleRoots(ctx: Context): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        val pems = JSONArray(ctx.assets.open("attestation_roots.json").bufferedReader().readText())
        return (0 until pems.length()).map {
            cf.generateCertificate(ByteArrayInputStream(pems.getString(it).toByteArray())) as X509Certificate
        }
    }

    fun findings(r: Result): List<Finding> {
        val f = ArrayList<Finding>()
        if (r.error != null) {
            f += Finding(Severity.LOW, "attestation.error", "Hardware attestation could not run", r.error)
            return f
        }
        if (!r.rootTrusted) f += Finding(Severity.HIGH, "attestation.root",
            "Attestation chain does not end at a Google root",
            "The secure hardware's statement can't be trusted. This is expected only on modified firmware.")
        if (r.revoked.isNotEmpty()) f += Finding(Severity.HIGH, "attestation.revoked",
            "Attestation key is on Google's revocation list", r.revoked.joinToString())
        if (r.securityLevel == "Software") f += Finding(Severity.MEDIUM, "attestation.level",
            "Attestation is software-only", "Expected TrustedEnvironment or StrongBox on a Galaxy S23.")
        when (r.deviceLocked) {
            false -> f += Finding(Severity.HIGH, "attestation.unlocked", "Hardware reports the bootloader is UNLOCKED",
                "Signed by the secure chip, so this is stronger evidence than a system setting.")
            true -> f += Finding(Severity.INFO, "attestation.locked", "Hardware confirms the bootloader is locked")
            null -> {}
        }
        if (r.bootState != null && r.bootState != "Verified") f += Finding(Severity.HIGH, "attestation.boot",
            "Hardware reports verified boot state: ${r.bootState}", "Stock, untampered firmware reports Verified.")
        else if (r.bootState == "Verified") f += Finding(Severity.INFO, "attestation.boot",
            "Hardware confirms verified boot (stock firmware)", "Security level: ${r.securityLevel}")
        r.osPatchLevel?.let { f += Finding(Severity.INFO, "attestation.patch", "Hardware-reported OS patch level: $it") }
        return f
    }
}
