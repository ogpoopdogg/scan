package com.ogpoopdogg.scan

import org.json.JSONObject

enum class Severity { INFO, LOW, MEDIUM, HIGH }

/** One thing the scanner noticed. [pkg] lets the UI offer "App info" / "Uninstall". */
data class Finding(
    val severity: Severity,
    val check: String,
    val title: String,
    val detail: String = "",
    val pkg: String? = null,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("severity", severity.name).put("check", check).put("title", title)
        .put("detail", detail).put("pkg", pkg ?: JSONObject.NULL)

    companion object {
        fun fromJson(o: JSONObject) = Finding(
            Severity.valueOf(o.getString("severity")), o.getString("check"), o.getString("title"),
            o.optString("detail"), if (o.isNull("pkg")) null else o.getString("pkg"),
        )
    }
}
