package com.emicolabs.vault.state

import android.content.Context
import android.content.SharedPreferences

enum class ThemeMode {
    LIGHT, SYSTEM, DARK;

    companion object {
        fun fromString(raw: String?): ThemeMode = when (raw?.lowercase()) {
            "light" -> LIGHT
            "dark" -> DARK
            else -> SYSTEM
        }
    }
}

/**
 * Stores non-secret UI and connection settings (server URL, pinned TLS leaf SHA-256,
 * theme preference, lock-on-background preference). NEVER stores VMK, DEKs, recovery keys,
 * or passwords.
 */
class VaultPrefs(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("vault_prefs", Context.MODE_PRIVATE)

    var serverUrl: String
        get() = prefs.getString(KEY_SERVER_URL, DEFAULT_SERVER_URL) ?: DEFAULT_SERVER_URL
        set(value) {
            prefs.edit().putString(KEY_SERVER_URL, value.trim().trimEnd('/')).apply()
        }

    /** Optional SHA-256 hex pin for private-CA servers (e.g. Truster Internal Root CA on LAN). */
    var pinnedTlsSha256: String
        get() = prefs.getString(KEY_TLS_PIN, "") ?: ""
        set(value) {
            prefs.edit().putString(KEY_TLS_PIN, value.trim().replace(":", "").uppercase()).apply()
        }

    var themeMode: ThemeMode
        get() = ThemeMode.fromString(prefs.getString(KEY_THEME, "system"))
        set(value) {
            prefs.edit().putString(KEY_THEME, value.name.lowercase()).apply()
        }

    var lockOnBackground: Boolean
        get() = prefs.getBoolean(KEY_LOCK_BG, true)
        set(value) {
            prefs.edit().putBoolean(KEY_LOCK_BG, value).apply()
        }

    companion object {
        const val DEFAULT_SERVER_URL = "https://vault.emicolabs.com"
        private const val KEY_SERVER_URL = "server_url"
        private const val KEY_TLS_PIN = "pinned_tls_sha256"
        private const val KEY_THEME = "theme_mode"
        private const val KEY_LOCK_BG = "lock_on_background"
    }
}
