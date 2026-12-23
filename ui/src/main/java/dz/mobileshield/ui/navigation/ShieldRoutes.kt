package dz.mobileshield.ui.navigation

enum class ShieldScreen(val route: String) {
    DASHBOARD("dashboard"),
    FULL_SCAN("full_scan"),
    ANTI_STEALTH("anti_stealth"),
    APP_ANALYSIS("app_analysis"),
    PERMISSION_ANALYSIS("permission_analysis"),
    NETWORK_GUARD("network_guard"),
    THREAT_DATABASE("threat_database"),
    SCAN_HISTORY("scan_history"),
    RECOVERY_ASSISTANT("recovery_assistant"),
    SETTINGS("settings"),
    PRIVACY_POLICY("privacy_policy")
}
