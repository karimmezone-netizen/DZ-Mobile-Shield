package dz.mobileshield.ui.localization

enum class AppLanguage(val code: String, val label: String, val isRtl: Boolean) {
    ENGLISH("en", "English", false),
    FRENCH("fr", "Français", false),
    ARABIC("ar", "العربية (RTL)", true)
}

enum class ThemeMode {
    SYSTEM,
    LIGHT,
    DARK
}

object LocalizedStrings {
    fun tr(lang: AppLanguage, en: String, fr: String, ar: String): String = when (lang) {
        AppLanguage.ENGLISH -> en
        AppLanguage.FRENCH -> fr
        AppLanguage.ARABIC -> ar
    }
}
