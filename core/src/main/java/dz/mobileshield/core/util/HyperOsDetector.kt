package dz.mobileshield.core.util

import android.os.Build
import java.util.Locale

data class DeviceEnvironmentInfo(
    val manufacturer: String,
    val brand: String,
    val model: String,
    val androidVersion: String,
    val sdkInt: Int,
    val isXiaomiFamily: Boolean,
    val isHyperOsOrMiui: Boolean,
    val osDisplayLabel: String
)

object HyperOsDetector {

    fun detect(): DeviceEnvironmentInfo {
        val manufacturer = Build.MANUFACTURER.orEmpty()
        val brand = Build.BRAND.orEmpty()
        val model = Build.MODEL.orEmpty()
        val display = Build.DISPLAY.orEmpty()
        val lowerMfg = manufacturer.lowercase(Locale.ROOT)
        val lowerBrand = brand.lowercase(Locale.ROOT)
        val lowerDisplay = display.lowercase(Locale.ROOT)

        val isXiaomiFamily = lowerMfg.contains("xiaomi") ||
            lowerBrand.contains("xiaomi") ||
            lowerBrand.contains("redmi") ||
            lowerBrand.contains("poco")

        val isHyperOs = lowerDisplay.contains("hyperos") ||
            lowerDisplay.startsWith("os1.") ||
            lowerDisplay.startsWith("os2.") ||
            getSystemProperty("ro.mi.os.version.name").isNotEmpty()

        val isMiui = getSystemProperty("ro.miui.ui.version.name").isNotEmpty()

        val osLabel = when {
            isHyperOs -> {
                val ver = getSystemProperty("ro.mi.os.version.name")
                if (ver.isNotEmpty()) "Xiaomi HyperOS ($ver)" else "Xiaomi HyperOS"
            }
            isMiui -> {
                val ver = getSystemProperty("ro.miui.ui.version.name")
                "Xiaomi MIUI ($ver)"
            }
            isXiaomiFamily -> "Xiaomi / Redmi Android ${Build.VERSION.RELEASE}"
            else -> "Android ${Build.VERSION.RELEASE}"
        }

        return DeviceEnvironmentInfo(
            manufacturer = manufacturer,
            brand = brand,
            model = model,
            androidVersion = Build.VERSION.RELEASE.orEmpty(),
            sdkInt = Build.VERSION.SDK_INT,
            isXiaomiFamily = isXiaomiFamily,
            isHyperOsOrMiui = isHyperOs || isMiui || isXiaomiFamily,
            osDisplayLabel = osLabel
        )
    }

    private fun getSystemProperty(key: String): String {
        return try {
            val sysProps = Class.forName("android.os.SystemProperties")
            val getMethod = sysProps.getMethod("get", String::class.java, String::class.java)
            (getMethod.invoke(null, key, "") as? String).orEmpty()
        } catch (_: Throwable) {
            ""
        }
    }
}
