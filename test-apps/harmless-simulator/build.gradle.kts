plugins { alias(libs.plugins.android.application); alias(libs.plugins.kotlin.android) }

android {
    namespace = "dz.mobileshield.simulator"
    compileSdk = 35
    defaultConfig { applicationId = "dz.mobileshield.simulator"; minSdk = 30; targetSdk = 35; versionCode = 1; versionName = "1.0" }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}
