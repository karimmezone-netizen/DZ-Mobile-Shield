package dz.mobileshield.recovery

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings

enum class RecoveryActionShortcut {
    OPEN_ACCESSIBILITY_SETTINGS,
    OPEN_DEVICE_ADMIN_SETTINGS,
    OPEN_MANAGE_APPS_SETTINGS,
    OPEN_OVERLAY_SETTINGS,
    OPEN_BATTERY_SETTINGS,
    NONE
}

data class RecoveryGuide(
    val id: String,
    val titleEn: String,
    val titleFr: String,
    val titleAr: String,
    val urgencyTag: String,
    val summaryEn: String,
    val summaryFr: String,
    val summaryAr: String,
    val stepsEn: List<String>,
    val stepsFr: List<String>,
    val stepsAr: List<String>,
    val shortcut: RecoveryActionShortcut
)

/**
 * Provides transparent, step-by-step user recovery playbooks for Android & Xiaomi/Redmi HyperOS,
 * plus safe intent launchers to official system settings screens.
 * Never claims silent or automatic third-party app removal.
 */
class RecoveryAssistantRepository {

    fun getAllGuides(): List<RecoveryGuide> = listOf(
        RecoveryGuide(
            id = "baridimob_compromise",
            titleEn = "Securing BaridiMob & Algérie Poste After Suspected Compromise",
            titleFr = "Sécuriser BaridiMob & Algérie Poste après suspicion de compromission",
            titleAr = "تأمين تطبيق بريدي موب وبريد الجزائر بعد الاشتباه في الاختراق",
            urgencyTag = "CRITICAL",
            summaryEn = "Immediate containment steps if a fake overlay or phishing app accessed your credentials or OTP.",
            summaryFr = "Mesures immédiates si une fausse superposition ou application de phishing a accédé à vos identifiants.",
            summaryAr = "خطوات فورية لعزل الحساب إذا وصل تطبيق مزيف إلى بيانات الدخول أو رمز التحقق OTP.",
            stepsEn = listOf(
                "1. Disconnect mobile data and Wi-Fi immediately (enable Airplane Mode) to stop active remote sessions.",
                "2. From a separate, clean phone or computer, change your BaridiMob / ECCP password immediately.",
                "3. Call Algérie Poste official support at 1530 to report suspected unauthorized access and temporarily block your Edahabia card if needed.",
                "4. On the affected phone, disable any unknown Accessibility Services and Device Administrators before uninstalling suspicious APKs.",
                "5. Review recent CCP / BaridiMob transactions in the official Algérie Poste app and report any unauthorized transfers."
            ),
            stepsFr = listOf(
                "1. Coupez immédiatement les données mobiles et le Wi-Fi (Mode Avion) pour interrompre toute session active.",
                "2. Depuis un autre téléphone ou ordinateur sain, modifiez immédiatement votre mot de passe BaridiMob / ECCP.",
                "3. Appelez le centre d'appel officiel d'Algérie Poste au 1530 pour signaler l'incident et bloquer temporairement votre carte Edahabia.",
                "4. Sur le téléphone concerné, désactivez les services d'accessibilité et administrateurs d'appareil inconnus avant de désinstaller les APK suspects.",
                "5. Vérifiez l'historique récent de vos opérations CCP / BaridiMob et signalez toute opération non autorisée."
            ),
            stepsAr = listOf(
                "1. افصل بيانات الهاتف والواي فاي فوراً (فعّل وضع الطيران) لإيقاف أي اتصال عن بُعد.",
                "2. من هاتف أو حاسوب آخر سليم، غيّر كلمة مرور بريدي موب / ECCP فوراً.",
                "3. اتصل بمركز خدمة بريد الجزائر الرسمي على الرقم 1530 للإبلاغ وتجميد بطاقة الذهبية مؤقتاً عند الحاجة.",
                "4. على الهاتف المصاب، أوقف خدمات الوصول المشبوهة ومسؤولي الجهاز قبل إزالة التطبيقات المشبوهة.",
                "5. راجع كشف العمليات الأخيرة في حسابك البريدي وأبلغ عن أي تحويل غير مصرح به."
            ),
            shortcut = RecoveryActionShortcut.OPEN_ACCESSIBILITY_SETTINGS
        ),
        RecoveryGuide(
            id = "disable_accessibility",
            titleEn = "Disabling Suspicious Accessibility Services",
            titleFr = "Désactiver les services d'accessibilité suspects",
            titleAr = "تعطيل خدمات إمكانية الوصول المشبوهة",
            urgencyTag = "HIGH",
            summaryEn = "Banking trojans abuse Accessibility Services to read screen contents and click buttons.",
            summaryFr = "Les chevaux de Troie bancaires abusent de l'accessibilité pour lire l'écran et valider des actions.",
            summaryAr = "تستغل التطبيقات الخبيثة خدمة الوصول لقراءة الشاشة والنقر نيابة عنك.",
            stepsEn = listOf(
                "1. Tap 'Open Accessibility Settings' below.",
                "2. Open 'Downloaded apps' / 'Installed services'.",
                "3. Inspect every service turned ON. Any unknown app, 'System Update', or recently sideloaded APK must be turned OFF.",
                "4. Once disabled, open App Info and uninstall the application."
            ),
            stepsFr = listOf(
                "1. Appuyez sur « Ouvrir les paramètres d'accessibilité » ci-dessous.",
                "2. Ouvrez « Applications téléchargées » / « Services installés ».",
                "3. Vérifiez chaque service activé. Désactivez toute application inconnue ou fausse mise à jour système.",
                "4. Une fois désactivé, ouvrez les informations de l'application et désinstallez-la."
            ),
            stepsAr = listOf(
                "1. اضغط على «فتح إعدادات إمكانية الوصول» أدناه.",
                "2. ادخل إلى «التطبيقات التي تم تنزيلها» أو «الخدمات المثبتة».",
                "3. افحص كل خدمة مفعّلة وأوقف أي تطبيق غير معروف أو تحديث نظام مزيف.",
                "4. بعد إيقاف الخدمة، افتح معلومات التطبيق وقم بإلغاء تثبيته."
            ),
            shortcut = RecoveryActionShortcut.OPEN_ACCESSIBILITY_SETTINGS
        ),
        RecoveryGuide(
            id = "device_admin",
            titleEn = "Reviewing & Deactivating Device Administrators",
            titleFr = "Vérifier et désactiver les administrateurs de l'appareil",
            titleAr = "مراجعة وإلغاء تفعيل مسؤولي الجهاز",
            urgencyTag = "HIGH",
            summaryEn = "Android blocks uninstallation of any app holding active Device Administrator privileges.",
            summaryFr = "Android empêche la désinstallation des applications ayant le statut d'administrateur de l'appareil.",
            summaryAr = "يمنع نظام أندرويد حذف أي تطبيق يملك صلاحية مسؤول الجهاز حتى يتم إلغاء تفعيلها.",
            stepsEn = listOf(
                "1. Tap 'Open Device Admin Settings' below.",
                "2. Review all apps with an active toggle (Find My Device is normal; unknown apps or fake updaters are not).",
                "3. Tap the suspicious app and select 'Deactivate this device admin app'.",
                "4. Return to Installed Apps and uninstall the package normally."
            ),
            stepsFr = listOf(
                "1. Appuyez sur « Ouvrir les administrateurs de l'appareil » ci-dessous.",
                "2. Vérifiez toutes les applications actives (Localiser mon appareil est légitime ; un faux outil de mise à jour ne l'est pas).",
                "3. Sélectionnez l'application suspecte puis appuyez sur « Désactiver ».",
                "4. Revenez dans la liste des applications et désinstallez-la."
            ),
            stepsAr = listOf(
                "1. اضغط على «فتح إعدادات مسؤولي الجهاز» أدناه.",
                "2. راجع جميع التطبيقات المفعّلة (تطبيق العثور على جهازي طبيعي، أما التطبيقات المجهولة فلا).",
                "3. اختر التطبيق المشبوه واضغط على «إلغاء التفعيل».",
                "4. ارجع إلى قائمة التطبيقات وقم بإزالته بشكل طبيعي."
            ),
            shortcut = RecoveryActionShortcut.OPEN_DEVICE_ADMIN_SETTINGS
        ),
        RecoveryGuide(
            id = "hyperos_recovery",
            titleEn = "Xiaomi / Redmi HyperOS Recovery & Background Hygiene",
            titleFr = "Procédures de récupération & réglages Xiaomi / Redmi HyperOS",
            titleAr = "إجراءات الاستعادة وضبط الخلفية على هواتف شاومي / ريدمي HyperOS",
            urgencyTag = "HYPEROS",
            summaryEn = "Inspect HyperOS Hidden Apps, Second Space, Autostart, and Battery Saver settings.",
            summaryFr = "Vérifiez les applications masquées HyperOS, le Second Espace, le démarrage automatique et la batterie.",
            summaryAr = "فحص التطبيقات المخفية والواجهة الثانية والتشغيل التلقائي والبطارية في نظام HyperOS.",
            stepsEn = listOf(
                "1. Check HyperOS Hidden Apps: Open the built-in Xiaomi 'Security' app -> scroll down to 'Hide apps' and verify no unknown apps were hidden.",
                "2. Check Second Space: Settings -> Additional settings -> Second space to ensure no unauthorized secondary profile exists.",
                "3. Keep DZ Mobile Shield reliable on HyperOS: App info -> Battery saver -> Select 'No restrictions' and enable 'Autostart' so scheduled scans are not killed aggressively.",
                "4. Note: Android and HyperOS still suspend background processes during deep sleep; open DZ Mobile Shield manually for immediate on-demand scans."
            ),
            stepsFr = listOf(
                "1. Vérifier les applications masquées HyperOS : Ouvrez l'application « Sécurité » Xiaomi -> « Masquer les applications » et vérifiez qu'aucune application inconnue n'y figure.",
                "2. Vérifier le Second Espace : Paramètres -> Paramètres supplémentaires -> Second espace.",
                "3. Fiabilité sur HyperOS : Infos appli DZ Mobile Shield -> Économiseur de batterie -> « Aucune restriction » et activez « Démarrage automatique ».",
                "4. Remarque : Android et HyperOS suspendent malgré tout les processus en veille prolongée ; lancez une analyse manuelle en cas de doute."
            ),
            stepsAr = listOf(
                "1. فحص التطبيقات المخفية في HyperOS: افتح تطبيق «الحماية» (Security) -> «إخفاء التطبيقات» وتأكد من عدم وجود تطبيقات غريبة.",
                "2. فحص الواجهة الثانية: الإعدادات -> إعدادات إضافية -> الواجهة الثانية للتأكد من عدم وجود ملف شخصي غير مصرح به.",
                "3. لضمان عمل DZ Mobile Shield بكفاءة على HyperOS: معلومات التطبيق -> موفر البطارية -> اختر «بلا قيود» وفعّل «التشغيل التلقائي».",
                "4. ملاحظة: يظل نظام أندرويد وHyperOS يوقفان العمليات في الخلفية أثناء السكون العميق؛ افتح التطبيق للفحص اليدوي الفوري عند الحاجة."
            ),
            shortcut = RecoveryActionShortcut.OPEN_MANAGE_APPS_SETTINGS
        ),
        RecoveryGuide(
            id = "android_safe_mode",
            titleEn = "Booting Into Android Safe Mode",
            titleFr = "Démarrer Android en Mode Sécurisé (Safe Mode)",
            titleAr = "الدخول إلى الوضع الآمن (Safe Mode) في أندرويد",
            urgencyTag = "SAFE_MODE",
            summaryEn = "Safe Mode temporarily disables all third-party apps so persistent overlays cannot block uninstallation.",
            summaryFr = "Le Mode Sécurisé désactive temporairement toutes les applications tierces pour permettre leur suppression.",
            summaryAr = "يعطّل الوضع الآمن جميع التطبيقات الخارجية مؤقتاً حتى تتمكن من حذف التطبيقات التي تمنع إزالتها.",
            stepsEn = listOf(
                "1. Power off your phone completely (hold Power button -> Power off).",
                "2. Press and hold the Power button until the Redmi / Xiaomi / Android boot logo appears.",
                "3. Immediately release Power and press & hold the Volume Down button until the lock screen loads.",
                "4. Confirm 'Safe mode' appears in the bottom corner, then go to Settings -> Apps and uninstall the suspicious app.",
                "5. Reboot normally to exit Safe Mode."
            ),
            stepsFr = listOf(
                "1. Éteignez complètement le téléphone (maintenez Marche/Arrêt -> Éteindre).",
                "2. Maintenez Marche/Arrêt jusqu'à l'apparition du logo Redmi / Xiaomi / Android.",
                "3. Relâchez Marche/Arrêt et maintenez immédiatement Volume Bas jusqu'à l'écran de verrouillage.",
                "4. Vérifiez la mention « Mode sécurisé » en bas de l'écran, puis allez dans Paramètres -> Applications pour désinstaller l'application suspecte.",
                "5. Redémarrez normalement pour quitter le Mode Sécurisé."
            ),
            stepsAr = listOf(
                "1. أوقف تشغيل الهاتف بالكامل (اضغط مطولاً على زر الطاقة -> إيقاف التشغيل).",
                "2. اضغط مطولاً على زر الطاقة حتى يظهر شعار Redmi / Xiaomi / Android.",
                "3. اترك زر الطاقة فوراً واضغط باستمرار على زر خفض الصوت حتى تظهر شاشة القفل.",
                "4. تأكد من ظهور عبارة «الوضع الآمن» أسفل الشاشة، ثم ادخل إلى الإعدادات -> التطبيقات واحذف التطبيق المشبوه.",
                "5. أعد تشغيل الهاتف بشكل طبيعي للخروج من الوضع الآمن."
            ),
            shortcut = RecoveryActionShortcut.OPEN_MANAGE_APPS_SETTINGS
        ),
        RecoveryGuide(
            id = "remove_suspicious_apps",
            titleEn = "Removing Suspicious Applications Safely",
            titleFr = "Supprimer en toute sécurité les applications suspectes",
            titleAr = "إزالة التطبيقات المشبوهة بأمان",
            urgencyTag = "STANDARD",
            summaryEn = "Android requires explicit user confirmation in System Settings to uninstall any third-party package.",
            summaryFr = "Android exige une confirmation explicite de l'utilisateur dans les paramètres système pour désinstaller une application.",
            summaryAr = "يتطلب نظام أندرويد تأكيد المستخدم يدوياً في إعدادات النظام لإزالة أي تطبيق.",
            stepsEn = listOf(
                "1. DZ Mobile Shield never silently deletes apps without your explicit system confirmation.",
                "2. Open the suspicious app's details inside DZ Mobile Shield and tap 'Open System App Info / Uninstall'.",
                "3. If the Uninstall button is greyed out, first deactivate Device Administrator privileges for that app.",
                "4. After removal, run a fresh Full Scan in DZ Mobile Shield to verify clean device posture."
            ),
            stepsFr = listOf(
                "1. DZ Mobile Shield ne supprime jamais silencieusement une application sans votre confirmation système.",
                "2. Ouvrez la fiche de l'application suspecte dans DZ Mobile Shield et appuyez sur « Ouvrir infos appli / Désinstaller ».",
                "3. Si le bouton Désinstaller est grisé, désactivez d'abord ses droits d'administrateur de l'appareil.",
                "4. Après suppression, lancez une nouvelle analyse complète dans DZ Mobile Shield."
            ),
            stepsAr = listOf(
                "1. لا يقوم DZ Mobile Shield بحذف أي تطبيق بصمت دون تأكيدك المباشر عبر النظام.",
                "2. افتح تفاصيل التطبيق المشبوه داخل DZ Mobile Shield واضغط على «فتح معلومات التطبيق / إلغاء التثبيت».",
                "3. إذا كان زر إلغاء التثبيت غير مفعل، أوقف أولاً صلاحية مسؤول الجهاز لذلك التطبيق.",
                "4. بعد الحذف، أجرِ فحصاً كاملاً جديداً للتأكد من سلامة الجهاز."
            ),
            shortcut = RecoveryActionShortcut.OPEN_MANAGE_APPS_SETTINGS
        )
    )

    fun buildSettingsIntent(shortcut: RecoveryActionShortcut, targetPackageName: String? = null): Intent {
        if (!targetPackageName.isNullOrBlank()) {
            return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", targetPackageName, null)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
        val action = when (shortcut) {
            RecoveryActionShortcut.OPEN_ACCESSIBILITY_SETTINGS -> Settings.ACTION_ACCESSIBILITY_SETTINGS
            RecoveryActionShortcut.OPEN_DEVICE_ADMIN_SETTINGS -> Settings.ACTION_SECURITY_SETTINGS
            RecoveryActionShortcut.OPEN_MANAGE_APPS_SETTINGS -> Settings.ACTION_MANAGE_APPLICATIONS_SETTINGS
            RecoveryActionShortcut.OPEN_OVERLAY_SETTINGS -> Settings.ACTION_MANAGE_OVERLAY_PERMISSION
            RecoveryActionShortcut.OPEN_BATTERY_SETTINGS -> Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS
            RecoveryActionShortcut.NONE -> Settings.ACTION_SETTINGS
        }
        return Intent(action).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    fun launchSettingsSafely(context: Context, shortcut: RecoveryActionShortcut, targetPackageName: String? = null): Boolean {
        return runCatching {
            val intent = buildSettingsIntent(shortcut, targetPackageName)
            context.startActivity(intent)
            true
        }.getOrDefault(false)
    }
}
