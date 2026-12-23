package dz.mobileshield.ui.screens

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AdminPanelSettings
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.HealthAndSafety
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PrivacyTip
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dz.mobileshield.core.model.RiskSeverity
import dz.mobileshield.recovery.RecoveryActionShortcut
import dz.mobileshield.ui.components.SectionCard
import dz.mobileshield.ui.components.SeverityBadge
import dz.mobileshield.ui.localization.AppLanguage
import dz.mobileshield.ui.localization.LocalizedStrings.tr
import dz.mobileshield.ui.localization.ThemeMode
import dz.mobileshield.ui.navigation.ShieldScreen
import dz.mobileshield.ui.viewmodel.ShieldUiState
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

// ==========================================
// 1. DASHBOARD SCREEN
// ==========================================
@Composable
fun DashboardScreen(
    state: ShieldUiState,
    onRunScan: () -> Unit,
    onNavigate: (ShieldScreen) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val summary = state.lastScanSummary

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "device_posture") {
            SectionCard(
                title = tr(
                    lang,
                    "DZ Mobile Shield – Offline Device Protection",
                    "DZ Mobile Shield – Protection Hors-Ligne",
                    "درع الجزائر للهاتف – حماية محلية بدون إنترنت"
                )
            ) {
                Text(
                    text = "${state.deviceInfo.manufacturer} ${state.deviceInfo.model} • ${state.deviceInfo.osDisplayLabel}",
                    style = MaterialTheme.typography.bodyMedium
                )
                if (summary == null) {
                    Text(
                        text = tr(
                            lang,
                            "No scan run yet in this session. Tap 'Run Full Device Scan' to inspect installed packages locally.",
                            "Aucune analyse lancée. Appuyez sur « Lancer l'analyse complète » pour inspecter vos applications.",
                            "لم يتم إجراء فحص بعد. اضغط على «فحص شامل للجهاز» لتحليل التطبيقات المثبتة محلياً."
                        ),
                        style = MaterialTheme.typography.bodyLarge
                    )
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        SeverityBadge(
                            severity = summary.overallSeverity,
                            score = summary.overallDeviceScore
                        )
                        Text(
                            text = "${summary.totalAppsScanned} apps (${summary.durationMillis} ms)",
                            style = MaterialTheme.typography.labelMedium
                        )
                    }
                    Text(
                        text = "Critical: ${summary.criticalCount} • High: ${summary.highCount} • Medium: ${summary.mediumCount} • Low: ${summary.lowCount}",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium
                    )
                }

                Button(
                    onClick = onRunScan,
                    enabled = !state.isScanning,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (state.isScanning) {
                        CircularProgressIndicator(
                            modifier = Modifier.height(18.dp).width(18.dp),
                            strokeWidth = 2.dp
                        )
                        Spacer(Modifier.width(8.dp))
                    } else {
                        Icon(Icons.Default.Shield, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(
                        tr(
                            lang,
                            if (state.isScanning) "Scanning Installed Packages..." else "Run Full Device Scan",
                            if (state.isScanning) "Analyse en cours..." else "Lancer l'analyse complète",
                            if (state.isScanning) "جارٍ فحص التطبيقات..." else "فحص شامل للجهاز"
                        )
                    )
                }
            }
        }

        item(key = "quick_modules") {
            SectionCard(
                title = tr(lang, "Security Modules", "Modules de sécurité", "وحدات الحماية")
            ) {
                val modules = listOf(
                    Triple(ShieldScreen.FULL_SCAN, Icons.Default.Security, tr(lang, "Full Scan Results", "Résultats de l'analyse", "نتائج الفحص الشامل")),
                    Triple(ShieldScreen.ANTI_STEALTH, Icons.Default.VisibilityOff, tr(lang, "Anti-Stealth & Fake Updates", "Anti-Furtivité & Faux Updates", "كشف التخفي والتحديثات المزيفة")),
                    Triple(ShieldScreen.PERMISSION_ANALYSIS, Icons.Default.AdminPanelSettings, tr(lang, "Permission Analyzer", "Analyse des permissions", "تحليل الصلاحيات")),
                    Triple(ShieldScreen.NETWORK_GUARD, Icons.Default.VpnLock, tr(lang, "Network Guard (Local DNS VPN)", "Garde Réseau (VPN DNS local)", "حارس الشبكة (DNS محلي)")),
                    Triple(ShieldScreen.THREAT_DATABASE, Icons.Default.Storage, tr(lang, "Offline Threat Database (.dzdb)", "Base de menaces hors-ligne", "قاعدة التهديدات المحلية")),
                    Triple(ShieldScreen.RECOVERY_ASSISTANT, Icons.Default.HealthAndSafety, tr(lang, "Recovery & BaridiMob Guide", "Assistance & Guide BaridiMob", "مساعد الاستعادة وحماية بريدي موب")),
                    Triple(ShieldScreen.SCAN_HISTORY, Icons.Default.History, tr(lang, "Scan History", "Historique des analyses", "سجل الفحوصات")),
                    Triple(ShieldScreen.SETTINGS, Icons.Default.Settings, tr(lang, "Settings & Language", "Paramètres & Langue", "الإعدادات واللغة")),
                    Triple(ShieldScreen.PRIVACY_POLICY, Icons.Default.PrivacyTip, tr(lang, "Privacy & Transparency", "Confidentialité & Transparence", "الخصوصية والشفافية"))
                )
                modules.forEach { (screen, icon, label) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { onNavigate(screen) }
                            .padding(vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Spacer(Modifier.width(12.dp))
                        Text(label, style = MaterialTheme.typography.bodyLarge)
                    }
                    HorizontalDivider()
                }
            }
        }
    }
}

// ==========================================
// 2. FULL SCAN SCREEN
// ==========================================
@Composable
fun FullScanScreen(
    state: ShieldUiState,
    onRunScan: () -> Unit,
    onOpenAppDetail: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val summary = state.lastScanSummary

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "scan_header") {
            SectionCard(title = tr(lang, "Full Application Security Scan", "Analyse complète des applications", "الفحص الشامل للتطبيقات")) {
                Button(onClick = onRunScan, enabled = !state.isScanning, modifier = Modifier.fillMaxWidth()) {
                    Text(tr(lang, "Start Local Scan", "Démarrer l'analyse", "بدء الفحص المحلي"))
                }
                if (summary != null) {
                    Text(
                        text = "Scanned ${summary.totalAppsScanned} packages (${summary.userAppsScanned} user/updated, ${summary.systemAppsScanned} system).",
                        style = MaterialTheme.typography.bodyMedium
                    )
                }
            }
        }

        if (summary != null) {
            items(summary.assessments, key = { it.packageName }) { item ->
                SectionCard(title = item.appName) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(item.packageName, style = MaterialTheme.typography.labelMedium)
                        SeverityBadge(severity = item.severity, score = item.score)
                    }
                    Text(item.explanation, style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = { onOpenAppDetail(item.packageName) }) {
                        Text(tr(lang, "Inspect Evidence & Actions →", "Inspecter les preuves →", "فحص الأدلة والإجراءات ←"))
                    }
                }
            }
        }
    }
}

// ==========================================
// 3. ANTI-STEALTH SCREEN
// ==========================================
@Composable
fun AntiStealthScreen(
    state: ShieldUiState,
    onOpenAppDetail: (String) -> Unit,
    onOpenShortcut: (RecoveryActionShortcut) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val findings = state.lastScanSummary?.antiStealthFindings.orEmpty()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "antistealth_intro") {
            SectionCard(title = tr(lang, "Anti-Stealth & Overlay Audit", "Audit Anti-Furtivité & Superposition", "فحص التخفي والنوافذ العائمة")) {
                Text(
                    text = tr(
                        lang,
                        "Detects hidden launcher icons, active Accessibility Services, screen overlays, Device Admins, fake system updates, and BaridiMob spoofing indicators.",
                        "Détecte les icônes masquées, services d'accessibilité actifs, superpositions d'écran, administrateurs et faux updates.",
                        "يكشف الأيقونات المخفية وخدمات الوصول النشطة والنوافذ العائمة ومسؤولي الجهاز والتحديثات المزيفة."
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onOpenShortcut(RecoveryActionShortcut.OPEN_ACCESSIBILITY_SETTINGS) }) {
                        Text("Accessibility")
                    }
                    OutlinedButton(onClick = { onOpenShortcut(RecoveryActionShortcut.OPEN_DEVICE_ADMIN_SETTINGS) }) {
                        Text("Device Admin")
                    }
                }
            }
        }

        if (findings.isEmpty()) {
            item(key = "antistealth_empty") {
                SectionCard(title = tr(lang, "Status", "Statut", "الحالة")) {
                    Text(
                        text = if (state.lastScanSummary == null) {
                            tr(lang, "Run a Full Scan first to populate Anti-Stealth results.", "Lancez d'abord une analyse complète.", "قم بإجراء فحص شامل أولاً لعرض النتائج.")
                        } else {
                            tr(lang, "No suspicious stealth or fake-update indicators found.", "Aucun indicateur de furtivité suspect détecté.", "لم يتم العثور على مؤشرات تخفٍ مشبوهة.")
                        }
                    )
                }
            }
        } else {
            items(findings, key = { it.packageName }) { finding ->
                SectionCard(title = finding.appName) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Text(finding.packageName, style = MaterialTheme.typography.labelMedium)
                        SeverityBadge(severity = finding.severity)
                    }
                    finding.evidenceSummary.forEach { ev ->
                        Text("• $ev", style = MaterialTheme.typography.bodyMedium)
                    }
                    TextButton(onClick = { onOpenAppDetail(finding.packageName) }) {
                        Text(tr(lang, "Open Application Analysis →", "Ouvrir l'analyse →", "فتح تحليل التطبيق ←"))
                    }
                }
            }
        }
    }
}

// ==========================================
// 4. APPLICATION ANALYSIS SCREEN
// ==========================================
@Composable
fun ApplicationAnalysisScreen(
    state: ShieldUiState,
    onTrustPackage: (String) -> Unit,
    onOpenAppSettings: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val assessment = state.lastScanSummary?.assessments?.find {
        it.packageName == state.selectedAppPackage
    } ?: state.lastScanSummary?.assessments?.firstOrNull()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "app_detail_main") {
            if (assessment == null) {
                SectionCard(title = tr(lang, "Application Analysis", "Analyse d'application", "تحليل التطبيق")) {
                    Text(tr(lang, "Run a scan and select any application to inspect its evidence.", "Lancez une analyse et sélectionnez une application.", "قم بإجراء فحص واختر تطبيقاً لعرض تفاصيله."))
                }
            } else {
                SectionCard(title = assessment.appName) {
                    Text(assessment.packageName, style = MaterialTheme.typography.labelMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        SeverityBadge(severity = assessment.severity, score = assessment.score)
                        Text("Confidence: ${assessment.confidence.name}", style = MaterialTheme.typography.labelMedium)
                    }
                    Text(assessment.explanation, style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = "Recommended Action: ${assessment.recommendedAction}",
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.SemiBold
                    )

                    if (assessment.indicators.isNotEmpty()) {
                        HorizontalDivider()
                        assessment.indicators.forEach { ind ->
                            Text(
                                text = "[+${ind.weight}] ${ind.title} (${ind.confidence.name})",
                                fontWeight = FontWeight.Bold,
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(ind.evidence, style = MaterialTheme.typography.bodyMedium)
                        }
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = { onOpenAppSettings(assessment.packageName) }) {
                            Text(tr(lang, "System App Info / Uninstall", "Infos système / Désinstaller", "معلومات النظام / إزالة"))
                        }
                        if (!assessment.isAllowlisted && assessment.severity != RiskSeverity.CLEAN) {
                            OutlinedButton(onClick = { onTrustPackage(assessment.packageName) }) {
                                Text(tr(lang, "Trust (Allowlist)", "Faire confiance", "إضافة للقائمة الموثوقة"))
                            }
                        }
                    }
                }
            }
        }
    }
}

// ==========================================
// 5. PERMISSION ANALYSIS SCREEN
// ==========================================
@Composable
fun PermissionAnalysisScreen(
    state: ShieldUiState,
    onOpenAppDetail: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val profiles = state.lastScanSummary?.permissionProfiles
        ?.filter { it.sensitiveCount > 0 }
        .orEmpty()

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "perm_header") {
            SectionCard(title = tr(lang, "Sensitive Permission Footprint", "Empreinte des permissions sensibles", "تحليل الصلاحيات الحساسة")) {
                Text(
                    text = tr(
                        lang,
                        "Audits SMS, Notification Access, Accessibility, Overlay, Device Admin, Contacts, Mic, Camera, Location, Package Install, and Background execution.",
                        "Audite SMS, Notifications, Accessibilité, Superposition, Admin, Contacts, Micro, Caméra, Position, Installation APK.",
                        "يفحص صلاحيات الرسائل والإشعارات والوصول والنوافذ العائمة ومسؤول الجهاز وجهات الاتصال والميكروفون والكاميرا والموقع."
                    ),
                    style = MaterialTheme.typography.bodyMedium
                )
            }
        }

        items(profiles, key = { it.packageName }) { p ->
            SectionCard(title = "${p.appName} (${p.sensitiveCount} sensitive)") {
                Text(p.packageName, style = MaterialTheme.typography.labelMedium)
                val activeTags = buildList {
                    if (p.hasAccessibilityService) add("Accessibility")
                    if (p.hasOverlayPermission) add("Overlay")
                    if (p.hasDeviceAdmin) add("DeviceAdmin")
                    if (p.hasNotificationAccess) add("NotificationListener")
                    if (p.hasSmsPermissions) add("SMS")
                    if (p.hasInstallPackagesPermission) add("InstallPackages")
                    if (p.hasContactsPermission) add("Contacts")
                    if (p.hasMicrophonePermission) add("Mic")
                    if (p.hasCameraPermission) add("Camera")
                    if (p.hasLocationPermission) add("Location")
                    if (p.hasBackgroundExecutionCapability) add("Background")
                }
                Text("Capabilities: ${activeTags.joinToString(", ")}", style = MaterialTheme.typography.bodyMedium)
                p.dangerousCombinations.forEach { combo ->
                    Text("⚠ $combo", color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                }
                TextButton(onClick = { onOpenAppDetail(p.packageName) }) {
                    Text(tr(lang, "Inspect App →", "Inspecter →", "فحص التطبيق ←"))
                }
            }
        }
    }
}

// ==========================================
// 6. NETWORK GUARD SCREEN
// ==========================================
@Composable
fun NetworkGuardScreen(
    state: ShieldUiState,
    onUpstreamDnsChanged: (String) -> Unit,
    onStartVpn: () -> Unit,
    onStopVpn: () -> Unit,
    onAddBlockedDomain: (String) -> Unit,
    onAddAllowedDomain: (String) -> Unit,
    onClearLogs: () -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    var domainInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "vpn_controls") {
            SectionCard(title = tr(lang, "Local VPN DNS Guard (No Cloud / No HTTPS Decryption)", "Garde DNS VPN Local (Sans déchiffrement HTTPS)", "حارس الشبكة المحلي (بدون اعتراض HTTPS)")) {
                Text(
                    text = if (state.vpnStatus.isRunning) {
                        "Status: ACTIVE • Inspected: ${state.vpnStatus.totalQueriesInspected} • Blocked: ${state.vpnStatus.totalQueriesBlocked}"
                    } else {
                        "Status: STOPPED • Inspects DNS queries locally on-device only."
                    },
                    fontWeight = FontWeight.SemiBold,
                    style = MaterialTheme.typography.bodyMedium
                )
                state.vpnStatus.lastError?.let { err ->
                    Text(err, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                }
                OutlinedTextField(
                    value = state.upstreamDnsInput,
                    onValueChange = onUpstreamDnsChanged,
                    label = { Text("Upstream DNS Resolver (IPv4)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onStartVpn, enabled = !state.vpnStatus.isRunning) {
                        Text(tr(lang, "Start Local DNS Guard", "Activer Garde DNS", "تشغيل حارس DNS"))
                    }
                    OutlinedButton(onClick = onStopVpn, enabled = state.vpnStatus.isRunning) {
                        Text(tr(lang, "Stop", "Arrêter", "إيقاف"))
                    }
                }
            }
        }

        item(key = "domain_rules") {
            SectionCard(title = tr(lang, "Local Domain Blocklist / Allowlist", "Liste noire / blanche locale", "قائمة حظر وسماح النطاقات")) {
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = { domainInput = it },
                    label = { Text("e.g. malware-sim.dzshield.test") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = {
                        onAddBlockedDomain(domainInput)
                        domainInput = ""
                    }) {
                        Text(tr(lang, "Block Domain", "Bloquer", "حظر النطاق"))
                    }
                    OutlinedButton(onClick = {
                        onAddAllowedDomain(domainInput)
                        domainInput = ""
                    }) {
                        Text(tr(lang, "Allow Domain", "Autoriser", "السماح بالنطاق"))
                    }
                }
            }
        }

        item(key = "dns_logs_header") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(tr(lang, "Local DNS Query Logs", "Journaux DNS locaux", "سجل استعلامات DNS المحلية"), style = MaterialTheme.typography.titleMedium)
                TextButton(onClick = onClearLogs) {
                    Text(tr(lang, "Clear", "Effacer", "مسح"))
                }
            }
        }

        items(state.dnsLogs, key = { it.id }) { log ->
            SectionCard(title = "${log.queriedDomain} (${log.queryType})") {
                Text("Action: ${log.action} • ${log.reason}", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

// ==========================================
// 7. THREAT DATABASE SCREEN
// ==========================================
@Composable
fun ThreatDatabaseScreen(
    state: ShieldUiState,
    onImportUri: (Uri) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val pickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) onImportUri(uri)
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "db_version_card") {
            SectionCard(title = tr(lang, "Offline Threat Intelligence (.dzdb)", "Base de menaces hors-ligne (.dzdb)", "قاعدة بيانات التهديدات المحلية")) {
                val ver = state.dbVersion
                if (ver != null) {
                    Text("Installed Feed Version: v${ver.versionNumber}", fontWeight = FontWeight.Bold)
                    Text("Description: ${ver.feedDescription}", style = MaterialTheme.typography.bodyMedium)
                    Text("Signer Key ID: ${ver.signerKeyId}", style = MaterialTheme.typography.labelMedium)
                    Text("SHA-256: ${ver.payloadSha256}", style = MaterialTheme.typography.labelMedium)
                }
                Text(
                    text = "Entries: ${state.threatApps.size} packages • ${state.threatDomains.size} domains",
                    style = MaterialTheme.typography.bodyMedium
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = { pickerLauncher.launch(arrayOf("*/*")) }) {
                        Text(tr(lang, "Import Signed .dzdb", "Importer .dzdb signé", "استيراد ملف .dzdb موقّع"))
                    }
                }
            }
        }

        items(state.threatDomains, key = { "dom_${it.id}_${it.domain}" }) { dom ->
            SectionCard(title = dom.domain) {
                Text("${dom.categoryCode} • ${dom.reason}", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

// ==========================================
// 8. SCAN HISTORY SCREEN
// ==========================================
@Composable
fun ScanHistoryScreen(
    state: ShieldUiState,
    modifier: Modifier = Modifier
) {
    val lang = state.language
    val formatter = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "history_title") {
            SectionCard(title = tr(lang, "Local Scan History", "Historique local des analyses", "سجل الفحوصات المحلية")) {
                Text("Total recorded scans: ${state.scanHistory.size}", style = MaterialTheme.typography.bodyMedium)
            }
        }
        items(state.scanHistory, key = { it.id }) { item ->
            SectionCard(title = "${item.scanType} • ${formatter.format(Date(item.timestampMillis))}") {
                Text(
                    text = "Apps: ${item.totalAppsScanned} • Max Risk Score: ${item.overallRiskScore}/100 • Duration: ${item.durationMillis} ms",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    text = "Critical: ${item.criticalCount}, High: ${item.highCount}, Medium: ${item.mediumCount}, Low: ${item.lowCount}",
                    style = MaterialTheme.typography.labelMedium
                )
            }
        }
    }
}

// ==========================================
// 9. RECOVERY ASSISTANT SCREEN
// ==========================================
@Composable
fun RecoveryAssistantScreen(
    state: ShieldUiState,
    onOpenShortcut: (RecoveryActionShortcut) -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        items(state.recoveryGuides, key = { it.id }) { guide ->
            val title = tr(lang, guide.titleEn, guide.titleFr, guide.titleAr)
            val summary = tr(lang, guide.summaryEn, guide.summaryFr, guide.summaryAr)
            val steps = when (lang) {
                AppLanguage.ENGLISH -> guide.stepsEn
                AppLanguage.FRENCH -> guide.stepsFr
                AppLanguage.ARABIC -> guide.stepsAr
            }
            SectionCard(title = "[${guide.urgencyTag}] $title") {
                Text(summary, fontWeight = FontWeight.Medium, style = MaterialTheme.typography.bodyMedium)
                steps.forEach { step ->
                    Text(step, style = MaterialTheme.typography.bodyMedium)
                }
                if (guide.shortcut != RecoveryActionShortcut.NONE) {
                    OutlinedButton(onClick = { onOpenShortcut(guide.shortcut) }) {
                        Text(tr(lang, "Open System Settings", "Ouvrir les paramètres système", "فتح إعدادات النظام"))
                    }
                }
            }
        }
    }
}

// ==========================================
// 10. SETTINGS SCREEN
// ==========================================
@Composable
fun SettingsScreen(
    state: ShieldUiState,
    onLanguageSelected: (AppLanguage) -> Unit,
    onThemeSelected: (ThemeMode) -> Unit,
    onIncludeSystemAppsChanged: (Boolean) -> Unit,
    onRemoveAllowlistEntry: (String, String) -> Unit,
    onOpenBatterySettings: () -> Unit,
    modifier: Modifier = Modifier
) {
    val lang = state.language

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "lang_settings") {
            SectionCard(title = tr(lang, "Language / Langue / اللغة", "Langue / Language / اللغة", "اللغة / Language / Langue")) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AppLanguage.entries.forEach { option ->
                        FilterChip(
                            selected = state.language == option,
                            onClick = { onLanguageSelected(option) },
                            label = { Text(option.label) }
                        )
                    }
                }
            }
        }

        item(key = "theme_settings") {
            SectionCard(title = tr(lang, "Appearance Theme", "Thème d'affichage", "مظهر التطبيق")) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ThemeMode.entries.forEach { mode ->
                        FilterChip(
                            selected = state.themeMode == mode,
                            onClick = { onThemeSelected(mode) },
                            label = { Text(mode.name) }
                        )
                    }
                }
            }
        }

        item(key = "scan_prefs") {
            SectionCard(title = tr(lang, "Scanner & HyperOS Background Options", "Options d'analyse & HyperOS", "خيارات الفحص ونظام HyperOS")) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(tr(lang, "Include System Apps in Scan", "Inclure les apps système", "تضمين تطبيقات النظام"))
                    Switch(checked = state.includeSystemApps, onCheckedChange = onIncludeSystemAppsChanged)
                }
                OutlinedButton(onClick = onOpenBatterySettings) {
                    Text(tr(lang, "Open Battery Optimization Settings", "Optimisation batterie", "إعدادات تحسين البطارية"))
                }
            }
        }

        item(key = "allowlist_section") {
            SectionCard(title = tr(lang, "User Allowlist (${state.allowlist.size})", "Liste blanche utilisateur", "القائمة الموثوقة")) {
                if (state.allowlist.isEmpty()) {
                    Text(tr(lang, "No trusted packages or domains added yet.", "Aucune entrée ajoutée.", "لا توجد عناصر مضافة حالياً."))
                } else {
                    state.allowlist.forEach { entry ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("[${entry.entryType}] ${entry.value}", style = MaterialTheme.typography.bodyMedium)
                            TextButton(onClick = { onRemoveAllowlistEntry(entry.entryType, entry.value) }) {
                                Text("Remove")
                            }
                        }
                    }
                }
            }
        }
    }
}

// ==========================================
// 11. PRIVACY POLICY & LIMITATIONS SCREEN
// ==========================================
@Composable
fun PrivacyPolicyScreen(
    state: ShieldUiState,
    modifier: Modifier = Modifier
) {
    val lang = state.language

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item(key = "privacy_guarantees") {
            SectionCard(title = tr(lang, "Zero-Telemetry Privacy Guarantee", "Garantie de confidentialité sans télémétrie", "ضمان الخصوصية الكاملة بدون تتبع")) {
                val points = listOf(
                    "• 100% local on-device security analysis. Zero mandatory cloud servers.",
                    "• No user account, no phone number, no email, and no advertising IDs.",
                    "• Zero analytics, zero crash-reporting SDKs, and zero remote telemetry.",
                    "• Never reads SMS messages, contacts, call logs, microphone, camera, passwords, or OTP codes.",
                    "• Network Guard inspects DNS queries locally on-device and never decrypts HTTPS/TLS traffic.",
                    "• Honest technical limits: Without root or private OS hooks, no standard Android app can guarantee 100% keylogger detection or prevent Android/HyperOS from suspending background processes during deep sleep."
                )
                points.forEach { p ->
                    Text(p, style = MaterialTheme.typography.bodyMedium)
                }
            }
        }
    }
}
