package dz.mobileshield.ui.viewmodel

import android.app.Application
import android.content.Intent
import android.net.VpnService
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import dz.mobileshield.core.model.DeviceScanSummary
import dz.mobileshield.core.model.RiskAssessment
import dz.mobileshield.core.util.DeviceEnvironmentInfo
import dz.mobileshield.core.util.HyperOsDetector
import dz.mobileshield.database.ShieldDatabase
import dz.mobileshield.database.entity.DnsConnectionLog
import dz.mobileshield.database.entity.MaliciousApplication
import dz.mobileshield.database.entity.MaliciousDomain
import dz.mobileshield.database.entity.ScanHistory
import dz.mobileshield.database.entity.ThreatDatabaseVersion
import dz.mobileshield.database.entity.UserAllowlist
import dz.mobileshield.network.vpn.NetworkGuardState
import dz.mobileshield.network.vpn.NetworkGuardStatus
import dz.mobileshield.network.vpn.NetworkGuardVpnService
import dz.mobileshield.recovery.RecoveryActionShortcut
import dz.mobileshield.recovery.RecoveryAssistantRepository
import dz.mobileshield.recovery.RecoveryGuide
import dz.mobileshield.security.coordinator.SecurityScanCoordinator
import dz.mobileshield.threatintel.importer.DzdbImporter
import dz.mobileshield.threatintel.importer.ImportJournalManager
import dz.mobileshield.threatintel.model.DzdbImportResult
import dz.mobileshield.ui.localization.AppLanguage
import dz.mobileshield.ui.localization.ThemeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class ShieldUiState(
    val language: AppLanguage = AppLanguage.ENGLISH,
    val themeMode: ThemeMode = ThemeMode.SYSTEM,
    val deviceInfo: DeviceEnvironmentInfo = HyperOsDetector.detect(),
    val isScanning: Boolean = false,
    val includeSystemApps: Boolean = true,
    val lastScanSummary: DeviceScanSummary? = null,
    val selectedAppPackage: String? = null,
    val scanHistory: List<ScanHistory> = emptyList(),
    val dbVersion: ThreatDatabaseVersion? = null,
    val threatApps: List<MaliciousApplication> = emptyList(),
    val threatDomains: List<MaliciousDomain> = emptyList(),
    val allowlist: List<UserAllowlist> = emptyList(),
    val dnsLogs: List<DnsConnectionLog> = emptyList(),
    val vpnStatus: NetworkGuardStatus = NetworkGuardStatus(),
    val upstreamDnsInput: String = "1.1.1.1",
    val recoveryGuides: List<RecoveryGuide> = emptyList(),
    val statusBannerMessage: String? = null,
    val pendingVpnConsentIntent: Intent? = null
)

class ShieldViewModel(application: Application) : AndroidViewModel(application) {

    private val appContext = application.applicationContext
    private val database = ShieldDatabase.getInstance(appContext)
    private val scanCoordinator = SecurityScanCoordinator(appContext, database)
    private val recoveryRepo = RecoveryAssistantRepository()
    private val journalManager = ImportJournalManager(DzdbImporter.defaultJournalDir(appContext))
    private val dzdbImporter = DzdbImporter(database, journalManager)

    private val _state = MutableStateFlow(
        ShieldUiState(
            recoveryGuides = recoveryRepo.getAllGuides()
        )
    )
    val state: StateFlow<ShieldUiState> = _state.asStateFlow()

    init {
        viewModelScope.launch(Dispatchers.IO) {
            val recoveryNotice = journalManager.recoverIfInterrupted()
            if (recoveryNotice != null) {
                _state.update { it.copy(statusBannerMessage = recoveryNotice) }
            }
        }

        // Observe local Room flows & NetworkGuard state
        viewModelScope.launch {
            combine(
                database.scanHistoryDao().observeScanHistory(),
                database.threatIntelDao().observeDatabaseVersion(),
                database.threatIntelDao().observeMaliciousApplications(),
                database.threatIntelDao().observeMaliciousDomains(),
                database.allowlistDao().observeAllowlist()
            ) { history, version, apps, domains, allowlist ->
                Pentad(history, version, apps, domains, allowlist)
            }.collect { data ->
                _state.update {
                    it.copy(
                        scanHistory = data.history,
                        dbVersion = data.version,
                        threatApps = data.apps,
                        threatDomains = data.domains,
                        allowlist = data.allowlist
                    )
                }
            }
        }

        viewModelScope.launch {
            database.dnsLogDao().observeRecentLogs().collect { logs ->
                _state.update { it.copy(dnsLogs = logs) }
            }
        }

        viewModelScope.launch {
            NetworkGuardState.status.collect { vpn ->
                _state.update { it.copy(vpnStatus = vpn) }
            }
        }
    }

    fun setLanguage(lang: AppLanguage) {
        _state.update { it.copy(language = lang) }
    }

    fun setThemeMode(mode: ThemeMode) {
        _state.update { it.copy(themeMode = mode) }
    }

    fun setIncludeSystemApps(include: Boolean) {
        _state.update { it.copy(includeSystemApps = include) }
    }

    fun clearBannerMessage() {
        _state.update { it.copy(statusBannerMessage = null) }
    }

    fun runFullScan() {
        if (_state.value.isScanning) return
        viewModelScope.launch {
            _state.update { it.copy(isScanning = true, statusBannerMessage = null) }
            val result = runCatching {
                scanCoordinator.runFullDeviceScan(
                    scanType = "USER_MANUAL_FULL_SCAN",
                    includeSystemApps = _state.value.includeSystemApps
                )
            }
            result.onSuccess { summary ->
                _state.update {
                    it.copy(
                        isScanning = false,
                        lastScanSummary = summary,
                        selectedAppPackage = summary.assessments.firstOrNull()?.packageName
                    )
                }
            }.onFailure { err ->
                _state.update {
                    it.copy(
                        isScanning = false,
                        statusBannerMessage = "Scan error: ${err.message}"
                    )
                }
            }
        }
    }

    fun selectAppForAnalysis(packageName: String) {
        _state.update { it.copy(selectedAppPackage = packageName) }
    }

    fun addPackageToAllowlist(packageName: String, note: String = "User trusted package") {
        viewModelScope.launch(Dispatchers.IO) {
            database.allowlistDao().insert(
                UserAllowlist(
                    entryType = "PACKAGE",
                    value = packageName.trim(),
                    note = note,
                    createdAtMillis = System.currentTimeMillis()
                )
            )
            _state.update {
                it.copy(statusBannerMessage = "Added $packageName to local Allowlist. Re-run scan to update score.")
            }
        }
    }

    fun removeFromAllowlist(entryType: String, value: String) {
        viewModelScope.launch(Dispatchers.IO) {
            database.allowlistDao().delete(entryType, value)
        }
    }

    fun addDomainToAllowlist(domain: String) {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (clean.isBlank()) return
        viewModelScope.launch(Dispatchers.IO) {
            database.allowlistDao().insert(
                UserAllowlist(
                    entryType = "DOMAIN",
                    value = clean,
                    note = "User allowed domain",
                    createdAtMillis = System.currentTimeMillis()
                )
            )
        }
    }

    fun addCustomBlockedDomain(domain: String) {
        val clean = domain.trim().lowercase().trimEnd('.')
        if (clean.isBlank()) return
        viewModelScope.launch(Dispatchers.IO) {
            database.threatIntelDao().insertMaliciousDomains(
                listOf(
                    MaliciousDomain(
                        domain = clean,
                        categoryCode = "USER_CUSTOM_BLOCK",
                        reason = "Blocked manually by user",
                        isUserCustom = true,
                        isTestSample = false,
                        addedAtVersion = _state.value.dbVersion?.versionNumber ?: 1
                    )
                )
            )
        }
    }

    fun removeCustomBlockedDomain(domain: String) {
        viewModelScope.launch(Dispatchers.IO) {
            database.threatIntelDao().removeCustomBlockedDomain(domain)
        }
    }

    fun clearDnsLogs() {
        viewModelScope.launch(Dispatchers.IO) {
            database.dnsLogDao().clearLogs()
        }
    }

    fun setUpstreamDns(dns: String) {
        _state.update { it.copy(upstreamDnsInput = dns) }
    }

    fun requestStartNetworkGuard() {
        val prepareIntent = VpnService.prepare(appContext)
        if (prepareIntent != null) {
            _state.update { it.copy(pendingVpnConsentIntent = prepareIntent) }
        } else {
            startNetworkGuardService()
        }
    }

    fun onVpnConsentResult(granted: Boolean) {
        _state.update { it.copy(pendingVpnConsentIntent = null) }
        if (granted) {
            startNetworkGuardService()
        } else {
            _state.update {
                it.copy(statusBannerMessage = "VPN consent was not granted. Local DNS Guard remains off.")
            }
        }
    }

    private fun startNetworkGuardService() {
        val upstream = _state.value.upstreamDnsInput.trim().ifEmpty { "1.1.1.1" }
        val intent = Intent(appContext, NetworkGuardVpnService::class.java).apply {
            action = NetworkGuardVpnService.ACTION_START
            putExtra(NetworkGuardVpnService.EXTRA_UPSTREAM_DNS, upstream)
        }
        appContext.startForegroundService(intent)
    }

    fun stopNetworkGuard() {
        val intent = Intent(appContext, NetworkGuardVpnService::class.java).apply {
            action = NetworkGuardVpnService.ACTION_STOP
        }
        appContext.startService(intent)
    }

    fun importDzdbFromUri(uri: Uri) {
        viewModelScope.launch {
            val result = dzdbImporter.importFromUri(appContext, uri)
            val msg = when (result) {
                is DzdbImportResult.Success ->
                    "Verified & imported Threat DB v${result.newVersion} (${result.appsCount} apps, ${result.domainsCount} domains)."
                is DzdbImportResult.Failure ->
                    "Import rejected [${result.code.name}]: ${result.message}"
            }
            _state.update { it.copy(statusBannerMessage = msg) }
        }
    }

    fun openRecoveryShortcut(shortcut: RecoveryActionShortcut, targetPackageName: String? = null) {
        recoveryRepo.launchSettingsSafely(appContext, shortcut, targetPackageName)
    }

    fun selectedAssessment(): RiskAssessment? {
        val summary = _state.value.lastScanSummary ?: return null
        val target = _state.value.selectedAppPackage
        return summary.assessments.find { it.packageName == target }
            ?: summary.assessments.firstOrNull()
    }

    private data class Pentad<A, B, C, D, E>(
        val history: A,
        val version: B,
        val apps: C,
        val domains: D,
        val allowlist: E
    )
}
