package dz.mobileshield.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import dz.mobileshield.recovery.RecoveryActionShortcut
import dz.mobileshield.ui.localization.LocalizedStrings.tr
import dz.mobileshield.ui.localization.ThemeMode
import dz.mobileshield.ui.navigation.ShieldScreen
import dz.mobileshield.ui.screens.AntiStealthScreen
import dz.mobileshield.ui.screens.ApplicationAnalysisScreen
import dz.mobileshield.ui.screens.DashboardScreen
import dz.mobileshield.ui.screens.FullScanScreen
import dz.mobileshield.ui.screens.NetworkGuardScreen
import dz.mobileshield.ui.screens.PermissionAnalysisScreen
import dz.mobileshield.ui.screens.PrivacyPolicyScreen
import dz.mobileshield.ui.screens.RecoveryAssistantScreen
import dz.mobileshield.ui.screens.ScanHistoryScreen
import dz.mobileshield.ui.screens.SettingsScreen
import dz.mobileshield.ui.screens.ThreatDatabaseScreen
import dz.mobileshield.ui.theme.DzMobileShieldTheme
import dz.mobileshield.ui.viewmodel.ShieldViewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ShieldAppRoot(
    vm: ShieldViewModel = viewModel()
) {
    val state by vm.state.collectAsStateWithLifecycle()
    val navController = rememberNavController()
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route ?: ShieldScreen.DASHBOARD.route

    val vpnPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        vm.onVpnConsentResult(result.resultCode == android.app.Activity.RESULT_OK)
    }

    LaunchedEffect(state.pendingVpnConsentIntent) {
        val intent = state.pendingVpnConsentIntent
        if (intent != null) {
            vpnPermissionLauncher.launch(intent)
        }
    }

    val darkTheme = when (state.themeMode) {
        ThemeMode.SYSTEM -> isSystemInDarkTheme()
        ThemeMode.DARK -> true
        ThemeMode.LIGHT -> false
    }
    val layoutDirection = if (state.language.isRtl) LayoutDirection.Rtl else LayoutDirection.Ltr

    CompositionLocalProvider(LocalLayoutDirection provides layoutDirection) {
        DzMobileShieldTheme(darkTheme = darkTheme) {
            Scaffold(
                topBar = {
                    TopAppBar(
                        title = {
                            Text(
                                text = tr(
                                    state.language,
                                    "DZ Mobile Shield",
                                    "DZ Mobile Shield",
                                    "درع الجزائر للهاتف"
                                )
                            )
                        },
                        navigationIcon = {
                            if (currentRoute != ShieldScreen.DASHBOARD.route) {
                                IconButton(onClick = { navController.popBackStack() }) {
                                    Icon(
                                        imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                        contentDescription = "Back"
                                    )
                                }
                            }
                        }
                    )
                }
            ) { innerPadding ->
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding)
                ) {
                    state.statusBannerMessage?.let { banner ->
                        Surface(
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(
                                    text = banner,
                                    color = MaterialTheme.colorScheme.onPrimaryContainer,
                                    style = MaterialTheme.typography.bodyMedium
                                )
                                TextButton(onClick = vm::clearBannerMessage) {
                                    Text("Dismiss")
                                }
                            }
                        }
                    }

                    NavHost(
                        navController = navController,
                        startDestination = ShieldScreen.DASHBOARD.route,
                        modifier = Modifier.weight(1f)
                    ) {
                        composable(ShieldScreen.DASHBOARD.route) {
                            DashboardScreen(
                                state = state,
                                onRunScan = vm::runFullScan,
                                onNavigate = { screen -> navController.navigate(screen.route) }
                            )
                        }
                        composable(ShieldScreen.FULL_SCAN.route) {
                            FullScanScreen(
                                state = state,
                                onRunScan = vm::runFullScan,
                                onOpenAppDetail = { pkg ->
                                    vm.selectAppForAnalysis(pkg)
                                    navController.navigate(ShieldScreen.APP_ANALYSIS.route)
                                }
                            )
                        }
                        composable(ShieldScreen.ANTI_STEALTH.route) {
                            AntiStealthScreen(
                                state = state,
                                onOpenAppDetail = { pkg ->
                                    vm.selectAppForAnalysis(pkg)
                                    navController.navigate(ShieldScreen.APP_ANALYSIS.route)
                                },
                                onOpenShortcut = { shortcut -> vm.openRecoveryShortcut(shortcut) }
                            )
                        }
                        composable(ShieldScreen.APP_ANALYSIS.route) {
                            ApplicationAnalysisScreen(
                                state = state,
                                onTrustPackage = { pkg -> vm.addPackageToAllowlist(pkg) },
                                onOpenAppSettings = { pkg ->
                                    vm.openRecoveryShortcut(
                                        RecoveryActionShortcut.OPEN_MANAGE_APPS_SETTINGS,
                                        pkg
                                    )
                                }
                            )
                        }
                        composable(ShieldScreen.PERMISSION_ANALYSIS.route) {
                            PermissionAnalysisScreen(
                                state = state,
                                onOpenAppDetail = { pkg ->
                                    vm.selectAppForAnalysis(pkg)
                                    navController.navigate(ShieldScreen.APP_ANALYSIS.route)
                                }
                            )
                        }
                        composable(ShieldScreen.NETWORK_GUARD.route) {
                            NetworkGuardScreen(
                                state = state,
                                onUpstreamDnsChanged = vm::setUpstreamDns,
                                onStartVpn = vm::requestStartNetworkGuard,
                                onStopVpn = vm::stopNetworkGuard,
                                onAddBlockedDomain = vm::addCustomBlockedDomain,
                                onAddAllowedDomain = vm::addDomainToAllowlist,
                                onClearLogs = vm::clearDnsLogs
                            )
                        }
                        composable(ShieldScreen.THREAT_DATABASE.route) {
                            ThreatDatabaseScreen(
                                state = state,
                                onImportUri = vm::importDzdbFromUri
                            )
                        }
                        composable(ShieldScreen.SCAN_HISTORY.route) {
                            ScanHistoryScreen(state = state)
                        }
                        composable(ShieldScreen.RECOVERY_ASSISTANT.route) {
                            RecoveryAssistantScreen(
                                state = state,
                                onOpenShortcut = { shortcut -> vm.openRecoveryShortcut(shortcut) }
                            )
                        }
                        composable(ShieldScreen.SETTINGS.route) {
                            SettingsScreen(
                                state = state,
                                onLanguageSelected = vm::setLanguage,
                                onThemeSelected = vm::setThemeMode,
                                onIncludeSystemAppsChanged = vm::setIncludeSystemApps,
                                onRemoveAllowlistEntry = vm::removeFromAllowlist,
                                onOpenBatterySettings = {
                                    vm.openRecoveryShortcut(RecoveryActionShortcut.OPEN_BATTERY_SETTINGS)
                                }
                            )
                        }
                        composable(ShieldScreen.PRIVACY_POLICY.route) {
                            PrivacyPolicyScreen(state = state)
                        }
                    }
                }
            }
        }
    }
}
