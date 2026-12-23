package dz.mobileshield.network.vpn

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class NetworkGuardStatus(
    val isRunning: Boolean = false,
    val upstreamDnsServer: String = "1.1.1.1",
    val totalQueriesInspected: Long = 0L,
    val totalQueriesBlocked: Long = 0L,
    val lastError: String? = null
)

object NetworkGuardState {
    private val _status = MutableStateFlow(NetworkGuardStatus())
    val status: StateFlow<NetworkGuardStatus> = _status.asStateFlow()

    fun setRunning(running: Boolean, upstreamDns: String = _status.value.upstreamDnsServer) {
        _status.update {
            it.copy(
                isRunning = running,
                upstreamDnsServer = upstreamDns,
                lastError = null
            )
        }
    }

    fun recordQuery(blocked: Boolean) {
        _status.update {
            it.copy(
                totalQueriesInspected = it.totalQueriesInspected + 1L,
                totalQueriesBlocked = if (blocked) it.totalQueriesBlocked + 1L else it.totalQueriesBlocked
            )
        }
    }

    fun setError(message: String) {
        _status.update { it.copy(isRunning = false, lastError = message) }
    }
}
