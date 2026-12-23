package dz.mobileshield.network.dns

import dz.mobileshield.database.dao.AllowlistDao
import dz.mobileshield.database.dao.DnsLogDao
import dz.mobileshield.database.dao.ThreatIntelDao
import dz.mobileshield.database.entity.DnsConnectionLog

data class DnsFilterDecision(
    val domain: String,
    val blocked: Boolean,
    val action: String, // "ALLOWED", "BLOCKED_FEED", "BLOCKED_USER", "ALLOWLISTED"
    val reason: String
)

/**
 * Evaluates queried domains locally against the Room Threat Database, custom user blocklist,
 * and user allowlist (supporting exact and parent-domain suffix matching).
 */
class LocalDnsFilter(
    private val threatIntelDao: ThreatIntelDao,
    private val allowlistDao: AllowlistDao,
    private val dnsLogDao: DnsLogDao
) {

    suspend fun evaluateDomain(
        rawDomain: String,
        queryType: Int = 1,
        clientAddress: String = "local",
        recordLog: Boolean = true
    ): DnsFilterDecision {
        val domain = rawDomain.lowercase().trimEnd('.')
        val candidates = expandDomainSuffixes(domain)

        // 1. Check User Allowlist first
        val allowlist = allowlistDao.getByType("DOMAIN").map { it.value.lowercase() }.toSet()
        if (candidates.any { allowlist.contains(it) }) {
            val decision = DnsFilterDecision(
                domain = domain,
                blocked = false,
                action = "ALLOWLISTED",
                reason = "Permitted by User Allowlist"
            )
            if (recordLog) persistLog(decision, queryType, clientAddress)
            return decision
        }

        // 2. Check MaliciousDomain table (both signed feed & custom user blocklist)
        for (candidate in candidates) {
            val match = threatIntelDao.findMaliciousDomain(candidate)
            if (match != null) {
                val action = if (match.isUserCustom) "BLOCKED_USER" else "BLOCKED_FEED"
                val decision = DnsFilterDecision(
                    domain = domain,
                    blocked = true,
                    action = action,
                    reason = match.reason
                )
                if (recordLog) persistLog(decision, queryType, clientAddress)
                return decision
            }
        }

        val allowedDecision = DnsFilterDecision(
            domain = domain,
            blocked = false,
            action = "ALLOWED",
            reason = "No threat intelligence match"
        )
        if (recordLog) persistLog(allowedDecision, queryType, clientAddress)
        return allowedDecision
    }

    private suspend fun persistLog(
        decision: DnsFilterDecision,
        queryType: Int,
        clientAddress: String
    ) {
        val qTypeLabel = when (queryType) {
            1 -> "A"
            28 -> "AAAA"
            65 -> "HTTPS"
            16 -> "TXT"
            else -> "TYPE_$queryType"
        }
        dnsLogDao.insertLog(
            DnsConnectionLog(
                timestampMillis = System.currentTimeMillis(),
                queriedDomain = decision.domain,
                queryType = qTypeLabel,
                action = decision.action,
                reason = decision.reason,
                clientAddress = clientAddress
            )
        )
        dnsLogDao.pruneOldLogs()
    }

    companion object {
        fun expandDomainSuffixes(domain: String): List<String> {
            val parts = domain.split(".").filter { it.isNotBlank() }
            if (parts.size <= 1) return listOf(domain)
            val result = mutableListOf<String>()
            for (i in 0 until parts.size - 1) {
                result.add(parts.subList(i, parts.size).joinToString("."))
            }
            return result
        }
    }
}
