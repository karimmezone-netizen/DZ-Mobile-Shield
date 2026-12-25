package dz.mobileshield.network.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import androidx.core.app.NotificationCompat
import dz.mobileshield.database.ShieldDatabase
import dz.mobileshield.network.dns.DnsPacketCodec
import dz.mobileshield.network.dns.LocalDnsFilter
import dz.mobileshield.network.dns.ParsedDnsPacket
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress

/**
 * Local-only Android VpnService intercepting ONLY DNS routes (IPv4 & IPv6 virtual DNS endpoints).
 * - Zero remote VPN server.
 * - Zero HTTPS/TLS decryption or payload inspection.
 * - Blocks verified malicious & custom blocklisted domains locally via NXDOMAIN response.
 * - Forwards permitted DNS queries over protected UDP socket to user-selected upstream DNS.
 */
class NetworkGuardVpnService : VpnService() {

    private var vpnInterface: ParcelFileDescriptor? = null
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var packetLoopJob: Job? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> {
                val upstreamDns = intent?.getStringExtra(EXTRA_UPSTREAM_DNS)
                    ?.takeIf { it.isNotBlank() }
                    ?: DEFAULT_UPSTREAM_DNS
                startVpn(upstreamDns)
                return START_STICKY
            }
        }
    }

    private fun startVpn(upstreamDns: String) {
        if (vpnInterface != null) return
        if (!isIpLiteral(upstreamDns)) {
            NetworkGuardState.setError("Upstream DNS must be a literal IPv4 or IPv6 address. Hostnames are rejected to prevent resolver loops.")
            stopSelf()
            return
        }

        createNotificationChannel()
        val notification = buildForegroundNotification(upstreamDns)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }

        try {
            val builder = Builder()
                .setSession("DZ Mobile Shield Local DNS Guard")
                .setMtu(1500)
                // Virtual local TUN interface addresses (IPv4 + IPv6)
                .addAddress(VIRTUAL_IPV4_CLIENT, 32)
                .addAddress(VIRTUAL_IPV6_CLIENT, 128)
                // Route ONLY DNS server addresses through the local VPN (never full device traffic)
                .addDnsServer(VIRTUAL_IPV4_DNS)
                .addDnsServer(VIRTUAL_IPV6_DNS)
                .addRoute(VIRTUAL_IPV4_DNS, 32)
                .addRoute(VIRTUAL_IPV6_DNS, 128)
                // Exclude self so upstream DNS forwarding never loops
                .addDisallowedApplication(packageName)

            val pfd = builder.establish()
            if (pfd == null) {
                NetworkGuardState.setError("VPN interface could not be established.")
                stopSelf()
                return
            }

            vpnInterface = pfd
            NetworkGuardState.setRunning(true, upstreamDns)

            val db = ShieldDatabase.getInstance(applicationContext)
            val dnsFilter = LocalDnsFilter(
                threatIntelDao = db.threatIntelDao(),
                allowlistDao = db.allowlistDao(),
                dnsLogDao = db.dnsLogDao()
            )

            packetLoopJob = serviceScope.launch {
                runDnsTunnelLoop(pfd, dnsFilter, upstreamDns)
            }
        } catch (t: Throwable) {
            NetworkGuardState.setError(t.message ?: "Failed to start local DNS VPN")
            stopVpn()
        }
    }

    private suspend fun runDnsTunnelLoop(
        pfd: ParcelFileDescriptor,
        dnsFilter: LocalDnsFilter,
        upstreamDns: String
    ) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buffer = ByteArray(32767)

        val inFlight = Semaphore(MAX_PARALLEL_QUERIES)
        // The TUN fd is non-blocking: wait with poll() so the loop neither spins nor
        // stays stuck in read() after Stop.
        val pollFd = StructPollfd().apply {
            fd = pfd.fileDescriptor
            events = OsConstants.POLLIN.toShort()
        }
        val errorMask = OsConstants.POLLERR or OsConstants.POLLHUP or OsConstants.POLLNVAL

        while (currentCoroutineContext().isActive) {
            val bytesRead = try {
                if (Os.poll(arrayOf(pollFd), POLL_TIMEOUT_MS) == 0) continue
                if (pollFd.revents.toInt() and errorMask != 0) break
                input.read(buffer)
            } catch (_: Throwable) {
                break
            }
            if (bytesRead < 0) break
            if (bytesRead == 0) continue

            // The parser copies what it needs, so the read buffer can be reused at once.
            val parsed = DnsPacketCodec.parseIpv4OrIpv6DnsQuery(buffer, bytesRead) ?: continue

            inFlight.acquire()
            serviceScope.launch {
                try {
                    handleQuery(parsed, dnsFilter, upstreamDns, output)
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    // One failed query must not take down the guard.
                } finally {
                    inFlight.release()
                }
            }
        }

        // The tunnel broke while we still wanted it: tear down so DNS is not black-holed.
        if (currentCoroutineContext().isActive && vpnInterface === pfd) {
            stopVpn()
            NetworkGuardState.setError("DNS tunnel stopped unexpectedly. Protection is OFF.")
        }
    }

    private suspend fun handleQuery(
        parsed: ParsedDnsPacket,
        dnsFilter: LocalDnsFilter,
        upstreamDns: String,
        output: FileOutputStream
    ) {
        val clientIpStr = runCatching {
            InetAddress.getByAddress(parsed.srcIp).hostAddress ?: "local"
        }.getOrDefault("local")

        val decision = dnsFilter.evaluateDomain(
            rawDomain = parsed.queriedDomain,
            queryType = parsed.queryType,
            clientAddress = clientIpStr,
            recordLog = true
        )
        NetworkGuardState.recordQuery(blocked = decision.blocked)

        val dnsResponseBytes = if (decision.blocked) {
            DnsPacketCodec.buildNxDomainDnsResponse(parsed.rawDnsPayload)
        } else {
            forwardDnsQueryProtected(parsed.rawDnsPayload, upstreamDns)
                ?: DnsPacketCodec.buildServFailDnsResponse(parsed.rawDnsPayload)
        }

        val responsePacket = DnsPacketCodec.buildUdpResponsePacket(parsed, dnsResponseBytes)
        synchronized(output) {
            runCatching { output.write(responsePacket) }
        }
    }

    private fun forwardDnsQueryProtected(dnsQueryPayload: ByteArray, upstreamDns: String): ByteArray? {
        return runCatching {
            DatagramSocket().use { socket ->
                if (!protect(socket)) return null
                socket.soTimeout = 2500
                val upstreamAddr = InetAddress.getByName(upstreamDns)
                val outPacket = DatagramPacket(
                    dnsQueryPayload,
                    dnsQueryPayload.size,
                    upstreamAddr,
                    53
                )
                socket.send(outPacket)

                // Do not accept unrelated UDP datagrams as DNS replies.
                val replyBuf = ByteArray(4096)
                val inPacket = DatagramPacket(replyBuf, replyBuf.size)
                socket.receive(inPacket)
                if (inPacket.address != upstreamAddr || inPacket.port != 53 || inPacket.length < 12) {
                    return null
                }
                val response = replyBuf.copyOf(inPacket.length)
                val sameTransaction = response[0] == dnsQueryPayload[0] && response[1] == dnsQueryPayload[1]
                val isResponse = (response[2].toInt() and 0x80) != 0
                if (!sameTransaction || !isResponse) return null
                response
            }
        }.getOrNull()
    }

    private fun isIpLiteral(value: String): Boolean {
        val candidate = value.trim()
        if (candidate.isEmpty()) return false
        if (candidate.contains(':')) {
            if (!candidate.matches(Regex("[0-9a-fA-F:.]+"))) return false
            return runCatching { InetAddress.getByName(candidate).address.size == 16 }.getOrDefault(false)
        }
        val parts = candidate.split('.')
        return parts.size == 4 && parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all(Char::isDigit) && part.toIntOrNull()?.let { it in 0..255 } == true
        }
    }

    private fun stopVpn() {
        packetLoopJob?.cancel()
        packetLoopJob = null
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        NetworkGuardState.setRunning(false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopVpn()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "DZ Mobile Shield Network Guard",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Local offline DNS filtering notification"
                setShowBadge(false)
            }
            val nm = getSystemService(NotificationManager::class.java)
            nm?.createNotificationChannel(channel)
        }
    }

    private fun buildForegroundNotification(upstreamDns: String): Notification {
        val stopIntent = Intent(this, NetworkGuardVpnService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPendingIntent = PendingIntent.getService(
            this,
            101,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("DZ Mobile Shield – Local DNS Guard Active")
            .setContentText("Filtering DNS locally (Upstream: $upstreamDns • No HTTPS interception)")
            .setOngoing(true)
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Stop", stopPendingIntent)
            .build()
    }

    companion object {
        const val ACTION_START = "dz.mobileshield.network.START_VPN"
        const val ACTION_STOP = "dz.mobileshield.network.STOP_VPN"
        const val EXTRA_UPSTREAM_DNS = "extra_upstream_dns"
        const val DEFAULT_UPSTREAM_DNS = "1.1.1.1"

        private const val VIRTUAL_IPV4_CLIENT = "10.215.173.1"
        private const val VIRTUAL_IPV4_DNS = "10.215.173.2"
        private const val VIRTUAL_IPV6_CLIENT = "fd7a:115c:a1e0::1"
        private const val VIRTUAL_IPV6_DNS = "fd7a:115c:a1e0::2"

        private const val CHANNEL_ID = "dz_shield_vpn_channel"
        private const val NOTIFICATION_ID = 4011
        private const val MAX_PARALLEL_QUERIES = 32
        private const val POLL_TIMEOUT_MS = 500
    }
}
