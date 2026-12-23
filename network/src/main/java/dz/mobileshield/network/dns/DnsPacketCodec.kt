package dz.mobileshield.network.dns

import java.nio.ByteBuffer

data class ParsedDnsPacket(
    val ipVersion: Int, // 4 or 6
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val transactionId: Int,
    val queriedDomain: String,
    val queryType: Int,
    val rawDnsPayload: ByteArray
)

/**
 * Pure Kotlin IPv4/IPv6 + UDP + DNS wire-format parser and NXDOMAIN sinkhole packet builder.
 * Operates strictly on DNS (UDP port 53) metadata; performs zero HTTPS/TLS interception.
 */
object DnsPacketCodec {

    private const val PROTOCOL_UDP = 17
    private const val DNS_PORT = 53

    fun parseIpv4OrIpv6DnsQuery(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 28) return null
        val ipVersion = (packet[0].toInt() ushr 4) and 0x0F
        return when (ipVersion) {
            4 -> parseIpv4UdpDns(packet, length)
            6 -> parseIpv6UdpDns(packet, length)
            else -> null
        }
    }

    private fun parseIpv4UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val protocol = packet[9].toInt() and 0xFF
        if (protocol != PROTOCOL_UDP) return null
        val fragmentField = readUint16(packet, 6)
        if ((fragmentField and 0x3FFF) != 0) return null // reject MF or non-zero fragment offset
        val totalLength = readUint16(packet, 2)
        if (totalLength < ihl + 20 || totalLength > length) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)

        val srcPort = readUint16(packet, ihl)
        val dstPort = readUint16(packet, ihl + 2)
        if (dstPort != DNS_PORT) return null

        val udpLen = readUint16(packet, ihl + 4)
        val dnsOffset = ihl + 8
        if (udpLen < 20 || dnsOffset + udpLen - 8 > totalLength) return null
        val dnsLength = udpLen - 8
        if (dnsLength < 12) return null

        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        val question = parseDnsQuestion(dnsPayload) ?: return null

        return ParsedDnsPacket(
            ipVersion = 4,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            transactionId = question.first,
            queriedDomain = question.second,
            queryType = question.third,
            rawDnsPayload = dnsPayload
        )
    }

    private fun parseIpv6UdpDns(packet: ByteArray, length: Int): ParsedDnsPacket? {
        if (length < 48) return null
        val payloadLength = readUint16(packet, 4)
        if (payloadLength < 20 || 40 + payloadLength > length) return null
        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)

        var nextHeader = packet[6].toInt() and 0xFF
        var udpOffset = 40
        var extensionCount = 0
        while (nextHeader != PROTOCOL_UDP) {
            if (++extensionCount > 8) return null
            if (udpOffset + 2 > length) return null
            when (nextHeader) {
                0, 43, 60, 135 -> { // Hop-by-Hop, Routing, Destination Options, Mobility
                    val following = packet[udpOffset].toInt() and 0xFF
                    val extLength = ((packet[udpOffset + 1].toInt() and 0xFF) + 1) * 8
                    if (extLength < 8 || udpOffset + extLength > length) return null
                    nextHeader = following
                    udpOffset += extLength
                }
                44 -> return null // Fragmented IPv6 DNS is intentionally unsupported
                51 -> { // Authentication Header
                    val following = packet[udpOffset].toInt() and 0xFF
                    val extLength = ((packet[udpOffset + 1].toInt() and 0xFF) + 2) * 4
                    if (extLength < 8 || udpOffset + extLength > length) return null
                    nextHeader = following
                    udpOffset += extLength
                }
                else -> return null
            }
        }
        if (udpOffset + 8 > length) return null
        val srcPort = readUint16(packet, udpOffset)
        val dstPort = readUint16(packet, udpOffset + 2)
        if (dstPort != DNS_PORT) return null

        val udpLen = readUint16(packet, udpOffset + 4)
        val dnsOffset = udpOffset + 8
        if (udpLen < 20 || dnsOffset + udpLen - 8 > 40 + payloadLength) return null
        val dnsLength = udpLen - 8
        if (dnsLength < 12) return null

        val dnsPayload = packet.copyOfRange(dnsOffset, dnsOffset + dnsLength)
        val question = parseDnsQuestion(dnsPayload) ?: return null

        return ParsedDnsPacket(
            ipVersion = 6,
            srcIp = srcIp,
            dstIp = dstIp,
            srcPort = srcPort,
            dstPort = dstPort,
            transactionId = question.first,
            queriedDomain = question.second,
            queryType = question.third,
            rawDnsPayload = dnsPayload
        )
    }

    /**
     * Parses DNS header + QNAME + QTYPE. Returns Triple(txId, normalizedDomain, qType).
     */
    fun parseDnsQuestion(dns: ByteArray): Triple<Int, String, Int>? {
        if (dns.size < 12) return null
        val txId = readUint16(dns, 0)
        val flags = readUint16(dns, 2)
        val isQuery = (flags and 0x8000) == 0
        if (!isQuery) return null

        val qdCount = readUint16(dns, 4)
        if (qdCount != 1) return null

        val labels = mutableListOf<String>()
        var idx = 12
        var safetyCounter = 0
        while (idx < dns.size && safetyCounter < 128) {
            safetyCounter++
            val len = dns[idx].toInt() and 0xFF
            if (len == 0) {
                idx++
                break
            }
            // Reject compressed names and invalid oversized DNS labels.
            if ((len and 0xC0) != 0 || len > 63) return null
            idx++
            if (idx + len > dns.size) return null
            val label = String(dns, idx, len, Charsets.US_ASCII)
            if (label.any { it.code !in 0x21..0x7e }) return null
            labels.add(label)
            idx += len
            if (labels.sumOf { it.length + 1 } > 253) return null
        }
        if (labels.isEmpty() || idx + 4 > dns.size) return null
        val qType = readUint16(dns, idx)
        val domain = labels.joinToString(".").lowercase().trimEnd('.')
        return Triple(txId, domain, qType)
    }

    /**
     * Builds an NXDOMAIN (RCODE=3) DNS response payload echoing the original question section.
     */
    fun buildNxDomainDnsResponse(queryDns: ByteArray): ByteArray {
        val response = queryDns.copyOf()
        if (response.size >= 12) {
            // QR=1 (0x80), RD preserved, RA=1 (0x80), RCODE=3 (NXDOMAIN)
            val rd = response[2].toInt() and 0x01
            response[2] = (0x80 or rd).toByte()
            response[3] = (0x80 or 0x03).toByte()
            // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
            response[6] = 0; response[7] = 0
            response[8] = 0; response[9] = 0
            response[10] = 0; response[11] = 0
        }
        return response
    }

    /** Builds a DNS SERVFAIL (RCODE=2) response when upstream resolution fails. */
    fun buildServFailDnsResponse(queryDns: ByteArray): ByteArray {
        val response = queryDns.copyOf()
        if (response.size >= 12) {
            val rd = response[2].toInt() and 0x01
            response[2] = (0x80 or rd).toByte()
            response[3] = 0x82.toByte() // RA=1, RCODE=2 (SERVFAIL)
            response[6] = 0; response[7] = 0
            response[8] = 0; response[9] = 0
            response[10] = 0; response[11] = 0
        }
        return response
    }

    /**
     * Wraps a DNS response payload into a valid IPv4 or IPv6 UDP response packet addressed
     * back to the querying local socket.
     */
    fun buildUdpResponsePacket(query: ParsedDnsPacket, dnsResponsePayload: ByteArray): ByteArray {
        return if (query.ipVersion == 4) {
            buildIpv4UdpPacket(
                srcIp = query.dstIp,
                dstIp = query.srcIp,
                srcPort = query.dstPort,
                dstPort = query.srcPort,
                payload = dnsResponsePayload
            )
        } else {
            buildIpv6UdpPacket(
                srcIp = query.dstIp,
                dstIp = query.srcIp,
                srcPort = query.dstPort,
                dstPort = query.srcPort,
                payload = dnsResponsePayload
            )
        }
    }

    fun buildIpv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val buf = ByteBuffer.allocate(totalLen)

        // IPv4 Header (20 bytes)
        buf.put(0x45.toByte()) // Version 4, IHL 5
        buf.put(0x00.toByte()) // DSCP/ECN
        buf.putShort(totalLen.toShort())
        buf.putShort(0x0000.toShort()) // Identification
        buf.putShort(0x4000.toShort()) // Don't Fragment
        buf.put(64.toByte()) // TTL
        buf.put(PROTOCOL_UDP.toByte())
        buf.putShort(0x0000.toShort()) // Checksum placeholder
        buf.put(srcIp, 0, 4)
        buf.put(dstIp, 0, 4)

        val packet = buf.array()
        val ipChecksum = computeChecksum(packet, 0, 20)
        packet[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
        packet[11] = (ipChecksum and 0xFF).toByte()

        // UDP Header (8 bytes)
        writeUint16(packet, 20, srcPort)
        writeUint16(packet, 22, dstPort)
        writeUint16(packet, 24, udpLen)
        writeUint16(packet, 26, 0) // Optional UDP checksum in IPv4 (0 = unused)
        System.arraycopy(payload, 0, packet, 28, payload.size)

        return packet
    }

    fun buildIpv6UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 40 + udpLen
        val packet = ByteArray(totalLen)

        // IPv6 Header (40 bytes)
        packet[0] = 0x60.toByte() // Version 6
        writeUint16(packet, 4, udpLen) // Payload length
        packet[6] = PROTOCOL_UDP.toByte() // Next Header = UDP
        packet[7] = 64.toByte() // Hop Limit
        System.arraycopy(srcIp, 0, packet, 8, 16)
        System.arraycopy(dstIp, 0, packet, 24, 16)

        // UDP Header (8 bytes)
        writeUint16(packet, 40, srcPort)
        writeUint16(packet, 42, dstPort)
        writeUint16(packet, 44, udpLen)
        writeUint16(packet, 46, 0)
        System.arraycopy(payload, 0, packet, 48, payload.size)

        // Mandatory IPv6 UDP checksum with pseudo-header
        val checksum = computeIpv6UdpChecksum(srcIp, dstIp, packet, 40, udpLen)
        writeUint16(packet, 46, if (checksum == 0) 0xFFFF else checksum)

        return packet
    }

    private fun computeIpv6UdpChecksum(
        srcIp: ByteArray,
        dstIp: ByteArray,
        udpSegment: ByteArray,
        udpOffset: Int,
        udpLen: Int
    ): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += readUint16(srcIp, i)
            sum += readUint16(dstIp, i)
        }
        sum += (udpLen ushr 16) and 0xFFFF
        sum += udpLen and 0xFFFF
        sum += PROTOCOL_UDP

        var i = udpOffset
        val end = udpOffset + udpLen
        while (i + 1 < end) {
            sum += readUint16(udpSegment, i)
            i += 2
        }
        if (i < end) {
            sum += (udpSegment[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun computeChecksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += readUint16(data, i)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    private fun readUint16(buf: ByteArray, offset: Int): Int =
        ((buf[offset].toInt() and 0xFF) shl 8) or (buf[offset + 1].toInt() and 0xFF)

    private fun writeUint16(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 1] = (value and 0xFF).toByte()
    }
}
