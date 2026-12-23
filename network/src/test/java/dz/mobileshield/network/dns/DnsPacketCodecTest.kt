package dz.mobileshield.network.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class DnsPacketCodecTest {
    private fun query(): ByteArray = byteArrayOf(
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x04, 0x74, 0x65, 0x73, 0x74,
        0x08, 0x64, 0x7a, 0x73, 0x68,
        0x69, 0x65, 0x6c, 0x64,
        0x04, 0x74, 0x65, 0x73, 0x74,
        0x00, 0x00, 0x01, 0x00, 0x01
    )

    @Test fun `servfail response preserves transaction id and sets rcode two`() {
        val response = DnsPacketCodec.buildServFailDnsResponse(query())
        assertEquals(0x12, response[0].toInt() and 0xff)
        assertEquals(0x34, response[1].toInt() and 0xff)
        assertEquals(2, response[3].toInt() and 0x0f)
        assertEquals(0x80, response[2].toInt() and 0x80)
    }

    @Test fun `parser rejects malformed short dns payload`() {
        assertNull(DnsPacketCodec.parseDnsQuestion(byteArrayOf(1, 2, 3)))
    }

    @Test fun `parser accepts a valid uncompressed question`() {
        assertNotNull(DnsPacketCodec.parseDnsQuestion(query()))
    }
}
