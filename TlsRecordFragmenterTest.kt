package com.zapret.droid.proxy

import com.zapret.droid.strategies.SplitPos
import com.zapret.droid.strategies.StrategyPresets
import org.junit.Assert.*
import org.junit.Test

class TlsRecordFragmenterTest {
    private fun tlsClientHello(): ByteArray {
        val hostname = "www.youtube.com".toByteArray(Charsets.US_ASCII)
        val names = byteArrayOf(0) + u16(hostname.size) + hostname
        val sni = u16(names.size) + names
        val extension = byteArrayOf(0, 0) + u16(sni.size) + sni
        val body = byteArrayOf(3, 3) + ByteArray(32) +
            byteArrayOf(0, 0, 2, 0x13, 1, 1, 0) + u16(extension.size) + extension
        val handshake = byteArrayOf(1, 0, (body.size shr 8).toByte(), body.size.toByte()) + body
        return byteArrayOf(0x16, 3, 1) + u16(handshake.size) + handshake
    }

    private fun u16(n: Int) = byteArrayOf((n shr 8).toByte(), n.toByte())
    private fun readU16(b: ByteArray, offset: Int) =
        ((b[offset].toInt() and 0xFF) shl 8) or (b[offset + 1].toInt() and 0xFF)

    @Test fun splitProducesTwoTlsRecordsAndPreservesHandshakeExactly() {
        val original = tlsClientHello()
        for (split in SplitPos.entries) {
            val result = TlsRecordFragmenter.splitClientHello(original, split)!!
            assertEquals(original.size + 5, result.size)
            assertEquals(22, result[0].toInt() and 255)
            val aLen = readU16(result, 3)
            val second = 5 + aLen
            assertEquals(22, result[second].toInt() and 255)
            val bLen = readU16(result, second + 3)
            assertEquals(original.size - 5, aLen + bLen)
            val reconstructed = result.copyOfRange(5, second) +
                result.copyOfRange(second + 5, second + 5 + bLen)
            assertArrayEquals(original.copyOfRange(5, original.size), reconstructed)
        }
    }

    @Test fun partialTcpSegmentsAreBufferedAndNonTlsIsNeverChanged() {
        val original = tlsClientHello()
        val buffer = TlsFirstFlightBuffer(StrategyPresets.TLS_FRAGMENT)
        assertNull(buffer.push(original.copyOfRange(0, 3)))
        assertNull(buffer.push(original.copyOfRange(3, 15)))
        val out = buffer.push(original.copyOfRange(15, original.size))!!
        assertTrue(buffer.didFragment)
        assertEquals(original.size + 5, out.size)
        assertArrayEquals("after".toByteArray(), buffer.push("after".toByteArray()))
        val nonTls = TlsFirstFlightBuffer(StrategyPresets.TLS_FRAGMENT)
        assertArrayEquals("GET / HTTP/1.1".toByteArray(), nonTls.push("GET / HTTP/1.1".toByteArray()))
    }

    @Test fun tlsFragmentationOnlyInExplicitModes() {
        assertFalse(TrafficPolicy.useTlsRecordFragmentation(StrategyPresets.PASSTHROUGH, 443))
        assertFalse(TrafficPolicy.rejectQuic(StrategyPresets.PASSTHROUGH, 443))
        assertTrue(TrafficPolicy.useTlsRecordFragmentation(StrategyPresets.TLS_FRAGMENT, 443))
        assertFalse(TrafficPolicy.rejectQuic(StrategyPresets.TLS_FRAGMENT, 443))
        assertTrue(TrafficPolicy.rejectQuic(StrategyPresets.TLS_FRAGMENT_TCP, 443))
    }

    @Test fun udp443OptionalRejectionCreatesIcmpReply() {
        val src = PacketUtils.ipToBytes("10.0.0.2")
        val dst = PacketUtils.ipToBytes("1.1.1.1")
        val request = PacketUtils.buildIpUdpPacket(src, dst, 34343, 443, ByteArray(20))
        val reply = PacketUtils.buildIcmpPortUnreachable(request)
        assertEquals(1, PacketUtils.parseIpProtocol(reply))
        assertArrayEquals(dst, PacketUtils.parseIpSrc(reply))
        assertArrayEquals(src, PacketUtils.parseIpDst(reply))
        assertEquals(3, reply[20].toInt())
        assertEquals(3, reply[21].toInt())
        assertArrayEquals(request.copyOfRange(0, 28), reply.copyOfRange(28, 56))
    }
}
