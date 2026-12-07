package com.zapret.droid.proxy

import com.zapret.droid.strategies.StrategyPresets
import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.OutputStream

class Zapret2StreamCompatTest {
    private fun hello(host: String) = FakePackets.buildTlsClientHello(host)

    @Test fun streamsExactOriginalClientHelloInMultipleWrites() {
        val data = hello("www.youtube.com")
        val strategy = StrategyPresets.ZAPRET2_STREAM_MULTISPLIT
        val plan = Zapret2StreamCompat.plan(data, strategy)!!
        assertEquals("www.youtube.com", plan.host)
        assertEquals(2, plan.positions.first())
        assertEquals(2, plan.positions.size)
        val chunks = mutableListOf<Int>()
        val capture = ByteArrayOutputStream()
        val out = object : OutputStream() {
            override fun write(b: Int) { capture.write(b) }
            override fun write(b: ByteArray, off: Int, len: Int) {
                chunks.add(len)
                capture.write(b, off, len)
            }
        }
        Zapret2StreamCompat.transmit(out, data, plan, 0L)
        assertArrayEquals(data, capture.toByteArray())
        assertEquals(3, chunks.size)
        assertEquals(2, chunks[0])
    }

    @Test fun onlyExplicitlyTargetedHostsAreSplit() {
        val strategy = StrategyPresets.ZAPRET2_STREAM_MULTISPLIT
        assertNotNull(Zapret2StreamCompat.plan(hello("rr1---sn.googlevideo.com"), strategy))
        assertNotNull(Zapret2StreamCompat.plan(hello("music.youtube.com"), strategy))
        assertNull(Zapret2StreamCompat.plan(hello("example.com"), strategy))
        assertNull(Zapret2StreamCompat.plan(hello("evilgooglevideo.com"), strategy))
        assertNull(Zapret2StreamCompat.plan("GET / HTTP/1.1".toByteArray(), strategy))
    }

    @Test fun firstFlightBuffersBytesWithoutChangingTlsRecords() {
        val data = hello("www.youtube.com")
        val buffer = TlsFirstFlightBuffer(StrategyPresets.ZAPRET2_STREAM_MULTISPLIT)
        assertNull(buffer.push(data.copyOfRange(0, 4)))
        assertNull(buffer.push(data.copyOfRange(4, 17)))
        assertArrayEquals(data, buffer.push(data.copyOfRange(17, data.size)))
        assertFalse(buffer.didFragment)
        assertArrayEquals("later".toByteArray(), buffer.push("later".toByteArray()))
    }

    @Test fun unsupportedRawPacketStrategiesFailClosed() {
        val unsupported = StrategyPresets.ZAPRET2_STREAM_MULTISPLIT.copy(
            zapret2LuaDesync = "fake:blob=tls_google:tcp_seq=-10000"
        )
        assertNull(Zapret2StreamCompat.plan(hello("youtube.com"), unsupported))
        assertFalse(TrafficPolicy.rejectQuic(StrategyPresets.ZAPRET2_STREAM_MULTISPLIT, 443))
        assertTrue(TrafficPolicy.rejectQuic(StrategyPresets.ZAPRET2_STREAM_MULTISPLIT_TCP, 443))
        assertTrue(TrafficPolicy.useFirstFlightBuffer(unsupported, 443))
    }
}
