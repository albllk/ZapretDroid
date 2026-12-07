package com.zapret.droid.proxy

import com.zapret.droid.strategies.SplitPos
import com.zapret.droid.strategies.Strategy
import java.io.ByteArrayOutputStream

/**
 * A rootless, stream-level experiment. This changes TLS record boundaries but
 * preserves the exact ClientHello handshake bytes. It is not nfqws2 packet
 * injection, and it may not bypass any particular network's DPI.
 */
object TlsRecordFragmenter {
    private const val RECORD_HEADER = 5
    // TLSPlaintext limit is 2^14; allow a little extra for compatibility.
    private const val MAX_RECORD_PAYLOAD = 18_432

    /** null means more bytes required; -1 means do not rewrite this stream. */
    fun firstRecordLength(data: ByteArray): Int? {
        if (data.isEmpty()) return null
        if ((data[0].toInt() and 0xFF) != 0x16) return -1
        if (data.size < 3) return null
        if ((data[1].toInt() and 0xFF) != 3 || (data[2].toInt() and 0xFF) > 4) return -1
        if (data.size < RECORD_HEADER) return null
        val len = uint16(data, 3)
        if (len < 6 || len > MAX_RECORD_PAYLOAD) return -1
        return RECORD_HEADER + len
    }

    /**
     * Splits only the first complete handshake record, and only if it begins
     * with ClientHello. Original TLS records following it remain untouched.
     */
    fun splitClientHello(data: ByteArray, splitPos: SplitPos): ByteArray? {
        val recordEnd = firstRecordLength(data) ?: return null
        if (recordEnd < 0 || data.size < recordEnd || recordEnd < 15) return null
        if ((data[RECORD_HEADER].toInt() and 0xFF) != 1) return null

        val payloadStart = RECORD_HEADER
        val payloadSize = recordEnd - RECORD_HEADER
        // Keep the 4-byte TLS Handshake header together in the first record.
        val sni = findSniHostRange(data, recordEnd)
        val chosenAbsolute = when (splitPos) {
            SplitPos.POS_1 -> RECORD_HEADER + 4
            SplitPos.POS_2 -> RECORD_HEADER + 5
            SplitPos.MIDSLD -> sni?.let { it.first + (it.second / 2) }
                ?: RECORD_HEADER + payloadSize / 2
            SplitPos.SNIEXT_PLUS_1 -> sni?.let { it.first + 1 }
                ?: RECORD_HEADER + payloadSize / 2
        }
        val firstLength = (chosenAbsolute - RECORD_HEADER).coerceIn(4, payloadSize - 1)
        val secondLength = payloadSize - firstLength
        val output = ByteArray(data.size + RECORD_HEADER)

        // First record with unchanged TLS version.
        data.copyInto(output, 0, 0, 3)
        setUint16(output, 3, firstLength)
        data.copyInto(output, RECORD_HEADER, payloadStart, payloadStart + firstLength)

        val secondStart = RECORD_HEADER + firstLength
        data.copyInto(output, secondStart, 0, 3)
        setUint16(output, secondStart + 3, secondLength)
        data.copyInto(output, secondStart + RECORD_HEADER,
            payloadStart + firstLength, recordEnd)
        data.copyInto(output, recordEnd + RECORD_HEADER, recordEnd, data.size)
        return output
    }

    /** Range is (start, length) of SNI host bytes inside the original record. */
    internal fun findSniHostRange(data: ByteArray, limit: Int): Pair<Int, Int>? {
        var p = 5 + 4 + 2 + 32 // record + handshake + legacy_version + random
        if (p >= limit) return null
        val sessionIdLen = data[p].toInt() and 0xFF
        p += 1 + sessionIdLen
        if (p + 2 > limit) return null
        val cipherLen = uint16(data, p)
        p += 2 + cipherLen
        if (p >= limit) return null
        val compressionLen = data[p].toInt() and 0xFF
        p += 1 + compressionLen
        if (p + 2 > limit) return null
        val extensionsEnd = (p + 2 + uint16(data, p)).coerceAtMost(limit)
        p += 2
        while (p + 4 <= extensionsEnd) {
            val extensionType = uint16(data, p)
            val extensionLength = uint16(data, p + 2)
            val next = p + 4 + extensionLength
            if (next > extensionsEnd) return null
            if (extensionType == 0 && extensionLength >= 5) {
                val listStart = p + 4
                val namesEnd = listStart + 2 + uint16(data, listStart)
                if (namesEnd > next) return null
                var n = listStart + 2
                while (n + 3 <= namesEnd) {
                    val nameType = data[n].toInt() and 0xFF
                    val nameLen = uint16(data, n + 1)
                    val hostStart = n + 3
                    if (hostStart + nameLen > namesEnd) return null
                    if (nameType == 0 && nameLen > 0) return hostStart to nameLen
                    n = hostStart + nameLen
                }
            }
            p = next
        }
        return null
    }

    private fun uint16(bytes: ByteArray, position: Int): Int =
        ((bytes[position].toInt() and 0xFF) shl 8) or
            (bytes[position + 1].toInt() and 0xFF)

    private fun setUint16(bytes: ByteArray, position: Int, value: Int) {
        bytes[position] = (value shr 8).toByte()
        bytes[position + 1] = value.toByte()
    }
}

/**
 * Waits for the first TLS record across incoming TCP packets. Never holds more
 * than one record. After the first decision all bytes pass through unchanged.
 */
class TlsFirstFlightBuffer(private val strategy: Strategy) {
    private val pending = ByteArrayOutputStream()
    private var finished = false
    var didFragment: Boolean = false
        private set

    /** Returns null while waiting for the remainder of the first TLS record. */
    fun push(bytes: ByteArray): ByteArray? {
        if (finished) return bytes
        pending.write(bytes)
        val all = pending.toByteArray()
        val expected = TlsRecordFragmenter.firstRecordLength(all)
        if (expected == null || (expected > 0 && all.size < expected)) return null
        finished = true
        pending.reset()
        // zapret2 stream mode segments the ORIGINAL byte stream into separate
        // socket writes. It must not also rewrite TLS record boundaries.
        val transformed = if (expected > 0 && strategy.zapret2LuaDesync == null) {
            TlsRecordFragmenter.splitClientHello(all, strategy.splitPos)
        } else null
        if (transformed != null) {
            didFragment = true
            return transformed
        }
        return all
    }
}
