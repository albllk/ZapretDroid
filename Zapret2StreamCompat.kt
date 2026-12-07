package com.zapret.droid.proxy

import com.zapret.droid.strategies.Strategy
import java.io.OutputStream
import java.util.Locale

/**
 * Rootless STREAM adaptation of zapret2's documented multisplit method.
 * Example: --lua-desync=multisplit:pos=2,midsld
 *
 * This is intentionally NOT an implementation of nfqws2 or its Lua interpreter.
 * Java sockets cannot send fake packets with wrong seq/ack, TTL, checksum or
 * arbitrary IP/TCP headers. Writing fake TLS to a Socket would reach the real
 * server and break the connection. Android's TCP stack may coalesce our writes.
 */
object Zapret2StreamCompat {
    data class SplitPlan(val host: String, val positions: List<Int>)

    /**
     * Parse only the explicitly supported zapret2 syntax. Unsupported directives
     * fail closed rather than silently pretending to be applied.
     */
    fun plan(data: ByteArray, strategy: Strategy): SplitPlan? {
        val spec = strategy.zapret2LuaDesync ?: return null
        if (!spec.startsWith("multisplit:pos=")) return null
        val args = spec.removePrefix("multisplit:pos=")
        if (args.contains(':')) return null // no fake/seqovl/other raw-only args
        val selectors = args.split(',')
        if (selectors.isEmpty() || selectors.any { it !in listOf("1", "2", "midsld", "endhost+1") }) {
            return null
        }

        val recordLen = TlsRecordFragmenter.firstRecordLength(data) ?: return null
        if (recordLen < 10 || data.size < recordLen || (data[5].toInt() and 0xFF) != 1) return null
        val range = TlsRecordFragmenter.findSniHostRange(data, recordLen) ?: return null
        if (range.first < 0 || range.second <= 0 || range.first + range.second > recordLen) return null
        val host = String(data, range.first, range.second, Charsets.US_ASCII)
            .lowercase(Locale.ROOT).trimEnd('.')
        if (strategy.zapret2HostDomains.isNotEmpty() &&
            strategy.zapret2HostDomains.none { domain ->
                val normalized = domain.lowercase(Locale.ROOT)
                host == normalized || host.endsWith(".$normalized")
            }
        ) return null

        val sldMiddle = middleOfSecondLevelDomain(host, range.first)
        val positions = selectors.mapNotNull { selector ->
            when (selector) {
                "1" -> 1
                "2" -> 2
                "midsld" -> sldMiddle
                "endhost+1" -> range.first + range.second + 1
                else -> null
            }
        }.filter { it > 0 && it < recordLen }.distinct().sorted()
        return if (positions.isEmpty()) null else SplitPlan(host, positions)
    }

    /** The second-level label is the name immediately before the final suffix. */
    private fun middleOfSecondLevelDomain(host: String, hostStart: Int): Int {
        val labels = host.split('.')
        if (labels.size < 2) return hostStart + host.length / 2
        val before = labels.dropLast(2).sumOf { it.length + 1 }
        return hostStart + before + labels[labels.size - 2].length / 2
    }

    /**
     * Sends unchanged TLS bytes using multiple TCP writes with TCP_NODELAY.
     * A short gap reduces (but does not eliminate) write coalescing. No data are
     * forged or reordered. Network-layer packet splitting is NOT guaranteed.
     */
    fun transmit(out: OutputStream, bytes: ByteArray, plan: SplitPlan, gapMs: Long = 12L) {
        var previous = 0
        for (boundary in plan.positions) {
            if (boundary <= previous || boundary >= bytes.size) continue
            out.write(bytes, previous, boundary - previous)
            out.flush()
            if (gapMs > 0) Thread.sleep(gapMs.coerceAtMost(50L))
            previous = boundary
        }
        out.write(bytes, previous, bytes.size - previous)
        out.flush()
    }
}
