package com.zapret.droid.proxy

import com.zapret.droid.strategies.Strategy

/**
 * A full-tunnel VPN must forward EVERY valid TCP/UDP flow. The configured
 * ports select DPI processing, never whether a packet can reach the internet.
 */
object TrafficPolicy {
    fun applyTcpBypass(strategy: Strategy, destinationPort: Int): Boolean =
        strategy.id != "passthrough" && destinationPort in strategy.tcpPorts

    fun useTlsRecordFragmentation(strategy: Strategy, destinationPort: Int): Boolean =
        (strategy.id == "tls_fragment" || strategy.id == "tls_fragment_tcp") &&
            destinationPort in strategy.tcpPorts

    fun useFirstFlightBuffer(strategy: Strategy, destinationPort: Int): Boolean =
        useTlsRecordFragmentation(strategy, destinationPort) ||
            (strategy.zapret2LuaDesync != null && destinationPort in strategy.tcpPorts)

    fun rejectQuic(strategy: Strategy, destinationPort: Int): Boolean =
        strategy.forceTcpForHttps && destinationPort == 443

    fun applyUdpBypass(strategy: Strategy, destinationPort: Int): Boolean =
        strategy.id != "passthrough" && destinationPort in strategy.udpPorts
}
