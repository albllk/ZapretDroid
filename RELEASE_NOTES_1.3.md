# ZapretDroid 1.3: partial Android adaptation of zapret2 multisplit

This version adds a real, but limited **stream-level** adaptation of the documented
zapret2 strategy `--lua-desync=multisplit:pos=2,midsld`.

## What was implemented

- `Zapret2StreamCompat.kt` parses the supported `multisplit:pos=...` directives
  (`1`, `2`, `midsld`, `endhost+1`) and obtains the hostname from actual TLS SNI
- Buffers the first complete TLS handshake record even when it arrives in
  several client-side TCP packets
- Sends **unmodified** ClientHello bytes in separate TCP socket writes,
  with `TCP_NODELAY` and a brief inter-write delay
- Applies it only to explicitly configured YouTube/Google domains
- Adds separate `zapret2 multisplit (Android, тест)` and
  `zapret2 multisplit + TCP (тест)` profiles; the latter rejects UDP/443
  to ask clients with QUIC fallback to try TCP
- Preserves passthrough/previous strategies and reports which targeted SNI
  was processed in the app log

## Important constraints

**Not a native nfqws2 port.** Android VpnService does not give a non-root app
privileged access to arbitrary outbound IP/TCP packet injection, and ordinary
Java Sockets cannot implement zapret2 `fake`, `badseq`, `seqovl`, `multidisorder`,
raw IP TTL or arbitrary checksum tampering. Those directives are intentionally
not supported or misrepresented. Socket writes may be coalesced by the kernel,
so transmission on the wire is not guaranteed to match raw packet-level
zapret2 `multisplit`. QUIC fallback is not guaranteed either.

No C or Lua code from zapret2 has been copied. This is a new Kotlin
implementation based on the public strategy specification:
https://github.com/bol-van/zapret2

## Validation performed

- Kotlin compilation of proxy, VPN service and strategies with Android stubs
- Pure Kotlin test of intact ClientHello stream with exactly positioned writes
- First-flight buffering, SNI hostlist matching and unsupported-command rejection
- Local UDP echo and TCP echo tests, including an 18 KB downstream response
- Local end-to-end TCP bridge to a test server with fragmented ClientHello

**Not validated:** Gradle Android APK build, Android 16 runtime, actual packet
layout on the mobile link, or any YouTube/YouTube Music bypass.

## Testing after GitHub Actions build

1. Disable other VPN applications, choose `Проверка интернета (без обхода)`
   and ensure that `https://example.com` loads
2. Choose `zapret2 multisplit (Android, тест)` and try YouTube homepage,
   thumbnails and actual video separately
3. If necessary, stop and switch to `zapret2 multisplit + TCP (тест)`
4. Check the in-app log for `zapret2 stream multisplit: HOST at POSITIONS`
5. If the device loses internet, stop ZapretDroid immediately; restore the
   working VPN and report the failure
