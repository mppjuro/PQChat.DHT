# Tor bridge settings

[Overview](../README.md) · [Architecture](architecture.md) · [Transport flow](message_flows.md#routing-and-fallback)

In Settings, select Standard Tor, obfs4, or Snowflake before enabling the Tor network connection. Snowflake uses a built-in bridge configuration. For obfs4, request a bridge from [Tor BridgeDB](https://bridges.torproject.org/) and paste the complete line into the obfs4 field. The line stays in local app preferences.

The APK includes the Tor client and the Lyrebird managed transport for all four Android ABIs. The selected bridge carries Tor's first hop. obfs4 obscures the protocol handshake and Snowflake uses WebRTC for the connection to a proxy. Packet timing and volume can still be observable. [Tor Project bridge documentation](https://support.torproject.org/little-t-tor/circumvention/using-bridges/) and [Briar Project Android binaries](https://github.com/briar/onionwrapper)

The same SOCKS5 route carries DHT queries, libp2p streams, and frames selected by the Poisson cover scheduler. During bridge bootstrap, reconfiguration, or a proxy failure, the app blocks both transports. Bridged libp2p accepts inbound sessions through an established relay stream. BEP-44 over Tor depends on reachable peers supporting the app's TCP KRPC framing.
