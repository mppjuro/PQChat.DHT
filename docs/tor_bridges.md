# Tor bridge settings

[Overview](../README.md) · [Architecture](architecture.md) · [Transport flow](message_flows.md#routing-and-fallback)

In Settings, select Standard Tor, obfs4, or Snowflake before enabling the Tor network connection. Snowflake uses a built-in bridge configuration. For obfs4, request a bridge from [Tor BridgeDB](https://bridges.torproject.org/) and paste the complete line into the obfs4 field. The line stays in local app preferences.

The APK includes the Tor client and the Lyrebird managed transport for all four Android ABIs. The selected bridge carries Tor's first hop. obfs4 obscures the protocol handshake and Snowflake uses WebRTC for the connection to a proxy. Packet timing and volume can still be observable. [Tor Project bridge documentation](https://support.torproject.org/little-t-tor/circumvention/using-bridges/) and [Briar Project Android binaries](https://github.com/briar/onionwrapper)

The same SOCKS5 route carries DHT queries, libp2p streams, and frames selected by the Poisson cover scheduler. During bridge bootstrap, reconfiguration, or a proxy failure, the app blocks both transports, closes any clearnet UDP socket, skips cached clearnet node hydration, and never invokes local DNS resolution for SOCKS5 `ATYP 0x03` replies.

## Encrypted libp2p & Compatible Peer Requirements

- **Encrypted streams by default:** `Libp2pKademliaTransport` requires `/noise` (`Noise_XX_25519_ChaChaPoly_SHA256`) mutual Ed25519 identity authentication followed by `/yamux/1.0.0` stream multiplexing on every outbound, inbound, and Circuit Relay v2 end-to-end session (`requireEncryptedTransport = true`). Plaintext downgrade attempts are rejected fail-closed.
- **No mandatory central server:** Tor routing works over any reachable set of compatible TCP peers without depending on a single hard-coded relay or coordinator:
  - Native `libp2p` Kademlia peers speaking `/noise` + `/yamux/1.0.0` + `/ipfs/kad/1.0.0` (prioritized automatically when Tor `SOCKS5_TCP` is active).
  - Compatible Mainline peers/relays speaking length-prefixed TCP-KRPC (`TorTcpTunnelClient`), because Tor does not support SOCKS5 `UDP ASSOCIATE` (standard Mainline BEP-5 nodes remain UDP-only).
- **Anti-IP-pairing default:** Clearnet `/pqchat/direct/1.0.0` direct peer-to-peer streams are disabled by default when Tor is off (`allowClearnetDirectStream = false`) so endpoints are not paired directly by clearnet IP address. Direct streams are permitted only when routed over Tor SOCKS5 or when explicitly opted in for controlled tests.
- **Honest diagnostics separation:** `TorTransportDiagnostics` (and `TorStatusCard` in Settings) separates Tor SOCKS5 proxy readiness from compatible DHT peer reachability. A bootstrapped Tor daemon with zero reachable encrypted `libp2p` or TCP-KRPC peers displays `SOCKS5 Ready — No Peers` (amber) rather than claiming full DHT connectivity.
- **Network-switch hygiene:** When Android reports network interface changes or loss, both `DhtLeafNode` and `Libp2pKademliaTransport` immediately tear down cached sockets and standby relay tunnels to avoid stale clearnet leaks.

