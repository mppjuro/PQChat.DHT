# Architecture

[Overview](../README.md) · **Architecture** · [Protocol](PROTOCOL.md) · [Message flows](message_flows.md) · [Development](development.md) · [Verification](verification.md) · [Research](research.md) · [License](../LICENSE)

PQChat.DHT is a serverless Android research messenger. Jetpack Compose presents local contacts and conversations. Room stores the chat state and a durable outbox. Public BitTorrent Mainline DHT nodes can hold encrypted records for later retrieval, and the optional libp2p backend can also deliver authenticated frames over direct streams or relay connections.

## Components and trust boundaries

```mermaid
flowchart TB
    UI["Compose chat and settings"] --> Repo["Chat repositories"]
    Pair["Out-of-band QR or PNG-8"] --> Repo
    Repo --> Crypto["Hybrid KEM, ratchets, and frame codec"]
    Repo --> Room["Room messages, state, and durable outbox"]
    KS["Android Keystore master key"] --> Room
    Crypto --> Queue["Outbound queue and optional Poisson shaping"]
    Poll["Lifecycle coordinator and polling budget"] --> Routes
    Queue --> Routes["DualStackDhtClient routing policy"]
    Routes --> DHT["Mainline BEP-44"]
    Routes --> Libp2p["libp2p Kademlia and direct streams"]
    DHT -->|Tor enabled| Socks["Embedded Tor SOCKS5"]
    Libp2p -->|Tor enabled| Socks
    Socks --> Tor["Standard Tor, obfs4, or Snowflake"]
```

| Layer | Responsibility |
| --- | --- |
| Key agreement | ML-KEM-512 and X25519 establish independent outbound and inbound chains. An eight-digit SAS binds contact verification to the pairing transcript. Direct sessions can rekey after 50 messages. |
| Frame security | AES-256-GCM protects the 13-byte header and type-specific payload. The AAD binds the slot and direction or the group context. Optional SQIsign Level 3 adds a detached signature to eligible direct text messages. |
| Network records | Each BEP-44 value is 900 bytes, or 904 bytes as a bencoded byte string. Ed25519 signs mutable records at the transport layer. Storage, expiration and reachability depend on the selected backend and peers. |
| Storage | Room schema 22 has 15 entities, including the per-contact SQIsign key table. Sensitive fields use AES-256-GCM with row- and column-bound AAD. The Android Keystore holds the master key used for local encryption. |
| Traffic shaping | Strict shaping schedules outbound work over five traffic classes. Inbound polling allocates eight logical targets per cycle and pads unused slots with decoys where applicable. A logical target can involve several network queries. |
| Tor | The transport blocks direct fallback when Tor is enabled. Both bridges use the same local SOCKS route for application traffic, including cover frames. Bridged BEP-44 requires a compatible KRPC TCP endpoint. |

## Features and where to find them

- [Direct text, group messages, polls and control frames](PROTOCOL.md#74-complete-bit-and-byte-specification-for-types-0x01-to-0x0f) defines the application-level wire formats and their bounds.
- [Message flows](message_flows.md) illustrates pairing, fallback, acknowledgments, attachments, group rekeying and optional signatures.
- [Tor bridge settings](tor_bridges.md) explains the first-hop modes and how to configure them.
- [Android polling and background execution](android_lifecycle_background_execution.md) covers foreground state, Doze, alarms and recovery.
- [Threat model](threat_model.md) describes the adversary's observations and the assumptions behind the cryptographic and traffic-analysis defenses.

Backup and recovery include a threshold QR backup for the offline master seed and the password-protected `PQBK` PNG format. A Duress PIN deletes the device's Keystore master key and opens the decoy screen. Earlier backups, other devices and data already observed on the network remain outside that local erasure operation. See the [backup section of the protocol](PROTOCOL.md#77-offline-master-seed-backup-shamirsecretsharing--stegoidentitybackup).
