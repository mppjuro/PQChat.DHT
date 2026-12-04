# PQChat.DHT

<p align="center">
  <strong>Decentralized, Post-Quantum P2P Covert Messaging over BitTorrent Mainline DHT</strong><br>
  <em>Statistical Traffic Masking • Formal ProVerif Verification • Zero Infrastructure</em>
</p>

<p align="center">
  <a href="https://github.com/mppjuro/PQChat.DHT/actions/workflows/commit_tests.yml">
    <img src="https://github.com/mppjuro/PQChat.DHT/actions/workflows/commit_tests.yml/badge.svg" alt="Commit Tests" />
  </a>
  <a href="https://github.com/mppjuro/PQChat.DHT/actions/workflows/nightly.yml">
    <img src="https://github.com/mppjuro/PQChat.DHT/actions/workflows/nightly.yml/badge.svg" alt="Nightly Tests &amp; Release" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-GPLv3-blue.svg" alt="License: GPL v3" />
  </a>
  <a href="https://csrc.nist.gov/pubs/fips/203/final">
    <img src="https://img.shields.io/badge/Cryptography-FIPS_203_(ML--KEM--512)-green.svg" alt="FIPS 203 ML-KEM" />
  </a>
  <a href="docs/formal/">
    <img src="https://img.shields.io/badge/Verification-62_Queries_ProVerif_Verified-purple.svg" alt="ProVerif Verified" />
  </a>
  <a href="https://github.com/mppjuro/PQChat.DHT/actions/workflows/formal_verification.yml">
    <img src="https://github.com/mppjuro/PQChat.DHT/actions/workflows/formal_verification.yml/badge.svg" alt="Formal Verification" />
  </a>
  <a href="CHANGELOG.md">
    <img src="https://img.shields.io/badge/Changelog-Conventional_Commits-orange.svg" alt="Changelog" />
  </a>
  <a href="https://github.com/mppjuro/PQChat.DHT/releases/tag/nightly">
    <img src="https://img.shields.io/badge/Nightly_Build-APK_Download-blueviolet.svg" alt="Nightly Build" />
  </a>
</p>

---

## 🔬 Overview & Academic Context

Traditional secure messaging platforms rely on centralized directory and signaling servers, leaking rich transactional metadata (timing, communication graphs, peer IP addresses) and remaining susceptible to future decryption by quantum adversaries through **Harvest Now, Decrypt Later (HNDL)** attacks.

**PQChat.DHT** is an experimental, serverless peer-to-peer covert messaging system developed for Android as part of a Master's Thesis in Computer Science. It achieves end-to-end privacy and metadata resistance by combining:
1. **Post-Quantum Cryptography (PQC)**: Key exchange based on **ML-KEM-512** (NIST FIPS 203) with double ratcheting for Forward Secrecy and Post-Compromise Security.
2. **Serverless P2P Storage**: Storage and discovery via BitTorrent Mainline DHT using signed mutable items (**BEP 44** / Kademlia).
3. **Statistical Traffic Masking**: Shaping network traffic using Poisson-distributed cover traffic, constant-budget stratified polling, and decoy queries to defeat side-channel and timing correlation attacks.
4. **Network Obfuscation**: Optional embedded SOCKS5 routing through the Tor network.
5. **Formal Verification**: Verified protocol invariants using **ProVerif 2.05+** symbolic analysis across 10 models and 62 security and reachability queries.

> [!WARNING]
> **Alpha Status**: This project is an academic research prototype. While the core protocol has been formally verified with ProVerif, the Android implementation has not undergone independent professional cryptographic and application security audits. Do not rely on it for operational life-critical communications.

---

## 🏛️ System Architecture

```mermaid
flowchart TB
    subgraph UI_Layer [Presentation & Identity Layer]
        UI[Jetpack Compose UI]
        DECOY_UI[Decoy Notes Screen / Duress Mode]
        QR[Out-of-Band QR & PNG8 Steganography]
        KS[Android Keystore: StrongBox/TEE MasterKey & Ed25519]
    end

    subgraph Security_Layer [Cryptographic & Protocol Engine]
        KEM[Hybrid ML-KEM-512 + X25519 Engine]
        RATCHET[Dual Unidirectional Ratchet & Rekey Engine]
        AES[AES-256-GCM Framing & V2 Row-Level Binding]
        SLIDING[1024-Bit Sliding Anti-Replay Bitmap]
    end

    subgraph Traffic_Layer [Traffic Shaping & Metadata Defense]
        STRAT[Constant-Budget Stratified Polling N=8]
        WFQ[Outbound Poisson WFQ Queue: URGENT_CONTROL + 8-Slot Cycle]
        DECOY_POOL[Decoy Target Pool & Blind Republish]
        COVER[Cover ACK & Read-Receipt Protocol in Noise]
    end

    subgraph Transport_Layer [Network & Dual-Stack P2P Transport]
        DUAL[DualStackDhtClient: Auto Fallback & Priority Routing]
        TOR[Embedded Tor SOCKS5 / TCP Tunnel Fail-Closed]
        DHT[BEP 44 Leaf Node ro=1 & Monotonic seq]
        LIBP2P[libp2p Kademlia /ipfs/kad/1.0.0 & Direct Stream + Relay v2]
        KRPC[Bencode / KRPC UDP Engine /24 & /48 Bucketing]
    end

    UI --> KS
    DECOY_UI --> KS
    QR --> KEM
    KS --> RATCHET
    KEM --> RATCHET
    RATCHET --> AES
    AES --> SLIDING
    SLIDING --> WFQ
    WFQ --> STRAT
    STRAT --> DECOY_POOL
    DECOY_POOL --> COVER
    COVER --> DUAL
    DUAL --> DHT
    DUAL --> LIBP2P
    DHT --> KRPC
    DHT -.-> TOR
    LIBP2P -.-> TOR
```

---

## ✨ Key Features

### 1. Post-Quantum End-to-End Cryptography

* **Hybrid ML-KEM-512 + X25519 (FIPS 203 + RFC 7748)**: High-performance lattice-based key encapsulation mechanism paired with X25519 protecting against both classical and quantum adversaries (`MLKemEngine.kt`, `HybridKemEngine.kt`).
* **Hardware-Backed Identity & Master Key**: Ed25519 signing keys and AES-256-GCM master keys anchored in the Android hardware-backed Keystore with StrongBox HSM / Titan M prioritization (`KeystoreCrypto.kt`, `Ed25519Engine.kt`).
* **Dual Unidirectional Ratchet Chains**: Independent monotonically incremented chains for outbound and inbound tracks preventing state race conditions (`RatchetChain.kt`, `RekeyCoordinator.kt`).
* **Database Row/Column Binding (`MAGIC_ROW_BOUND_V2` = `0x52`)**: SQLite fields across Room schema v21 (14 entities) encrypted with AES-256-GCM with AAD bound to `table + "+" + id + "+" + column`, preventing row and column swap attacks and strictly rejecting legacy V1 downgrades.
* **Duress PIN & Hardware Wipe**: Entering an emergency PIN irrevocably purges the Keystore master key from hardware, rendering database ciphertexts permanent noise ($P < 2^{-256}$), and seamlessly displays `DecoyNotesScreen` for plausible deniability.
* **Offline Master Seed Backup & Recovery**: Threshold backup via Shamir's Secret Sharing over $\text{GF}(256)$ (`ShamirSecretSharing.kt`, `PQSS`, 2-of-3 QR shares) and password-encrypted PNG-8 steganographic identity/contact backup (`StegoIdentityBackup.kt`, `PQBK`, PBKDF2-HMAC-SHA512 210,000 iterations).

### 2. Decentralized Dual-Stack DHT Transport (BEP 44 & libp2p)

* **Zero Infrastructure**: Operates on the public BitTorrent Mainline DHT network with optional/fallback **libp2p Kademlia** (`/ipfs/kad/1.0.0`, `/pqchat/direct/1.0.0`, Circuit Relay v2, AutoNAT) managed by `DualStackDhtClient.kt` across 5 modes (`MAINLINE_BEP44_ONLY`, `LIBP2P_ONLY`, `DUAL_STACK_RACE`, `AUTO_FALLBACK`, and `PRIORITY_ROUTED`).
* **Lightweight Client-Only Leaf Node (`ro=1`)**: Never routes third-party traffic or stores third-party blobs in RAM; strictly enforces read-only flag per BEP 43 (`DhtLeafNode.kt`, `DhtClient.kt`) and `/24` IPv4 / `/48` IPv6 subnet bucketing.
* **Monotonic Sequence Enforcement & Anti-Replay**: BEP 44 mutable sequence numbers strictly advance (`seq`), backed by 1024-bit sliding anti-replay bitmaps (`SlidingWindowBitmap.kt`).
* **Rigid 900 B Records & Safe Tombstones**: Every frame (`0x01`–`0x0F`) is exactly 900 bytes (904 B in Bencode). Consumed message slots are overwritten with 900 B of pure CSPRNG noise (`BinaryFrameCodec.createTombstonePayload`), eliminating delivery acknowledgement timing leakage.

### 3. Traffic Analysis Countermeasures

* **Constant-Budget Stratified Polling ($N_{\text{poll}} = 8$)**: Every polling cycle queries exactly 8 DHT targets, using Weighted Fair Stratified Sampling when active tracks exceed 8, and padding with `DecoyTargetPool` decoys when fewer, preventing traffic volume side channels.
* **Weighted Fair Queuing (WFQ) Outbound Poisson Traffic**: 5 `PacketClass` levels (`URGENT_CONTROL` strict priority preempting the cycle, followed by `DIRECT_MESSAGE`, `GROUP_MESSAGE`, `IMAGE_CHUNK`, and `BACKGROUND_COVER`) scheduled over the deterministic 8-slot `WFQ_CYCLE` `[DIRECT_MESSAGE, GROUP_MESSAGE, DIRECT_MESSAGE, IMAGE_CHUNK, DIRECT_MESSAGE, GROUP_MESSAGE, DIRECT_MESSAGE, BACKGROUND_COVER]` via `OutboundPoissonQueue.kt`.
* **Cover ACKs & Read Receipts Concealed in Noise**: Acknowledgments (`"PQAC"`) transmitted at symmetrical $\text{Target}_{ACK}$ concealed within 900 B noise records, optionally piggybacking a 64-bit `"PQRR"` read-receipt bitmap (`CoverAckProtocol.kt`).
* **Adaptive Polling Lifecycle**: Centralized state coordinator (`PollingLifecycleCoordinator.kt`) dynamically switches between 10s, 1m, 5m, and 15m intervals across Android Doze and Cached App Freezer states, while `RepublishWorker` (75m ± 15m) and `BlindRepublishPool` preserve record availability.

### 4. Anonymity, Media, Voice & Steganography

* **Handshake Steganography (`Png8Compressor.kt`)**: In-flight steganographic embedding of QR handshake material into 8-bit indexed PNG palettes (`STEG_MAGIC = "PQST"`, CRC32).
* **Fail-Closed Embedded Tor Routing**: Built-in Tor daemon and SOCKS5/TCP-tunnel proxy factory (`EmbeddedTorManager.kt`, `TorSocketFactory.kt`, `TorTcpTunnelClient.kt`) that blocks clearnet fallback whenever Tor is enabled and degraded.
* **Chunked Binary Transfers & Reed–Solomon Erasure Coding**: Reliable binary file slicing (`ChunkingEngine.kt`, Type `0x05`) with optional systematic Cauchy Reed–Solomon stripes (`2/3`, `3/4`, `3/5` via `ErasureCodingEngine.kt` and `WholeRecordCoding.kt`) and per-attachment/per-recipient 24h budgets.
* **Single-Frame Vector Sketches (`VectorSketchCodec.kt`)**: Ramer-Douglas-Peucker simplification and Deflate compression fitting multi-stroke sketches into a single 900 B Type `0x02` frame (`pqsketch:v1:`).
* **Ultra-Low-Bitrate Micro-Voice Notes (Type `0x09`)**: Pure-Kotlin 7th-order LPC-10 parametric vocoder (`VoiceCodec.kt`, `VoiceSegmentAssembler.kt`) encoding 8 kHz mono PCM at **1280 bps** (4 bytes / 25 ms frame) across 1–3 segments (up to ~15.75 seconds of speech) with optional micro-reply and ephemeral TTL metadata.

### 5. Micro-Payloads, Ephemeral Controls & Resilient Recovery

* **Message Reactions (Type `0x07`)**: Compact emoji reaction frames (`0..64` B UTF-8) bound to target message epoch, sequence number, and MSB author bit (`TYPE_REACTION`).
* **Location Pins & Safety Status (Type `0x08`)**: Latitude, longitude, altitude, accuracy, and emergency status notes (`TYPE_LOCATION_PIN`).
* **Ephemeral Self-Destructing Messages (`MAGIC_EPHEMERAL`) & Micro-Replies (`MAGIC_REPLY`)**: 12-byte self-destructing trailer (`0x5051435F4550484DL` + 4 B TTL) and 8-byte inline reply header (`0x5250` + 2 B epoch + 4 B seqNum) across `0x02`/`0x09`.
* **Covert Safety Canary / Dead Man's Switch (Type `0x0B`)**: Triggered by inactivity timeout (`CANARY_REASON_DEAD_MAN_TIMEOUT`), Duress PIN (`CANARY_REASON_DURESS_PIN`), or manual SOS (`CANARY_REASON_MANUAL_SOS`); dispatched by substituting a scheduled dummy-cover slot in `PoissonTrafficGenerator.emitDummyCover` with zero additional UDP packets.
* **Compressed Micro-Docs & Trusted Contact Introducer (Type `0x0C`)**: Subtype `0x01` packs Deflate-compressed Markdown/code up to 8 KB (Zip-Bomb protected); Subtype `0x02` losslessly packs an 864-byte friend QR payload into 845 bytes via base-3329 ML-KEM polynomial packing for single-frame QR-less introductions.
* **Ratchet Desync Recovery (Type `0x0E`)**: Separate per-direction 64-byte `resyncRootKeyOut`/`In` rendezvous beacons (`TYPE_RATCHET_RESYNC`) allowing bounded chain fast-forwarding and optional hybrid rekeying without QR re-pairing.
* **Decentralized Key Revocation (Type `0x0F`)**: Offline Master Ed25519 key signed revocation frames (`TYPE_KEY_REVOCATION`, `KeyRevocationManager.kt`) enforcing fail-closed peer quarantine and group eviction until a fresh QR handshake completes.

### 6. Decentralized Post-Quantum Group Messaging & Polls (Sender Keys over BEP 44)

* **Metadata-Free Group Addressing (`deriveGroupRecipientSlot`)**: For each broadcast, the sender derives unique recipient slots:
  $$\text{Target}_{slot} = \text{RatchetChain.deriveGroupRecipientSlot}(ChainKey, Counter, GroupID, RecipientMemberID)$$
  eliminating Group Follower Correlation and preventing eavesdroppers from discovering group membership.
* **Control & Zero-Metadata Invites (`0x06` & `0x0D`)**: Supports `GROUP_SUBTYPE_INVITE`, `REKEY`, `LEAVE`, and `KEY_BUNDLE` (`0x06`) as well as single-frame AES-256-GCM **Sealed Group Invites** (`0x0D`) hiding third-party member lists.
* **Single-Frame Cryptographic Group Polls (Type `0x0A`)**: `POLL_SUBTYPE_CREATE` (`0x01`, 2–8 options, single/multi-choice), `POLL_SUBTYPE_VOTE` (`0x02`, 1-byte bitmask), and `POLL_SUBTYPE_CLOSE` (`0x03`) authenticated with Group AAD ($\text{AAD} = \text{Target} \parallel GroupID \parallel SenderMemberID$).
* **Forward Secrecy & Post-Compromise Security (PCS)**: Automatic epoch rotation every 50 messages, and instant forced rekeying upon member leave (`GROUP_SUBTYPE_LEAVE`) isolating departed members from all future frames.

---

## 🔒 Protocol Flow

### Application Principle of Operation

**PQChat.DHT** operates without central servers, user accounts, or push notification brokers by treating decentralized Kademlia storage as a short-lived, encrypted store-and-forward medium:

1. **Out-of-Band Post-Quantum Pairing:** Initiator Alice generates an ephemeral Hybrid KEM keypair ($pk_A$ = 832 B: 800 B ML-KEM-512 + 32 B X25519) and a 32-byte public seed $Seed_{init}$, presenting the 864-byte bundle via QR code or `"PQST"` PNG-8 steganography. Both peers derive the deterministic rendezvous slot $\text{Target}_0 = \text{SHA-1}(\text{Ed25519}(\text{HKDF}(\text{null}, Seed_{init}, \text{"hs\_ed25519"}, 32)).pk)$.
2. **Ephemeral Address-Hopping Ratchets:** After Bob encapsulates a hybrid shared secret in a 900-byte Type `0x01` frame and both peers confirm the anti-grinding 8-digit SAS, communication splits into two independent unidirectional chains (`AliceToBob` and `BobToAlice`) plus separate 64-byte resync roots (`resyncRootKeyOut`/`In`). Every frame derives a fresh 256-bit AES-GCM key, a one-time Ed25519 signing seed, and a pseudorandom 20-byte $\text{Target}_i = \text{SHA-1}(pk_i^{Ed})$.
3. **Traffic Shaping, Dual-Stack Transport & Fail-Closed Tor:** All outbound 900-byte payloads (904 B in Bencode) pass through the 5-class `OutboundPoissonQueue` WFQ scheduler and `PoissonTrafficGenerator` ($\Delta t = -\ln(U)/\lambda$), while `AdaptivePollingManager` polls an invariant budget of $N_{\text{poll}} = 8$ targets per cycle padded with `DecoyTargetPool`. `DualStackDhtClient` routes packets across BitTorrent Mainline BEP-44 (`ro=1`) and `Libp2pKademliaTransport` (`/ipfs/kad/1.0.0`, `/pqchat/direct/1.0.0`, Circuit Relay v2, AutoNAT), with `EmbeddedTorManager` enforcing strict fail-closed SOCKS5/TCP tunneling whenever Tor is enabled.
4. **Receipts, Slot Sanitization & Hardware-Bound Storage:** Consumed slots are acknowledged via 900-byte encrypted Cover ACKs (`"PQAC"` + optional 64-bit `"PQRR"` read-receipt bitmap) and overwritten at $\text{seq} + 1$ with 900 bytes of CSPRNG noise (safe tombstones). Locally, Room v21 encrypts all sensitive columns under `MAGIC_ROW_BOUND_V2` (`0x52`, $\text{AAD} = \text{table} \parallel \text{"+"} \parallel \text{id} \parallel \text{"+"} \text{column}$) backed by StrongBox/TEE Android Keystore and irreversible Duress PIN erasure.

---

### Basic Protocol Flow (1-on-1 Handshake & Core Messaging)

```mermaid
sequenceDiagram
    autonumber
    participant Alice as Alice (Initiator)
    participant OOB as Out-of-Band QR / PQST PNG-8
    participant DHT as Dual-Stack DHT (BEP-44 / libp2p)
    participant Bob as Bob (Responder)

    Alice->>Alice: Generate Hybrid KEM (pk_A 832 B, sk_A 1664 B) + Seed_init (32 B)
    Alice->>OOB: Display 864 B payload: pk_A || Seed_init
    Bob->>OOB: Scan QR or extract PQST PNG-8 stego
    Bob->>Bob: Encapsulate(pk_A) -> (SS_init, ct_B 800 B), salt (24 B), MasterKey, ConfirmTag, SAS
    Bob->>DHT: PUT Type 0x01 (900 B AEAD) at Target_0 = SHA-1(Ed25519(HKDF(Seed_init)).pk)
    Note over DHT: Replicated across K=8/16 nodes (Mainline BEP-44 or libp2p fallback)
    Alice->>DHT: GET Target_0 (stratified polling)
    DHT-->>Alice: Return 900 B Type 0x01 payload
    Alice->>Alice: Decapsulate(sk_A, ct_B), verify ConfirmTag, wipe sk_A, derive dual chains + resync roots
    Note over Alice,Bob: Both peers verify 8-digit Anti-Grinding SAS (XXXX-XXXX)
    Alice->>DHT: PUT Type 0x02 (900 B) at Target_i = SHA-1(pk_i^Ed) via Poisson WFQ
    Bob->>DHT: GET Target_i in N_poll=8 budget (lookahead W=5 + decoys)
    DHT-->>Bob: Return 900 B Type 0x02 frame -> AES-256-GCM decrypt + 1024-bit bitmap check
    Bob->>DHT: PUT 900 B Cover ACK (PQAC + PQRR) at Target_ACK + 900 B Tombstone (seq+1) at Target_i
```

---

### Full Protocol Flow (All Features, Receipts, Groups, Polls & Dual-Stack Fallback)

```mermaid
flowchart TB
    subgraph Pairing_Identity ["1. Pairing, Identity & Offline Recovery"]
        QR["QR / PQST PNG-8 (864 B)"]
        KEM["Hybrid ML-KEM-512 + X25519"]
        SAS["Anti-Grinding 8-digit SAS + Dual Chains + Resync Roots"]
        SHAMIR["Shamir PQSS (GF256, 2-of-3) & Stego PQBK Backup"]
        QR --> KEM --> SAS
        SHAMIR -.-> SAS
    end

    subgraph App_Payloads ["2. 900-Byte Binary Frame Producers (0x01-0x0F)"]
        MSG["Text & Micro-Reply (0x02 + 0x5250) + Ephemeral TTL (MAGIC_EPHEMERAL)"]
        SKETCH["Single-Frame Vector Sketch (pqsketch:v1: in 0x02)"]
        CHUNK["PNG-8 Media Chunks & RS Erasure Stripes 2/3, 3/4, 3/5 (0x05)"]
        VOICE["LPC-10 Micro-Voice Notes (0x09, 1280 bps, 1-3 frames)"]
        REACT_LOC["Emoji Reactions (0x07) & Location Pins (0x08)"]
        GRP["Group Control (0x06), Sealed Invites (0x0D) & Group Polls (0x0A)"]
        DOC_INTRO["Compressed Micro-Doc <=8 KB & Base-3329 Introducer (0x0C)"]
        CTRL["PQC Rekey (0x03/0x04), Ratchet Resync (0x0E), Canary (0x0B), Key Revocation (0x0F)"]
    end

    subgraph Traffic_Shaping ["3. Poisson WFQ Shaping, Outbox & Stratified Polling"]
        WFQ["OutboundPoissonQueue (URGENT_CONTROL strict + 8-slot WFQ cycle)"]
        POISSON["PoissonTrafficGenerator (Exp(lambda) ticks + 0x0B Canary dummy substitution)"]
        OUTBOX["Durable dht_outbox + RepublishPolicy (15m/1h/90m) + BlindRepublishPool"]
        POLL["AdaptivePollingManager (4 States: 10s/1m/5m/15m, N_poll=8 + DecoyTargetPool)"]
        WFQ --> POISSON --> OUTBOX
    end

    subgraph Transport_Stack ["4. Dual-Stack Transport & Fail-Closed Tor"]
        DUAL["DualStackDhtClient (AUTO_FALLBACK, PRIORITY_ROUTED, DUAL_STACK_RACE)"]
        MAINLINE["Mainline BEP-44 UDP KRPC (ro=1, /24 & /48 bucketing, Adaptive K=8/16)"]
        LIBP2P["Libp2pKademliaTransport (/ipfs/kad/1.0.0, /pqchat/direct/1.0.0, Relay v2, AutoNAT)"]
        TOR["EmbeddedTorManager (Fail-Closed SOCKS5 / TorTcpTunnelClient)"]
        DUAL -->|"Primary / Fragmented Fallback"| MAINLINE
        DUAL -->|"Circuit-Breaker Failover / Direct Media Priority"| LIBP2P
        MAINLINE -.->|"When Tor Enabled"| TOR
        LIBP2P -.->|"When Tor Enabled"| TOR
    end

    subgraph Receipt_Storage ["5. Delivery Receipts, Tombstones & Hardware-Bound Storage"]
        ACK["CoverAckProtocol (900 B PQAC Delivery + PQRR 64-bit Read Bitmap)"]
        TOMB["Safe Tombstone (900 B CSPRNG overwrite at seq+1)"]
        ROOM["Room v21 MAGIC_ROW_BOUND_V2 (AES-256-GCM + StrongBox/TEE Keystore)"]
        DURESS["Duress PIN Wipe (deleteMasterKey -> DecoyNotesScreen)"]
        TELEM["Opt-In Local Research CSVs (9 Core Files) & Privacy-Preserving Export"]
    end

    SAS --> App_Payloads
    App_Payloads --> WFQ
    OUTBOX --> DUAL
    DUAL --> POLL
    POLL --> ACK
    POLL --> TOMB
    ACK --> WFQ
    TOMB --> WFQ
    POLL --> ROOM
    ROOM --> DURESS
    DUAL -.->|"Zero Plaintext / Zero Keys"| TELEM
```

---

### Feature-by-Feature Informational Flows

#### 1. Delivery Confirmations, Read Receipts (`PQAC`/`PQRR`) & Safe Tombstones
```mermaid
flowchart LR
    RX["Receive & Decrypt Frame (seq_i)"] --> BITMAP["Mark seq_i in 1024-bit SlidingWindowBitmap"]
    BITMAP --> ACKQ["Queue Cover ACK (PQAC) at Target_ACK"]
    USER_READ["User Views Chat (Optional)"] --> RR["Pack Read Window (PQRR: baseSeq + 64-bit bitmap)"]
    RR --> ACKQ
    ACKQ --> TX_ACK["Emit 900 B Noise-Indistinguishable ACK via Poisson WFQ"]
    TX_ACK --> TOMB["Sender / Receiver Overwrites Slot at seq+1 with 900 B CSPRNG Tombstone"]
```
*Every acknowledgement is AES-256-GCM encrypted at a symmetric $\text{Target}_{ACK}$ and padded to 900 bytes, piggybacking read receipts in unused padding and sanitizing consumed DHT slots at `seq + 1` with random noise.*

#### 2. Dual-Stack Transport, Automatic libp2p Fallback & Fail-Closed Tor
```mermaid
flowchart LR
    SEND["Outbound 900 B Frame + TransportPacketType"] --> MODE{"DualStackDhtClient Mode"}
    MODE -->|"AUTO_FALLBACK / DHT Primary"| ML["Mainline BEP-44 UDP KRPC (ro=1)"]
    ML -->|"Success"| OK["Delivered"]
    ML -->|"3 Failures -> Circuit Breaker"| LP["libp2p Kademlia (/ipfs/kad/1.0.0) + Circuit Relay v2"]
    MODE -->|"PRIORITY_ROUTED (Sketch / Voice)"| LP_DIR["Direct /pqchat/direct/1.0.0 Stream"]
    LP_DIR -->|"Timeout / No Peers"| FRAG["Fragmented Mainline DHT Fallback"]
    TOR_CHK{"Tor Enabled?"} -->|"Active"| TUN["EmbeddedTorManager SOCKS5 / TCP Tunnel"]
    TOR_CHK -->|"Degraded / Blocked"| DROP["Fail-Closed Drop (Zero Clearnet Leak)"]
    ML -.-> TOR_CHK
    LP -.-> TOR_CHK
```
*`DualStackDhtClient` isolates failures per backend via circuit breakers, lets small control/text traffic prefer Mainline BEP-44 while routing direct vector sketches and voice streams over libp2p first, and blocks clearnet UDP completely if Tor fails.*

#### 3. Decentralized Group Chat (`0x06`), Sealed Invites (`0x0D`) & Epoch Rekeying
```mermaid
flowchart LR
    INV["Creator Sends 0x06 INVITE (over 1-on-1) or 0x0D Sealed Invite (Zero Member List)"] --> DERIVE["Derive Per-Recipient Slot: HKDF(myChainKeyOut, groupId || counter || memberId)"]
    DERIVE --> AAD["Pack 900 B AEAD (AAD = Target || GroupID || SenderMemberID)"]
    AAD --> FAN["OutboundPoissonQueue.enqueueInterleaved (Spaced with Dummy Cover)"]
    FAN --> ROTATE{"Counter mod 50 == 0 or Member Leave?"}
    ROTATE -->|"Yes"| REKEY["Rotate Sender Key (epoch+1), Exclude Departed Member, Broadcast 0x06 REKEY"]
```
*Each group recipient receives frames at a mathematically independent DHT address (`deriveGroupRecipientSlot`), preventing observers from correlating group co-members while automatically restoring forward and post-compromise secrecy every 50 messages or upon member departure.*

#### 4. Single-Frame Cryptographic Group Polls (`0x0A`)
```mermaid
flowchart LR
    CREATE["0x0A Subtype 0x01: Create Poll (pollId, expiration, flags, Q<=200B, 2..8 opts)"] --> FAN1["Per-Recipient Group Slots + Group AAD"]
    FAN1 --> VOTE["0x0A Subtype 0x02: Cast Vote (pollId, 8-bit options bitmask, timestamp)"]
    VOTE --> CLOSE["0x0A Subtype 0x03: Close Poll (Creator Epoch Sign-Off)"]
    CLOSE --> DB["Persist Encrypted in Room polls & poll_votes (MAGIC_ROW_BOUND_V2)"]
```
*Poll creation, 1-byte bitmask votes (single- or multi-choice), and creator close frames each fit inside a single 900-byte Group-AAD-authenticated frame and are persisted encrypted at rest.*

#### 5. Emoji Reactions (`0x07`), Micro-Replies (`0x5250`) & Ephemeral Self-Destruct (`MAGIC_EPHEMERAL`)
```mermaid
flowchart LR
    REPLY["Reply Selected -> Prepend 8 B MAGIC_REPLY (0x5250 || epoch || seqNum) to 0x02 / 0x09"] --> TX["900 B AEAD Frame"]
    REACT["Emoji Tap -> Pack 0x07 (targetSeqEpoch + authorBit, targetSeqNum, UTF-8<=64B)"] --> TX
    EPH["TTL > 0 -> Append 12 B MAGIC_EPHEMERAL (0x5051435F4550484DL || ttlSec)"] --> TX
    TX --> READ["Recipient Reads Message -> Start Encrypted expiresAtTimestamp Countdown"]
    READ --> WIPE["TTL Expired -> Wipe Content in Room + Write 900 B Tombstone"]
```
*Micro-replies and ephemeral timers reuse unused frame space with zero extra round-trips, while reaction frames disambiguate sender-authored vs recipient-authored targets via the MSB author bit on `targetSeqEpoch`.*

#### 6. Chunked PNG-8 Media, Reed–Solomon Erasure Coding (`0x05`) & Single-Frame Vector Sketches
```mermaid
flowchart LR
    IMG["Selected Image"] --> PNG8["Png8Compressor (256-Color Median-Cut Quantization)"]
    PNG8 --> RS{"AttachmentCoding Preset"}
    RS -->|"OFF"| RAW_CH["Split into 800 B Chunks (Type 0x05, <=256)"]
    RS -->|"2/3, 3/4, 3/5"| CODED["ErasureCodingEngine GF(256) Stripes + AttachmentBudget (256/att, 512/peer/24h)"]
    RAW_CH --> RESUME["Resumable PendingChunkTransferEntity + CodedAttachmentReceiver"]
    CODED --> RESUME
    SK["Hand-Drawn Sketch"] --> RDP["VectorSketchCodec (RDP + Nibble-Delta + Deflate <=600 B)"]
    RDP --> ONE["Single 900 B Type 0x02 Frame (pqsketch:v1:)"]
```
*Raster photos are quantized to indexed PNG-8 and optionally protected by systematic Cauchy Reed–Solomon coding over $\text{GF}(256)$, whereas hand-drawn illustrations compress into a single backwards-compatible `0x02` frame.*

#### 7. Push-to-Talk LPC-10 Micro-Voice Notes (`0x09`)
```mermaid
flowchart LR
    MIC["8 kHz Mono 16-bit PCM Audio"] --> VOC["VoiceCodec (7th-Order LPC-10, 4 B / 25 ms = 1280 bps)"]
    VOC --> SEG["Slice into 1-3 Segments (<=840 B/frame, <=15.75 s total, optional MAGIC_REPLY)"]
    SEG --> TX9["Type 0x09 Frames via Poisson WFQ / Direct libp2p Priority"]
    TX9 --> ASM["VoiceSegmentAssembler -> Out-of-Order Reassembly & VoicePlayer Playback"]
```
*Pure-Kotlin parametric speech coding compresses 15.75 seconds of audio into at most three 900-byte BEP-44 frames with zero native JNI libraries.*

#### 8. Periodic PQC Rekeying (`0x03`/`0x04`) & Ratchet Desync Recovery (`0x0E`)
```mermaid
flowchart LR
    CNT{"Counter_out mod 50 == 0?"} -->|"Yes"| OFFER["Send 0x03 Offer (832 B Hybrid pk_new, epoch+1); Store Encrypted sk_new"]
    OFFER --> RESP["Peer Encapsulates -> Injects SS_rekey into ChainKey_in + resyncRootKey; Sends 0x04"]
    RESP --> HEAL["Initiator Decapsulates -> Injects SS_rekey into ChainKey_out + resyncRootKey; Wipes sk_new"]
    DESYNC["Detected Gap / Lost State"] --> R0E["Send 0x0E Beacon at HKDF(resyncRootKey, PQChat.ResyncV2.Slot.Dir || epoch)"]
    R0E --> FF["Peer Verifies Epoch & Fast-Forwards Chain (<=512 steps) + Optional Hybrid Rekey"]
```
*Every 50 outgoing messages refreshes both the symmetric ratchet chain and the independent resync root via fresh `ML-KEM-512 + X25519` randomness; if packets are lost beyond the lookahead window, Type `0x0E` beacons restore synchronization without re-scanning QR codes.*

#### 9. Compressed Micro-Docs, Trusted Contact Introducer (`0x0C`) & Location Pins (`0x08`)
```mermaid
flowchart LR
    DOC["Markdown / Code Note (<=8 KB)"] --> DEF["Deflate Bounded (Zip-Bomb Guard) -> 0x0C Subtype 0x01"]
    FRIEND["Existing Contact QR (864 B)"] --> B3329["Base-3329 Radix Pack (512 Coeffs -> 749 B + 96 B Tail = 845 B)"]
    B3329 --> INTRO["0x0C Subtype 0x02 (QR-less Friend Introducer + <=11 B Name)"]
    GPS["Coordinates + Altitude + Accuracy + Note"] --> PIN["0x08 Location Pin (RFC 5870 geo: URI + Optional Ephemeral TTL)"]
```
*Subtype `0x0C/0x02` losslessly packs an 864-byte hybrid QR handshake into 845 bytes via radix-3329 polynomial compression so trusted peers can introduce two contacts in a single 900-byte encrypted frame.*

#### 10. Covert Safety Canary / Dead Man's Switch (`0x0B`) & Decentralized Key Revocation (`0x0F`)
```mermaid
flowchart LR
    TRIG{"Timeout / Duress / SOS"} --> SUB["Substitute Next Dummy Cover Slot in PoissonTrafficGenerator with 0x0B Canary"]
    SUB --> ZERO["Zero Additional UDP Packets & Zero Timing Signature"]
    COMP["Device Compromise / Key Loss"] --> OMK["Sign 0x0F Certificate with Offline Master Ed25519 Key (from Shamir Seed)"]
    OMK --> QUAR["Peers Verify Transcript & Epoch -> Fail-Closed Quarantine / Group Eviction + Rekey"]
```
*Safety Canaries ride inside scheduled dummy-cover ticks without altering packet cadence, while Type `0x0F` revocations cryptographically isolate compromised devices until a fresh QR pairing completes.*

#### 11. Duress PIN Hardware Wipe, Shamir (`PQSS`) & Steganographic (`PQBK`) Offline Backup
```mermaid
flowchart LR
    SEED["32 B Master Identity Seed"] --> SSS["ShamirSecretSharing GF(256) -> 2-of-3 PQCHAT-SSS-V1 QR Shares"]
    SEED --> STEGO["StegoIdentityBackup (PBKDF2-HMAC-SHA512 210k + AES-GCM + Deflate) -> PQBK PNG-8"]
    DURESS_PIN["User Enters Duress PIN"] --> WIPE["KeystoreCrypto.deleteMasterKey() + Zero RAM Caches"]
    WIPE --> DECOY["Launch DecoyNotesScreen (SQLite Ciphertexts Unrecoverable P < 2^-256)"]
```
*Offline backups remain completely detached from the DHT, while entering the Duress PIN destroys the hardware Keystore master key and seamlessly transitions to an innocuous decoy notes app.*

#### 12. Adaptive 4-State Lifecycle, Doze Coalescing & Blind Cooperative Republishing
```mermaid
flowchart LR
    LIFE["PollingLifecycleCoordinator (ProcessLifecycleOwner + ScreenStateReceiver)"] --> SM{"Deterministic State"}
    SM -->|"Screen ON + Chat Open"| FG["FOREGROUND_CHAT (10 s +-30% + Poisson Keepalive)"]
    SM -->|"Screen ON + App Open"| ACT["APP_ACTIVE_OTHER (60 s +-30%)"]
    SM -->|"Screen ON + Background"| BG["BACKGROUND_IDLE (5 m + AlarmManager)"]
    SM -->|"Screen OFF / Locked"| DOZE["DOZE_SLEEP (15 m AlarmManager + PollingWorker dataSync FGS + Coalesced Poisson)"]
    OUT["Pending Unacked Messages"] --> REP["RepublishWorker (75 m +-15 m) & BlindRepublishPool (50-entry 2h LRU)"]
```
*A deterministic state machine balances latency and battery across Android 12+ Cached App Freezer and Android 15 `dataSync` FGS limits, while `BlindRepublishPool` lets peers cooperatively refresh third-party 900-byte records without knowing their contents or participants.*

Detailed message layouts, frame headers, and serialization rules are specified in [`docs/PROTOCOL.md`](docs/PROTOCOL.md). The security assumptions and adversary capabilities are analyzed in [`docs/threat_model.md`](docs/threat_model.md).

---

## 📐 Formal Verification (ProVerif)

The core cryptographic protocol is formally verified using **[ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/)** symbolic protocol analyzer. All verification scripts and proof models are unified in the [`docs/formal/`](docs/formal/) directory.

The formal suite encompasses dual-defense **Hybrid KEM (ML-KEM-512 + X25519)**, **Anti-Grinding SAS**, **Dual Unidirectional Chains**, **900-byte CSPRNG safe tombstones & Blind Republishing**, **Decentralized Post-Quantum Group Messaging**, **Micro-Payload AAD Binding**, **Public BEP-44 Reachability**, **Negative Control Falsification**, and **Duress Wipe Irreversibility** (62 queries verified across 10 models):

| Property | Model File | Verified Security Guarantee | Status |
| --- | --- | --- | --- |
| **Unified Protocol** | `pqchat_protocol.pv` | MasterKey, dual chains, AAD payloads, SAS, `0x07`/`0x08`/`0x0C`/`0x0E`, Cover-ACK `PQRR`, Micro-Reply `0x5250` | `RESULT: True` (25/25) |
| **Secrecy & Confirmation** | `pqchat_secrecy.pv` | Payload secrecy & injective mutual authentication under Hybrid KEM | `RESULT: True` (5/5) |
| **Forward Secrecy** | `pqchat_forward_secrecy.pv` | Past messages protected upon ratchet state compromise in RAM | `RESULT: True` (2/2) |
| **Post-Compromise (PCS)** | `pqchat_post_compromise.pv` | Session recovery & self-healing after breach via Hybrid KEM rekey | `RESULT: True` (2/2) |
| **Replay Protection** | `pqchat_replay.pv` | Injective packet correspondences & safe tombstone slot invalidation | `RESULT: True` (2/2) |
| **Unlinkability & Tombstones** | `pqchat_unlinkability.pv` | Target/NodeID unlinkability & 900B real/cover/blind-republish/tombstone equivalence | `RESULT: True` (1/1) |
| **Group Protocol & PCS/FS** | `pqchat_group_protocol.pv` | Group sender keys distribution, AAD binding, and group PCS/FS on member leave | `RESULT: True` (4/4) |
| **Duress Wipe & Row Binding** | `pqchat_duress_wipe.pv` | Irreversibility of key erasure, decoy mode, SQLite row/column swap resistance (`messages`, `polls`, `poll_votes`) | `RESULT: True` (12/12) |
| **Public BEP-44 & Reachability** | `pqchat_dht_public_ops_and_reachability.pv` | Public BEP-44 `get`/`put`, group & `0x0E` resync, plus reachability sanity checks | `RESULT: True` (8/8) |
| **Negative Control Model** | `pqchat_control_weakened_assumption.pv` | Weakened `pk == expected_pk` falsification proving model non-vacuity | `RESULT: True` (1/1) |

To reproduce the formal verification suite locally:

```bash
bash docs/formal/run_verification.sh
```

---

## 🧪 Testing & Fuzzing

The repository maintains an extensive test suite exceeding standard unit testing:

* **Known Answer Tests (KAT)**: Validates ML-KEM-512 against official NIST test vectors (`MlKemKatAndUniquenessTest.kt`).
* **Security & Parser Fuzzing**: Continuous fuzzing powered by **Jazzer** targeting KRPC message parsing and Bencode decoders (`JazzerFuzzTest.kt`, `BencodeSecurityTest.kt`).
* **Traffic Threat Statistical Tests**: Monte-Carlo simulations testing statistical indistinguishability of cover traffic (`TrafficThreatModelStatisticalTest.kt`).
* **DHT Integration Tests**: Real-world loopback and remote DHT persistence verification (`RealBep44RemoteIntegrationTest.kt`, `tools/dht_harness/`).
* **Language Unification Linter**: Strict CI verification ensuring 100% English codebase with 0 unauthorized characters (`scripts/check_language_unification.py`).

Run unit and integration tests:

```bash
./gradlew testDebugUnitTest
```

---

## 📊 Empirical Benchmarks & Simulation

The repo includes reproducible Python test harnesses and threat simulators to evaluate battery, bandwidth, and latency trade-offs:

* **Loopback DHT Measurement**: Real packet retention and latency charts generated under [`docs/dht_retention_report.md`](docs/dht_retention_report.md).
* **Threat Simulator**: Simulates deanonymization probability against adversary nodes under varying cover-traffic rates (`tools/threat_sim/threat_simulator.py`).
* **150-Node Isolated Kademlia Testbed**: Cluster testing environment for measuring real-traffic correlation resistance (`tools/testbed/testbed_runner.py`).

```bash
# Run the simulation suite
cd tools/threat_sim
pip install -r requirements.txt
python threat_simulator.py
```

### Academic Research Telemetry Architecture

* **Local-First, Opt-In Telemetry (`ResearchTelemetryManager.kt`)**: Disabled by default; stores zero message plaintext, zero cryptographic keys, and only 8-character target prefixes. Records empirical survival, traffic intervals, resource snapshots (`AndroidResourceProfiler.kt`), and dual-stack benchmarks into **9 core CSV files** (`CORE_RESEARCH_CSV_FILENAMES`):
  1. `research_telemetry_master.csv`
  2. `research_packet_events.csv`
  3. `research_ttl_samples.csv`
  4. `research_republish_analysis.csv`
  5. `research_resource_profile.csv`
  6. `research_group_events.csv`
  7. `research_traffic_intervals.csv`
  8. `research_kademlia_convergence.csv`
  9. `research_adversarial_events.csv`
  alongside optional transport benchmark/calibration CSVs and JSON manifests (`session_manifest.json`, `dht_retention_stats.json`, `libp2p_correlation_logs.json`), packaged into an AES-256 passphrase-encrypted `blinded_private_dht_experiment.zip` archive.
* **Privacy-Preserving Export & Cloud Sync (`PrivacyPreservingResearchExport.kt`, `FirebaseResearchSync.kt`)**: Exports strictly coarse latency/offline histograms, delivery totals, and resource averages (enforcing `FORBIDDEN_EXPORT_FIELDS` against target/group/message prefixes and exact wall-clock timestamps), with optional Wi-Fi-only Firebase Firestore batch sync.
* **Statistical & LaTeX Pipeline (`tools/research_analyzer.py`)**: Reassembles exported bundles, verifies SHA-256 manifests, and computes Kaplan-Meier survival curves, Anderson-Darling / Kolmogorov-Smirnov / KL-divergence tests against $\text{Exp}(\lambda)$, Group Masking Coefficients, and publication-ready LaTeX booktabs tables and plots.

---

## 📂 Repository Layout

```text
PQChat.DHT/
├── .github/workflows/       # CI: commit_tests.yml, dht_retention_24h.yml, docs.yml,
│                            #     formal_verification.yml, libp2p_interop.yml, nightly.yml, release.yml
├── app/
│   └── src/
│       ├── main/java/org/pqchat/dht/
│       │   ├── crypto/      # ML-KEM, Hybrid KEM, Ed25519, AES-GCM, HKDF, Shamir, Keystore
│       │   ├── data/        # Room v21 Database, Repositories, Settings & Attachment Coding
│       │   ├── dht/         # BEP 44 client, Kademlia leaf node, KRPC, Bencode
│       │   ├── media/       # PNG-8 quantizer & stego, VectorSketchCodec, LPC-10 voice/
│       │   ├── network/     # tor/ (Embedded Tor & SOCKS5) + transport/ (Dual-Stack & libp2p)
│       │   ├── protocol/    # Handshake, Ratchet chains, Chunking, RS Erasure, Cover ACKs, Revocation
│       │   ├── research/    # ResearchTelemetryManager, PrivacyPreservingExport, Firebase sync
│       │   ├── service/     # Lifecycle coordinator, Alarm receivers, ChatHeadService
│       │   ├── traffic/     # Poisson generator, Outbound WFQ, Decoy pools, Workers
│       │   └── ui/          # Compose screens (Chat, Contacts, DecoyNotes, Export), ViewModels
│       └── test/java/       # KAT tests, Jazzer fuzzing, Interop, Concurrency & Property tests
├── docs/                    # Technical documentation, PROTOCOL.md, Threat Model
│   ├── android_lifecycle_background_execution.md # Lifecycle state machine & Doze
│   ├── formal/              # ProVerif formal verification models (.pv), verify_lemmas.py & scripts
│   ├── measurements/        # Loopback CSVs, blinded private-DHT report & methodology
│   └── dht_retention_report.md # Experimental retention metrics & analysis
├── scripts/                 # check_language_unification.py, audit_logcat_security.py,
│                            # generate_changelog.py, verify_release_apk.py, requirements-docs.txt
└── tools/
    ├── dht_harness/         # P2P loopback benchmarking scripts & live 24h retention CLI
    ├── libp2p_interop/      # Independent Go go-libp2p interop bootstrap peer
    ├── testbed/             # 150-node isolated Kademlia cluster & blinded experiment runner
    ├── threat_sim/          # Python Monte-Carlo anonymity & erasure recovery simulators
    ├── research_analyzer.py # Statistical thesis analyzer, Kaplan-Meier & LaTeX table generator
    ├── republish_study.py   # Offline-interval republishing trade-off evaluator
    └── e2e_emulator_orchestrator.py # Multi-device Android emulator orchestrator
```

### GitHub Actions CI Workflows

| Workflow | Trigger | Purpose |
| :--- | :--- | :--- |
| `commit_tests.yml` | Push / PR / Dispatch | Fast unit tests, lint, Dual-Stack/libp2p check, English linter, Room schema check, emulator UI Automator & E2E |
| `dht_retention_24h.yml` | Hourly cron (`0 * * * *`) | Live BitTorrent Mainline DHT 24h retention probe (`N=300`) stored on `metrics-retention` |
| `docs.yml` | Push / PR on code/docs config | Builds Kotlin (`Dokka 2.3.0`) & Python (`pydoctor`) API HTML portal and uploads artifacts |
| `formal_verification.yml` | Push / PR / Dispatch | Builds/caches ProVerif 2.05 and verifies all 10 models (62/62 queries) |
| `libp2p_interop.yml` | Push / PR on `network/**` | Spins up 2-node Go `go-libp2p` cluster and runs Android interop & Tor fail-closed tests |
| `nightly.yml` | Daily 22:00 UTC (`0 22 * * *`) | Full slow/statistical/remote DHT suites, 150-node testbed, Jazzer fuzzing, chaos E2E & nightly APK |
| `release.yml` | Manual `workflow_dispatch` | Signed APK build, cert & in-place upgrade verification (`verify_release_apk.py`), GitHub Release |

---

## 🚀 Building & Getting Started

### Prerequisites

* **JDK 17** installed for the build toolchain. Gradle can also run on JDK 21 when it can detect the JDK 17 installation.
* **Android SDK** (`compileSdk 37` with minor API level 2, `targetSdk 35`, `minSdk 26`)
* **Android Studio Ladybug** (2024.2+) or CLI Gradle
* **Python 3.11+** (for verification scripts and `pydoctor` API docs)

### Build & Documentation Instructions

```bash
# Clone the repository
git clone https://github.com/mppjuro/PQChat.DHT.git
cd PQChat.DHT

# Verify language unification
python scripts/check_language_unification.py

# Verify formal ProVerif models (62 queries across 10 models)
bash docs/formal/run_verification.sh

# Run unit tests and crypto KATs
./gradlew testDebugUnitTest

# Generate Kotlin (Dokka) & Python (pydoctor) API documentation
pip install -r scripts/requirements-docs.txt
./gradlew generateDocs

# Build the debug APK
./gradlew assembleDebug
```

The compiled APK will be available in `app/build/outputs/apk/debug/app-debug.apk`.

---

## 📜 Changelog & Releases

- **Changelog History:** A comprehensive list of introduced features, bug fixes, and changes is documented in [`CHANGELOG.md`](CHANGELOG.md).
- **Official Releases:** Visit [Releases](https://github.com/mppjuro/PQChat.DHT/releases) to download stable APK installation packages.
- **Nightly Builds:** The latest developer APK is built automatically every night and available under [Nightly Release](https://github.com/mppjuro/PQChat.DHT/releases/tag/nightly).

---

## 📄 License & Attribution

This project is licensed under the **GNU General Public License v3.0** (GPLv3) — see the [`LICENSE`](LICENSE) file for details.

### Academic Citation

If you utilize this work or its formal models in academic research, please cite:

```bibtex
@mastersthesis{pqchat_dht_2026,
  author       = {Miłosz Piórkowski},
  title        = {Decentralized P2P Mobile Messenger Resistant to Traffic Analysis Based on DHT and Post-Quantum Cryptography},
  school       = {Nicolaus Copernicus University in Toruń (UMK)},
  year         = {2026},
  note         = {GitHub: https://github.com/mppjuro/PQChat.DHT}
}
```
