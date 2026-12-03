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
    <img src="https://img.shields.io/badge/Verification-32_Lemmas_ProVerif_Verified-purple.svg" alt="ProVerif Verified" />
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
5. **Formal Verification**: Verified protocol invariants using **ProVerif 2.05+** symbolic analysis across 8 models and 32 security lemmas.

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
        WFQ[Outbound Poisson WFQ Queue 5 Priority Classes]
        DECOY_POOL[Decoy Target Pool & Blind Republish]
        COVER[Cover ACK Protocol in Noise]
    end

    subgraph Transport_Layer [Network & P2P Transport]
        TOR[Embedded Tor SOCKS5 Client]
        DHT[BEP 44 Leaf Node ro=1 & Monotonic seq]
        KRPC[Bencode / KRPC UDP Engine /24 Subnet Bucketing]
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
    COVER --> TOR
    COVER --> DHT
    DHT --> KRPC
```

---

## ✨ Key Features

### 1. Post-Quantum End-to-End Cryptography

* **Hybrid ML-KEM-512 + X25519 (FIPS 203 + RFC 7748)**: High-performance lattice-based key encapsulation mechanism paired with X25519 protecting against both classical and quantum adversaries (`MLKemEngine.kt`, `PqcEngine.kt`).
* **Hardware-Backed Identity & Master Key**: Ed25519 signing keys and AES-256-GCM master keys anchored in the Android hardware-backed Keystore with StrongBox HSM / Titan M prioritization (`KeystoreCrypto.kt`, `Ed25519Engine.kt`).
* **Dual Unidirectional Ratchet Chains**: Independent monotonically incremented chains for outbound and inbound tracks preventing state race conditions (`RatchetChain.kt`, `RekeyCoordinator.kt`).
* **Database Row/Column Binding (`MAGIC_ROW_BOUND_V2` = `0x52`)**: SQLite fields encrypted with AES-256-GCM with AAD bound to `table + "+" + id + "+" + column`, preventing row and column swap attacks.
* **Duress PIN & Hardware Wipe**: Entering an emergency PIN irrevocably purges the Keystore master key from hardware, rendering database ciphertexts permanent noise ($P < 2^{-256}$), and seamlessly displays `DecoyNotesScreen` for plausible deniability.

### 2. Decentralized BEP 44 DHT Transport

* **Zero Infrastructure**: Operates on the public BitTorrent Mainline DHT network with no central servers, relays, or STUN/TURN infrastructure.
* **Lightweight Client-Only Leaf Node (`ro=1`)**: Never routes third-party traffic or stores third-party blobs in RAM; strictly enforces read-only flag per BEP 43 (`DhtLeafNode.kt`, `DhtClient.kt`).
* **Monotonic Sequence Enforcement & Anti-Replay**: BEP 44 mutable sequence numbers strictly advance (`seq`), backed by 1024-bit sliding anti-replay bitmaps (`SlidingWindowBitmap.kt`).
* **Rigid 900 B Records & Safe Tombstones**: Every record is exactly 900 bytes (904 B in Bencode). Consumed message slots are overwritten with 900 B of pure CSPRNG noise (`BinaryFrameCodec.createTombstonePayload`), eliminating delivery acknowledgement timing leakage.

### 3. Traffic Analysis Countermeasures

* **Constant-Budget Stratified Polling ($N_{\text{poll}} = 8$)**: Every polling cycle queries exactly 8 DHT targets, using Weighted Fair Stratified Sampling when active tracks exceed 8, and padding with `DecoyTargetPool` decoys when fewer, preventing traffic volume side channels.
* **Weighted Fair Queuing (WFQ) Outbound Poisson Traffic**: 5 priority classes (`DIRECT_TEXT`, `DIRECT_ACK`, `GROUP_TEXT`, `IMAGE_CHUNK`, `COVER_DUMMY`) scheduled over a deterministic 8-slot frame `[DIRECT, GROUP, DIRECT, GROUP, DIRECT, IMAGE, DIRECT, COVER]` via `OutboundPoissonQueue.kt`.
* **Cover ACKs Concealed in Noise**: Acknowledgments transmitted at symmetrical $\text{Target}_{ACK}$ concealed within 900 B noise records (`CoverAckProtocol.kt`).
* **Adaptive Polling Lifecycle**: Centralized state coordinator (`PollingLifecycleCoordinator.kt`) dynamically switches between 10s, 1m, 5m, and 15m intervals across Android Doze and Cached App Freezer states.

### 4. Anonymity, Media & Steganography

* **Handshake Steganography (`Png8Compressor.kt`)**: In-flight steganographic embedding of QR handshake material into 8-bit indexed PNG palettes (`STEG_MAGIC = "PQST"`, CRC32).
* **Embedded Tor Routing**: Built-in Tor daemon and SOCKS5 proxy factory (`EmbeddedTorManager.kt`, `TorSocketFactory.kt`).
* **Chunked Binary Transfers**: Reliable binary file slicing and transfer protocol for compressed images (`ChunkingEngine.kt`, Type `0x05`).

### 5. Micro-Payloads & Ephemeral Communications

* **Message Reactions (Type `0x07`)**: Compact emoji reaction frames bound to target message epoch and sequence number (`TYPE_REACTION`).
* **Location Pins & Safety Status (Type `0x08`)**: Latitude, longitude, altitude, accuracy, and emergency status notes (`TYPE_LOCATION_PIN`).
* **Ephemeral Self-Destructing Messages (`MAGIC_EPHEMERAL`)**: Overhead-free self-destructing message header (`0x5051435F4550484DL`) with configurable TTL in seconds.

### 6. Decentralized Post-Quantum Group Messaging (Sender Keys over BEP 44)

* **Metadata-Free Group Addressing (`deriveGroupRecipientSlot`)**: For each broadcast, the sender derives unique recipient slots:
  $$\text{Target}_{slot} = \text{RatchetChain.deriveGroupRecipientSlot}(ChainKey, Counter, GroupID, RecipientMemberID)$$
  eliminating Group Follower Correlation and preventing eavesdroppers from discovering group membership.
* **AAD Context Binding**: Group payloads bound to $\text{AAD} = \text{Target} \parallel GroupID \parallel SenderMemberID$.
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

The formal suite encompasses dual-defense **Hybrid KEM (ML-KEM-512 + X25519)**, **Anti-Grinding SAS**, **Dual Unidirectional Chains**, **900-byte CSPRNG safe tombstones**, **Decentralized Post-Quantum Group Messaging**, **Micro-Payload AAD Binding**, and **Duress Wipe Irreversibility** (32 lemmas verified across 8 models):

| Property | Model File | Verified Security Guarantee | Status |
| --- | --- | --- | --- |
| **Unified Protocol** | `pqchat_protocol.pv` | MasterKey, dual chain keys, AAD-bound payloads, SAS binding, micro-payloads (0x07, 0x08) | `RESULT: True` (12/12) |
| **Secrecy & Confirmation** | `pqchat_secrecy.pv` | Payload secrecy & injective mutual authentication under Hybrid KEM | `RESULT: True` (5/5) |
| **Forward Secrecy** | `pqchat_forward_secrecy.pv` | Past messages protected upon ratchet state compromise in RAM | `RESULT: True` (2/2) |
| **Post-Compromise (PCS)** | `pqchat_post_compromise.pv` | Session recovery & self-healing after breach via Hybrid KEM rekey | `RESULT: True` (2/2) |
| **Replay Protection** | `pqchat_replay.pv` | Injective packet correspondences & safe tombstone slot invalidation | `RESULT: True` (2/2) |
| **Unlinkability & Tombstones** | `pqchat_unlinkability.pv` | Target unlinkability (diff-equivalence) & 900B tombstone indistinguishability | `RESULT: True` (1/1) |
| **Group Protocol & PCS/FS** | `pqchat_group_protocol.pv` | Group sender keys distribution, AAD binding, and group PCS/FS on member leave | `RESULT: True` (4/4) |
| **Duress Wipe & Row Binding** | `pqchat_duress_wipe.pv` | Irreversibility of master key erasure, decoy transition, and SQLite row/column swap resistance | `RESULT: True` (4/4) |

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

---

## 📂 Repository Layout

```text
PQChat.DHT/
├── .github/workflows/       # CI: commit_tests.yml, nightly.yml, formal_verification.yml
├── app/
│   └── src/
│       ├── main/java/org/pqchat/dht/
│       │   ├── crypto/      # ML-KEM, Ed25519, AES-GCM, HKDF, Keystore wrappers
│       │   ├── data/        # Room Database, Repositories, Preferences
│       │   ├── dht/         # BEP 44 client, Kademlia leaf node, KRPC, Bencode
│       │   ├── media/       # PNG-8 quantizer, compressor & steganography
│       │   ├── network/tor/ # Embedded Tor daemon & SOCKS5 socket factory
│       │   ├── protocol/    # Handshake, Ratchet chains, Chunking, Cover ACKs
│       │   ├── research/    # Research telemetry, Firebase sync, TTL sampling
│       │   ├── service/     # Lifecycle coordinator, Alarm receivers, WorkManager
│       │   ├── traffic/     # Poisson generator, Outbound WFQ, Decoy pools
│       │   └── ui/          # Compose screens (Chat, Contacts, DecoyNotes), ViewModels
│       └── test/java/       # KAT tests, Jazzer fuzzing, Concurrency & Property tests
├── docs/                    # Technical documentation, PROTOCOL.md, Threat Model
│   ├── android_lifecycle_background_execution.md # Lifecycle state machine & Doze
│   ├── formal/              # ProVerif formal verification models (.pv) & scripts
│   └── dht_retention_report.md # Experimental retention metrics & analysis
├── scripts/
│   └── check_language_unification.py # 100% English unified language checker
└── tools/
    ├── dht_harness/         # P2P loopback benchmarking scripts & raw CSV metrics
    ├── testbed/             # 150-node isolated Kademlia cluster testbed runner
    ├── threat_sim/          # Python Monte-Carlo anonymity vs. battery simulator
    └── e2e_emulator_orchestrator.py # Multi-device Android emulator orchestrator
```

---

## 🚀 Building & Getting Started

### Prerequisites

* **JDK 17** or **JDK 21**
* **Android SDK** (minSdk 26, targetSdk 34)
* **Android Studio Ladybug** (2024.2+) or CLI Gradle

### Build Instructions

```bash
# Clone the repository
git clone https://github.com/mppjuro/PQChat.DHT.git
cd PQChat.DHT

# Verify language unification
python scripts/check_language_unification.py

# Verify formal ProVerif models (32 lemmas)
bash docs/formal/run_verification.sh

# Run unit tests and crypto KATs
./gradlew testDebugUnitTest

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
