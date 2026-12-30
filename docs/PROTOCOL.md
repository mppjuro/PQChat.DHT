# PQChat.DHT Protocol Specification (v2.0)

[Overview](../README.md) · [Architecture](architecture.md) · **Protocol** · [Message flows](message_flows.md) · [Development](development.md) · [Verification](verification.md) · [Research](research.md) · [License](../LICENSE)

This specification describes PQChat.DHT pairing, framing and delivery across Mainline BEP-44 and libp2p. The [threat model](threat_model.md) describes the scope of its security claims.

---

## 1. System Architecture and Threat Model

### 1.1. Core Architectural Pillars
1. **Account-free messaging.** The app exchanges messages without a central directory, user accounts or push notification brokers.
2. **Mainline leaf node.** The app issues read-only KRPC queries and uses Mainline nodes to store mutable values. The separately configured libp2p backend supports direct streams and relayed connections.
3. **Ephemeral buffer.** Storage lifetime depends on the network and republishing. The app's pending-message deadline does not guarantee availability at a public DHT node.
4. **Hybrid cryptography.** ML-KEM-512 and X25519 are combined during pairing and rekeying.
5. **Traffic shaping.** Constant-budget stratified polling and optional Poisson scheduling with weighted queueing reduce timing and volume signals. Observed traffic remains subject to correlation.

### 1.2. Cryptographic Assumptions & Security Model (Security Assumptions)

> [!IMPORTANT]
> **Assumption 1: Public Seed in QR Code ($Seed_{init}$ is Public)**
> The QR code or steganographic PNG8 image presented during out-of-band pairing (Handshake) contains:
> $$QR = pk_A \ (832\text{ B}) \parallel Seed_{init} \ (32\text{ B}) \quad (\text{total } 864\text{ bytes})$$
> The protocol **does not assume confidentiality** of the QR code against physical observers (e.g., shoulder surfing or surveillance cameras).
> * $Seed_{init}$ is used exclusively for one-time deterministic derivation of the DHT rendezvous point:
>   $$EdSeed_{hs} = \text{HKDF-Derive}(\text{null}, Seed_{init}, \text{"hs\_ed25519"}, 32), \quad pk_{hs} = \text{Ed25519}(EdSeed_{hs}).publicKey, \quad \text{Target}_0 = \text{SHA-1}(pk_{hs})$$
>   as well as for transcript binding and collision avoidance.
> * Even if an adversary learns $pk_A$ and $Seed_{init}$, **they cannot decrypt messages or determine the shared secret**, because secrecy relies strictly on the hardness of ML-KEM-512 (Module Learning With Errors — M-LWE) and X25519 ECDH (Discrete Logarithm Problem).
> * Man-in-the-Middle attacks (tampering with DHT responses) are prevented by the **Key Confirmation Tag** and **Short Authentication String (SAS)**.

> [!WARNING]
> **Assumption 2: Ed25519 Signature in BEP 44 is Not Post-Quantum**
> The public BitTorrent DHT network (BEP 44 specification) requires each mutable record to be signed with Ed25519 public key $k$ ($32\text{ B}$) and signature ($64\text{ B}$).
> * In PQChat.DHT, the Ed25519 key is a **one-time, ephemeral transport token** derived from the current ratchet chain state ($EdSeed_i$).
> * Ed25519 **does not encrypt payloads and does not participate in shared secret negotiation**.
> * An adversary with access to a quantum computer (Shor's algorithm) could break the Ed25519 signature and overwrite the DHT record (Denial of Service or in-flight frame tampering), but **cannot break payload encryption (ML-KEM + AES-256-GCM)**. Any tampered frames are immediately discarded by the recipient due to AEAD tag verification failure.

---

## 2. Rendezvous Phase and Handshake

Alice presents a pairing QR code or PNG. Bob encapsulates the shared secret and publishes the rendezvous record. Alice retrieves it, verifies it, and both contacts compare the SAS. See [pairing and authenticated text](message_flows.md#pairing-and-authenticated-text) for the sequence diagram.

```
       Alice                                                  Bob
  (Displays QR/PNG8)                                     (Scans QR/PNG8)
         |                                                    |
  1. Generates (pk_A, sk_A)                                   |
     Seed_init <- CSPRNG(32)                                  |
     EdSeed_hs = HKDF(null, Seed_init, "hs_ed25519", 32)      |
     Target_0 = SHA-1(Ed25519(EdSeed_hs).pk)                  |
     Presents QR / PNG8: pk_A || Seed_init                    |
         | ---------------- Scan QR / PNG8 (OOB) ------------>|
         |                                                    |
         |                                            2. Encapsulate(pk_A) -> (SS_init, ct_B)
         |                                               Generates salt (24 B)
         |                                               Transcript = pk_A || ct_B || Seed_init || salt
         |                                               Commitment = SHA-256("PQChat_AntiGrind_v2" || Seed_init || Transcript)
         |                                               PRK = HKDF-Extract(salt, SS_init)
         |                                               MasterKey = HKDF-Expand(PRK, label || SHA-512(Transcript), 64)
         |                                               ConfirmTag = HKDF-Expand(MasterKey, "KeyConfirmationBob", 32)
         |                                               SAS = HKDF-Expand(MasterKey, "PQChat_SAS_v2_AntiGrind" || Commitment, 8)
         |                                               Builds Type 0x01 frame (ct_B, salt, ConfirmTag)
         |                                               DHT putMutable(Target_0, Frame_0x01, sk_Ed)
         | <================= DHT PUT/GET (Target_0) ======== |
         |
  3. DHT GET(Target_0) -> Receives Type 0x01 frame
     Decapsulate(sk_A, ct_B) -> SS_init
     Transcript = pk_A || ct_B || Seed_init || salt
     Commitment = SHA-256("PQChat_AntiGrind_v2" || Seed_init || Transcript)
     PRK = HKDF-Extract(salt, SS_init)
     MasterKey = HKDF-Expand(PRK, label || SHA-512(Transcript), 64)
     Verify ConfirmTag == computeConfirmationTag(MasterKey)
     [FAIL -> keep sk_A, continue awaiting valid frame]
     [SUCCESS -> zero sk_A, derive chains, SAS = computeSas(MasterKey, Commitment)]
```

### 2.1. Step 1 (Alice): Initialization and QR / Steganography Presentation
1. Keypair Generation: $(pk_A, sk_A) \leftarrow \text{Hybrid-KEM.KeyGen}()$ (832 B public key: 800 B ML-KEM-512 + 32 B X25519).
2. Random Seed Generation: $Seed_{init} \leftarrow \text{CSPRNG}(32\text{ bytes})$.
3. Rendezvous Address Derivation ($Target_0$):
   $$EdSeed_{hs} = \text{HKDF-Derive}(\text{null}, Seed_{init}, \text{"hs\_ed25519"}, 32)$$
   $$pk_{hs} = \text{Ed25519.KeyGen}(EdSeed_{hs}).publicKey$$
   $$Target_0 = \text{SHA-1}(pk_{hs})$$
4. Payload Presentation (strict 864 bytes size):
   $$Payload_{raw} = pk_A \ (832\text{ B}) \parallel Seed_{init} \ (32\text{ B})$$
   Presented either as a dense QR code or embedded into an innocent-looking 256-color PNG8 image via median-cut color quantization steganography.

### 2.2. Step 2 (Bob): Scanning, Encapsulation, and BEP 44 Publication
1. Unpacking: Extract $pk_A$ and $Seed_{init}$ from QR code or PNG8 stego image.
2. Hybrid Secret Encapsulation:
   $$(SS_{init}, ct_B) \leftarrow \text{Hybrid-KEM.Encapsulate}(pk_A)$$
   where $SS_{init} \in \{0,1\}^{256}$, $ct_B \in \{0,1\}^{6400}$ ($800\text{ bytes}$: 768 B ML-KEM + 32 B X25519 eph pk).
3. 24-Byte Cryptographic Salt Generation: $salt \leftarrow \text{CSPRNG}(24\text{ B})$.
4. Transcript Binding:
   $$Transcript = pk_A \parallel ct_B \parallel Seed_{init} \parallel salt \quad (1688\text{ bytes})$$
   $$TranscriptHash = \text{SHA-512}(Transcript) \quad (64\text{ bytes})$$
5. Master Key Derivation ($MasterKey$):
   $$PRK = \text{HKDF-Extract}(salt, SS_{init})$$
   $$MasterKey = \text{HKDF-Expand}(PRK, \text{"PQChat\_MasterKey\_Transcript"} \parallel TranscriptHash, 64)$$
6. Key Confirmation Tag Computation:
   $$ConfirmTag = \text{HKDF-Expand}(MasterKey, \text{"KeyConfirmationBob"}, 32)$$
7. Greeting Frame Transport Key Derivation:
   $$k_{hs} = \text{HKDF-Derive}(null, Seed_{init}, \text{"hs\_enc"}, 32)$$
   $$EdSeed_{hs} = \text{HKDF-Derive}(null, Seed_{init}, \text{"hs\_ed25519"}, 32)$$
8. Internal Payload Assembly (Type `0x01` — Handshake Finalize):
   * Header (13 B): $MsgType = 0x01$, $SeqNum = 0$, $AckNum = 0$, $TimestampUTC$.
   * $ct_B$ (800 B).
   * $salt$ (24 B).
   * $ConfirmTag$ (32 B).
   * CSPRNG Padding (3 B).
   AEAD encryption with key $k_{hs}$ and $\text{AAD} = Target_0 \parallel \text{"BobToAlice"}$.
9. Publication to DHT via `putMutable` at $Target_0$ signed with $EdSeed_{hs}$.
10. Unidirectional Chains and SAS Derivation:
    $$ChainKey_{A \to B} = \text{HKDF-Expand}(MasterKey, \text{"AliceToBob"}, 64)$$
    $$ChainKey_{B \to A} = \text{HKDF-Expand}(MasterKey, \text{"BobToAlice"}, 64)$$
    $$Commitment = \text{SHA-256}(\text{"PQChat\_AntiGrind\_v2"} \parallel Seed_{init} \parallel Transcript)$$
    $$SAS = \text{computeSas}(MasterKey, Commitment)$$

### 2.3. Step 3 (Alice): Retrieval from DHT, Decryption, and Verification
1. Alice periodically polls DHT at target address $Target_0$.
2. Upon receiving the packet, she decrypts the frame with key $k_{hs}$ and $\text{AAD} = Target_0 \parallel \text{"BobToAlice"}$.
3. Decapsulates the hybrid secret:
   $$SS_{init} \leftarrow \text{Hybrid-KEM.Decapsulate}(sk_A, ct_B)$$
4. Reconstructs $Transcript$, computes $TranscriptHash$, $PRK$, and $MasterKey$.
5. Verifies $ConfirmTag$ in constant time (`MessageDigest.isEqual`):
   * **Mismatch:** authenticity failure (e.g. invalid ciphertext or attack attempt). Alice **does not destroy** $sk_A$, remaining able to await Bob's genuine frame.
   * **Match Confirmed:** Alice immediately zeroes private key memory $sk_A$ (ML-KEM and X25519), initializes chains $ChainKey_{A \to B}$, $ChainKey_{B \to A}$, and computes an identical $SAS$ code.

---

## 3. Hardened SAS (Short Authentication String) with Anti-Grinding Commitment

### 3.1. Grinding Attack Threat
In classical 6-digit SAS codes ($10^6$ combinations), an active attacker eavesdropping on the QR code could manipulate their own contribution (KEM ciphertext or $salt$), performing an average of $5 \cdot 10^5$ offline hashing trials to induce a collision in the SAS code verified by victims.

### 3.2. Anti-Grinding Commitment
PQChat.DHT implements a cryptographic commitment bound to the complete transcript and initiator seed:
$$Commitment = \text{SHA-256}(\text{"PQChat\_AntiGrind\_v2"} \parallel Seed_{init} \parallel Transcript)$$

### 3.3. 8-Digit SAS Code Derivation
The SAS code is derived from $MasterKey$ and $Commitment$ using label `PQChat_SAS_v2_AntiGrind`:
$$\text{Entropy}_{SAS} = \text{HKDF-Expand}(MasterKey, \text{"PQChat\_SAS\_v2\_AntiGrind"} \parallel Commitment, 8)$$
The entropy bits are divided into two 4-digit groups modulo 10000:
$$Part_1 = (\text{Uint32BE}(\text{Entropy}_{SAS}[0..3]) \ \& \ \text{0x7FFFFFFF}) \pmod{10000}$$
$$Part_2 = (\text{Uint32BE}(\text{Entropy}_{SAS}[4..7]) \ \& \ \text{0x7FFFFFFF}) \pmod{10000}$$
$$SAS = \text{format}(\text{"%04d-%04d"}, Part_1, Part_2)$$
* **Search Space:** $10^8$ (100 million combinations, ~26.6 bits of entropy).
* **Commitment Property:** Any tampering with $pk_A$, $ct_B$, $Seed_{init}$, or $salt$ alters both $MasterKey$ and $Commitment$, producing a completely divergent SAS code.
* **UI Verification:** Users view the SAS code in `HandshakeScreen` and `ChatScreen` and can mark the contact as `isVerified = true` with a single tap.

---

## 4. Deterministic Track Separation (Dual Unidirectional Chains)

Communication between two contacts is governed by two completely disjoint, unidirectional ratchet chains:

1. **Track $A \to B$ (Alice to Bob):**
   * Initial state: $ChainKey_{A \to B}$.
   * Alice increments her $Counter_{out}$.
   * Bob increments his $Counter_{in}$.
2. **Track $B \to A$ (Bob to Alice):**
   * Initial state: $ChainKey_{B \to A}$.
   * Bob increments his $Counter_{out}$.
   * Alice increments her $Counter_{in}$.

Sending a message in one direction **never** consumes keys or alters sequence counters in the reverse track. This avoids deadlocks and state desynchronization in asynchronous DHT environments.

---

## 5. Ephemeral Address Hopping (Key Hopping)

For each consecutive message $i$ in a given track:

1. 128 bytes of entropy are expanded:
   $$Entropy_i = \text{HKDF-Expand}(ChainKey^i, \text{"step"} \parallel \text{Uint32BE}(i), 128)$$
2. Entropy Partitioning:
   * **Bytes 0–31 (32 B):** $MsgKey_i$ — AES-256 symmetric key for message payload encryption.
   * **Bytes 32–63 (32 B):** $EdSeed_i$ — one-time seed for the ephemeral Ed25519 keypair $(pk_i^{Ed}, sk_i^{Ed})$ required by BEP 44.
   * **Bytes 64–127 (64 B):** $ChainKey^{i+1}$ — updated chain key state for the subsequent message.
3. Target Address Derivation in DHT:
   $$Target_i = \text{SHA-1}(pk_i^{Ed})$$
4. Secure Memory Erasure: Upon completion, byte arrays containing $Entropy_i$, $EdSeed_i$, and $MsgKey_i$ are immediately cleared (`fill(0)`).

Consequently, address $Target_i$ is pseudorandom to outside observers and known strictly to the sender and recipient possessing $ChainKey^i$.

---

## 6. Post-Quantum Rotation (Rekeying every 50 messages)

The direct ratchet schedules a fresh hybrid KEM rekey every 50 messages sent. Post-compromise recovery assumes the attacker no longer controls the endpoint and the fresh key exchange completes.

```
       Sender (Counter_out == 50k)                        Receiver
            |                                                 |
  1. Generates fresh Hybrid KEM pair                          |
     (pk_new, sk_new)                                         |
     Stores PendingOffer(epoch+1, sk_new)                     |
     Sends Type 0x03 packet (Rekey Offer: pk_new)             |
            | =================== DHT ======================> |
            |                                                 |
            |                                         2. Receives Type 0x03
            |                                            Encapsulate(pk_new) -> (SS_rekey, ct_rekey)
            |                                            Injects SS_rekey into input chain:
            |                                            ChainKey_in <- HKDF-Extract(ChainKey_in, SS_rekey)
            |                                            Sends Type 0x04 packet (ct_rekey) in return track
            | <================== DHT ======================= |
            |
  3. Receives Type 0x04 in return track
     Decapsulate(sk_new, ct_rekey) -> SS_rekey
     ChainKey_out <- HKDF-Extract(ChainKey_out, SS_rekey)
     Retires and zeroes sk_new
     Increments rekeyEpoch
```

### 6.1. Type 0x03: PQC Rekey Offer
When $Counter_{out} > 0$ and $Counter_{out} \equiv 0 \pmod{50}$:
* The sender generates a fresh keypair $(pk_{new}, sk_{new}) \leftarrow \text{Hybrid-KEM.KeyGen}()$.
* Securely stores $sk_{new}$ in the database (encrypted with Android Keystore) as a `PendingRekeyOfferEntity`.
* Transmits a Type `0x03` packet containing $RekeyEpoch$ and $pk_{new}$ ($832\text{ B}$: 800 B ML-KEM-512 + 32 B X25519).

### 6.2. Type 0x04: PQC Rekey Response & Key Confirmation
* Both `HybridKemEngine.encapsulate` and `HybridKemEngine.decapsulate` reject low-order X25519 public keys yielding an all-zero shared secret in constant time (RFC 7748 Section 6.1) and bind `SHA-256(pk_hybrid || ct_hybrid)` into the HKDF combiner label `"Hybrid_X25519_MLKEM512_v3"`.
* Upon receiving the offer, the recipient executes `Encapsulate(pk_new)`, computes the rekey transcript hash `SHA-256("PQChat_Rekey_Transcript_v1" || epoch(8B BE) || pk_new || ct_rekey)`, and derives both the bound secret `SS_rekey` (`"PQChat_Rekey_SS_v1"`) and a 32-byte key-confirmation tag (`"PQChat_Rekey_KeyConfirm_v1"`).
* Immediately injects the bound shared secret into their incoming chain:
  $$ChainKey_{in} \leftarrow \text{HKDF-Extract}(ChainKey_{in}, SS_{rekey})$$
* In their return channel, transmits a Type `0x04` packet containing $RekeyEpoch$ (4 B), $ct_{rekey}$ (800 B: 768 B ML-KEM-512 + 32 B X25519 eph pk), `MAGIC_REKEY_CONFIRM_V1` (`0x5051435F524B4331L`, 8 B), the 32-byte key-confirmation tag, and 15 B random padding (total 859 B inner payload).

### 6.3. Response Consumption by Initiator
* The initiator receives the Type `0x04` packet, decapsulates the raw secret while verifying `pk_new` matches the pending offer's private key pair, recomputes the transcript and expected confirmation tag, and verifies the 32-byte tag in constant time.
* Missing or invalid confirmation tags throw `SecurityException`, reject the frame, and leave `PendingRekeyOffer` intact in Room so a legitimate response can still arrive.
* Only after confirmation succeeds does the initiator derive the bound $SS_{rekey}$, inject it into `ChainKey_out`, destroy `sk_new` (zeroing ML-KEM and X25519 private key memory), and delete the pending offer from Room.

### 6.4. Type 0x0E: Ratchet Resynchronization

Each direction has a separate 64-byte resync root. During pairing, both peers use `HKDF-Expand` with the handshake master key and purpose `HandshakeRoot`. A hybrid rekey replaces that direction's root using `HKDF-Extract` with a zero salt and the fresh hybrid secret, then `HKDF-Expand` with purpose `RekeyRoot`. The message chain is updated separately.

The HKDF info is the UTF-8 string `PQChat.ResyncV2.<purpose>.<direction>` followed by the eight-byte big-endian epoch. The direction is `AliceToBob` or `BobToAlice`. Type `0x0E` uses purpose `Slot` with the stored resync root and current epoch. The first 32 output bytes encrypt the beacon and the last 32 derive its Ed25519 rendezvous key.

Room persists `resyncRootKeyOut` and `resyncRootKeyIn` separately from the message chain fields, each encrypted with the contact row and column as AAD. Migration applies purpose `LegacyRoot` to existing stored rendezvous roots and leaves missing roots null. A direction with a missing root continues ordinary messages and acquires a root at its next successful hybrid rekey. An already desynchronized contact without a shared root requires a fresh pairing. Older clients use a different rendezvous address. If a direction rekeys while its peers run different versions, it re-establishes the shared resync root through a successful hybrid rekey after both peers upgrade.

### 6.5. Local Lifetime of ACK and Retry Material

Skipped direct-message slots have a 72-hour expiry and a limit of 100 stored keys per contact. Periodic retention sweeps call `SkippedKeyDao.deleteExpiredKeys(now)` and `PendingAckQueue.purgeExpired(now, ACK_KEY_RETENTION_MS)`, and fetched `SkippedKeyEntity` instances are destroyed in memory inside `finally` blocks after use. The default republishing deadline for pending messages is 48 hours. The durable `dht_outbox` stores pre-signed values and public signature material with explicit deadlines and does not retain private signing seeds for retries.

Ordinary non-ephemeral direct-message rows (`ephemeralTtlSeconds == 0`) apply bounded retention to `ackRatchetKey` and `slotEdSeed` (stored at rest as `MAGIC_ROW_BOUND_V2` row- and column-bound ciphertext) via immediate transition scrubbing and a rate-limited periodic sweep (`RepublishAndPollingCoordinator.purgeStaleKeyMaterial`, `KEY_MATERIAL_PURGE_INTERVAL_MS = 5 minutes`, `ACK_KEY_RETENTION_MS = 48 hours`, also executed from `DirectMessageRepository.purgeExpiredMessages`):

* **Outgoing `slotEdSeed`:** Cleared immediately upon `DELIVERED`, `READ`, or `EXPIRED_OFFLINE` (after tombstone enqueueing/emission).
* **Outgoing `ackRatchetKey`:** Cleared immediately on `READ`, `EXPIRED_OFFLINE`, or on `DELIVERED` when read receipts are disabled. When read receipts are enabled, it is retained only while awaiting a read receipt up to `ACK_KEY_RETENTION_MS` (48 hours) and cleared thereafter.
* **Incoming `slotEdSeed`:** Cleared on sweep for non-ephemeral incoming messages.
* **Incoming `ackRatchetKey`:** Retained only on the single latest incoming read-receipt anchor per contact within `ACK_KEY_RETENTION_MS` (48 hours) when read receipts are enabled; all older incoming messages and expired anchors are cleared.
* **Ephemeral messages (`ephemeralTtlSeconds > 0`):** Retain `slotEdSeed` and `ackRatchetKey` until their disappearing-message TTL fires so slot and ACK expiry tombstones can be emitted, after which content, key columns, and the row are wiped and deleted. Independently pre-signed outbox records retain only ciphertext and public signature material until deadline completion.

`ChatRepository.deleteContact(contactId)` acquires the contact mutex and purges persisted rows (`chunks`/`pending_chunk_transfers`, `messages`, `skipped_keys`, `pending_rekey_offers`, `dht_outbox` prefixes `direct-message/<id>/`, `direct-ack/<id>/`, and `out/<id>/`, `revocation_recovery_bindings`, `restored_peers`, `contacts`, and cascaded `direct_signature_keys`) together with all in-memory queues, republish tasks, and caches holding key material for that contact. Duress PIN wipe (`wipeForDuress()` paired with `KeystoreCrypto.deleteMasterKey()`) zeroes all in-memory caches, pending queues, and `PollingWorker` republish tasks and destroys the hardware master key.

**Forward-secrecy boundary:** Rolling chain-key compromise cannot recover scrubbed past messages (`secret_msg_0`). However, full device seizure while a message is in-flight (`PENDING_DELIVERY`/`SENT_DHT`), within the 48-hour read-receipt window, or prior to ephemeral TTL expiry exposes any still-retained row-bound `ackRatchetKey` if the Android Keystore master key is also compromised. This explicit residual boundary is modeled as the soundness query `secret_msg_retained` in `docs/formal/pqchat_forward_secrecy.pv`.

---

## 7. Binary Frame Format for DHT Records (BEP 44 Value)

Each binary record ('v') published in the DHT has a **strict, fixed size of exactly 900 bytes** (`BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES = 900`).

### 7.1. 900 B payload and BEP 44 value limit

[BEP 44](https://www.bittorrent.org/beps/bep_0044.html) allows peers to reject a put whose bencoded `v` exceeds 1000 bytes. The cap applies to the encoded value field. PQChat.DHT sends the four-byte prefix `900:` followed by 900 bytes, for 904 bytes total. The surrounding KRPC fields, including `k` and `sig`, are outside `v`.

| Byte offsets within an AEAD frame | Length | Field |
| --- | ---: | --- |
| 0–11 | 12 B | AES-GCM IV |
| 12–27 | 16 B | Authentication tag |
| 28–899 | 872 B | Ciphertext of the 13-byte header and 859-byte type-specific body |

### 7.2. AEAD and AAD Authentication
* **Cipher:** AES-256-GCM.
* **1-on-1 AAD (Additional Authenticated Data):**
  $$\text{AAD} = Target \ (20\text{ B}) \parallel Direction \ (\text{"AliceToBob" or "BobToAlice"})$$
* **Group AAD:**
  $$\text{AAD} = Target \ (20\text{ B}) \parallel GroupID \ (16\text{ B}) \parallel SenderMemberID \ (16\text{ B})$$
  AAD binding prevents reflection attacks, target slot swapping, and cross-group replay tampering.

### 7.3. Internal plaintext payload header (13 bytes)

| Byte offsets | Field | Encoding |
| --- | --- | --- |
| 0 | `MsgType` | Unsigned byte identifying the message type. |
| 1–2 | `SeqNum` | Low 16 bits of the sender's sequence counter, big-endian. |
| 3–4 | `AckNum` | Acknowledgment sequence, unsigned 16-bit big-endian. |
| 5–12 | `TimestampUTC` | Signed 64-bit Unix timestamp in milliseconds, big-endian. |

With timestamp obfuscation enabled, the encoder rounds to a one-second boundary and adds a bounded jitter of up to two seconds. The type-specific payload begins at offset 13.

### 7.4. Complete Bit and Byte Specification for Types 0x01 to 0x0F

Total available space after the 13-byte header is $872 - 13 = 859\text{ bytes}$.

#### Type 0x01: Handshake Online Finalize (`TYPE_HANDSHAKE_FINALIZE`)
```
+──────────────────────────┬──────────┬─────────────────┬──────────────+
|    Hybrid Ciphertext     |   Salt   | Key Confirm Tag | CSPRNG Noise |
|   800 bytes (768 + 32)   | 24 bytes |    32 bytes     |   3 bytes    |
+──────────────────────────┴──────────┴─────────────────┴──────────────+
```
* `Hybrid Ciphertext` (800 B): 768 B ML-KEM-512 ciphertext + 32 B ephemeral X25519 public key.
* `Salt` (24 B): Ephemeral salt for HKDF extraction.
* `Key Confirmation Tag` (32 B): HKDF expansion tag confirming transcript consistency.
* `CSPRNG Noise` (3 B): Random noise padding up to 859 bytes ($859 - 856 = 3\text{ B}$).

#### Type 0x02: Standard text message (`TYPE_TEXT_MESSAGE`)

```text
[Reply: 0 or 8 B] [TextLength: 2 B] [UTF-8 text: L B] [TTL: 0 or 12 B]
[SQIsign extension: 0 or 329 B] [CSPRNG padding to 859 B]
```

| Field | Encoding |
| --- | --- |
| Reply | Optional `0x5250` magic (2 B), reply sequence epoch (unsigned 16-bit) and reply sequence number (non-negative signed 32-bit), all big-endian. |
| Text length and body | Big-endian unsigned 16-bit UTF-8 byte length followed by that many bytes. Single-frame vector sketches use the `[Vector Sketch]\npqsketch:v1:<base64url>` text representation. |
| TTL | Optional `PQC_EPHM` magic (8 B) followed by the lifetime in seconds (unsigned 32-bit, big-endian). |
| SQIsign | Optional `PQSQIS01` magic (8 B), 97-byte encoded SQIsign Level 3 public key and 224-byte detached signature. |

| Metadata | Maximum unsigned text | Maximum signed text |
| --- | ---: | ---: |
| Neither reply nor TTL | 857 B | 528 B |
| Reply | 849 B | 520 B |
| TTL | 845 B | 516 B |
| Reply and TTL | 837 B | 508 B |

The signature covers the bencoded list `["PQChat/direct-text/SQIsign/v1", aad, plaintextPrefix]`. The prefix includes the 13-byte header, reply and text fields, optional TTL, extension magic, and public key. The signature and random padding follow the signed prefix. The complete plaintext is then encrypted as usual, and the outer BEP-44 mutable record retains its separate Ed25519 signature.

On reception the codec validates the signature. For a contact verified by SAS, the repository pins the first valid SQIsign public key and records verified status for the message. It rejects a conflicting pinned key. A valid signature from a contact without SAS verification produces no verified badge. Unsigned direct text remains supported.

#### Type 0x03: PQC Rekey Offer (`TYPE_REKEY_OFFER`)
```
+───────────────┬───────────────────────────────────────┬──────────────+
|  RekeyEpoch   |          Combined Public Key          | CSPRNG Noise |
| 4 bytes (BE)  |         832 bytes (800 + 32)          |   23 bytes   |
+───────────────┴───────────────────────────────────────┴──────────────+
```
* `RekeyEpoch` (4 B, UInt32 Big-Endian): Target epoch index ($groupEpoch$ or ratchet epoch).
* `Combined Public Key` (832 B): 800 B ML-KEM-512 public key + 32 B X25519 public key.
* `CSPRNG Noise` (23 B): Padding to 859 bytes ($859 - 836 = 23\text{ B}$).

#### Type 0x04: PQC Rekey Response (`TYPE_REKEY_RESPONSE`)
```
+───────────────┬───────────────────────────────────────┬──────────────+
|  RekeyEpoch   |           Hybrid Ciphertext           | CSPRNG Noise |
| 4 bytes (BE)  |         800 bytes (768 + 32)          |   55 bytes   |
+───────────────┴───────────────────────────────────────┴──────────────+
```
* `RekeyEpoch` (4 B, UInt32 Big-Endian): Acknowledged epoch index.
* `Hybrid Ciphertext` (800 B): 768 B ML-KEM-512 encapsulation ciphertext + 32 B X25519 ephemeral public key.
* `CSPRNG Noise` (55 B): Padding to 859 bytes ($859 - 804 = 55\text{ B}$).

#### Type 0x05: Binary Chunk Transfer (`TYPE_CHUNK_DATA`)
```
+──────────────┬────────────┬─────────────┬─────────────┬─────────────┬───────────────────────────────────────┬──────────────+
|  TransferID  | ChunkIndex | TotalChunks | ChunkLength | Binary Data | Optional Ephemeral (12 B)             | CSPRNG Noise |
|   16 bytes   | 2 bytes BE | 2 bytes BE  | 2 bytes BE  |   C bytes   | MAGIC_EPHEMERAL (8B) + TTL_Sec (4B)   | Padding      |
+──────────────┴────────────┴─────────────┴─────────────┴─────────────┴───────────────────────────────────────┴──────────────+
```
* `TransferID` (16 B): Unique Transfer UUID (Big-Endian).
* `ChunkIndex` (2 B, UInt16 Big-Endian): 0-based chunk or erasure shard index.
* `TotalChunks` (2 B, UInt16 Big-Endian): Total chunk count in transfer (`MAX_LEGACY_CHUNKS = 256` at `CHUNK_SIZE = 800` B raw per segment; coded attachments cap at `MAX_RECORDS_PER_ATTACHMENT = 256`).
* `ChunkLength` ($C$, 2 B, UInt16 Big-Endian): Byte size of this chunk (`C <= T5_MAX_CHUNK_SIZE = 837`, or `825` when `MAGIC_EPHEMERAL` is appended).
* `Binary Data` ($C$ B): Raw chunk data (e.g. PNG8 image fragment) or, when Reed–Solomon erasure coding (`ErasureCodingEngine` over $\text{GF}(256)$, presets `2/3`, `3/4`, `3/5`) is enabled via `ChunkingEngine.splitCoded`, a 6-byte coding header (`dataShards:1B | totalShards:1B | payloadBytes:4B BE`) followed by the erasure shard bytes. Whole-record redundancy (`WholeRecordCoding`, magic `0x50514352` `"PQCR"`) can also protect arbitrary 900 B frames across up to 8 private shard aliases.
* `Optional Ephemeral Header` (12 B): `MAGIC_EPHEMERAL` (`0x5051435F4550484DL`) + `EphemeralTtlSeconds` (4 B BE) when $TTL > 0$.
* `CSPRNG Noise`: Random noise padding up to 859 bytes.

#### Type 0x06: Group Control Frame (`TYPE_GROUP_CONTROL`)
```
+─────────┬──────────┬───────────┬──────────────┬──────────────────┬──────────────+
| SubType | GroupID  |GroupEpoch |SenderMemberID|SenderGroupChainKey|CurrentCounter|
| 1 byte  | 16 bytes |4 bytes BE |   16 bytes   |     64 bytes     |  4 bytes BE  |
+─────────┴──────────┴───────────┴──────────────┴──────────────────┴──────────────+
| GroupNameLen |    GroupName    | MemberCount |       Members Array ...         |
|  2 bytes BE  | N bytes (<= 64) | 2 bytes BE  | M * (16B + 1B + up to 32B UTF-8)|
+──────────────┴─────────────────┴─────────────┴─────────────────────────────────+
|                          CSPRNG Noise Padding                                  |
+────────────────────────────────────────────────────────────────────────────────+
```
* `ControlSubType` (1 B, UInt8):
  * `0x01` = `GROUP_SUBTYPE_INVITE`: Group invitation and roster.
  * `0x02` = `GROUP_SUBTYPE_REKEY`: Automatic or forced key rotation.
  * `0x03` = `GROUP_SUBTYPE_LEAVE`: Departure notice from leaving member.
  * `0x04` = `GROUP_SUBTYPE_KEY_BUNDLE`: Bundled distribution of up to 9 `GroupMemberKey` records (`MemberID 16B | Counter 4B BE | ChainKey 64B` = 84 B each) for onboarding or multi-member key synchronization.
* `GroupID` (16 B): Unique group UUID.
* `GroupEpoch` (4 B, UInt32 Big-Endian): Monotonic group key epoch.
* `SenderMemberID` (16 B): UUID of the sending member.
* `SenderGroupChainKey` (64 B): Current 64-byte sender ratchet chain state $myChainKeyOut$.
* `CurrentCounter` (4 B, UInt32 Big-Endian): Current transmission counter for this sender key.
* `GroupNameLength` ($N$, 2 B, UInt16 Big-Endian): Length of group name ($N \le 64$).
* `GroupName` ($N$ B): Group title in UTF-8.
* `MemberCount` ($M$, 2 B, UInt16 Big-Endian): Number of member descriptor records ($M \le 64$).
* `Members Array`: Serialized entries: `MemberID` (16 B) + `NameLen` (1 B) + `MemberName` ($K$ bytes UTF-8, $K \le 32$).
* `CSPRNG Noise Padding`: Padding to 859 bytes.

#### Type 0x07: Message Reaction (`TYPE_REACTION`)
```
+────────────────┬──────────────┬─────────────┬──────────────────┬──────────────+
| TargetSeqEpoch | TargetSeqNum | EmojiLength |   Emoji UTF-8    | CSPRNG Noise |
|   4 bytes BE   |  2 bytes BE  | 1 byte (E)  | E bytes (<= 64)  | 852 - E bytes|
+────────────────┴──────────────┴─────────────┴──────────────────┴──────────────+
```
* `TargetSeqEpoch` (4 B, UInt32 Big-Endian): Sequence epoch of the target message. In a direct chat, the most significant bit is set when the sender of the reaction also authored the target message. A clear bit identifies a message authored by the recipient of the reaction. Group reactions keep the original epoch encoding.
* `TargetSeqNum` (2 B, UInt16 Big-Endian): Low 16 bits of the target message's sequence counter. Direct-chat recipients combine these bits with the sequence epoch to recover the full counter, then use the author bit to select the corresponding direction.
* `EmojiLength` ($E$, 1 B, UInt8): Length of UTF-8 emoji string ($0 \le E \le 64$; length 0 clears a reaction).
* `Emoji UTF-8` ($E$ B): UTF-8 emoji characters (e.g. 👍, ❤️, 🔥).
* `CSPRNG Noise Padding` ($852 - E$ B): Random noise padding up to 859 bytes.

Legacy direct-chat reactions carry a clear author bit. Updated recipients interpret them as reactions to their own messages. Older recipients can process a reaction with the bit set but have no matching epoch for its target.

#### Type 0x08: Location Pin / Offline Safety Status (`TYPE_LOCATION_PIN`)
```
+──────────────┬───────────────┬──────────────┬──────────────┬──────────────┬──────────────+
|   Latitude   |   Longitude   |   Altitude   |   Accuracy   |  NoteLength  |     Note     |
| 8 bytes (D)  |  8 bytes (D)  | 8 bytes (D)  | 4 bytes (F)  |  2 bytes BE  |   P bytes    |
+──────────────┴───────────────┴──────────────┴──────────────┴──────────────┴──────────────+
| Optional Ephemeral: MAGIC_EPHEMERAL (8B) + EphemeralTtlSeconds (4B) | CSPRNG Noise   |
+─────────────────────────────────────────────────────────────────────┴────────────────+
```
* `Latitude` (8 B, Double IEEE 754 Big-Endian): Geographical latitude in decimal degrees.
* `Longitude` (8 B, Double IEEE 754 Big-Endian): Geographical longitude in decimal degrees.
* `Altitude` (8 B, Double IEEE 754 Big-Endian): Altitude in meters above WGS 84 ellipsoid.
* `Accuracy` (4 B, Float IEEE 754 Big-Endian): Horizontal accuracy radius in meters ($1\sigma$).
* `NoteLength` ($P$, 2 B, UInt16 Big-Endian): Length of text note ($P \le 829$ standard, or $P \le 817$ with ephemeral header).
* `Note` ($P$ B): Status or location annotation in UTF-8.
* `Optional Ephemeral Header` (12 bytes total, present only when $TTL > 0$):
  * `MAGIC_EPHEMERAL` (8 B, UInt64 Big-Endian): Constant `0x5051435F4550484DL` ("PQC_EPHM").
  * `EphemeralTtlSeconds` (4 B, UInt32 Big-Endian): Expiration time-to-live in seconds.
* `CSPRNG Noise Padding`: Padding to 859 bytes ($829 - P$ or $817 - P$ bytes).

#### Type 0x09: Ultra-Low-Bitrate Micro-Voice Note (`TYPE_VOICE_NOTE`)
```
+-------------------------------+--------------+------------+-----------+------------+-----------+--------------+--------------+-------------+--------------+
| Optional Micro-Reply (8 B)    | VoiceClipId  | SegmentIdx | TotalSegs | DurationMs | CodecMode | EphemeralTTL | VoiceDataLen | Voice Bytes | CSPRNG Noise |
| MAGIC_REPLY (2B) + Epoch+Seq  | 8 bytes (BE) |   1 byte   |  1 byte   | 2 bytes BE |  1 byte   |  4 bytes BE  |  2 bytes BE  |   V bytes   | Padding      |
+-------------------------------+--------------+------------+-----------+------------+-----------+--------------+--------------+-------------+--------------+
```
* `Optional Micro-Reply Header` (8 B, optional): `MAGIC_REPLY` (`0x5250`, 2 B) + `ReplyToSeqEpoch` (2 B BE) + `ReplyToSeqNum` (4 B BE). When absent, `encodeVoiceNote` clears bit 63 of `voiceClipId` if its top 16 bits equal `0x5250` to prevent header collision.
* `VoiceClipId` (8 B, Int64 Big-Endian): Unique 64-bit random identifier for the voice recording clip.
* `SegmentIndex` (1 B, UInt8): 0-based segment sequence index ($0 \le SegmentIndex \le 2$).
* `TotalSegments` (1 B, UInt8): Total segments for this voice clip ($1 \le TotalSegments \le 3$).
* `DurationMs` (2 B, UInt16 Big-Endian): Duration of this audio segment in milliseconds.
* `CodecMode` (1 B, UInt8): Codec mode identifier (`0x01` = `CODEC_MODE_LPC10_COMPACT`, 8 kHz mono 16-bit PCM, 25 ms frame = 200 samples, 4 bytes/frame = 1280 bps / 160 B/s).
* `EphemeralTtlSeconds` (4 B, UInt32 Big-Endian): Ephemeral message time-to-live in seconds (0 = persistent until manually deleted).
* `VoiceDataLength` ($V$, 2 B, UInt16 Big-Endian): Number of compressed parametric voice bytes in this segment (`V <= T9_MAX_VOICE_SIZE = 840`, or `T9_MAX_VOICE_SIZE_WITH_REPLY = 832` when replying).
* `Voice Bytes` ($V$ B): Raw stream of 4-byte parametric vocoder frames (up to 840 bytes = 210 frames = ~5.25 seconds per BEP 44 frame). Across 3 segments, allows up to 2520 bytes = 630 frames = ~15.75 seconds of speech.
* `CSPRNG Noise Padding`: Cryptographically secure random padding ensuring rigid 859-byte inner payload size.

#### Type 0x0A: Single-Frame Cryptographic Group Poll (`TYPE_GROUP_POLL`)
Encrypted using AEAD with Group AAD ($\text{AAD} = \text{Target} \parallel GroupID \parallel SenderMemberID$) to cryptographically tie each poll action to the verified sender within the group.

##### Subtype 0x01: Poll Create (`POLL_SUBTYPE_CREATE`)
```
+─────────┬──────────┬──────────────┬────────┬──────────────┬──────────────┬─────────────┬─────────────┬──────────────+
| SubType |  PollId  | ExpirationTs | Flags  | QuestionLen  |   Question   | OptionCount | Options ... | CSPRNG Noise |
| 1 byte  | 16 bytes |  8 bytes BE  | 1 byte |  2 bytes BE  |   Q bytes    |   1 byte    | O * (1B+Text|   Padding    |
+─────────┴──────────┴──────────────┴────────┴──────────────┴──────────────┴─────────────┴─────────────┴──────────────+
```
* `PollSubType` (1 B, UInt8): `0x01` (`POLL_SUBTYPE_CREATE`).
* `PollID` (16 B): Unique poll UUID.
* `ExpirationTimestamp` (8 B, Int64 Big-Endian): UTC timestamp when poll closes (0 = indefinite).
* `Flags` (1 B, UInt8): Bitmask of poll configuration options (bit 0 = `POLL_FLAG_MULTI_CHOICE` = `0x01`).
* `QuestionLength` ($Q$, 2 B, UInt16 Big-Endian): Length of poll question UTF-8 string ($Q \le 200$).
* `Question` ($Q$ B): Question text in UTF-8.
* `OptionCount` ($O$, 1 B, UInt8): Number of options ($2 \le O \le 8$).
* `Options`: Serialized entries: `OptionLen` (1 B) + `OptionText` ($K$ bytes UTF-8, $K \le 64$).
* `CSPRNG Noise Padding`: Padding to 859 bytes.

##### Subtype 0x02: Poll Vote (`POLL_SUBTYPE_VOTE`)
```
+─────────┬──────────┬────────────────────────┬───────────────┬──────────────────────────────+
| SubType |  PollId  | SelectedOptionsBitmask | VoteTimestamp |     CSPRNG Noise Padding     |
| 1 byte  | 16 bytes |         1 byte         |  8 bytes BE   |          833 bytes           |
+─────────┴──────────┴────────────────────────┴───────────────┴──────────────────────────────+
```
* `PollSubType` (1 B, UInt8): `0x02` (`POLL_SUBTYPE_VOTE`).
* `PollID` (16 B): UUID of target poll.
* `SelectedOptionsBitmask` (1 B, UInt8): Bitmask of voter's selected options ($0..7$).
* `VoteTimestamp` (8 B, Int64 Big-Endian): UTC timestamp of vote cast.
* `CSPRNG Noise Padding` (833 B): Cryptographically secure random padding ensuring rigid 859-byte inner payload size.

##### Subtype 0x03: Poll Close (`POLL_SUBTYPE_CLOSE`)
```
+─────────┬──────────┬─────────────────┬──────────────────────────────+
| SubType |  PollId  | ClosedTimestamp |     CSPRNG Noise Padding     |
| 1 byte  | 16 bytes |   8 bytes BE    |          834 bytes           |
+─────────┴──────────┴─────────────────┴──────────────────────────────+
```
* `PollSubType` (1 B, UInt8): `0x03` (`POLL_SUBTYPE_CLOSE`).
* `PollID` (16 B): UUID of target poll.
* `ClosedTimestamp` (8 B, Int64 Big-Endian): UTC timestamp when the poll creator closed voting.
* `CSPRNG Noise Padding` (834 B): Random padding to 859 bytes.

#### Type 0x0B: Safety Canary / Dead Man's Switch (`TYPE_SAFETY_CANARY`)
An emergency alert can replace a dummy frame in a scheduled `PoissonTrafficGenerator` opportunity. The substitution preserves the logical slot count. The backend, retries and routing conditions can still affect observed traffic.

```
+---------------+----------+------------------+--------------+---------------+---------+-------------+------------------+
| TriggerReason | CanaryId | TriggerTimestamp |   Latitude   |   Longitude   | NoteLen | Note (UTF-8)| CSPRNG Noise     |
|    1 byte     | 16 bytes |    8 bytes BE    | 8 bytes (D)  |  8 bytes (D)  | 2 B BE  | N <= 300 B  | 816 - N bytes    |
+---------------+----------+------------------+--------------+---------------+---------+-------------+------------------+
```
* `TriggerReason` (1 B, UInt8):
  * `0x01` = `CANARY_REASON_DEAD_MAN_TIMEOUT`: Dead Man's Switch expired without user activity / check-in.
  * `0x02` = `CANARY_REASON_DURESS_PIN`: Hardware Keystore panic wipe was triggered via Duress PIN.
  * `0x03` = `CANARY_REASON_MANUAL_SOS`: Explicit user-triggered emergency broadcast.
* `CanaryId` (16 B): Unique alert UUID.
* `TriggerTimestamp` (8 B, Int64 Big-Endian): UTC timestamp when emergency canary was triggered.
* `Latitude` / `Longitude` (8 B each, IEEE 754 Double Big-Endian): Optional last-known coordinates (`0.0` if unavailable).
* `NoteLength` ($N$, 2 B, UInt16 Big-Endian): Length of emergency note ($N \le \text{CANARY\_MAX\_NOTE\_SIZE} = 300$).
* `Note` ($N$ B): Emergency status description in UTF-8.
* `CSPRNG Noise Padding` ($816 - N$ B): Cryptographically secure random padding ensuring rigid 859-byte inner payload size.

#### Type 0x0C: Compressed Micro-Doc & Trusted Contact Introducer (`TYPE_COMPRESSED_MICRO_DOC`)
##### Subtype 0x01: Deflate Markdown Micro-Doc (`MICRO_DOC_SUBTYPE_MARKDOWN`)
* Layout: `SubType (1B = 0x01) | Alg (1B: 0x00 None, 0x01 Deflate) | UncompressedLen (2B BE <= 8192) | EncodedLen (2B BE <= 849) | EphemeralTTL (4B BE) | EncodedBytes (titleLen 2B + title <=128B + body) | CSPRNG Padding`. Enforces bounded `inflateBounded` against Zip-Bomb amplification (`MICRO_DOC_MAX_DECOMPRESSED_BYTES = 8192`).

##### Subtype 0x02: Trusted Contact Introducer (`MICRO_DOC_SUBTYPE_INTRODUCER`)
* Layout: `SubType (1B = 0x02) | Alg (1B = 0x02 Base-3329) | NameLen (1B <= 11) | Name | PackedQR (845 B) | CSPRNG Padding`.
* `packIntroducerQrPayload` losslessly packs the 512 12-bit ML-KEM-512 coefficients ($q = 3329$) from `768 B` into `749 B` in radix 3329, appended with the `96 B` high-entropy tail (`32 B rho + 32 B X25519 pk + 32 B Seed_init`), allowing a full 864-byte handshake card to be transmitted inside a single 900-byte frame.

#### Type 0x0D: Sealed Group Invite (`TYPE_SEALED_GROUP_INVITE`)
* Single-frame zero-metadata group invite delivering an AES-256-GCM sealed group key solely to `recipientMemberId` without exposing any third-party member roster.
* Fixed 95-byte header: `Version(1B=1) | Flags(1B) | GroupId(16B) | GroupEpoch(4B BE) | InviterMemberId(16B) | RecipientMemberId(16B) | CurrentCounter(4B BE) | DhtChannelSalt(16B) | ReplicationK(1B) | TtlHours(2B BE) | TransportFlags(1B) | SealedKeyNonce(12B) | SealedKeyLen(2B BE) | GroupNameLen(1B) | DhtHintLen(2B BE)`, followed by `SealedGroupKey` (`48..160` B, AAD `"PQCHAT_SEALED_GROUP_INVITE_V1"` + parameters), `GroupName` (`<=64` B), `DhtBootstrapHint` (`<=256` B), and CSPRNG padding to 859 B.

#### Type 0x0E: Ratchet Resynchronization Beacon (`TYPE_RATCHET_RESYNC`)
* Fixed 20-byte header (`RATCHET_RESYNC_HEADER_SIZE`): `Version(1B=1) | Flags(1B: 0x01 RESYNC_FLAG_HAS_HYBRID_PK) | ResyncEpoch(4B BE) | SenderCounterOut(4B BE) | ResyncTimestampUtc(8B BE) | HybridPkLen(2B BE)`, followed by optional 832-byte Hybrid KEM public key (`T3_PUBLIC_KEY_SIZE`) and CSPRNG padding to 859 B. Keyed and addressed from `resyncRootKey` per §6.4.

#### Type 0x0F: Decentralized Key Revocation (`TYPE_KEY_REVOCATION`)
* **Legacy `v1` (`KEY_REVOCATION_VERSION = 0x01`, currently active in production):**
  * Fixed 165-byte header (`KEY_REVOCATION_FIXED_HEADER_SIZE`): `Version(1B=1) | Flags(1B: 0x01 REQUIRE_QR_REHANDSHAKE, 0x02 GROUP_SCOPED) | ReasonCode(1B: 0x01..0x04) | RevokedEpoch(8B BE) | RevokedAtTimestampUtc(8B BE) | GroupId(16B) | CompromisedIdentityHash(32B) | OfflineMasterPublicKey(32B) | OfflineMasterSignature(64B) | IdLen(1B) | NoteLen(1B)`, followed by `RevokedIdentifier` (`<=64` B), `Note` (`<=160` B), and CSPRNG padding to 859 B. Signature binds `"PQCHAT_KEY_REVOCATION_FRAME_V1"` over all fields (`BinaryFrameCodec.buildKeyRevocationTranscript`).
* **Hybrid `v2` (`KEY_REVOCATION_VERSION_V2 = 0x02`, Ed25519 + SQIsign Level III — experimental / non-production):**
  * **NIST Round 3 & library-availability notice:** SQIsign remains an experimental candidate in the NIST Additional Digital Signature Schemes standardization process (Round 3). The latest stable Maven Central release of Bouncy Castle (`org.bouncycastle:bcprov-jdk18on:1.87`) implements **SQIsign v2.0** (`pk=97 B`, `sig=224 B`, `sk=529 B`), whereas **SQIsign 3.0** (`2026-09-01`, `p500_27`, `pk=129 B`, `sig=306 B`, `sk=417 B`) is not yet published in a stable Maven Central release. In accordance with the verified-library policy, `KeyRevocationManager.HYBRID_REVOCATION_V2_PRODUCTION_ENABLED` remains `false`, `KeyRevocationManager.isHybridRevocationV2ProductionReady()` returns `false` on BC 1.87, and production senders remain on `0x0F v1` while `0x0F v2` is exposed strictly via experimental/non-production APIs (`encodeKeyRevocationV2`, `sendHybridKeyRevocationFrameExperimental`).
  * **Base fixed header (`KEY_REVOCATION_V2_BASE_FIXED_SIZE = 206` B) plus SQIsign fields:** `Version(1B=2) | Flags(1B) | ReasonCode(1B) | CryptoParamVersion(1B: 0x02=v2.0 lvl3, 0x03=v3.0 lvl3) | RevokedEpoch(8B BE) | NewEpoch(8B BE) | RevokedAtTimestampUtc(8B BE) | GroupId(16B) | CompromisedIdentityHash(32B) | NewHybridPkHash(32B) | Ed25519Pk(32B) | Ed25519Sig(64B) | SqiSignRecoveryPk(97B/129B) | SqiSignRecoverySig(224B/306B) | IdLen(1B) | NoteLen(1B)`, followed by `RevokedIdentifier` (`1..64` B), `Note` (`<=160` B for `0x02`, `<=154` B for `0x03`), and CSPRNG padding to exactly 859 B (900 B AEAD frame, 904 B Bencode). Oversized fields are rejected without silent truncation.
  * **Dual-signature & transcript binding:** Both Ed25519 and SQIsign Level III signatures must verify over `"PQCHAT_KEY_REVOCATION_FRAME_V2"` covering every header and variable field (`BinaryFrameCodec.buildKeyRevocationV2Transcript`). Parameter set `0x03` fails closed (`UNAVAILABLE_SQISIGN_3_0_LIBRARY`) on BC 1.87 without falling back to Ed25519-only verification.
  * **Separated 832 B key delivery & key-purpose separation:** The 832-byte replacement hybrid public key is transferred separately and verified against the signed 32-byte `NewHybridPkHash` commitment (`completePendingEpochTransition`), enforcing fresh QR/SAS re-verification when `REQUIRE_QR_REHANDSHAKE` is set. SQIsign revocation keys are strictly separated from direct-text signing keys (`direct_signature_keys`) and stored in Room v24 tables `revocation_recovery_bindings` (with `minAcceptedRevocationVersion` anti-downgrade floor and `lastVerifiedRevokedEpoch` watermark) and `local_revocation_keys`, both row-bound with `MAGIC_ROW_BOUND_V2`.
  * **Direct-text signature versioning:** Legacy `MAGIC_SQISIGN_V1` direct-text messages remain readable under explicit `V2_0_LVL3` verification, and `MAGIC_SQISIGN_V2` carries an explicit 1-byte `SqiSignParamSet` version tag. BEP-44 outer-layer Ed25519 record signatures remain unchanged.

### 7.5. Cover ACK, Selective Delivery ACK (`PQSA`), and Read-Receipt Protocol (`CoverAckProtocol`)
* **Contiguous Cumulative `ackNum` (13-Byte Header):** Outgoing 1-on-1 frames populate the 16-bit header field `ackNum = receivedBitmapBase & 0xFFFF` (never `counterIn`). Messages received ahead of an unreceived lookahead gap do not advance `receivedBitmapBase` and therefore never prematurely confirm or tombstone missing earlier slots. Senders resolve 16-bit `ackNum` values using RFC 1982 half-space modular arithmetic (`CoverAckProtocol.resolveCumulativeAckFrontier`), rejecting negative, future, or ambiguous (`> 32768` unacknowledged gap) values. Queued cover ACKs are cancelled only strictly below `receivedBitmapBase`.
* **Addressing & Keying:** For a target message (`messageId` / `seqNum`) under `ratchetKey`:
  $$\text{EdSeed}_{ACK} = \text{HMAC-SHA256}(ratchetKey, \text{"ACK"} \parallel messageId), \quad \text{Target}_{ACK} = \text{SHA-1}(\text{Ed25519}(EdSeed_{ACK}).pk)$$
  $$\text{AesKey}_{ACK} = \text{HMAC-SHA256}(ratchetKey, \text{"ACK\_AES\_"} \parallel messageId), \quad \text{AAD} = \text{Target}_{ACK} \parallel \text{"ACK"}$$
* **872-Byte Inner Plaintext Layout:** `ACK_MAGIC ("PQAC", 4B) | SeqNum (4B BE) | TimestampUTC (8B BE) | MsgIdLen (2B BE) | MsgId (<=64B) | Optional Read-Receipt Block (16B: READ_RECEIPT_MAGIC "PQRR" 4B + readBaseSeq 4B BE + readSeqBitmap 8B BE 64-bit window) | Optional Selective Delivery ACK Block (16B: SACK_MAGIC "PQSA" 4B + selectiveAckBaseSeq 4B BE + selectiveAckBitmap 8B BE 64-bit window relative to windowBase) | CSPRNG Noise`, AEAD-wrapped to **900 bytes**. The trailing CSPRNG prefix avoids accidental magic collisions with `"PQRR"` or `"PQSA"`.

### 7.6. Dual-stack transport and fallback

`DualStackDhtClient` coordinates Mainline BEP-44 and libp2p. It supports `MAINLINE_BEP44_ONLY`, `LIBP2P_ONLY`, `DUAL_STACK_RACE`, `AUTO_FALLBACK`, and `PRIORITY_ROUTED`. The latter exposes configurable preferences per packet type. The default priority policy favors Mainline DHT for pairing, small text and cover traffic, and direct libp2p for graphics and voice. On an eligible direct-media failure, the app can publish DHT chunks. The [routing diagrams](message_flows.md#routing-and-fallback) illustrate both directions.

When Tor is enabled both backends fail closed. libp2p uses TCP through SOCKS5. The shipped bridge modes use TCP KRPC framing through SOCKS5 for Mainline traffic, which requires a compatible peer. Select standard Tor, obfs4 or Snowflake as described in the [Tor bridge guide](tor_bridges.md).

### 7.7. Offline Master Seed Backup (`ShamirSecretSharing` & `StegoIdentityBackup`)
* **Threshold QR Shares (`PQSS`):** Splits the 32-byte Master Identity Seed over $\text{GF}(256)$ (AES polynomial `0x11B`, constant-time arithmetic, default $k=2, n=3$). Binary share layout: `"PQSS"(4B) | Ver(1B) | k(1B) | n(1B) | Idx(1B) | SecretId(4B) | Len(2B) | ShareData | CRC32(4B)`, QR prefix `"PQCHAT-SSS-V1:"`.
* **Steganographic PNG-8 Backup (`PQBK`):** Compresses identity, contacts, and settings with bounded Deflate, derives an AES-256-GCM key via PBKDF2-HMAC-SHA512 (default 210,000 iterations, 32 B salt, 12 B IV, 54 B header bound as AAD), and embeds the ciphertext into procedural PNG-8 cover art under `STEG_BACKUP_MAGIC = "PQBK"`.

---

## 8. Local Database Encryption with Row-Bound Context (`MAGIC_ROW_BOUND_V2`) and Duress PIN

### 8.1. Threat: Row/Column Swap Attacks in SQLite Databases
In standard AES-GCM database column encryption, an adversary with root access, forensic extraction tools, or physical storage dumps could extract an encrypted blob from one row/column (e.g. an admin message or key) and write it into another row/column. Because both records use the same master key, decryption would succeed without error, leading to state corruption, privilege escalation, or message spoofing.

### 8.2. Wire Format of `MAGIC_ROW_BOUND_V2`
PQChat.DHT implements V2 row-bound encryption (`MAGIC_ROW_BOUND_V2 = 0x52`, ASCII `'R'`) where the Additional Authenticated Data (AAD) cryptographically seals the database location:
$$\text{AAD} = \text{table} \parallel \text{"+"} \parallel \text{id} \parallel \text{"+"} \parallel \text{column}$$

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Magic (0x52)  |   tableLen    |          tableName ...        |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    idLen (2 bytes BE)         |             rowId ...         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   columnLen   |          columnName ...                       |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       IV / Nonce (12 bytes)                   |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                  Ciphertext + AEAD Tag (16 bytes) ...         |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```
If an adversary moves or swaps an encrypted blob to any other row, column, or table, decryption fails immediately with `AEADBadTagException`, proven formally in ProVerif Model 8 (`pqchat_duress_wipe.pv`, Lemma 8.4).

### 8.3. Duress PIN Mechanism (`KeystoreCrypto.deleteMasterKey`) and Decoy Mode
Under physical coercion or compelled unlock:
1. The user enters a preconfigured **Duress PIN** (distinguished from the legitimate Unlock PIN).
2. The authentication engine triggers an immediate hardware key wipe:
   * Calls `KeystoreCrypto.deleteMasterKey()`, deleting the master wrapping key from the hardware-backed Android Keystore (StrongBox / TEE).
   * Irreversibly purges cached keys and session tokens in RAM (`fill(0)`).
   * Clears sensitive SharedPreferences flags.
3. The app opens `DecoyNotesScreen`, presenting a realistic, functioning personal notes notepad.
4. Because the hardware master key is permanently erased from the TEE, the SQLite database becomes mathematically unrecoverable.

---

## 9. PNG8 Handshake Steganography Algorithm (`Png8Compressor.kt`)

To circumvent visual inspection, automated QR scanner surveillance, and censorship checkpoints, PQChat.DHT provides an out-of-band pairing mechanism disguised as ordinary PNG images.

### 9.1. Steganography Envelope Structure
The 864-byte pairing payload ($pk_A \ (832\text{ B}) \parallel Seed_{init} \ (32\text{ B})$) is encapsulated into an 874-byte binary envelope:
```
+──────────────────────────┬──────────────┬──────────────────┬──────────────+
|   STEG_MAGIC ("PQST")    |  PayloadLen  |  Pairing Payload |  CRC32 Check |
|   4 bytes (0x50515354)   |  2 bytes BE  |    864 bytes     |  4 bytes BE  |
+──────────────────────────┴──────────────┴──────────────────┴──────────────+
```
* `STEG_MAGIC` (4 B): Magic prefix `0x50, 0x51, 0x53, 0x54` ("PQST").
* `PayloadLen` (2 B, UInt16 Big-Endian): Payload length (constant `864`).
* `Pairing Payload` (864 B): $pk_A \parallel Seed_{init}$.
* `CRC32 Check` (4 B, UInt32 Big-Endian): IEEE 802.3 CRC32 checksum for payload integrity verification.

### 9.2. Median Cut Color Quantization & Indexed LSB Embedding
1. **Median Cut Quantization:**
   The source image is partitioned in RGB color space along the color axis with greatest variance until 256 representative palette clusters are created (PNG8 Indexed Color mode).
2. **Payload Embedding:**
   * The 874-byte envelope bitstream is embedded into the least significant bits (LSB) of the palette color entries or indexed pixel stream.
   * Palette colors are perturbed by at most $\pm 1$ per channel, rendering visual differences invisible to human inspection and statistical image tests.
3. **Extraction & Verification:**
   * `Png8Compressor.extractStegoFromPng8` reads the indexed stream, validates `STEG_MAGIC` (`"PQST"` for handshakes, or `STEG_BACKUP_MAGIC = "PQBK"` for identity backups) and `CRC32`.
   * If the image has been recompressed or altered, the CRC32 check fails gracefully, allowing the app to fall back to QR code scanning.

---

## 10. Constant-Budget Stratified Polling and Weighted Fair Queueing (WFQ)

### 10.1. Constant-Budget Stratified Polling ($N_{\text{poll}} = 8$)
Variable query frequencies in DHT polling leak the number of active contacts and conversations to network observers. PQChat.DHT enforces **Constant-Budget Stratified Polling**:
* Every polling tick queries **exactly 8 target addresses** (`N_POLL_TARGETS = 8`).
* **Stratified Sampling when Targets $> 8$:**
  Active slots are partitioned into stratified priority tiers (`FOREGROUND_CHAT` contacts, lookahead window slots, background idle contacts). Target selection employs Weighted Fair Sampling based on contact activity timestamps.
* **Decoy Target Padding when Targets $< 8$:**
  If the client has fewer than 8 active targets (e.g. only 2 active contacts), the remaining $8 - K$ queries are drawn from `DecoyTargetPool`. These decoys query valid, live DHT addresses generated by Poisson dummy writes, preventing 0-PUT statistical filtering.
* **Observable traffic:** Eight logical slots bound the scheduling budget. Lookup fan-out, retries, wake windows and the chosen transport can still change the number and timing of observed packets.

### 10.2. Outbound Poisson WFQ Queue (`OutboundPoissonQueue`)
When strict shaping is enabled, scheduled sends use `OutboundPoissonQueue`. It gives `URGENT_CONTROL` priority before an eight-slot weighted cycle for the other four traffic classes.
```text
Strict Priority (preempts cycle):
  URGENT_CONTROL   (Priority 1, weight 8) -> Handshakes (0x01), Rekeys (0x03/0x04), Group Control (0x06),
                                             Safety Canary (0x0B), Sealed Invite (0x0D), Resync (0x0E), Key Revocation (0x0F)

8-Slot Cyclic WFQ Schedule (WFQ_CYCLE):
Slot:     [ 0 ]           [ 1 ]          [ 2 ]           [ 3 ]         [ 4 ]           [ 5 ]          [ 6 ]           [ 7 ]
Class:   DIRECT_MESSAGE  GROUP_MESSAGE  DIRECT_MESSAGE  IMAGE_CHUNK   DIRECT_MESSAGE  GROUP_MESSAGE  DIRECT_MESSAGE  BACKGROUND_COVER
Ratio:        50%             25%            50%           12.5%           50%             25%            50%            12.5%
```
* **5 `PacketClass` Definitions:**
  1. `URGENT_CONTROL` (Priority 1, weight 8): Preempts the 8-slot cycle so handshakes, rekeys, and emergency controls suffer zero head-of-line delay.
  2. `DIRECT_MESSAGE` (Priority 2, weight 4): 1-on-1 text (`0x02`), reactions (`0x07`), location pins (`0x08`), voice notes (`0x09`).
  3. `GROUP_MESSAGE` (Priority 3, weight 2): Group chat messages (`0x02`/`0x07`/`0x08`/`0x09` when `isGroup = true`) and group polls (`0x0A`).
  4. `IMAGE_CHUNK` (Priority 4, weight 1): Chunked binary / PNG-8 / RS-coded transfers (`0x05`).
  5. `BACKGROUND_COVER` (Priority 5, weight 1): Cover ACKs, Blind Republish frames, and CSPRNG dummy cover traffic.
* **Cover allocation:** The eighth weighted position is allocated to `BACKGROUND_COVER`. The scheduler can invoke the cover provider at that position. Urgent work preempts this cycle, and connectivity and lifecycle state affect when opportunities occur.

---

## 11. Formal Security Verification (docs/formal/)

The eleven [ProVerif models](formal/README.md) cover symbolic pairing, secrecy, forward secrecy with bounded retention boundary (`secret_msg_retained`), replay protection, selective PQSA ACK and epoch consistency, authenticated frame fields, group rekeying and post-leave membership enforcement, selected at-rest properties, direct text SQIsign correspondence, and broken-ECC post-quantum resilience (`pqchat_ecc_broken.pv`). The [generated summary](formal/verification_summary.md) records 87 expected outcomes, including reachability sanity checks and deliberately falsified soundness/negative controls.

The [verification guide](verification.md) describes how to rerun the model and application checks. Real-world retention, platform scheduling and traffic correlation are examined separately in the [research guide](research.md).

## 12. Implementation checks

The [verification guide](verification.md) lists the JVM, lint and emulator commands, including port-fault injection and coordinate-based touch tests. The [subsystem index](../AGENTS.md) maps protocol components to targeted JVM suites.
