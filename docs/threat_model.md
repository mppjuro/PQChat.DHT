# Threat Model and Anonymity Analysis (Traffic Correlation & Threat Model)

[Overview](../README.md) · [Architecture](architecture.md) · [Protocol](PROTOCOL.md) · [Cryptographic security](CRYPTOGRAPHIC_SECURITY.md) · [Research](research.md)

This document constitutes the formal threat model for the **PQChat.DHT** mobile messenger, focusing specifically on time-address correlation vectors, lookahead window pre-polling (*Lookahead Window*), decoy query distinguishability (*Decoy GETs*), multi-session statistical disclosure attacks (*Statistical Disclosure / Intersection Attack*), and Sybil/Eclipse attacks in the public **BitTorrent Mainline DHT (BEP 44)** network.

It defines the adversary profile, mathematical metadata leakage mechanisms, implemented defense countermeasures, and empirical results from probabilistic simulations based on $N \ge 100$ Monte Carlo repetitions with random seeds, 95% confidence intervals, and strict benchmarking against the theoretical random guessing baseline ($1/N$).

---

## 1. Introduction and Transport Architecture

PQChat.DHT uses the public Mainline DHT as an ephemeral store-and-forward buffer and supports libp2p as an alternate transport. Public-node retention depends on peer churn, expiration and successful refreshes. The [retention report](dht_retention_report.md) distinguishes these observations from the simulated model.
- **Asymmetric Layer (Hybrid KEM):** Hybrid **ML-KEM-512 + X25519** (FIPS 203 + RFC 7748; $pk = 832\text{ B}$, $ct = 800\text{ B}$) for shared secret agreement during QR pairing and periodic key rotation (*Rekeying* every 50 messages).
- **Symmetric Layer (AEAD):** AES-256-GCM with a 256-bit key, 12-byte IV, 16-byte authentication tag, and AAD bound to `Target || Direction` for 1-on-1 frames or `Target || GroupID || SenderMemberID` for group frames (while `msgType`, `seqNum`, `ackNum`, and `timestampUTC` sit inside the authenticated 13-byte encrypted header).
- **BEP-44 transport.** The app publishes 900-byte mutable values at $\text{Target} = \text{SHA-1}(pk_{\text{Ed25519}})$ for the unsalted slots used here. Bencoding the value takes 904 bytes. Unused payload space is padded with random bytes. The fixed value size does not describe the size of every network packet.
- **Deterministic Track Separation (Dual Unidirectional Chains):** Independent tracks $A \to B$ and $B \to A$ driven by separate sequence counters ($Counter_{\text{out}}$, $Counter_{\text{in}}$).
- **Key hopping.** HKDF-SHA512 expands the current chain key to 128 bytes using `"step" || i`, with the counter encoded as a 32-bit big-endian integer. Bytes 32–63 form the Ed25519 seed. The public key derived from that seed gives $\text{Target}_i = \text{SHA-1}(pk_i)$.
- **First-hop visibility.** Tor can conceal application peers from a local access-network observer when the selected route is available. obfs4 and Snowflake change the first-hop transport. An observer can still use timing, packet volume and other network-level signals. See the [Tor bridge guide](tor_bridges.md).
- **Lookahead Window:** To handle network latency and packet reordering asynchronously, the receiver computes $W$ future slots in advance ($W = 5$ for `windowSize = 4`, i.e., indices $n \dots n+4$) via `RatchetChain.computeLookaheadSlots` and queries the DHT for these addresses in parallel.

---

## 2. Adversary Taxonomy and Trust Model

### 2.1. System Assumptions and Trust Boundaries
1. **End-User Device (Smartphone):** Operates in **Client-Only Leaf Node** mode. The smartphone never routes third-party KRPC queries, never buffers data for other nodes, and never stores third-party keys in RAM.
2. **Untrusted BitTorrent DHT Network:** The public Internet and Kademlia node network consisting of hundreds of thousands of unverified participants. Any node may be malicious (*honest-but-curious* or actively tampering with packets).
3. **Cryptographic Confidentiality:** The adversary cannot break AES-256-GCM or ML-KEM-512; they do not know private keys or KDF seeds. The adversary analyzes only transport metadata (IP, port, timing, packet size, query ID).

### 2.2. Adversary Profiles

```
[ Sender Alice (IP_A) ] ──── PUT(Target_i) ───► [ Malicious DHT Node M ] ◄─── GET(Target_i) ──── [ Receiver Bob (IP_B) ]
                                                    (Observes: IP_A, IP_B,
                                                     t_PUT, t_GET, Delta_t)
```

#### A. Passive Storing Node Observer ($\mathcal{A}_{\text{pass}}$)
- **Location:** Controls a DHT node that falls within the $K=8$ closest nodes for target address $\text{Target}_i$ under Kademlia XOR metric.
- **Capabilities:** Logs write events $(\text{IP}_A, t_{\text{PUT}})$ and read events $(\text{IP}_B, t_{\text{GET}})$. Measures the time delta $\Delta t = t_{\text{GET}} - t_{\text{PUT}}$.

#### B. Lookahead Window Observer ($\mathcal{A}_{\text{look}}$)
- **Capabilities:** Logs receiver Bob's `GET` queries arriving **before** message publication by Alice ($t_{\text{GET}} < t_{\text{PUT}}$, $\Delta t < 0$).
- **Attack Vector:** By polling slots $n \dots n+4$ in advance, the receiver reveals readiness to receive at that target. When Alice performs a `PUT`, the adversary immediately links the sender to the IP address that previously pre-polled the same slot.

#### C. Stateful Decoy GET Distinguisher Observer ($\mathcal{A}_{\text{state}}$)
- **Capabilities:** Maintains query history tables for monitored target addresses.
- **Attack Vector:** Distinguishes genuine targets (where a `PUT` operation occurs) from purely synthetic decoy targets ($\text{Target}_{\text{synth}}$) where **no `PUT` ever arrives**. By filtering out targets with zero writes (`num_puts == 0`), the adversary eliminates naive decoy queries.

#### D. Multi-Session Observer – Intersection / Statistical Disclosure Attack ($\mathcal{A}_{\text{inter}}$)
- **Capabilities:** Monitors a stream of multiple consecutive messages ($M \in [1, 20]$) sent by Alice.
- **Attack Vector:** Even if a single message produces a candidate set of several receivers due to decoys, the genuine partner Bob appears in the candidate set **with every single message**, whereas random decoy nodes appear intermittently. The posterior probability product converges to Bob's identity.

#### E. Active Sybil / Eclipse Adversary ($\mathcal{A}_{\text{sybil}}$)
- **Capabilities:** Spawns artificial nodes with crafted Node IDs close to the target in the XOR metric, attempting to control a fraction $f_{\text{sybil}} \in [0.0, 0.5]$ of the neighborhood storing the target.
- **Compromise Probability:** In a network with replication factor $K=8$ closest nodes, the probability that at least one malicious Sybil node is in the replica set is:
  $$P_{\text{compromise}} = 1 - (1 - f_{\text{sybil}})^K$$

#### F. Global ISP / AS Network Observer ($\mathcal{A}_{\text{net}}$)
- **Capabilities:** Observes IP endpoints, timing and traffic volume at the network boundary, including encrypted TCP and WebRTC as well as UDP KRPC.
- **Mitigations and limits:** Poisson scheduling reduces some correlations between user actions and sends. Bridged Tor changes first-hop observables. A multi-vantage observer can still compare traffic patterns.

---

## 3. In-Depth Threat Vector Analysis

### 3.1. Lookahead Window Pre-Polling
In the PQChat protocol, the receiver maintains an asynchronous lookahead window:
$$\mathcal{W}_n = \{\text{Target}_n, \text{Target}_{n+1}, \dots, \text{Target}_{n+4}\}$$
While waiting for message $n$:
1. Receiver Bob sends `GET` queries for all 5 slots in each polling cycle ($T_{\text{poll}}$).
2. For slot $n$, the DHT node logs queries from $\text{IP}_B$ at times $t_{\text{PUT}} - \delta_1, t_{\text{PUT}} - \delta_2, \dots$ ($\Delta t < 0$).
3. At time $t_{\text{PUT}}$, Alice executes `PUT` on $\text{Target}_n$.
4. In the first cycle following publication ($t_{\text{PUT}} + \delta_{\text{post}}$), Bob retrieves the payload and advances the window to $n+1 \dots n+5$.

**Conclusion:** An adversary $\mathcal{A}_{\text{look}}$ who correlates both pre-PUT and post-PUT events acquires a bidirectional signature. To prevent this correlation, decoy queries (*Decoy GETs*) must also cover active and historical slot pools, and query intervals must be jittered.

### 3.2. Decoy Query Distinguishability (0-PUT Target Distinguishability)
If a client generates decoy queries targeting purely random hashes across 160-bit space:
- No network node will ever execute a `PUT` operation at that address.
- A stateful adversary monitoring the target over a time window immediately classifies it as fake (`has_put == False`).
- Consequently, naive decoys are 100% filtered out, restoring adversary correlation accuracy to 100%.

**PQChat.DHT Defense Architecture:**
1. **Uncoordinated Cover Records (*Poisson Dummy PUTs*):** `PoissonTrafficGenerator` publishes background records of a strict fixed size of exactly 900 bytes (904 B in Bencode) filled with CSPRNG cryptographic noise. These records have a physical `PUT` in the DHT.
2. **Multi-Entity Active Targeting:** Decoy queries are directed 60% of the time to active slot pools and dummy PUT targets rather than empty hash spaces, allowing them to withstand stateful 0-PUT filtering.

### 3.3. Multi-Session Statistical Disclosure Attack and Group Correlation
When Alice sends a sequence of $M$ messages to Bob:
- For a single message ($M=1$), the candidate receiver set is $\approx 4$ entities thanks to decoy queries, yielding correlation accuracy of $\approx 47-50\%$.
- After $M$ messages, the adversary accumulates a log-likelihood product:
  $$\mathcal{L}_M(r) = \sum_{m=1}^M \ln P(R = \text{Bob}_r \mid \text{Target}_m)$$
- In the reference scenario without continuous cover traffic, Bob is the only recipient present in all $M$ observation windows. This produces high identification accuracy for that modeled setting.
- Deploying the full defense suite (*Full Defense* with Poisson traffic and delayed PUTs) significantly retards this convergence.

#### Same-Target Vulnerability in Group Chats (Group Follower Correlation)
In group messaging, a **Same-Target** design (using a single target address for all members) represents a critical vulnerability vector:
- **Attack mechanism.** Simultaneous GETs from several addresses for the same key give a storing node a candidate list of related readers.
- **Implemented mitigation.** `RatchetChain.deriveGroupRecipientSlot` binds group and recipient information into slot derivation. The sender publishes distinct values under recipient-specific targets. This removes the shared-target signal for those records. Correlation using fan-out timing or a wider view of the network remains possible.

### 3.4. Sybil, Eclipse, and Sequence Rollback Attacks on Malicious DHT Nodes
An adversary controlling botnet or cloud resources may deploy nodes close to target hashes in the Kademlia XOR metric, attempting to eclipse target slots or manipulate record sequences:
- In Kademlia, a BEP 44 mutable record is replicated across the $K=8$ closest nodes.
- The probability of compromising at least one replica grows exponentially:
  - Sybil fraction $f = 5\% \implies P = 33.7\%$
  - Sybil fraction $f = 10\% \implies P = 57.0\%$
  - Sybil fraction $f = 20\% \implies P = 83.2\%$
  - Sybil fraction $f = 50\% \implies P = 99.6\%$
- When no node in the neighborhood belongs to the adversary (honest nodes), the adversary's success rate equals random guessing ($1/N = 4.0\%$).

#### Active DHT Node Attack Vectors & Implemented Mitigations:
1. **Routing Table Eclipse & /24 Subnet Bucketing:**
   - *Attack:* A single entity spawns thousands of virtual Kademlia nodes from cloud IP blocks (e.g. AWS or DigitalOcean) to dominate routing tables and intercept KRPC queries.
   - *Mitigation:* The leaf node applies /24 IPv4 (and /48 IPv6) prefix restrictions, limiting the number of routing table entries accepted from any single subnet. This forces the adversary to acquire globally diverse IP addresses to execute routing table saturation.
2. **BEP 44 Sequence Monotonicity & Rollback Resistance:**
   - *Attack:* A malicious storing node attempts to replay an obsolete mutable record (sequence rollback) to revert conversation state or cause message desynchronization.
   - *Mitigation:* BEP 44 mandates strictly monotonic sequence numbers: a candidate write is accepted only if $seq_{new} > seq_{current}$. When cleaning slots via Secure Tombstones, the client writes pure CSPRNG noise at $seq = DEFAULT\_MUTABLE\_SEQ + 1$, irreversibly superseding the previous payload.
3. **1024-Bit Sliding Anti-Replay Bitmap:**
   - *Attack:* An adversary or rogue node captures historical encrypted payloads and delivers them out-of-order or duplicate times.
   - *Mitigation:* Receivers maintain a 1024-bit sliding window bitmap (`receivedBitmapBase`, `receivedBitmap`) per track and group member. Sequence numbers lower than the base or already marked in the bitmap are dropped immediately with zero processing overhead.

### 3.5. Real-World Android Lifecycle Profiles and Doze Mode
In the application, `AdaptivePollingManager` implements 4 energy states:
1. `FOREGROUND_CHAT` ($T = 10\text{ s}$): Active chat, process active, Poisson cover traffic active.
2. `APP_ACTIVE_OTHER` ($T = 60\text{ s} / 1\text{ min}$): App in foreground, other screens, cover traffic active.
3. `BACKGROUND_IDLE` ($T = 300\text{ s} / 5\text{ min}$): Screen on, app backgrounded, cover traffic active.
4. `DOZE_SLEEP` ($T = 900\text{ s} / 15\text{ min}$): Device locked / sleeping.
   - **Key Principle:** In Doze mode, the continuous in-process coroutine loop is paused by the OS. Instead, wakeups occur strictly periodically via `WorkManager` (`PollingWorker`) and `AlarmManager.setAndAllowWhileIdle` (`DhtAlarmReceiver`), which coalesce **1–2 bounded Poisson ticks** (`executeDozePoissonPass` / `processCoverTrafficTick`) into the existing wake window (suppressed whenever Tor is in `BLOCKED_ERROR`). This preserves cover-traffic liveness without triggering continuous modem drain or LMK termination.

### 3.6. Metadata Leakage Vector via Tombstone Records (Slot Cleanup)
In BEP 44-compliant distributed DHT stores, after a message is received and acknowledged via an ACK, the sender overwrites the original transmission slot to prevent recovery of archival ciphertexts from Kademlia nodes (Forward Secrecy at the DHT storage level).

* **Naive Variant Vulnerability (0 B / Empty Record):**
  An early concept considered publishing an empty record (`v = ByteArray(0)`, in Bencode: `"0:"`). This introduces a critical attack vector:
  1. **Size Distinguishability:** All standard messages, file chunks, and cover traffic share a uniform size of 900 B (904 B in Bencode). A 0 B write (2 B in Bencode) stands out as an obvious network traffic anomaly.
  2. **Delivery Timing and Fact Leakage:** The storing node and passive eavesdroppers immediately observe the slot transition from 900 B to 0 B. This leaks the exact moment the receiver retrieved the message, proving delivery success and allowing the adversary to compute precise round-trip times (RTT).
* **Implemented Defense (Uniform 900 B Tombstone):**
  In PQChat.DHT, tombstones are published with a payload of **identical, fixed size of exactly 900 bytes** (`BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES`) of pure CSPRNG noise under an incremented sequence number (`seq = DEFAULT_MUTABLE_SEQ + 1`, following BEP 44 overwrite rules).
  - A replica that accepts the update can replace its current value with the noise record.
  - The equal length removes the empty-value marker. Replica retention, the sequence increment and time of the write remain observable.

### 3.7. Device Compromise & Decentralized Key Revocation (Frame 0x0F)

In a serverless, zero-account messaging architecture without central PKI or revocation servers (CRLs/OCSP), physical theft, device seizure, or private key loss creates two severe threats:
1. **Impersonation & Post-Compromise Injection:** An adversary extracting active `ML-KEM-512` / `Ed25519` / ratchet keys from a seized device could continue injecting authenticated messages into existing 1-on-1 or group sessions.
2. **Unauthorized Revocation Spoofing (DoS):** If an adversary or rogue peer could forge a revocation claim without cryptographic proof of the owner's offline backup authority, they could permanently sever legitimate communication channels.

**PQChat.DHT Decentralized Revocation Architecture:**
1. **Onboarding Offline Master Key:**
   - During onboarding, a 32-byte Master Identity Seed is generated (backed up offline via Shamir's Secret Sharing $k=2, n=3$ over $\text{GF}(256)$ or PNG-8 steganographic backup).
   - `KeyRevocationManager.deriveOfflineMasterKeyPair` deterministically derives a dedicated Ed25519 Offline Master Key via HKDF-SHA512 (`salt = "PQCHAT_OFFLINE_MASTER_KEY_SALT_V1"`, `info = "ed25519-offline-revocation-key-v1"`). The private signing seed is never transmitted over the DHT and is zeroed from RAM immediately after signing.
2. **Type `0x0F` (`TYPE_KEY_REVOCATION`) 900-Byte Frame:**
   - The revocation certificate carries `version` (1 B), `flags` (1 B: `GROUP_SCOPED`, `REQUIRE_QR_REHANDSHAKE`), `reasonCode` (1 B), monotonic `revokedEpoch` (8 B), `revokedAtTimestampUtc` (8 B), `groupId` (16 B), `compromisedIdentityHash` (32 B), `offlineMasterPublicKey` (32 B), `offlineMasterSignature` (64 B), and length-delimited `revokedIdentifier` and `note`, padded with CSPRNG noise to **exactly 900 bytes** (`MAX_FRAME_PAYLOAD_BYTES`, 904 B Bencode) so external DHT observers cannot distinguish revocations from normal traffic or cover chaff.
   - The Ed25519 signature binds a domain-separated transcript (`"PQCHAT_KEY_REVOCATION_FRAME_V1" || version || flags || reasonCode || revokedEpoch || revokedAtTimestampUtc || groupId || compromisedIdentityHash || offlineMasterPublicKey || idLen || revokedIdentifier || noteLen || note`).
3. **Verified Compromise Warning & Fail-Closed Quarantine:**
   - Upon receiving a `0x0F` frame, `KeyRevocationManager.verifyKeyRevocationFrame` enforces version bounds, pinned Offline Master Public Key matching (when bound), Ed25519 signature verification, and monotonic `revokedEpoch` replay rejection. Forged frames are dropped and logged as `FORGED_KEY_REVOCATION` adversarial telemetry.
   - Verified revocations trigger a persistent **Verified Compromise Warning** in `ChatRepository` and `ChatScreen`:
     - All outbound and inbound 1-on-1 communications with the compromised identifier are **blocked fail-closed**.
     - In group chats, if **any member** rejects a compromised device via a `0x0F` Revocation Frame, peers deactivate that member, exclude their `memberId` and `contactId` from all future fan-out slots, and immediately rotate Sender Keys (`rotateGroupSenderKey`) to restore post-compromise secrecy.
     - Communication with the revoked peer remains locked until a fresh **QR Handshake** establishes a brand-new `X25519 + ML-KEM-512` and `Ed25519` key hierarchy.

---

## 4. Defense Countermeasure Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        METADATA DEFENSE LAYERS                         │
├───────────────────────────┬────────────────────────────────────────────┤
│ 1. Ephemeral Key Hopping  │ Unique Target_i for every message          │
│ 2. Cover Decoy GETs       │ Decoy queries to active slot pools         │
│ 3. Polling Jitter         │ Randomized interval dispersion (±30%)      │
│ 4. Delayed PUT & Decoys   │ Delayed emissions and parallel decoy slots │
│ 5. Poisson Cover Traffic  │ 900 B CSPRNG records via lambda rate       │
│ 6. Uniform Tombstones     │ 900 B CSPRNG at seq+1 (fixed value size)   │
│ 7. Stratified Polling     │ Constant-budget (N_poll = 8) target sample │
│ 8. WFQ Poisson Queue      │ Preemptive URGENT_CONTROL + 8-slot WFQ   │
│ 9. Lifecycle Adaptation   │ Coroutine loop paused in Doze; coalesced │
│                           │ 1-2 Poisson ticks in 15m wake windows    │
│10. Key Revocation (0x0F)  │ Offline Master Key signed 900B quarantine│
│11. Dual-Stack Fail-Closed │ Tor enforced across BEP-44 & libp2p      │
│12. RS Coding Budget Caps  │ Max 256 records/attachment, 512/peer/24h │
└───────────────────────────┴────────────────────────────────────────────┘
```

---

## 5. Empirical Simulation Results and Sensitivity Analysis

Simulations were conducted using the script `tools/threat_sim/threat_simulator.py`. The baseline configuration includes:
- $N = 25$ independent communication pairs ($50$ clients).
- Theoretical random guessing baseline: $\text{Baseline } 1/N = 1/25 = \mathbf{4.0\%}$.
- Monte Carlo repetitions: **$N_{\text{runs}} = 100$** with deterministic seeds ($seed = 1000 \dots 1099$).
- Confidence intervals: **95% Confidence Interval** ($\pm 1.96 \cdot s / \sqrt{N_{\text{runs}}}$).

### 5.1. Defense Posture Effectiveness (N=100 Repetitions, 95% CI)

| Defense Posture | Adversary Top-1 Accuracy $P(\text{corr})$ | Advantage over Guessing ($P - 1/N$) | Degree of Anonymity (Shannon Entropy) | Bandwidth Overhead (KB/h per client) | Battery Consumption (mWh/h per client) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline (No Defense)** | **100.0% ± 0.0%** | +96.0% | 0.7% ± 0.0% | 142.3 KB/h | 511.3 mWh |
| **+ Polling Jitter (±30%)** | **100.0% ± 0.0%** | +96.0% | 0.7% ± 0.0% | 142.3 KB/h | 511.3 mWh |
| **+ Decoy GETs ($\mu=1.5$)** | **47.7% ± 0.4%** | +43.7% | 49.2% ± 0.1% | 181.8 KB/h | 511.3 mWh |
| **+ Delayed PUT & Decoy Slots** | **5.2% ± 0.2%** | **+1.3%** | **51.0% ± 0.1%** | 192.3 KB/h | 511.3 mWh |
| **Full Defense (+ Poisson $\lambda=1/480\text{s}$)** | **9.7% ± 0.3%** | **+5.7%** | **45.8% ± 0.1%** | 200.2 KB/h | 522.8 mWh |

> [!IMPORTANT]
> In this simulated configuration, the full defense measured **5.2% ± 0.2%** adversary accuracy. The point estimate is 1.2 percentage points above the theoretical random baseline of $1/25 = 4.0\%$.

---

### 5.2. Lookahead Window Threat Analysis (Lookahead Pre-Polling)

| Adversary Observer Profile | Top-1 Accuracy | Advantage over $1/N$ | Anonymity Entropy |
| :--- | :---: | :---: | :---: |
| **Post-PUT Only Observer ($\Delta t \ge 0$)** | 58.5% ± 0.7% | +54.5% | 26.6% |
| **Lookahead-Aware Observer ($\Delta t < 0$ and $\Delta t \ge 0$)** | 47.7% ± 0.6% | +43.7% | 49.2% |

*Interpretation:* An observer accounting for Bob's lookahead pre-polling sees additional queries prior to publication, but dispersion of decoy queries across the full time window effectively blurs cause-and-effect relationships.

---

### 5.3. Decoy GET Distinguishability (Stateful 0-PUT Filtering)

| Decoy Query Configuration | Observer Type | Top-1 Accuracy | Shannon Entropy |
| :--- | :--- | :---: | :---: |
| **Synthetic Decoys (No PUT)** | Naive (No filtering) | 47.7% ± 0.6% | 49.2% |
| **Synthetic Decoys (No PUT)** | **Stateful (0-PUT Filtering)** | **100.0% ± 0.0%** | **0.7%** |
| **Decoys + Poisson Cover Traffic** | **Stateful (0-PUT Filtering)** | **78.1% ± 0.6%** | **32.4%** |

> [!WARNING]
> If decoy queries poll only non-existent, synthetic targets, a stateful adversary eliminating records without `PUT` operations **completely neutralizes the defense (100% de-anonymization)**.
> The presence of uncoordinated cover records from `PoissonTrafficGenerator` (dummy PUTs) and targeting decoys toward active slot pools is a **critical prerequisite** for preserving privacy.

---

### 5.4. Multi-Session Statistical Disclosure Attack (Statistical Disclosure vs $M$)

Identity correlation accuracy as a function of the number of consecutive observed messages ($M$):

| Defense Posture | $M = 1$ | $M = 2$ | $M = 5$ | $M = 10$ | $M = 20$ |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline (No Defense)** | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| **+ Decoy GETs (No Poisson)** | 56.2% | 98.1% | 100.0% | 100.0% | 100.0% |
| **Full Defense (+ Poisson Cover)** | **12.0%** | **76.0%** | **100.0%** | **100.0%** | **100.0%** |

*Conclusion:* A single message exchange under Full Defense provides excellent protection ($12.0\%$ correlation against $4.0\%$ baseline). However, repeated message exchanges without changing identity keys cause the intersection attack to gradually converge on the recipient's identity, justifying the necessity of frequent KEM key rotation (*PQC Rekeying* every 50 messages) and periodic chain resets.

---

### 5.5. Resistance to Neighborhood Compromise in Sybil Attacks ($K=8$)

| Sybil Node Fraction ($f_{\text{sybil}}$) | $P(\text{Target Compromised})$ | Top-1 Accuracy | Advantage over Baseline $1/N$ |
| :---: | :---: | :---: | :---: |
| **0.0% (Honest nodes)** | **0.0%** | **4.0% ± 0.3%** | **+0.4% (Pure Guessing)** |
| **5.0%** | 33.7% | 6.2% ± 0.3% | +2.2% |
| **10.0%** | 57.0% | 7.2% ± 0.4% | +3.2% |
| **20.0%** | 83.2% | 8.7% ± 0.3% | +4.7% |
| **35.0%** | 96.8% | 9.3% ± 0.4% | +5.3% |
| **50.0%** | 99.6% | 9.5% ± 0.4% | +5.5% |

Even under an aggressive Sybil attack where the adversary controls 50% of the Kademlia neighborhood (compromising $99.6\%$ of targets), PQChat.DHT's defense mechanisms restrict correlation accuracy to just **9.5% ± 0.4%** (compared to the $4.0\%$ baseline).

---

### 5.6. Lifecycle Profiles and Resource Consumption (Lifecycle States)

| Device State | Polling Period | Cover Traffic | Top-1 Accuracy | UDP Bandwidth | Battery Consumption |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **10s Foreground Chat** | 10 s | Active | 9.5% | 200.2 KB/h | 522.8 mWh/h |
| **1m App Active** | 60 s | Active | 12.9% | 57.4 KB/h | 133.1 mWh/h |
| **5m Background Idle** | 300 s | Active | 16.1% | 34.5 KB/h | 70.8 mWh/h |
| **15m Doze Sleep** | 900 s | **Coalesced (Wake Windows Only)** | **11.2%** | **22.9 KB/h** | **41.3 mWh/h** |

*Interpretation:* In deep Doze mode, disabling the noise generator reduces energy consumption by **92%** (from 522.8 mWh to 41.3 mWh), while bandwidth overhead drops to a nominal 22.9 KB/h, maintaining correlation at just 11.2%.

---

### 5.7. Multi-Panel Trade-Off Plot

The following plot (generated automatically by `tools/threat_sim/threat_simulator.py`) presents the full trade-off landscape:

![Trade-Off Plot: Anonymity, Bandwidth, and Battery](tradeoff_anonymity_bandwidth_battery.png)

---

### 5.8. Interpretation of Plot Panels

- **Panel A (Timing Correlation vs $\Delta t$ with Lookahead):** Displays the correlation accuracy curve for both $\Delta t < 0$ (lookahead pre-PUT queries) and $\Delta t > 0$ (post-publication retrieval). Under *Full Defense*, the curve is flattened across the entire $[-30\text{ s}, +30\text{ s}]$ interval near the baseline $1/N = 4.0\%$.
- **Panel B (Mechanism Impact with 95% CIs):** Illustrates accuracy bars and Shannon entropy with confidence intervals. A sharp correlation drop to $5.2\%$ is observed upon introducing decoy queries and publication delays.
- **Panel C (Multi-Session Intersection Attack vs $M$):** Demonstrates de-anonymization velocity over consecutive messages. Full defense delays de-anonymization and protects discrete interactions.
- **Panel D (Bandwidth and Battery Overhead vs $\lambda$):** Models cellular modem RRC states (*tail time* 8s). The knee of the curve falls at the default value $\lambda = 1/480\text{ s}$ (every 8 minutes), where battery overhead is $522.8\text{ mWh/h}$ (an increase of only $2.2\%$ over the baseline $511.3\text{ mWh/h}$).

---

### 5.9. Empirical Validation on Real BEP 5/44 Cluster (Testbed) vs Simulation (SIMULATED vs MEASURED)

To validate analytical and simulation assumptions, a dedicated testbed (`tools/testbed/`) was constructed running on an actual cluster of 150 isolated Kademlia nodes (compliant with BEP 5 and BEP 44) without public DHT involvement. In this environment, $N=25$ pairs of headless PQChat clients were run (with simulated `FakeClock`, key ratcheting, Lookahead window $W=5$, decoy GETs, delayed PUT, and Poisson cover traffic).

#### A. Storing Node Direct Observation & VPN Variant
1. **Storing Node as Adversary:** The Kademlia node responsible for storing the record at 160-bit address $\text{Target}_i$ logs both the `put` packet sent by the sender (Alice) and the `get` packet sent by the receiver (Bob).
   - *Without defenses:* The storing node unambiguously correlates physical address $\text{IP}_A$ with $\text{IP}_B$.
   - *With Full Defense (Decoy GETs + Poisson Cover):* Decoy queries from other clients and uncoordinated dummy-PUT writes dilute the observation set.
2. **VPN / IP Multiplexing Variant:**
   - When clients route KRPC traffic through shared VPN gateways (or the Tor network), the DHT node records identical (or shared) egress addresses $\text{IP}_{\text{VPN\_exit}}$ for both `put` and `get` operations.
   - The adversary observes activity at the target, but the IP address does not reveal the physical user device.

#### B. Result Comparison: Probabilistic Simulator vs Real-Traffic Testbed

| Defense Posture / Scenario | Top-1 Accuracy [SIMULATED] | Top-1 Accuracy [MEASURED] | Shannon Entropy [MEASURED] | Real Candidate Set Size | Validation Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Baseline (No Defense)** | 100.0% | 100.0% | 0.00 ± 0.00 | 1.0 | Confirmed |
| **+ Polling Jitter (±30%)** | 98.4% | 100.0% ± 0.0% | 0.00 ± 0.00 | 1.0 | Confirmed |
| **+ Decoy GETs (Synthetic 0-PUT)** | 98.4% (filtered) | 100.0% (filtered) | 0.00 ± 0.00 | 1.0 | Confirmed |
| **+ Delayed PUT & Populated Decoys** | 14.8% | 94.5% ± 0.6% | 0.11 ± 0.00 | 1.9 | Diverged (Simulator Optimistic) |
| **Full Defense (+ Poisson 1/480s)** | **5.2%** | 95.1% ± 0.7% | 0.11 ± 0.00 | 1.9 | Diverged (Simulator Optimistic) |
| **Storing Node (No Defense)** | 100.0% | 100.0% ± 0.0% | 0.00 ± 0.00 | 1.0 | Confirmed |
| **Storing Node (Full Defense)** | **12.0%** | 95.1% ± 0.7% | 0.11 ± 0.00 | 1.9 | Diverged (Simulator Optimistic) |
| **Full Defense + VPN / Tor** | **4.0% (Random $1/N$)** | **0.0% (Random $1/N$)** | 0.51 ± 0.01 | **1.2 (VPN Gateways)** | Confirmed (IP does not reveal client) |

#### B.1. Root-Cause Reconciliation (`5.2%` SIMULATED vs `95.1%` MEASURED)

The three rows marked *Diverged (Simulator Optimistic)* expose a modeling gap between the analytical simulator (`tools/threat_sim/threat_simulator.py`) and the KRPC testbed (`tools/testbed/testbed_runner.py`):

1. **Optimistic Collision Assumptions in `threat_simulator.py`:** The analytical model compresses active conversation slots into a fixed small pool $s_{\text{active}} = \max(10, 2N) = 50$ (`pairs = 25`), applies a synthetic sender-dilution factor `decoy_put_blur` $= 1/(1 + \text{decoy\_put\_slots}) = 0.5$, injects `lambda_poisson_cover_blur` $= ((N - 1) \cdot \lambda \cdot \tau_{\text{total}}) / s_{\text{active}}$ onto that same pool, and uses single-poll correlation weighting. In practice, every BEP-44 cover PUT uses a fresh ephemeral Ed25519 key and produces a distinct 160-bit target rather than colliding on an existing message's `Target_i`.
2. **Real KRPC Target Matching in `testbed_runner.py`:** Emitting actual KRPC `PUT(T)` and `GET(T)` frames against a 200-slot `DecoyTargetPoolModel` with repeated lookahead polling produces only $\approx 0.9$ competing decoy hits per target (mean candidate set size $1.9$, Shannon entropy $0.11$), allowing raw-IP target matching by a target-observing DHT node at $94.5\%$–$95.1\%$ Top-1 accuracy.
3. **Scientific Conclusion:** Clearnet constant-rate Poisson shaping plus decoy polling strongly mitigates timing, activity-frequency (`H1`), and active-hour (`H2`) inference by an access-network observer (`ACCESS_OPERATOR`) that cannot inspect DHT targets, but **does not** prevent raw-IP `PUT(T) -> GET(T)` target matching by a storing DHT node (`DHT_NODE`) or global DHT observer (`GLOBAL_TESTBED_OBSERVER`). Shared egress multiplexing via Tor or VPN is required to break target-level IP linkage.

#### C. Testbed Telemetry Plot

The following plot (generated on the 150-node cluster by `tools/testbed/testbed_runner.py`) presents empirical findings:

![Measured Plot from Real-Traffic Testbed](testbed_correlation_measured.png)

#### D. Continuous Verification in GitHub Actions (Nightly & Workflow Dispatch)
To guarantee continuous verification of correlation resistance without prolonging the local development cycle, the full testbed suite was integrated as an automated CI workflow:
- Workflow file: [`.github/workflows/nightly.yml`](../.github/workflows/nightly.yml)
- Schedule: runs nightly at **22:00 UTC** (`cron: '0 22 * * *'`).
- Manual trigger: `workflow_dispatch` with configurable release skipping (`skip_release`), fast smoke mode (`quick`), fake-DHT toggle (`use_fake_dht`), and emulator count (`nodes`).
- Artifacts: automatic publication of CSV reports (`metrics_testbed_correlation.csv`, `metrics_threat_sim.csv`) and PNG plots as GitHub Actions artifacts.
- See also the re-validated **Blinded Private-DHT Traffic Analysis Experiment** ([`docs/measurements/blinded_private_dht_experiment.md`](measurements/blinded_private_dht_experiment.md) and [`blinded_private_dht_experiment.tex`](measurements/blinded_private_dht_experiment.tex)), which evaluates 8 policies (`SILENCE`, `VANILLA_DHT`, `NO_MASKING`, `DECOY_POLLING`, `CONSTANT_POISSON`, `STRICT_POISSON_RS`, `TOR_STRICT_POISSON`, and `EPOCH_POLICY`) across `ACCESS_OPERATOR`, `DHT_NODE`, and `GLOBAL_TESTBED_OBSERVER` perspectives and 4 tasks (`H1` activity frequency, `H2` active hours, `H3a` pair identification, and `H3b` group membership for sizes 2–10) in both `NORMAL` and `DOZE` regimes.

#### E. Re-Validated Working-DHT Blinded Experiment Summary (H1–H3)

> **Provenance Notice:** All results below were measured using **synthetic Python headless clients** (`SYNTHETIC_PYTHON_HEADLESS_NOT_APK`) issuing authentic BEP-44 KRPC packets (`ro=1`, IP-bound write tokens, RFC 8032 Ed25519 signatures over optional salts) against an **isolated private 40-node BEP-5/BEP-44 DHT cluster** (`TESTBED`, 10% observer nodes, 20 clients, 4 h timeline, 8 strictly held-out sessions disjoint from 2 calibration sessions). They are **not** Android APK or public Mainline DHT measurements.

- **Positive & Negative Storage Controls:** `passed = True` (`positive_stored_replicas = 4`, `positive_verified_read = True`, bogus fixed token `b"tok"` rejected = `True`, stale un-salted signature rejected = `True`). Every active-messaging policy achieved `rejected_put_requests = 0` and non-zero verified storage replicas across all sessions.
- **Working-DHT Transport Overhead (`NORMAL` Regime):**

| Policy | Logical PUTs (Real / Cover) | Stored Replicas | Verified GET Hits | Delivered / Sent | Delivery Rate (95% CI) | p50 / p95 (s) | KB / Deliv. Msg |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `NO_MASKING` | 468 (468 / 0) | 1872 | 468 | 468 / 468 | 100.0% [100.0%, 100.0%] | 4.2 / 7.5 | 5.1 |
| `DECOY_POLLING` | 480 (480 / 0) | 1920 | 28800 | 480 / 480 | 100.0% [100.0%, 100.0%] | 120.8 / 222.1 | 26.9 |
| `CONSTANT_POISSON` | 12878 (460 / 12418) | 51512 | 28794 | 460 / 460 | 100.0% [100.0%, 100.0%] | 429.8 / 1612.3 | 156.0 |
| `STRICT_POISSON_RS` | 12932 (1426 / 11506) | 51728 | 28794 | 474 / 484 | 98.0% [95.7%, 99.8%] | 852.6 / 4001.1 | 152.7 |
| `TOR_STRICT_POISSON` | 12773 (472 / 12301) | 51092 | 28797 | 472 / 472 | 100.0% [100.0%, 100.0%] | 379.6 / 1635.5 | 152.1 |
| `EPOCH_POLICY` | 11256 (468 / 10788) | 45024 | 33258 | 468 / 468 | 100.0% [100.0%, 100.0%] | 310.4 / 1210.3 | 140.9 |

- **Key Adversary ROC-AUC Findings (`NORMAL` Regime, Held-Out Sessions):**

| Policy | H1 Activity (`ACCESS_OP`) | H2 Active Hour (`ACCESS_OP`) | H3a Pair (`ACCESS_OP`) | H3a Pair (`DHT_NODE`) | H3a Pair (`GLOBAL`) | H3b Group (`GLOBAL`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | 0.500 | 0.500 | 0.500 | 0.500 | 0.500 | 0.500 |
| `VANILLA_DHT` | 0.507 | 0.500 | 0.500 | 0.500 | 0.500 | 0.500 |
| `NO_MASKING` | 1.000 | 0.656 | 0.889 | 0.935 | 1.000 | 0.620 |
| `DECOY_POLLING` | 0.994 | 0.682 | 0.523 | 0.870 | 0.963 | 0.557 |
| `CONSTANT_POISSON` | 0.521 | 0.529 | 0.499 | 0.836 | 0.897 | 0.525 |
| `STRICT_POISSON_RS` | 0.495 | 0.505 | 0.458 | 0.943 | 0.991 | 0.546 |
| `TOR_STRICT_POISSON` | 0.536 | 0.494 | 0.487 | **0.500** | **0.500** | **0.500** |
| `EPOCH_POLICY` | 0.805 | 1.000 | 0.669 | 0.806 | 0.874 | 0.525 |

- **Interpretation & Limitations:**
  1. Constant-rate Poisson shaping suppresses `H1` and `H2` near random guessing ($0.494$–$0.536$) even for `ACCESS_OPERATOR`, whereas adaptive `EPOCH_POLICY` leaks `H1` ($0.805$) and `H2` ($1.000$).
  2. Against target-observing clearnet adversaries (`DHT_NODE`, `GLOBAL_TESTBED_OBSERVER`), `CONSTANT_POISSON` retains significant `H3a` pair linkage ($0.836$ / $0.897$), and `STRICT_POISSON_RS` amplifies it ($0.943$ / $0.991$; Top-1 $0.927$ globally) because 3 coded shards emit $\approx 3.1\times$ more distinct real targets per message into the Poisson stream while raising `NORMAL` p50/p95 latency from $429.8 / 1612.3\text{ s}$ to $852.6 / 4001.1\text{ s}$.
  3. Routing constant-rate Poisson traffic through shared rotating Tor exit pseudonyms (`TOR_STRICT_POISSON`, 4 shared exits, 600 s circuit epochs) collapses `H1`, `H2`, `H3a`, and `H3b` to $0.500$ (normalized entropy $1.000$) for both `DHT_NODE` and `GLOBAL_TESTBED_OBSERVER`. Note that the `DOZE` regime quantizes immediate `PUT` and `GET` timestamps into the same 900 s wake window, so `max(0, t_get - t_create)` reports $0.0\text{ s}$ latency for `NO_MASKING` and `DECOY_POLLING`; real Android Doze wakeups introduce additional OS deferral not captured in this Python cluster.
  4. Full confidence intervals, `DOZE` regime metrics, Top-3 rates, normalized entropy, and LaTeX `booktabs` tables are archived in [`docs/measurements/blinded_private_dht_experiment.md`](measurements/blinded_private_dht_experiment.md) and [`docs/measurements/blinded_private_dht_experiment.tex`](measurements/blinded_private_dht_experiment.tex).

---

## 6. Residual Risks and Recommendations

1. **Intersection Attacks in Long Conversations:**
   - In extended conversations, an adversary accumulating data across dozens of messages may eventually isolate the recipient.
   - Ratchet rekeying changes future cryptographic state. It cannot remove network observations that the adversary has already collected.
2. **Local ISP-Level Correlation:**
   - The access provider can observe unproxied KRPC or libp2p traffic. With the embedded Tor route enabled, observable traffic instead includes the first-hop Tor or bridge connection. The [Tor guide](tor_bridges.md) describes the scope of that protection.

---

## 7. Device, Memory, and Local Storage Hardening

To protect user data from local attacks (physical extraction, on-device spyware, screenshots, flash memory forensics, and physical coercion):

### 7.1. Room Encryption Architecture: V2 Row/Column Binding and Swap Attack Mitigation

Room schema **24**, with **18 entities**, applies authenticated encryption to sensitive fields. The per-contact SQIsign key table uses the same row-bound storage scheme.
1. **Encrypted Sensitive Payloads, Metadata, and Keys (Zero Sensitive Plaintext at Rest):**
   - All sensitive columns are wrapped in `EncryptedBlob`, `EncryptedText`, or `EncryptedLong` and encrypted under the AES-256-GCM master key from **Android Keystore**:
     - `contacts` (`ContactEntity`): `name`, `chainKeyOut`, `chainKeyIn`, `sas`, `fingerprint`, `resyncRootKeyOut`, `resyncRootKeyIn`.
     - `messages` (`MessageEntity`, row ID `${contactId}_${seqEpoch}_${seqNum}_${isOutgoing}`): `textContent`, `imageBytes`, `ackRatchetKey`, `slotEdSeed`, `senderMemberId`, `senderName`, `ephemeralTtlSeconds`, `expiresAtTimestamp`, `reaction`, `voiceBytes`, `replyToSeqEpoch`, `replyToSeqNum`.
     - `skipped_keys` (`SkippedKeyEntity`): `msgKey`, `edPrivateKeySeed`.
     - `pending_rekey_offers` (`PendingRekeyOfferEntity`): `skNew`.
     - `chunks` (`ChunkEntity`) & `pending_chunk_transfers` (`PendingChunkTransferEntity`): `data`, `missingIndices`, `baseEdSeed`, `baseMsgKey`.
     - `groups` (`GroupEntity`) & `group_members` (`GroupMemberEntity`): `groupName`, `myChainKeyOut`, `memberName`, `chainKeyIn`.
     - `polls` (`PollEntity`) & `poll_votes` (`PollVoteEntity`): `creatorMemberId`, `creatorName`, `question`, `optionsJson`, `memberName`, `selectedBitmask`, `voteTimestamp`.
     - `dht_outbox` (`DhtOutboxRecord`): `value` (900 B pre-signed frame).
     - `restored_peers` (`RestoredPeer`): `name`.
2. **Row/Column Swap Attack Mitigation (`MAGIC_ROW_BOUND_V2` = `0x52`):**
   - *Vulnerability Vector in V1 Binding:* In early V1 designs (`MAGIC_ROW_BOUND = 0x51`, `AAD = table + id`), an attacker with physical or root access to SQLite could swap two ciphertext columns within the same row (e.g., swapping `chainKeyOut` and `chainKeyIn` in `contacts`, or swapping `textContent` with another text column) without triggering an AEAD tag mismatch.
   - *V2 Hardening & Anti-Downgrade:* The database engine enforces `MAGIC_ROW_BOUND_V2` (`0x52`, ASCII `'R'`) and `KeystoreConverters` strictly rejects legacy V1 (`0x51`) or unheaded ciphertext downgrades. The binary header encapsulates:
     `[MAGIC 1B (0x52)] + [tableLen 1B] + [table] + [idLen 2B BE] + [id] + [colLen 1B] + [col] + [IV 12B] + [Ciphertext + Tag 16B]`
     and verifies Additional Authenticated Data:
     $$\text{AAD} = table + \text{"+"} + id + \text{"+"} + column$$
   - *Security Guarantee:* Any attempt to swap ciphertexts across rows, columns, or tables produces an immediate `AEADBadTagException`. Formally proven in ProVerif (`pqchat_duress_wipe.pv`, 12/12 lemmas).
3. **Plaintext Structural & Indexing Columns:**
   - Only non-secret relational/routing and SQLite indexing fields remain plaintext: primary/foreign keys (`id`, `contactId`, `groupId`, `memberId`, `pollId`, `transferId`, `backupContactId`), timestamps & delivery state (`timestamp`, `lastActive`, `createdAt`, `expiresAt`, `status`, `retryCount`, `lastAttemptTimestamp`), sequence/bitmap state (`seqEpoch`, `seqNum`, `ackNum`, `counterOut`, `counterIn`, `rekeyEpoch`, `receivedBitmapBase`, `receivedBitmap`, `isInitiator`, `isVerified`, `isOutgoing`, `isActive`, `isMultiChoice`, `isClosed`, `voiceDurationMs`), ephemeral public DHT routing metadata (`slotTarget`, `ackTarget`, `dht_node_cache`, `dht_outbox` scheduling columns, `attachment_budgets`, `pkNew`), and `PendingRekeyOfferEntity.pkNew`.
   - **Architectural Rationale:**
     - *Query and Indexing Requirements:* SQLite B-trees require plaintext keys and ordering timestamps (`ORDER BY timestamp ASC/DESC`) for efficient pagination and composite queries `(contactId, seqEpoch, seqNum)`, while random-IV AEAD (`MAGIC_ROW_BOUND_V2`) protects contact names, group/member names, SAS codes, fingerprints, ephemeral TTLs, reactions, replies, polls, and message contents without deterministic encryption leakage.
     - *Implementation boundary:* Kotlin/JVM code handles protocol cryptography and Room field encryption via Bouncy Castle, JCA and Android Keystore. There is no SQLCipher database or app-specific cryptographic JNI layer. Hardware backing depends on the device. The build extracts two native networking executables, `libtor.so` and `liblyrebird.so`. AndroidX dependencies can package additional native code for graphics, storage and camera support. Platform providers may also use native implementations.
   - **Residual Risk Assessment:**
     - Metadata exposure under root/offline flash extraction is strictly limited to opaque contact/group UUIDs, message counts, sequence numbers, and timestamps; **contact names, group names, SAS codes, fingerprints, ephemeral TTLs, reactions, poll questions/votes, message plaintexts, and all session keys remain encrypted under `MAGIC_ROW_BOUND_V2`**.
     - `slotTarget` and `ackTarget` are derived per message. DHT values are temporary and can be evicted at different times by different peers. An observer can retain a separate history of previously seen targets.
4. **Privacy-Preserving Research Telemetry Export (`PrivacyPreservingResearchExport`):**
   - Optional research exports enforce `FORBIDDEN_EXPORT_FIELDS`, stripping all target prefixes, group IDs/prefixes, message prefixes, and exact wall-clock timestamps and exporting only coarse latency/offline histograms and aggregate counts.

### 7.2. Physical Coercion, Duress PIN, and Plausible Deniability

Under physical coercion (*rubber-hose cryptanalysis* or forced device unlock):
1. **Duress PIN Activation (`KeystoreCrypto.deleteMasterKey`):**
   - The user enters a dedicated emergency Duress PIN instead of their normal PIN.
   - The application immediately invokes `KeystoreCrypto.deleteMasterKey()`, triggering an irreversible hardware-level erasure of the AES-256-GCM master key from the Android Keystore (StrongBox Keymaster / Titan M chip or TEE).
   - In-memory sensitive key buffers and entity secrets are wiped immediately via `zeroSensitiveMemory()` / `fill(0)`.
   - Clearnet fallback is blocked fail-closed across both Mainline BEP-44 and libp2p transports whenever embedded Tor is enabled and degraded.
2. **Cryptographic Irreversibility:**
   - Without the Keystore master key, all local ciphertexts in Room SQLite become indistinguishable from pure cryptographic noise. The probability of recovering any message, ratchet key, or KEM secret is bounded by AES-256 security:
     $$P_{\text{recover}} < 2^{-256}$$
   - Formally proved in ProVerif (`pqchat_duress_wipe.pv`, 12/12 lemmas).
3. **Plausible Deniability via `DecoyNotesScreen`:**
   - Instead of displaying a suspicious crash or wiped screen, the app seamlessly launches `DecoyNotesScreen`, displaying a harmless personal note-taking interface populated with benign decoy notes.
   - To an adversary inspecting the device, the app appears to be an innocent utility, protecting the user from punitive consequences.

### 7.3. Hardware Android Keystore: StrongBox HSM, TEE, and Unlocked Device

Master key management in `KeystoreCrypto`:
1. **StrongBox HSM Prioritization (API 28+):**
   - During key generation, the app attempts to create keys in a dedicated hardware security module (**StrongBox Keymaster**, e.g., Google Titan M chip or OEM equivalent) via `setIsStrongBoxBacked(true)`.
   - If a dedicated StrongBox chip is unavailable (`StrongBoxUnavailableException` / `ProviderException`), a seamless, secure fallback to the standard hardware Trusted Execution Environment (**TEE Keymaster**) occurs.
2. **Unlocked Device Requirement (`setUnlockedDeviceRequired(true)`):**
   - The Keystore master key is configured with the `setUnlockedDeviceRequired(true)` flag.
   - Encryption and decryption operations can only occur when the device screen is physically unlocked by the user (PIN, pattern, biometrics). While the phone is locked (e.g., following device seizure), hardware Keystore rejects all cryptographic requests.
3. **Optional App Biometric Lock:**
   - An optional UI lock (`BiometricAuthHelper` / `BiometricPrompt`) is integrated with `BiometricManager.Authenticators.BIOMETRIC_STRONG or DEVICE_CREDENTIAL`.
   - When enabled, the app requires user authentication (fingerprint, facial recognition, or screen lock PIN) before granting access to conversation screens.

### 7.4. Enforcement of `ro=1` Flag (BEP 43) in All Leaf Node Queries

Per BitTorrent BEP 43 (*Read-only DHT Nodes*):
- PQChat.DHT operates exclusively in **Client-Only Leaf Node** mode (`AGENTS.md §1`) — the device never routes third-party queries or buffers third-party data.
- The `ro=1` flag is strictly enforced in **all** KRPC queries sent by the client, including `find_node`, `get`, `ping`, and **`put` (BEP 44)**.
- **Rationale for PUT Queries:** Even when a smartphone stores a mutable record (`put`), it does not become a routing node. Nodes receiving a `put` packet with `ro=1` store the record at the destination target, but **do not add the smartphone's IP and port to their Kademlia routing tables**. This shields the smartphone from unwanted incoming traffic, reflection/amplification attacks, and network topology mapping.

### 7.5. UI Capture Protection (`FLAG_SECURE`)

Windows handling sensitive material enforce `FLAG_SECURE` (`WindowManager.LayoutParams.FLAG_SECURE`):
1. **HandshakeScreen (QR Key Exchange):**
   - The QR code displays the Hybrid KEM public key ($pk_A$, 832 B: 800 B ML-KEM-512 + 32 B X25519) and public initialization seed ($Seed_{\text{init}}$, 32 B) = 864 B total.
   - Enabling `FLAG_SECURE` prevents malicious background apps (e.g., screen recording tools, spyware) from capturing QR code frames during pairing.
2. **ChatScreen (Active Conversation):**
   - `FLAG_SECURE` blocks screenshots and hides chat previews in the Android system Recent Apps switcher, protecting against content leakage when the phone is temporarily unlocked by a third party.

### 7.6. Memory Hygiene and Elimination of Sensitive Data from Logs

Per `AGENTS.md §1`:
- All diagnostic modules (`MessageDebugLogger`, `ChatViewModel`, `ChatRepository`) are free of any logging of plaintext message content (`text`), private Ed25519 seeds (`edPrivateKeySeed`), secret handshake seeds (`seedInit`), and symmetric session keys (`msgKey`, `kHs`).
- Diagnostic logs contain solely protocol metadata (event identifiers, frame types, sequence counters, payload sizes, and public target hashes).
- In production builds (`release`), diagnostic logging is stripped at compile time (`BuildConfig.DEBUG == false`).

---

## 8. Summary

The combined defenses reduced modeled correlation accuracy in the reported configurations. The stated range of 5.2–9.7% reflects those configurations and their observer assumptions. The comparison baseline was 4.0%.

Local controls cover storage encryption, key erasure and screen capture restrictions where supported by the device. Active device compromise and cross-network correlation remain separate threats.
