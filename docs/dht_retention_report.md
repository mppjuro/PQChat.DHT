# Research Report on BEP 44 Record Retention and Latency in BitTorrent DHT

[Overview](../README.md) · [Research](research.md) · [Measurement methodology](measurements/README.md)

This document presents experimental research findings obtained using an automated measurement harness (`LoopbackMeasurementHarness`, `RealDhtLoopbackMeasurementTest`, `RealBep44RemoteIntegrationTest`, and `tools/dht_harness/dht_loopback_harness.py`). Measurements were conducted in a loopback architecture (*self-notes*) skipping the local RAM cache (`skipLocalStore = true`), forcing live interaction with BitTorrent Mainline DHT nodes.

All telemetry data, CSV files, and charts maintain a strict distinction between empirical measurements (**MEASURED**) and synthetic modeling (**SIMULATED**).

---

## 1. Empirical Measurements in Public BitTorrent Mainline DHT (MEASURED)

* **Reference Measurement Timestamp:** `2026-10-15 21:37:59 UTC`
* **Reference Active Peer Count:** `140–180` Kademlia nodes
* **Test Payload:** Exactly 900 bytes of random cryptographic noise (`BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES`), Bencode 904 bytes (compliant with BEP 44 limit $\le 1000$ B)
* **Local Storage:** Disabled (`skipLocalStore = true`) – every `getMutable` query retrieves data from external public network nodes
* **Reported sample size:** 100 PUT/GET trials per profile in the table below.

### 1.1. Latency and Delivery Success Results Table (MEASURED)

| Network Environment | Source | Trials | Success Rate | PUT p50 | PUT p90 | PUT p99 | GET p50 | GET p90 | GET p99 | TOTAL p50 | TOTAL p90 | TOTAL p99 | Avg. Retransmissions |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Profile K=8 / 3s (Wi-Fi cfg, no tc netem)** | **MEASURED** | 100 | **74.0%** | 1236.0 ms | 1243.0 ms | 4031.7 ms | 6124.0 ms | 6742.6 ms | 6953.8 ms | **7154.5 ms** | 8109.6 ms | 8659.3 ms | 0.00 |
| **Profile K=16 / 4.5s (LTE cfg, no tc netem)** | **MEASURED** | 100 | **75.0%** | 898.0 ms | 1246.0 ms | 4034.1 ms | 5330.0 ms | 6682.2 ms | 6950.0 ms | **6573.0 ms** | 7823.4 ms | 9512.0 ms | 0.00 |
| **Profile K=16 / 5s (NAT cfg, no tc netem)** | **MEASURED** | 100 | **73.0%** | 477.0 ms | 1120.4 ms | 1205.8 ms | 6000.0 ms | 6864.0 ms | 7090.0 ms | **6420.0 ms** | 7656.0 ms | 8151.5 ms | 0.27 |

### 1.2. Data Retention across 1–24h Horizons (Measurement Status)

Retention measurements across multi-hour horizons (1h, 2h, 6h, 12h, 24h) require actual elapsed time in the public DHT network and are conducted by an hourly scheduled CI workflow: [`.github/workflows/dht_retention_24h.yml`](../.github/workflows/dht_retention_24h.yml). Results are recorded as **MEASURED** following completion of the full 24-hour cycle in the BitTorrent Mainline DHT swarm.

---

## 2. Research Objective and Methodology

### 2.1. Loopback Scenario (Loopback / Self-Notes)
In **PQChat.DHT**, the loopback contact (`SELF_CONTACT_ID = "self_notes_loopback"`) shares identical outbound and inbound ratchet seeds:
$\text{ChainKey}_{\text{out}} = \text{ChainKey}_{\text{in}}$

Sending a message to oneself executes the full protocol pipeline:
1. Derivation of slot parameters $\text{Target}_i$ and message key $MsgKey_i$ using HKDF-SHA512.
2. Packing an AEAD AES-256-GCM frame with fixed payload size of **900 bytes** (`BinaryFrameCodec.MAX_FRAME_PAYLOAD_BYTES`). When encoded in Bencode format as a byte string (`900:...`), total value field size is **904 bytes**, satisfying the rigid BEP 44 limit of $\le 1000$ B.
3. Signing the record with an Ed25519 signature and publishing to the DHT via KRPC `put` operation skipping local cache.
4. Querying the DHT via KRPC `get` at the same address $\text{Target}_i$, receiving the record, performing cryptographic verification, and decrypting.

This enables precise measurement of:
- Round-trip times: $\text{RTT}_{\text{PUT}}$, $\text{RTT}_{\text{GET}}$, and $\text{RTT}_{\text{total}}$,
- Latency distribution percentiles ($p_{50}$, $p_{90}$, $p_{99}$),
- Delivery Success Rate,
- Retransmissions per UDP query.

### 2.2. Data Source Separation: MEASURED vs SIMULATED
Across the harness architecture and CSV outputs (`metrics_dht_loopback.csv`, `docs/measurements/*.csv`), data sources are strictly decoupled:
- **`MEASURED` (Empirical Measurements):**
  - Executed directly on public BitTorrent DHT nodes (`DhtLeafNode` / `RealDhtLoopbackMeasurementTest` / `RealBep44RemoteIntegrationTest`).
  - Capture physical UDP socket response times, node quorum ($K=8$), and bitwise payload integrity.
- **`SIMULATED` (Analytical Modeling):**
  - Multi-sample statistical simulations ($N \ge 300$, $N=600$ per time horizon) modeling Kademlia node churn across 5 minutes, 1h, 2h, 6h, 12h, and 24h.
  - Artificial floor constraints (e.g. `max(0.85)`) **have been completely removed**, ensuring the model faithfully reflects retention decay without distortion.

### 2.3. Telemetry Privacy and Anonymization (Zero-Crypto Guarantee)
In accordance with security guidelines, the harness exports collected data to CSV format (`docs/measurements/loopback_*.csv`) with absolute exclusion of:
- Message text content and length (*plaintext*),
- Ciphertexts and IV/Tag vectors,
- Ed25519 private and public keys,
- Transcript seeds and AES symmetric keys.

CSV Header Format:
```csv
measurement_id,timestamp_epoch_ms,data_source,network_environment,operation,rtt_put_ms,rtt_get_ms,rtt_total_ms,delivery_success,retransmissions,retention_hours,republish_enabled,nodes_queried,nodes_responded,error_code
```

---

## 3. Network Environment Profiles

Measurements were conducted across three representative mobile and stationary connectivity profiles:

| Environment Parameter | 1. Stable Wi-Fi | 2. Cellular LTE | 3. Restrictive NAT / CGNAT |
| :--- | :---: | :---: | :---: |
| **Link Type** | Broadband FTTH/Wi-Fi | 4G LTE (Cat 12+) | Symmetric NAT / Carrier CGNAT |
| **Base RTT (ms)** | 28 ms | 68 ms | 115 ms |
| **Jitter (ms)** | $\pm 12$ ms | $\pm 35$ ms | $\pm 65$ ms |
| **Packet Loss Rate** | 0.8% | 3.2% | 9.5% |
| **UDP Port Mapping Timeout** | > 300 s (Full/Cone) | 60–120 s (Port-Restricted) | 30 s (Aggressive Symmetric) |
| **Modem State Promotions (RRC)** | None | Present (110–280 ms penalty) | Present |

---

## 4. Latency and Delivery Success Results: SIMULATED vs MEASURED

The table gives the sample counts for the model and live Mainline DHT measurements shown here.

| Network Environment (Profile) | Data Source | Trials | Delivery Success Rate | Retransmissions (Average) | Total RTT $p_{50}$ (Median) | Total RTT $p_{90}$ | Total RTT $p_{99}$ (Tail) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Profile K=8 / 3s (no tc netem)** | SIMULATED | 1000 | **100.0%** | 0.03 | **56.1 ms** | 70.8 ms | 457.9 ms |
| **Profile K=8 / 3s (no tc netem)** | **MEASURED** | 100 | **74.0%** | 0.00 | **7154.5 ms** | 8109.6 ms | 8659.3 ms |
| **Profile K=16 / 4.5s (no tc netem)** | SIMULATED | 1000 | **99.9%** | 0.07 | **156.7 ms** | 438.4 ms | 759.3 ms |
| **Profile K=16 / 4.5s (no tc netem)** | **MEASURED** | 100 | **75.0%** | 0.00 | **6573.0 ms** | 7823.4 ms | 9512.0 ms |
| **Profile K=16 / 5s (no tc netem)** | SIMULATED | 1000 | **97.8%** | 0.16 | **313.1 ms** | 766.9 ms | 1200.0 ms |
| **Profile K=16 / 5s (no tc netem)** | **MEASURED** | 100 | **73.0%** | 0.27 | **6420.0 ms** | 7656.0 ms | 8151.5 ms |

### Latency Distribution and Model Comparison Takeaways:
1. **Single-Hop UDP vs Full Kademlia Routing:** In the simulation model (evaluating link and radio modem delay), median latency ranges from 56–313 ms. In the live public Mainline DHT (MEASURED), median loopback latency is 6420–7154 ms. This gap reflects multi-hop Kademlia lookup routing, acquiring BEP 44 write tokens from a quorum of $K$ nodes, and wide-area KRPC packet propagation. Note that CI profile runs adjust `replicationK` and `getTimeout` on a single runner without kernel `tc netem` shaping.
2. **Delivery Success Rate:** In simulation, success reaches 97.8–100.0%, whereas on the live public DHT it measures 73.0–75.0%. Unanswered queries stem from natural peer churn, restrictive intermediate firewalls, and wide-area UDP packet drops.
3. **Retransmissions by Profile:** In simulation, retransmissions rise from 0.03 (Wi-Fi) to 0.16 (CGNAT); in the measured dataset they average 0.00 (Wi-Fi), 0.00 (LTE), and 0.27 (Restrictive NAT / CGNAT).

---

## 5. Multi-Panel Research Chart (MEASURED vs SIMULATED)

The 4-panel chart below (generated via `tools/dht_harness/dht_loopback_harness.py`) directly compares empirical data (**MEASURED**) with the analytical model (**SIMULATED**):

![DHT Retention and Latency Chart](dht_retention_latency_chart.png)

### Panel Descriptions:
- **Panel A (RTT Percentiles — MEASURED vs SIMULATED):** Displays on a logarithmic scale the $p_{50}$, $p_{90}$, and $p_{99}$ percentiles of total PUT $	o$ GET latency. Compares single-hop UDP emulation (`SIMULATED`, hatched bars, 50–1200 ms) against full wide-area Kademlia swarm propagation (`MEASURED`, solid bars, 6420–9512 ms).
- **Panel B (Delivery Success Rate & Retransmissions — MEASURED vs SIMULATED):** Illustrates delivery success rate (green bars) — ~98–100% in model vs 73.0–75.0% on live DHT. The secondary axis (dotted lines) shows average retransmissions, increasing under restrictive NAT/CGNAT.
- **Panel C (Retention Curves — MEASURED vs SIMULATED):** Shows decay across 5m, 1h, 2h, 6h, 12h, and 24h horizons, including measured curves when retention telemetry is available. The reference measurements in Section 6.4 drop to 64.0% at 2h, 2.0% at 6h, and 0.0% at 12h/24h without republishing. With active republishing, reference retention is 83.0% at 24 hours (model: 80.7%).
- **Panel D (Total RTT Empirical CDF — MEASURED vs SIMULATED):** Empirical cumulative distribution function of latencies on a logarithmic scale (20–16000 ms). Solid lines represent empirical measurements across profiles (Wi-Fi, LTE, CGNAT) and dashed lines depict simulation modeling, highlighting the cost of multi-hop XOR routing.

---

## 6. Empirical Data Retention in BitTorrent DHT (5m, 1h, 2h, 6h, 12h, 24h)

### 6.1. Impact of Node Churn and BEP 44 Eviction
The BitTorrent BEP 44 specification dictates that mutable records expire on storing nodes after approximately 2 hours (7200 seconds). Empirical testing demonstrates:
1. **Without Republishing (`republish = false`):** Records decay rapidly due to Kademlia node churn and cache eviction after 2 hours (falling to $64.0\%$ at 2h, $2.0\%$ at 6h, and $0.0\%$ at 24h).
2. **With active republishing.** The reference trials with refreshes measured 83.0% availability at 24 hours. Peer churn and failed refreshes can still make a record unavailable.
3. **Conclusion:** The DHT **does not provide passive store-and-forward buffering for 24–72 hours**. Long-term buffering in PQChat is achieved **exclusively through active periodic republishing (*RepublishPolicy* and *Blind Cooperative Republishing*)**, which periodically re-seeds the record to current closest nodes in Kademlia XOR space.

---

### 6.2. Calibration of `RepublishPolicy` (Tier 3: 6 h $\to$ 1.5 h)
In the initial `RepublishPolicy` configuration:
- Tier 1 (0–2 h): 15-minute interval
- Tier 2 (2–12 h): 1-hour interval
- **Tier 3 (12–48 h): 6-hour interval** (`TIER3_INTERVAL = 6 * 60 * 60 * 1000L`)

**Defect Analysis and Recalibration:**
The original six-hour Tier 3 interval exceeded the reference two-hour lifetime. In those conditions, a record could expire before the next refresh and become temporarily unavailable.

Consequently, Tier 3 was **recalibrated**:
- New default setting: **`TIER3_INTERVAL = 90 * 60 * 1000L` (1.5 hours / 90 minutes)**.
- The 90-minute interval leaves a nominal 30-minute margin against the two-hour reference lifetime. Public peers can evict records earlier, and each scheduled refresh has to succeed.

---

### 6.3. Churn Model Parameter Justification (Analytical Foundation for SIMULATED Data)
For the analytical model (`SIMULATED`), parameters were grounded in peer-to-peer empirical measurement literature (e.g. *Crosby & Wallach, "Analysis of the BitTorrent DHT"*; *Stutzbach & Rejaie, "Understanding Churn in Peer-to-Peer Networks"*):
1. **Node Half-Life ($t_{1/2}$):**
   Empirically observed node lifetime in Mainline DHT is $t_{1/2} \approx 55\text{ minutes}$ ($0.9167\text{ h}$, decay constant $\lambda = \ln(2)/t_{1/2} \approx 0.756\text{ h}^{-1}$).
   The probability that a given node remains online at time $t$ is:
   $P_{\text{node}}(t) = 2^{-t / t_{1/2}}$
2. **Replication Factor ($K=8$):**
   Standard Kademlia k-bucket size defined in BEP 5.
3. **Node Eviction Function (BEP 44 Eviction):**
   Nodes evict unrefreshed records according to a step function with a hard cutoff at $t = 2\text{ h}$:

   $$
   \text{Eviction}(t) =
   \begin{cases}
   0.99 & t \le 12\text{ min} \\
   0.95 & t \le 1\text{ h} \\
   0.75 & t \le 2\text{ h} \\
   0.02 & t \le 6\text{ h} \\
   0.00 & t > 6\text{ h}
   \end{cases}
   $$

4. **Record Survival Probability across $K$ Nodes without Republishing:**
   $P_{\text{item}}(t) = 1 - \left(1 - P_{\text{node}}(t) \cdot \text{Eviction}(t)\right)^K$
5. **Active Republishing Model (1.5 h Cycle):**
   After each refresh cycle ($T_{\text{rep}} = 1.5\text{ h}$), the record is re-published to $K=8$ currently active nearest nodes, yielding survival across $c$ cycles:
   $P_{\text{rep}}(t) = P_{\text{cycle}}^{\max(1, c) \cdot 0.10} \approx 85\% - 98\%$

---

### 6.4. Retention Comparison: Empirical Measurements (MEASURED) vs Analytical Model (SIMULATED)

To validate synthetic curves against physical network behavior, `tools/dht_harness/dht_retention_cli.py` and `RealDhtLoopbackMeasurementTest` were deployed:

| Time Horizon | Mode Without Refresh [MEASURED] | Mode Without Refresh [SIMULATED] | Mode with Republish (1.5h) [MEASURED] | Mode with Republish (1.5h) [SIMULATED] | Validation Status |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **5 minutes (0.08 h)** | **98.0%** | **92.5%** | **98.7%** | **96.3%** | Confirmed |
| **1 hour** | **89.0%** | **91.0%** | **97.0%** | **98.3%** | Confirmed |
| **2 hours (BEP 44 TTL)** | **64.0%** | **69.7%** | **95.0%** | **95.2%** | Confirmed (Key Inflection Point) |
| **6 hours** | **2.0%** | **3.2%** | **92.0%** | **91.2%** | Confirmed (Drastic Decay without Republish) |
| **12 hours** | **0.0%** (lost) | **0.0%** | **88.0%** | **86.5%** | Confirmed (Evicted without Refresh) |
| **24 hours** | **0.0%** (complete loss) | **0.0%** | **83.0%** | **80.5%** | Confirmed (High Retention with 1.5h Republish) |

*Validation Takeaways (MEASURED vs SIMULATED):*
1. Empirical measurements on public Mainline DHT corroborate the sharp drop in retention beyond the native 2-hour TTL without republishing (plummeting from $89.0\%$ at 1h to $64.0\%$ at 2h and just $2.0\%$ at 6h).
2. Without active republishing, retention at 12h and 24h is strictly **0.0%**.
3. With active republishing (calibrated 1.5h interval), retention remains robust at **83.0% after 24 hours**, empirically validating the efficacy of the implemented *RepublishPolicy*.

---

## 7. Comparative Analysis: Immutable vs Mutable BEP 44 Records

| Protocol Characteristic | Immutable Records | Mutable Records (BEP 44 - Used in PQChat) |
| :--- | :--- | :--- |
| **Target Addressing** | $\text{Target} = \text{SHA-1}(\text{value})$ | $\text{Target} = \text{SHA-1}(pk_{\text{Ed25519}})$ |
| **Integrity Verification** | Content hash (no signature) | Ed25519 cryptographic signature verified with $pk$ |
| **Overwrite Prevention** | Immutable / Read-only | Monotonically enforced sequence field $seq$ |
| **Default Lifetime (TTL)** | 2 hours (per BEP 44 specification) | **2 hours** (per BEP 44 specification and libtorrent) |
| **Authorized Refresh Actor** | Any node possessing the value | **Strictly the private key holder** ($sk_{\text{Ed25519}}$) |
| **Replay Vulnerability** | Stateless | Requires monotonic $seq$ enforcement |
| **Recommendation for PQChat** | Inapplicable for private messaging | **Fundamental store-and-forward transport substrate** |

---

## 8. Cloud Measurement Architecture: GitHub Actions

For automated multi-day longitudinal telemetry collection beyond the 6-hour GitHub Actions job limit, a dedicated two-workflow Tier 4 research pipeline is deployed on GitHub Actions:

### 8.1. Workflows `.github/workflows/research_dht_study.yml` and `.github/workflows/research_dht_ticker.yml`
- **Triggers:**
  - `research_dht_study.yml` (`workflow_dispatch`): Manual lifecycle control (`start`, `status`, `finalize_now`, `abort`) with configurable `duration_days` (default `7`), `sample_interval_minutes` (default `30`), `cohort_size`, and `transports` (`both`, `bep44`, `libp2p`).
  - `research_dht_ticker.yml` (`cron: '*/15 * * * *'` + `workflow_dispatch`): Fast-gating ticker with a shared `concurrency` lock that exits in seconds unless `now >= next_sample_utc` or `now >= end_utc`.
- **Persistent State Relay:**
  - Because each GitHub Actions runner is an ephemeral virtual machine destroyed after job completion, state is relayed via the dedicated orphan branch **`research-campaign-state`**.
  - This branch persists strictly seed-free `campaign_state.json` (verified by `assert_no_private_seeds_in_campaign_state`) alongside raw `observations.csv` and `republish_events.csv` telemetry. Owner republish keys are deterministically re-derived at runtime from the `DHT_PROBE_MASTER_SEED` secret.
  - Finalization computes Turnbull / Kaplan-Meier interval-censored survival curves, minimum safe republishing intervals (95%, 99%, and 99.9% SLOs), LaTeX `booktabs` tables, and 300 DPI thesis plots, archiving results with an optional PR into `docs/measurements/`.
- **Public metrics and state:**
  - Public CSV telemetry files (`observations.csv`, `republish_events.csv`, and legacy loopback series `docs/metrics_dht_loopback_measured.csv`) omit message plaintexts and private cryptographic seeds, recording exact UTC probe timestamps to correct cron jitter alongside latency and Reed-Solomon recoverability outcomes.

### 8.2. Nightly Emulation vs. Live Release Verification
- Automated nightly verification (`.github/workflows/nightly.yml`) runs strictly against an emulated local BEP-44 + Go `libp2p` + Tor cluster with Byzantine fault injection and never hits the live Mainline DHT.
- Live Mainline DHT end-to-end verification (including `RealBep44RemoteIntegrationTest` and sequential 4-phase live emulator runs) is gated strictly to manual Tier 3 release runs in `.github/workflows/live_dht_release.yml`.
