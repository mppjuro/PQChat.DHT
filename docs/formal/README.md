# Formal Security Verification of the PQChat.DHT Protocol (ProVerif 2.05)

[Overview](../../README.md) · [Verification guide](../verification.md) · [Protocol](../PROTOCOL.md) · [Proof results](verification_summary.md)

This directory contains complete formal cryptographic models and automated machine-checked security proofs for the **PQChat.DHT** protocol in the symbolic Dolev-Yao model using the **ProVerif 2.05** protocol verifier.

---

## 1. Scope of Models and Verified Security Properties

The protocol combines:
* **Hybrid Key Encapsulation Mechanism (Hybrid KEM):** Combining post-quantum **ML-KEM-512** (FIPS 203) and classical **X25519 ECDH** (RFC 7748) for dual defense (*Dual-Defense / IND-CCA2*).
* **Dual Unidirectional Chains:** Based on **HKDF-SHA512** (RFC 5869), where track $A \to B$ and track $B \to A$ are completely decoupled numerically and in addressing space.
* **Context-Bound AEAD Payload Encryption:** **AES-256-GCM** with AAD binding to destination target and transmission direction.
* **Anti-Grinding Commitment and SAS:** **SHA-256** hash with transcript commitment $Commitment = \text{SHA-256}(\text{"PQChat\_AntiGrind\_v2"} \parallel Seed_{init} \parallel Transcript)$ and 8-digit **Short Authentication String (SAS)**.
* **One-Time Ed25519 Transport Signatures (BEP 44):** Used strictly as an ephemeral single-use token for writing to the DHT.
* **Key Hopping:** Ephemeral destination address $\text{Target}_i = \text{SHA-1}(pk_i)$.
* **Secure Slot Sanitization (900-Byte Tombstone):** Overwriting consumed DHT records with a rigid 900-byte CSPRNG noise frame at sequence number $\text{seq} + 1$, preventing DHT nodes and eavesdroppers from detecting message consumption timing.
* **Database Row-Bound AEAD (`MAGIC_ROW_BOUND_V2`):** SQLite database encryption where AAD strictly binds to $\text{table} \parallel \text{id} \parallel \text{column}$, mathematically defeating row/column swap attacks.
* **Duress Hardware Key Purge:** Cryptographic deletion of Android Keystore master keys (`KeystoreCrypto.deleteMasterKey`) and deterministic activation of Decoy Notes mode upon duress PIN entry.

The suite checks 87 outcomes across eleven models, including broken-ECC post-quantum resilience, public BEP-44 reachability, selective PQSA ACK and epoch consistency, post-leave group membership enforcement, bounded retention forward-secrecy soundness, and the expected falsification in the negative control.

### (1) Secrecy
* **Secrecy of Master Key and Ratchet Chains (`pqchat_protocol.pv`, `pqchat_secrecy.pv`):**
  * `Query not attacker(secret_master_key[]) is true`
  * `Query not attacker(secret_chain_A2B[]) is true`
  * `Query not attacker(secret_chain_B2A[]) is true`
  * A public DHT network observer or physical observer of the plaintext QR code ($pk_A^{hybrid} \parallel Seed_{init}$) cannot learn the master key $MasterKey$ or channel keys $ChainKey_{A \to B}$, $ChainKey_{B \to A}$.
* **Secrecy of Message Payloads & Micro-Payloads:**
  * `Query not attacker(secret_msg_A2B[]) is true`
  * `Query not attacker(secret_msg_B2A[]) is true`
  * `Query not attacker(secret_reaction_emoji[]) is true` (Type `0x07` Reaction)
  * `Query not attacker(secret_location_pin[]) is true` (Type `0x08` Location Pin)
  * `Query not attacker(secret_micro_doc[]) is true` (Type `0x0C` Compressed Micro-Doc)
  * `Query not attacker(secret_introducer_card[]) is true` & `secret_introducer_seed_C[]` (Type `0x0C` Trusted Contact Introducer)
  * `Query not attacker(secret_read_bitmap[]) is true` & `secret_read_base_seq[]` (Cover-ACK `"PQRR"` Read Receipt)
  * `Query not attacker(secret_resync_counter[]) is true` (Type `0x0E` Ratchet Resync)
  * `Query not attacker(secret_reply_ref[]) is true` (Micro-Reply `0x5250`)
  * All payload contents exchanged in both directions are unreachable by a Dolev-Yao adversary.

### (2) Mutual Authentication and Transcript Binding (Authentication & SAS Binding)
* **Injective Correspondence Agreement (`pqchat_protocol.pv`, `pqchat_secrecy.pv`):**
  * `Query inj-event(AliceFinished(pkA_kem, pkA_x, seed, ckA2B, ckB2A, sas)) ==> inj-event(BobFinished(pkA_kem, pkA_x, seed, ckA2B, ckB2A, sas)) is true`
  * Completion of the handshake by Alice guarantees Bob participated in the identical session with matching transcript, identical hybrid KEM keys (ML-KEM-512 + X25519), and identical SAS code.
  * The anti-grinding commitment $Commitment$ prevents an adversary from manipulating parameters in transit while maintaining matching SAS codes.

### (3) Forward Secrecy
* **Resistance to Chain State Compromise (`pqchat_forward_secrecy.pv`):**
  * `Query not attacker(secret_msg_0[]) is true`
  * `Query not attacker(secret_msg_1[]) is false` (proof of non-triviality)
  * When an adversary obtains physical access to device RAM at step $i=1$ and learns $ChainKey_1$, the one-way property of HKDF-SHA512 guarantees that $ChainKey_0$ cannot be computed backward; message $msg_0$ remains fully secret.

### (4) Post-Compromise Security / PCS (Self-Healing State)
* **Secrecy Recovery & Key Confirmation after Hybrid KEM Rotation (`pqchat_post_compromise.pv`):**
  * `Query not attacker(secret_new_chain_key[]) is true`
  * `Query not attacker(secret_msg_post_rekey[]) is true`
  * `Query event(AliceAcceptedRekey(ep, pkk, pkx, ct, eph)) ==> event(BobConfirmedRekey(ep, pkk, pkx, ct, eph)) is true`
  * `Query not event(AliceAcceptedRekey(ep, pkk, pkx, ct, eph)) is false` (reachability sanity check)
  * Even if an adversary completely compromises the chain state ($ChainKey_{old}$), following an asymmetric hybrid ML-KEM-512 + X25519 rekey (Type `0x03` offer + Type `0x04` response) with transcript-bound key confirmation, injecting a fresh secret:
    $$ChainKey_{new} \leftarrow \text{HKDF-Extract}(ChainKey_{old}, SS_{rekey}^{hybrid})$$
    restores full secrecy of subsequent session keys and all future messages.

### (5) Replay Resistance, Selective PQSA ACK & Epoch Consistency
* **Injective Packet Delivery & Lookahead Safety (`pqchat_replay.pv` and `pqchat_protocol.pv`):**
  * `Query inj-event(HandshakeAccepted(target, ct, pkx, salt)) ==> inj-event(HandshakeSent(target, ct, pkx, salt)) is true`
  * `Query inj-event(MessageAccepted(target, seq, msg)) ==> inj-event(MessageSent(target, seq, msg)) is true`
  * `Query inj-event(AliceConfirmedDelivered(target, seq)) ==> inj-event(BobAcceptedMsg(target, seq)) is true`
  * `Query not event(AliceFalseConfirmedSkippedSlot(target, seq)) is true` (missing step 0 under lookahead is never falsely confirmed)
  * `Query inj-event(BobAcceptedEpochMsg(target, ep, msg)) ==> inj-event(AliceSentEpochMsg(target, ep, msg)) is true`
  * `Query not event(OldEpochAcceptedInNewEpoch(target, ep)) is true` (old-epoch frames rejected after epoch transition)
  * Reachability sanity checks for `AliceConfirmedDelivered` and `BobAcceptedEpochMsg` both evaluate to `false` (reachable).

### (6) Unlinkability, Multi-Op Slot Lifecycle and Tombstone Indistinguishability
* **Observational Equivalence (`pqchat_unlinkability.pv`):**
  * `Query Observational equivalence is true`
  * DHT nodes observing queries to $\text{Target}_i = \text{SHA-1}(pk_i)$ cannot distinguish queries of session $(Alice, Bob)$ from queries of session $(Charlie, Dave)$ (Metadata-Free Rendezvous).
  * Ephemeral leaf `myNodeId` rotations emitted across network interface transitions (Wi-Fi / LTE / Tor circuits) remain unlinkable across sessions.
  * Real messages, Poisson cover packets, Blind Republish frames, 900-byte tombstones, full same-slot lifecycles (`Publish SEQ_1` → `Blind Republish SEQ_1` → `Tombstone SEQ_2` vs cover lifecycle), and group sender slots are pairwise observationally indistinguishable on the DHT wire.

### (7) Group Chat Protocol, Epoch-Bound AAD & Post-Leave Enforcement
* **Secrecy, Authenticity, Epoch Rotation & Membership (`pqchat_group_protocol.pv`):**
  * `Query not attacker(secret_sender_group_chain_key[]) is true`
  * `Query inj-event(BobRecvGroupMsg(target_x, g_id, sender_id, msg)) ==> inj-event(AliceSentGroupMsg(target_x, g_id, sender_id, msg)) is true`
  * `Query not attacker(secret_group_msg_pre_leave[]) is true` (Forward Secrecy)
  * `Query not attacker(secret_group_msg_post_leave[]) is true` (Post-Compromise Security in $groupEpoch + 1$)
  * `Query inj-event(CharlieRecvGroupMsgEpoch2(target_x, g_id, sender_id, ep, msg)) ==> inj-event(BobSentGroupMsgEpoch2(target_x, g_id, sender_id, ep, msg)) is true`
  * `Query not event(DepartedMemberMsgAccepted(g_id, departed_id, ep, msg)) is true` (departed member rejected in epoch 2)
  * Reachability sanity checks for `BobRecvGroupMsg` and `CharlieRecvGroupMsgEpoch2` both evaluate to `false` (reachable).

### (8) Duress Hardware Key Purge & Row-Bound V2 Integrity (`pqchat_duress_wipe.pv`)
* **Secrecy of Database Ciphertexts & Master Key Erasure Irreversibility:**
  * `Query not attacker(secret_db_payload[]) is true`
  * `Query not attacker(secret_poll_payload[]) is true` (`polls`)
  * `Query not attacker(secret_vote_bitmask[]) is true` (`poll_votes`)
  * Deletion of master keys from Android Keystore permanently and irreversibly denies decryption of stored Room database ciphertexts.
* **Decoy Mode Activation Correspondence:**
  * `Query inj-event(DecoyModeActivated) ==> inj-event(MasterKeyDeleted) is true`
  * Decoy Notes mode can only be engaged after the master encryption key is completely eliminated.
* **Row/Column Swap Resistance via `MAGIC_ROW_BOUND_V2`:**
  * `Query not event(SwappedRecordDecrypted(secret_db_payload[])) is true`
  * `Query not event(SwappedRecordDecrypted(secret_poll_payload[])) is true`
  * `Query not event(SwappedRecordDecrypted(secret_vote_bitmask[])) is true`
  * `Query not event(SwappedRecordDecrypted(secret_reply_ref[])) is true` (`messages` micro-reply reference)
  * Tampering with or swapping database ciphertext blocks across different tables, rows, or columns (`messages`, `polls`, `poll_votes`) fails decryption (`AEADBadTagException`) due to cryptographic context binding to $AAD = \text{table} \parallel \text{id} \parallel \text{column}$.
* **Strict `MAGIC_ROW_BOUND_V2` Anti-Downgrade Enforcement:**
  * `Query not event(LegacyDowngradeAccepted(secret_v1_plaintext[])) is true`
  * Room `KeystoreConverters` reject legacy V1 (`0x51`) and unheaded raw ciphertext downgrades.

### (9) Public BEP-44 Ops & Reachability Sanity (`pqchat_dht_public_ops_and_reachability.pv`)
* Models public BEP-44 `get`/`put` operations, `target`/`value`/`seq` equality checks, group messaging, and Type `0x0E` ratchet resync alongside 3 non-vacuous reachability sanity checks proving authentication events (`not event(...) is false`) are actually reachable (`8/8` PASS, zero ProVerif rebound warnings).

### (10) Negative Control Falsification (`pqchat_control_weakened_assumption.pv`)
* Deliberately weakens the `pk == expected_pk` check on BEP-44 probe verification so ProVerif **must falsify** authentication (`1/1` PASS), proving the formal model is non-vacuous and catches broken assumptions.

### (11) Broken-ECC Post-Quantum Security (`pqchat_ecc_broken.pv`)
* Models a quantum adversary (Shor's algorithm / HNDL) that compromises **all classical ECC keys**: handshake `X25519`, rekey `X25519` (modeled both by leaking all `sk_x_*` keys onto `c_pub` and defining `x_broken_ss(pkA, pkB)` as publicly computable from the public keys), ephemeral BEP-44 `Ed25519` slot signing keys, and the classical `Ed25519` `KeyRevocation` key (`ed_sk_rev_A`).
* Proves `secret_master_key_pq`, `secret_chain_A2B_pq`, `secret_chain_B2A_pq`, `secret_msg_A2B_pq`, and `secret_msg_post_rekey_pq` remain confidential solely via `ML-KEM-512` + `AES-256-GCM`, hybrid `0x0F v2` KeyRevocation (`Ed25519 + SQIsign Level III`) remains unforgeable despite leaked `Ed25519`, and all 4 honest protocol milestones (`AliceFinishedBrokenEcc`, `BobRecvMsgBrokenEcc`, `AliceAcceptedRekeyBrokenEcc`, `BobAcceptedRevocationBrokenEcc`) are reachable (`10/10` PASS).

---

## 2. Unified Formal Model Suite

| File | Description and Verified Properties |
| :--- | :--- |
| `pqchat_protocol.pv` | Master key and chains, bidirectional AAD, SAS binding, micro-payloads, trusted introduction, cover receipts, ratchet resynchronization, micro-reply authenticity, tombstones, optional SQIsign verified-text correspondence, and hybrid `0x0F v2` KeyRevocation. (**27/27**) |
| `pqchat_secrecy.pv` | **Dedicated Secrecy & Key Confirmation Model:** Verification of $ChainKey_{A \to B}, ChainKey_{B \to A}$, payload secrecy, and injective agreement with hybrid X25519 + ML-KEM-512 handshake. (**5/5**) |
| `pqchat_forward_secrecy.pv` | **Forward Secrecy & Bounded Retention Model:** Formal proof protecting scrubbed past messages (`secret_msg_0`) upon chain compromise plus explicit soundness boundary (`secret_msg_retained`) for retained in-flight/48h/pre-TTL `ackRatchetKey` under device seizure. (**3/3**) |
| `pqchat_post_compromise.pv` | **Post-Compromise Security (PCS) Model:** Self-healing state recovery following hybrid X25519 + ML-KEM-512 rotation with key confirmation and reachability check. (**4/4**) |
| `pqchat_replay.pv` | **Anti-Replay, Selective PQSA & Epoch Consistency Model:** Injective handshake/data agreement, selective PQSA ACK soundness without confirming skipped slot 0, epoch-1 AAD binding, old-epoch rejection, and 2 reachability sanity checks. (**8/8**) |
| `pqchat_unlinkability.pv` | **Unlinkability, Slot Lifecycle & Group/Cover Equivalence Model:** Observational equivalence (`diff-equivalence`) for target hopping, ephemeral `myNodeId` rotation, real/cover/Blind-Republish/tombstone packets, full same-slot publish → republish → tombstone lifecycle, and group sender slots. (**1/1**) |
| `pqchat_group_protocol.pv` | **Group Chat Protocol, Epoch-Bound AAD & Post-Leave Enforcement Model:** Secrecy of group sender key in `0x06`, epoch-bound group AAD, forward secrecy / PCS in $groupEpoch + 1$, Charlie epoch-2 verification, departed-member rejection, and 2 reachability sanity checks. (**8/8**) |
| `pqchat_duress_wipe.pv` | **Duress Wipe & Row-Bound V2 Model:** Master key erasure irreversibility, decoy mode activation correspondence, row/column swap resistance across encrypted tables (`messages`, `polls`, `poll_votes`, including micro-reply references) with AAD binding ($AAD = table \parallel id \parallel col$), and strict `MAGIC_ROW_BOUND_V2` anti-downgrade enforcement. (**12/12**) |
| `pqchat_dht_public_ops_and_reachability.pv` | **Public BEP-44 & Reachability Model:** Public BEP-44 GET/PUT target/value/seq equality, group & `0x0E` resync, plus reachability sanity queries confirming authentication events are reachable. (**8/8**) |
| `pqchat_control_weakened_assumption.pv` | **Negative Control Model:** Deliberately omits `pk == expected_pk` verification and expects falsification to prove non-vacuity. (**1/1**) |
| `pqchat_ecc_broken.pv` | **Broken-ECC Post-Quantum Security Model:** Leaks all classical X25519 (handshake & rekey, modeled as publicly computable from public keys) and Ed25519 (BEP-44 slot & revocation) keys; verifies ML-KEM-512 secrecy, post-rekey healing, hybrid `0x0F v2` KeyRevocation unforgeability, and 4 reachability sanity checks. (**10/10**) |
| `verify_lemmas.py` | Fail-closed dynamic Python verifier parsing live ProVerif output across all 11 models, enforcing complete model coverage, rejecting empty models/missing models/syntax errors/unrecognized `RESULT` lines/`cannot be proved`, using a strict expected-false allowlist, and generating synchronized `verification_summary.md` & `verification_summary.json`. |
| `check_conformance.py` | Static conformance verifier asserting canonical `MODEL` headers, zero JSON/Markdown summary drift, per-model non-empty passing verdicts, Kotlin/Python symbol & test linkage, and cross-layer protocol constants. |
| `run_verification.sh` | Shell script automating execution of proofs in ProVerif across all 11 models with canonical `=== MODEL: <file>.pv ===` headers, invoking `verify_lemmas.py`, propagating non-zero exit codes, and generating `report.txt`. |
| [`verification_summary.md`](verification_summary.md) | Generated traceability table and verdict for the checked-in models (`87/87` across 11 models). |
| `report.txt` | Full Dolev-Yao verification report generated by ProVerif. |

---

## 3. Formal Assumptions & ProVerif Boundaries

ProVerif verifies **symbolic cryptographic properties** under the Dolev-Yao model. Each model states its explicit observer assumptions in [`verification_summary.json`](verification_summary.json). In addition, the following properties are **outside** the scope of ProVerif and must be evaluated through other methods:

* **Wall-Clock Timing, Burstiness & Android Doze:** ProVerif abstracts away packet timestamps, queue delays, exponential inter-arrival times ($\lambda$), and Doze maintenance windows. Traffic-analysis resistance is measured empirically in [`docs/measurements/blinded_private_dht_experiment.md`](../measurements/blinded_private_dht_experiment.md).
* **IP-Layer Peer Pairing:** Symbolic target unlinkability (`pqchat_unlinkability.pv`) covers DHT wire payloads and ephemeral `SHA-1(pk_i)` addresses only. Preventing IP-level correlation requires fail-closed Tor routing.
* **Computational Reductions & Concrete Security Parameters:** ProVerif treats `ML-KEM-512`, `AES-256-GCM`, `HKDF-SHA512`, and `SQIsign Level III` (experimental NIST Round 3 candidate) as ideal black-box algebraic primitives rather than concrete hardness reductions.
* **Outer BEP-44 Availability / DoS Under Broken Ed25519:** In `pqchat_ecc_broken.pv`, leaking `Ed25519` proves that message confidentiality, AEAD integrity, and hybrid `0x0F v2` revocation authenticity survive classical ECC compromise, but does not prevent a quantum attacker from overwriting or censoring outer BEP-44 DHT slots.
* **Implementation & Side-Channel Bugs:** Memory zeroization, Kotlin/JVM runtime behavior, Room/Keystore exception paths, power/timing side channels, and physical OS compromises are not modeled in ProVerif and are addressed by unit/Robolectric tests, static analysis, and fuzzing.
* **Persistent Device Key Retention:** Non-ephemeral `slotEdSeed` is cleared immediately upon delivery/read/expiry and `ackRatchetKey` is bounded to 48 hours for read receipts (latest incoming anchor only); `pqchat_forward_secrecy.pv` explicitly models the residual device-seizure exposure as `secret_msg_retained`, as documented in [`docs/PROTOCOL.md`](../PROTOCOL.md) §6.5.

---

## 4. Running Formal Verification

The CI workflow (`.github/workflows/formal_verification.yml`) runs all 11 models with **ProVerif 2.05**, runs `check_conformance.py`, checks that checked-in `verification_summary.json`/`.md` match live ProVerif output, and runs `tests/test_verify_lemmas.py`.

```bash
bash docs/formal/run_verification.sh
python3 docs/formal/check_conformance.py
python3 -m unittest tests/test_verify_lemmas.py -v
```

The runner script automatically:
1. Detects ProVerif binaries in PATH, `/usr/local/bin`, WSL Ubuntu, or compiles verified ProVerif 2.05 from source in Linux/CI environments.
2. Executes symbolic analysis across each of the 11 `.pv` models with canonical `=== MODEL: <file>.pv ===` headers.
3. Invokes `verify_lemmas.py` in strict fail-closed mode to validate every required lemma, reachability sanity check, and negative control falsification, emitting synchronized `verification_summary.md` and `verification_summary.json`.
4. Generates a detailed verification report in `docs/formal/report.txt`.
5. Returns exit code `0` only when all 11 models and all 87 queries pass with zero syntax or parser errors.
