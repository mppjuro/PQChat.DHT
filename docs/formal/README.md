# Formal Security Verification of the PQChat.DHT Protocol (ProVerif 2.05)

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

Eight fundamental security pillars plus public BEP-44 reachability and negative control falsification were formally verified (62 queries across 10 models):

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
* **Secrecy Recovery after Hybrid KEM Rotation (`pqchat_post_compromise.pv`):**
  * `Query not attacker(secret_new_chain_key[]) is true`
  * `Query not attacker(secret_msg_post_rekey[]) is true`
  * Even if an adversary completely compromises the chain state ($ChainKey_{old}$), following an asymmetric hybrid ML-KEM-512 + X25519 rekey (Type `0x03` offer + Type `0x04` response), injecting a fresh secret:
    $$ChainKey_{new} \leftarrow \text{HKDF-Extract}(ChainKey_{old}, SS_{rekey}^{hybrid})$$
    restores full secrecy of subsequent session keys and all future messages.

### (5) Replay Resistance & Injective Delivery
* **Injective Packet Delivery (`pqchat_replay.pv` and `pqchat_protocol.pv`):**
  * `Query inj-event(HandshakeAccepted(target, ct, pkx, salt)) ==> inj-event(HandshakeSent(target, ct, pkx, salt)) is true`
  * `Query inj-event(BobRecvMsg(target, seq, msg)) ==> inj-event(AliceSentMsg(target, seq, msg)) is true`
  * `Query inj-event(AliceRecvReply(target, seq, msg)) ==> inj-event(BobSentReply(target, seq, msg)) is true`
  * `Query inj-event(BobRecvReaction(target, seq, emoji)) ==> inj-event(AliceSentReaction(target, seq, emoji)) is true`
  * `Query inj-event(AliceRecvLocationPin(target, seq, loc)) ==> inj-event(BobSentLocationPin(target, seq, loc)) is true`
  * No packet in the DHT can be accepted more than once, guaranteed by key-hopping targets $\text{Target}_i = \text{SHA-1}(pk_i)$, fresh IVs, AAD context binding, sequence windows, and slot sanitization via tombstones.

### (6) Unlinkability and Tombstone Indistinguishability
* **Observational Equivalence (`pqchat_unlinkability.pv`):**
  * `Query Observational equivalence is true`
  * DHT nodes observing queries to $\text{Target}_i = \text{SHA-1}(pk_i)$ cannot distinguish queries of session $(Alice, Bob)$ from queries of session $(Charlie, Dave)$ (Metadata-Free Rendezvous).
  * Ephemeral leaf `myNodeId` rotations emitted across network interface transitions (Wi-Fi / LTE / Tor circuits) remain unlinkable across sessions.
  * The rigid 900-byte Tombstone record (CSPRNG noise) written upon message receipt is mathematically indistinguishable from normal 900-byte AES-256-GCM ciphertexts, Blind Republish frames, and 900-byte Poisson cover traffic dummy packets.

### (7) Group Chat Protocol and Key Rotation (Group Protocol & PCS/FS)
* **Secrecy of Group Sender Chain Key (`pqchat_group_protocol.pv`):**
  * `Query not attacker(secret_sender_group_chain_key[]) is true`
  * Distribution of the group sender chain key in Type `0x06` frame (`TYPE_GROUP_CONTROL`, subtype `0x01` INVITE / `0x02` REKEY) over a 1-on-1 hybrid channel (ML-KEM-512 + X25519) guarantees full secrecy against a Dolev-Yao network adversary.
* **Authenticity of Group Messages with AAD Context Binding:**
  * `Query inj-event(BobRecvGroupMsg(target_x, g_id, sender_id, msg)) ==> inj-event(AliceSentGroupMsg(target_x, g_id, sender_id, msg)) is true`
  * AAD context binding $AAD = \text{Target} \parallel GroupID \parallel SenderMemberID$ in AES-256-GCM prevents sender spoofing, group substitution, or target slot swapping.
* **Forward Secrecy and Post-Compromise Security (PCS) in Groups:**
  * `Query not attacker(secret_group_msg_pre_leave[]) is true` (Forward Secrecy: prior group messages remain secret after a member leaves).
  * `Query not attacker(secret_group_msg_post_leave[]) is true` (Post-Compromise Security: messages transmitted in new epoch $groupEpoch + 1$ after member leave `GROUP_SUBTYPE_LEAVE` and key rotation are secret from the former group member).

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
* Models public BEP-44 `get`/`put` operations, `target`/`value`/`seq` equality checks, group messaging, and Type `0x0E` ratchet resync alongside 3 non-vacuous reachability sanity checks proving authentication events (`not event(...) is false`) are actually reachable (`8/8` PASS).

### (10) Negative Control Falsification (`pqchat_control_weakened_assumption.pv`)
* Deliberately weakens the `pk == expected_pk` check on BEP-44 probe verification so ProVerif **must falsify** authentication (`1/1` PASS), proving the formal model is non-vacuous and catches broken assumptions.

---

## 2. Unified Formal Model Suite

| File | Description and Verified Properties |
| :--- | :--- |
| `pqchat_protocol.pv` | **Main Unified Protocol Model:** Master key and chains, bidirectional AAD payloads, SAS binding, micro-payloads (`0x07`, `0x08`), `0x0C` Compressed Micro-Doc & Trusted Contact Introducer, Cover-ACK Read Receipts (`PQRR`), `0x0E` Ratchet Resync, `0x5250` Micro-Reply secrecy & injective authenticity, and 900-byte tombstones. (**25/25**) |
| `pqchat_secrecy.pv` | **Dedicated Secrecy & Key Confirmation Model:** Verification of $ChainKey_{A \to B}, ChainKey_{B \to A}$, payload secrecy, and injective agreement with hybrid X25519 + ML-KEM-512 handshake. (**5/5**) |
| `pqchat_forward_secrecy.pv` | **Forward Secrecy Model:** Formal proof protecting past messages upon compromise of subsequent chain states in device RAM. (**2/2**) |
| `pqchat_post_compromise.pv` | **Post-Compromise Security (PCS) Model:** Formal proof of self-healing state recovery following hybrid X25519 + ML-KEM-512 rotation. (**2/2**) |
| `pqchat_replay.pv` | **Anti-Replay Model:** Proof of injective packet acceptance for handshake and data transmission with slot invalidation. (**2/2**) |
| `pqchat_unlinkability.pv` | **Unlinkability & Tombstones Model:** Observational equivalence (`diff-equivalence`) for target hopping, ephemeral `myNodeId` rotation, and indistinguishability of 900-byte real, cover, Blind Republish, and tombstone frames. (**1/1**) |
| `pqchat_group_protocol.pv` | **Group Chat Protocol & Key Rotation Model:** Secrecy of group sender key distribution in `0x06` frame via 1-on-1 channel (ML-KEM-512 + X25519), authenticity of group messages with AAD binding ($Target \parallel GroupID \parallel SenderMemberID$), and Forward Secrecy / PCS upon member departure ($groupEpoch + 1$). (**4/4**) |
| `pqchat_duress_wipe.pv` | **Duress Wipe & Row-Bound V2 Model:** Master key erasure irreversibility, decoy mode activation correspondence, row/column swap resistance across encrypted tables (`messages`, `polls`, `poll_votes`, including micro-reply references) with AAD binding ($AAD = table \parallel id \parallel col$), and strict `MAGIC_ROW_BOUND_V2` anti-downgrade enforcement. (**12/12**) |
| `pqchat_dht_public_ops_and_reachability.pv` | **Public BEP-44 & Reachability Model:** Public BEP-44 GET/PUT target/value/seq equality, group & `0x0E` resync, plus reachability sanity queries confirming authentication events are reachable. (**8/8**) |
| `pqchat_control_weakened_assumption.pv` | **Negative Control Model:** Deliberately omits `pk == expected_pk` verification and expects falsification to prove non-vacuity. (**1/1**) |
| `verify_lemmas.py` | Dynamic Python verifier parsing live ProVerif output across all 10 models, checking required lemma patterns, and generating `verification_summary.md` & `verification_summary.json` with Kotlin/JVM traceability. |
| `run_verification.sh` | Shell script automating execution of proofs in ProVerif across all 10 models, invoking `verify_lemmas.py`, and generating `report.txt`. |
| `verification_summary.md` | Auto-generated traceability table and live pass/fail verdict (**62/62 PASS across 10 models**). |
| `report.txt` | Full Dolev-Yao verification report generated by ProVerif. |

> **Timing & Traffic-Analysis Boundary:** ProVerif verifies symbolic cryptographic properties under the Dolev-Yao model and abstracts away wall-clock timing. Empirical timing, burstiness, group-size (`2..10`), and Android Doze resistance are evaluated separately in [`docs/measurements/blinded_private_dht_experiment.md`](../measurements/blinded_private_dht_experiment.md).

---

## 3. Running Formal Verification

Executing the formal models requires **ProVerif** (version $\ge 2.04$):

```bash
# Execute full verification suite (62 queries across 10 models):
bash docs/formal/run_verification.sh
```

The script automatically:
1. Detects ProVerif binaries in PATH, `/usr/local/bin`, WSL Ubuntu, or compiles from Inria sources in Linux/CI environments.
2. Executes symbolic analysis across each of the 10 `.pv` models.
3. Invokes `verify_lemmas.py` to verify all 62 queries and emit `verification_summary.md` and `verification_summary.json` (62/62 PASS).
4. Generates a detailed verification report in `docs/formal/report.txt`.
5. Returns exit code `0` when all queries pass.
