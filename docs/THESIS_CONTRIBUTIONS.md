# Attribution and evidence for the thesis introduction

[WMiI UMK, computer science master's thesis requirements, item 4](https://www.mat.umk.pl/panel/wp-content/uploads/informatyka-zalecenia-prace_magisterskie.pdf)
asks the introduction to identify the student's contribution. This inventory classifies
the work visible in [the audited revision](https://github.com/mppjuro/PQChat.DHT/tree/233b991420bcb66e33e2a3994d4891e3f0940e4d).
The unit of attribution is the specific operation in the second column. A module can
contain both integration code and an external implementation, which have separate rows.

**Proposed scope for the introduction.** The engineering contribution is the combination
of asynchronous delivery through expiring DHT slots, authenticated pair and group state,
bounded traffic scheduling, and a reproducible Android evaluation. The evaluation
distinguishes storage availability, successful decryption and human-visible delivery.
The implementation relies on published primitives and external platforms. Git records
changes in this repository. Establish personal authorship from design notes, original
patches and disclosed collaboration before converting these statements to first person.

## Attribution matrix

- **a** denotes a design claimed to have been devised by the student. No row is assigned
  to a solely because the implementation occurs here. The combined polling policy is
  a candidate for further provenance review. Its present classification is b.
- **b** covers a project-specific design assembled or adapted from known techniques.
- **c** covers a local implementation of a published algorithm or specified procedure.
- **d** identifies an external dependency, implementation or tool.

| Module or boundary | Operation being attributed | Class | Inspect in the repository |
| --- | --- | :---: | --- |
| Mainline wire | Bencode encoding, KRPC message representation and UDP transport | c | [Bencode](../app/src/main/java/org/pqchat/dht/dht/bencode/Bencode.kt), [KRPC](../app/src/main/java/org/pqchat/dht/dht/krpc/KrpcMessage.kt), [BEP 5](https://www.bittorrent.org/beps/bep_0005.html) |
| Mutable storage | BEP 44 get and put procedures for signed values | c | [Storage](../app/src/main/java/org/pqchat/dht/dht/leaf/Bep44MutableStorage.kt), [BEP 44](https://www.bittorrent.org/beps/bep_0044.html) |
| Leaf client | Lookup limits, caching and selection of storage nodes for a mobile client | b | [DhtLeafNode](../app/src/main/java/org/pqchat/dht/dht/leaf/DhtLeafNode.kt) |
| Transport selection | Backend priorities, fallback timing and routing when Tor is required | b | [DualStackDhtClient](../app/src/main/java/org/pqchat/dht/network/transport/DualStackDhtClient.kt), [Tor integration](../app/src/main/java/org/pqchat/dht/network/tor/EmbeddedTorManager.kt) |
| Transport dependencies | Tor executable and reference Go interoperability peer libraries | d | [Android dependencies](../app/build.gradle.kts), [Go dependencies](../tools/libp2p_interop/go.mod) |
| Pairing and key lifecycle | Invitation format, binding hybrid contributions, SAS confirmation, per-direction state, refresh and revocation | b | [Handshake](../app/src/main/java/org/pqchat/dht/protocol/HandshakeManager.kt), [ratchet](../app/src/main/java/org/pqchat/dht/protocol/RatchetChain.kt), [rekey](../app/src/main/java/org/pqchat/dht/protocol/RekeyCoordinator.kt) |
| Cryptographic providers | ML-KEM, X25519, signature and AES operations delegated to providers | d | [Hybrid engine](../app/src/main/java/org/pqchat/dht/crypto/HybridKemEngine.kt), [provider declarations](../app/build.gradle.kts) |
| Application protocol | Framing, padding, cover acknowledgments and recipient-specific message processing | b | [Frame codec](../app/src/main/java/org/pqchat/dht/crypto/BinaryFrameCodec.kt), [ACK](../app/src/main/java/org/pqchat/dht/protocol/CoverAckProtocol.kt) |
| Delivery and groups | Room outbox, receipt ordering, group fan-out, key epochs and leave handling | b | [ChatRepository](../app/src/main/java/org/pqchat/dht/data/repository/ChatRepository.kt), [GroupChatRepository](../app/src/main/java/org/pqchat/dht/data/repository/GroupChatRepository.kt) |
| Polling and cover traffic | Focus quotas, weighting, decoy filling, scheduling and blind refresh | b | [Coordinator](../app/src/main/java/org/pqchat/dht/data/repository/RepublishAndPollingCoordinator.kt), [queue](../app/src/main/java/org/pqchat/dht/traffic/OutboundPoissonQueue.kt), [pool](../app/src/main/java/org/pqchat/dht/traffic/BlindRepublishPool.kt) |
| Media and redundancy | Splitting attachments, binding shards to a record, reassembly and media-specific packing | b | [Chunking](../app/src/main/java/org/pqchat/dht/protocol/ChunkingEngine.kt), [record coding](../app/src/main/java/org/pqchat/dht/protocol/WholeRecordCoding.kt), [voice](../app/src/main/java/org/pqchat/dht/media/voice/VoiceSegmentAssembler.kt) |
| Storage and recovery | Binding fields to rows and coordinating the transition to decoy notes | b | [Keystore wrapper](../app/src/main/java/org/pqchat/dht/crypto/KeystoreCrypto.kt), [decoy UI](../app/src/main/java/org/pqchat/dht/ui/screens/DecoyNotesScreen.kt) |
| Android UI and lifecycle | Compose flows, permissions and scheduling as visibility or power state changes | b | [Activity](../app/src/main/java/org/pqchat/dht/ui/MainActivity.kt), [lifecycle](../app/src/main/java/org/pqchat/dht/service/PollingLifecycleCoordinator.kt) |
| Frameworks | Room, Android Keystore, Compose, CameraX, ZXing, WorkManager, zip4j and Firebase SDKs | d | [Build](../app/build.gradle.kts) |
| Data collection | Consent separation, offline manifests, byte-limited ZIPs and aggregate export | b | [Telemetry](../app/src/main/java/org/pqchat/dht/research/ResearchTelemetryManager.kt), [partitioning](../app/src/main/java/org/pqchat/dht/research/ResearchZipParts.kt) |
| Research methodology | Cohort definitions, testbed, simulated and live measurements, evidence selection | b | [Study](../tools/dht_harness/research_campaign.py), [analysis](../tools/republish_study.py), [Tier 5](PERFORMANCE.md) |
| Verification models | Protocol abstractions, queries, conformance rules and negative controls | b | [Formal results](formal/verification_summary.md), [conformance](formal/check_conformance.py) |
| Test and release engineering | Multi-emulator scenarios, required assertions, reproducibility checks and release gating | b | [Orchestrator](../tools/e2e_emulator_orchestrator.py), [JUnit gate](../scripts/check_ci_junit.py), [release](SUPPLY_CHAIN.md) |
| Verification engines | ProVerif, Jazzer, JaCoCo, CodeQL, Gradle and the Android emulator | d | [Actions workflows](../.github/workflows), [Gradle](../app/build.gradle.kts) |

[ML-KEM](https://doi.org/10.6028/NIST.FIPS.203) is the external key encapsulation standard.
[ML-DSA](https://doi.org/10.6028/NIST.FIPS.204) is a separate signature standard supplied
for comparison in the bibliography. The ML-KEM dependency establishes no use of ML-DSA.
Likewise, source code for redundancy and key splitting does not establish authorship
of Reed–Solomon codes or Shamir secret sharing.

## Git evidence and its limits

The [100-commit history sample](https://api.github.com/repos/mppjuro/PQChat.DHT/commits?sha=233b991420bcb66e33e2a3994d4891e3f0940e4d&per_page=100)
ends at [233b9914](https://github.com/mppjuro/PQChat.DHT/commit/233b991420bcb66e33e2a3994d4891e3f0940e4d)
and reaches [c5177c15](https://github.com/mppjuro/PQChat.DHT/commit/c5177c15d68322005dfc85c0cbd46073c810c751).
Use the response order and count commits with more than one parent as merges. Ten
are merges, nine of which name Dependabot branches. Another ten single-parent
subjects begin with `build(deps)`. These mechanical indicators do not measure
originality, hours worked or an individual's share of a team effort.

| Evidence | What changed | What the change can support |
| --- | --- | --- |
| [Receipt ordering](https://github.com/mppjuro/PQChat.DHT/commit/e4435985ffb90da0e32676656c8066583c62bad5) | Incoming text is persisted before a cancellable acknowledgement cleanup. | An engineering decision about state and cancellation ordering. |
| [Campaign methodology](https://github.com/mppjuro/PQChat.DHT/commit/35e78dd027e2396e4f0c832ae35a6c1257684b0b) | Versioned campaign methodology and persistent peer setup. | Experimental design, subject to completed observations. |
| [Android benchmark](https://github.com/mppjuro/PQChat.DHT/commit/41f15da812672a721188139c3bff30977d6ca110) and [refresh correction](https://github.com/mppjuro/PQChat.DHT/commit/c9acee578c322fb8658d97b20ee81263d910e8cf) | The workload was introduced, then changed to replay a signed record on refresh. | A reason to retain the producer SHA and separate pre-change trials. |
| [Signed delivery](https://github.com/mppjuro/PQChat.DHT/commit/53b6e17101ba88a40dedfe01558deff205a5f370) | Shard refresh preserves the authenticated sequence. | A protocol implementation correction, independent of inventing an AEAD primitive. |
| [Release controls](https://github.com/mppjuro/PQChat.DHT/commit/155d775d1cbb77ffa9173cb3d88d6c6803f10a63) and [bundle](https://github.com/mppjuro/PQChat.DHT/commit/8f18d5f82f857a0c7ec84a1bafaef48b100b86e2) | Signing isolation, evidence gathering and reproducible analysis. | Tool integration and auditability. |

## Selected algorithms and costs

### Scheduling a frame

```mermaid
flowchart TD
    Poll[Dequeue request] --> Control{Eligible urgent control?}
    Control -->|Yes| Emit[Return one frame]
    Control -->|No| Scan[Scan weighted cycle from saved cursor]
    Scan -->|Eligible frame| Advance[Advance cursor]
    Scan -->|Empty cover slot| Cover[Ask cover provider at most once]
    Cover -->|Available| Advance
    Advance --> Emit
    Scan -->|Cycle exhausted| Fallback[Try unused provider or return empty]
```

Pseudocode for [OutboundPoissonQueue.poll](../app/src/main/java/org/pqchat/dht/traffic/OutboundPoissonQueue.kt)
below abstracts the provider from the scheduling decision.

```text
if fast mode is active, disable the cover provider
take the first eligible urgent control, returning it if present
for each position of the weighted cycle, starting at the saved cursor
    take the first eligible frame of this class
    if missing at a cover position, try the unused provider once
    if a frame was found, advance the cursor and return the frame
return a frame from the unused provider if allowed, otherwise empty
```

Let $W$ be the cycle length and $Q$ the number of queued frames. Unfiltered
head removal from a deque gives $O(W)$ time. Tick-specific selection can scan
queues and remove an interior element, giving a conservative $O(WQ)$ bound.
The cycle is fixed in the implementation. Queue storage is $O(Q)$ for fixed-size
frames. Provider work, lock contention and time waiting for a tick are separate.

### Filling the polling budget

```mermaid
flowchart TD
    Tasks[Contact, group, receipt and attachment tasks] --> Budget[Reserve an attachment quota]
    Budget --> Select[Deduplicate and sample each pool]
    Select --> Check{Budget filled?}
    Check -->|No| Pad[Use populated, fallback or generated targets]
    Check -->|Yes| Shuffle[Shuffle the bounded batch]
    Pad --> Shuffle
    Shuffle --> Lookup[Perform lookups and process results]
```

Pseudocode for the normal path of [pollConstantBatch](../app/src/main/java/org/pqchat/dht/data/repository/RepublishAndPollingCoordinator.kt).

```text
return early after a master-key wipe or while another cycle owns the guard
form ordinary and attachment pools and reserve the attachment quota
within each pool, keep the highest-priority task per target
select stratified tasks up to the two quotas
fill unused positions with decoy tasks
shuffle the bounded list and process the selected lookups
release transient resources and the cycle guard
```

For $N$ candidate tasks, deduplication uses expected $O(N)$ hash-table work.
Scoring and sorting can take $O(N \log N)$ time. Filtering against up to $B$
guaranteed targets costs $O(NB)$. The [decoy pool](../app/src/main/java/org/pqchat/dht/traffic/DecoyTargetPool.kt)
copies and shuffles $D$ targets and can check $F$ fallback candidates against
up to $B$ targets. The combined local selection bound is
$O(N \log N + NB + D + FB + B)$ time and $O(N+D+F+B)$ space.
The normal [budget](../app/src/main/java/org/pqchat/dht/traffic/AdaptivePollingManager.kt)
is eight logical targets. A single target can require multiple network requests.
The bound excludes database reads, fallback discovery and transport work.

### Limiting an export part

```text
stage consecutive entries while a tentative ZIP fits
recompute each part using its actual index, count and checksum manifest
split each oversized multi-entry part in two, preserving order
repeat until every part fits or reject an indivisible oversized entry
encode each final part and check its byte count before writing
```

For $E$ pre-sliced entries occupying $S$ bytes, the initial greedy pass may
recompress a prefix on every addition. Its worst-case input volume is $O(ES)$.
Every unsuccessful verification round increases the number of nonempty parts,
which cannot exceed $E$. Each round processes $O(S+E)$ input plus manifest
metadata for bounded filenames. This gives a conservative $O(E(S+E))$ bound
on bytes processed and $O(S+E)$ auxiliary space including the staged bytes.
The algorithm targets the bound and order, without optimizing the number of parts.

## Interpretation for the thesis

[Loopix](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska)
provides context for Poisson delays and cover traffic. PQChat.DHT's queue is
an endpoint scheduler without the Loopix mix topology. The
[Anonymity Trilemma](https://doi.org/10.1109/SP.2018.00011) motivates testing
latency, volume and metadata jointly. Its assumptions must be checked before
applying a bound to a different architecture. Neither reference proves anonymity
for this implementation.

Use the [source bibliography](thesis_sources.bib), [Android comparison](COMPARATIVE_ANALYSIS.md)
and [evidence workflow](SUPPLY_CHAIN.md#thesis-reproducibility) together. Distinguish
formal results under model assumptions, emulator observations, live DHT data and
physical device measurements in every quantitative claim.
