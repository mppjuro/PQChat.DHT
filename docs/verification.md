# Verification

[Overview](../README.md) · [Architecture](architecture.md) · [Protocol](PROTOCOL.md) · [Message flows](message_flows.md) · [Development](development.md) · **Verification** · [Research](research.md) · [License](../LICENSE)

## Formal models

ProVerif checks symbolic properties of the protocol, including the pairing transcript, confidentiality, replay protection, group key evolution, room row binding, and the optional SQIsign signature correspondence. See the [model guide](formal/README.md) for assumptions and the [generated summary](formal/verification_summary.md) for the per-model results. The suite also includes a negative control whose expected falsification counts as a successful check.

```bash
bash docs/formal/run_verification.sh
```

The models abstract cryptographic primitives and wall-clock timing. Android behavior, traffic analysis, implementation defects and real network performance are evaluated separately.

## Local checks (Tier 1 Equivalent)

```bash
./gradlew :app:lintDebug :app:detektCheck :app:ktlintCheck
./gradlew testDebugUnitTest jacocoDebugUnitTestReport -DuseFakeDht=true -DrunRealDhtTests=false
python scripts/summarize_jacoco.py --xml app/build/reports/jacoco/jacocoDebugUnitTestReport/jacocoDebugUnitTestReport.xml --summary-out build/jacoco-summary.md --require-nonzero-lines
python -m pytest -v
python docs/formal/check_conformance.py
python scripts/check_language_unification.py
```

The Tier 1 suite runs exclusively against simulated DHT (`FakeDht`) with zero live DHT traffic. It validates ML-KEM-512 known-answer tests, SQIsign signatures, bencode bounds, Tor fail-closed guards, JaCoCo line/branch coverage, Detekt/ktlint static rules, and ProVerif-to-code conformance (`check_conformance.py`). The [subsystem index](../AGENTS.md) maps changes to targeted JVM suites.

## Byzantine & Emulated DHT Testbed (Tier 2 Equivalent)

Tier 2 exercises an isolated multi-node BEP-44 + local Go `libp2p` + Tor cluster with adversarial fault injection before any live network release runs:

- **Silent Drop / Lying Storage (`ack_and_drop`, `ack_and_evict_on_get`):** Nodes return valid KRPC PUT ACKs without persisting records (detected and penalized by `Bep44MutableStorage` post-PUT verification audit).
- **Data Tampering & Stale Replay (`data_tampering`, `stale_replay`):** Nodes mutate values or serve superseded sequence numbers (`seq`), rejected by Ed25519 signature + monotonicity checks.
- **Sybil / Eclipse / Blackhole Routing:** Colluding peers poison `nodes` responses with dead or colluding endpoints; mitigated by subnet diversification and dual-stack failover.
- **Churn, Packet Loss, Delays & Restrictive NAT:** Periodic node restarts, UDP drops, latency jitter, and symmetric NAT pinhole timeouts verified via Reed-Solomon ($k$-of-$n$), Poisson scheduling, and `BlindRepublishPool`.

```bash
python tools/dht_harness/byzantine_dht_harness.py --all-scenarios --output-dir build/byzantine-harness
./gradlew testDebugUnitTest -DrunSlowTests=true -DrunNightlyTests=true -DuseFakeDht=false -DrunRealDhtTests=false
```

## Emulator fault injection

The nightly scenario uses headless Android emulators across API `29`, `33`, and `35` against the local Byzantine DHT cluster, adding `monkey` UI fuzzing, Doze Mode verification, and automated Logcat leak auditing (`scripts/audit_logcat_security.py`). It also validates physical coordinate gestures and transport port cutovers:

| Fault | Required evidence |
| --- | --- |
| Mainline DHT UDP unavailable | Small text falls back to libp2p for the same record. Pairing and cover acknowledgments also exercise the affected path. |
| Direct libp2p TCP unavailable | The failed attachment switches to distinct DHT chunks. Voice checks require the failed segment batch to be accounted for. |
| Port rules removed | New text and image sends return to their preferred routes. |

```bash
python tools/e2e_emulator_orchestrator.py --nodes 2 --transport-faults --output-dir build/e2e-transport-faults
```

## Tier 3 Live DHT Release & Tier 4 Thesis Research Campaign

- **Tier 3 ([`live_dht_release.yml`](../.github/workflows/live_dht_release.yml)):** The four validation phases precede publication. A signature and upgrade check runs first. The three device phases then verify each installed base APK against the candidate SHA-256. Pairing uses the Android share sheet and an emulator-only PNG receiver in the test APK, preserving screen protection on release builds. The receiver runs as a separate application. Direct delivery, Cover-ACK, rekey, group messages, voice, polls, duress and delivery after confirmed idle require explicit PASS results. Separate JVM tests cover Strict Poisson, Tor fail-closed routing and public DHT delivery for OFF, 2/3, 3/4 and 3/5. The public delivery check follows a single encrypted message per profile for up to four rounds within five minutes. It polls again after a miss and refreshes the same bytes and sequence at round three or after a sub-threshold publication. The report includes all rounds in elapsed time. Each profile must independently recover and decrypt its message. These tests do not demonstrate public Tor or libp2p connectivity. Missing evidence, skipped JVM tests or a digest mismatch block publication.
- **Tier 4 ([`research_dht_study.yml`](../.github/workflows/research_dht_study.yml) + [`research_dht_ticker.yml`](../.github/workflows/research_dht_ticker.yml)):** Multi-day live longitudinal survival campaign (default 7 days, 30 min sampling) backed by the orphan `research-campaign-state` branch, `tools/dht_harness/research_campaign.py`, Turnbull/Kaplan-Meier survival analysis in `tools/republish_study.py`, and 300 DPI thesis figures in `tools/research_analyzer.py`.

The output includes the scenario report and diagnostic artifacts. The [orchestrator source](../tools/e2e_emulator_orchestrator.py) documents the required APK, emulator serials, and other options.
