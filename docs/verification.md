# Verification

[Overview](../README.md) · [Architecture](architecture.md) · [Protocol](PROTOCOL.md) · [Message flows](message_flows.md) · [Development](development.md) · **Verification** · [Research](research.md) · [License](../LICENSE)

## Formal models

ProVerif checks symbolic properties of the protocol, including the pairing transcript, confidentiality, replay protection, group key evolution, room row binding, and the optional SQIsign signature correspondence. See the [model guide](formal/README.md) for assumptions and the [generated summary](formal/verification_summary.md) for the per-model results. The suite also includes a negative control whose expected falsification counts as a successful check.

```bash
bash docs/formal/run_verification.sh
```

The models abstract cryptographic primitives and wall-clock timing. Android behavior, traffic analysis, implementation defects and real network performance are evaluated separately.

## Local checks

```bash
./gradlew lintDebug
./gradlew testDebugUnitTest
./gradlew testDebugUnitTest -DrunSlowTests=true
python scripts/check_language_unification.py
```

The JVM suite includes known-answer tests for ML-KEM-512, SQIsign verification and tampering tests, DHT and bencode tests, and Tor fail-closed tests. Nightly CI also exercises Jazzer fuzzing, live DHT integration and statistical simulations. The [subsystem index](../AGENTS.md) maps changes to targeted JVM suites.

## Emulator fault injection

The nightly scenario uses two disposable, headless Android emulators and an isolated network testbed. It cuts the specific ports used by the primary route, checks that the rule intercepted traffic, and verifies both backend attempts and the recipient's UI.

| Fault | Required evidence |
| --- | --- |
| Mainline DHT UDP unavailable | Small text falls back to libp2p for the same record. Pairing and cover acknowledgments also exercise the affected path. |
| Direct libp2p TCP unavailable | The failed attachment switches to distinct DHT chunks. Voice checks require the failed segment batch to be accounted for. |
| Port rules removed | New text and image sends return to their preferred routes. |

The touch scenario injects physical coordinate gestures using screen size, density and system insets. It verifies the effects through the rendered chat state and exercises off-target gestures to check that they leave the draft unsent.

Run the following command after configuring the emulators and testbed as in the [nightly workflow](../.github/workflows/nightly.yml).

```bash
python tools/e2e_emulator_orchestrator.py --nodes 2 --transport-faults --output-dir build/e2e-transport-faults
```

The output includes the scenario report and diagnostic artifacts. The [orchestrator source](../tools/e2e_emulator_orchestrator.py) documents the required APK, emulator serials, and other options.
