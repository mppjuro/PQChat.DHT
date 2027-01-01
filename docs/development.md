# Development

[Overview](../README.md) · [Architecture](architecture.md) · [Protocol](PROTOCOL.md) · [Message flows](message_flows.md) · **Development** · [Verification](verification.md) · [Research](research.md) · [License](../LICENSE)

## Build the app

Install **JDK 17** for the compilation toolchain and Android SDK **37, minor API level 2**. The app targets API 35 and runs on API 26 or newer. Gradle can also run on JDK 21 when it can detect a local JDK 17 installation. Use the checked-in Gradle wrapper or open the project in an Android Studio version that supports its Android Gradle Plugin. Python 3.11 or newer is required for repository tools that use Python.

```bash
git clone https://github.com/mppjuro/PQChat.DHT.git
cd PQChat.DHT
./gradlew lintDebug testDebugUnitTest assembleDebug
```

Use `gradlew.bat` on Windows. The debug APK is written to `app/build/outputs/apk/debug/app-debug.apk`. [GitHub Releases](https://github.com/mppjuro/PQChat.DHT/releases) contains published builds, including the [nightly APK](https://github.com/mppjuro/PQChat.DHT/releases/tag/nightly).

## Generate API documentation

```bash
python -m pip install -r scripts/requirements-docs.txt
./gradlew generateDocs
```

| Output | Command | Source coverage |
| --- | --- | --- |
| `build/docs/kotlin/index.html` | `./gradlew :app:dokkaGenerateHtml` | Dokka release API, including public, protected and internal declarations. |
| `build/docs/python/index.html` | `python -m pydoctor` | Python APIs in `scripts/`, `tools/` and the formal verifier. |

Add KDoc or docstrings alongside API changes. The [documentation workflow](../.github/workflows/docs.yml) builds both sets and uploads them as artifacts.

## Repository map

| Location | Content |
| --- | --- |
| [Kotlin sources](../app/src/main/java/org/pqchat/dht/) | Android UI, persistence, cryptography, protocol, transport, traffic shaping and telemetry. |
| [JVM tests](../app/src/test/) and [instrumented tests](../app/src/androidTest/) | Unit, integration and Android UI tests. |
| [Tools](../tools/) and [scripts](../scripts/) | Testbeds, emulator orchestration, analysis and CI scripts. |
| [Formal models](formal/) | ProVerif models, the result checker and the generated proof summary. |
| [Agent and subsystem index](../AGENTS.md) | Source entry points and targeted tests. |

## GitHub Actions (5-Tier Verification & Shared Composite Actions)

All CI/CD workflows reuse shared composite actions under [`.github/actions/`](../.github/actions/) (`setup-build-env`, `setup-android-sdk`, `launch-emulators`, `stop-emulators`, `audit-logcat`, and `setup-local-dht-stack`) to avoid SDK, emulator, Java, Python, and Go duplication.

| Tier / Workflow | Trigger | Network Mode & Scope |
| :--- | :--- | :--- |
| **Tier 1:** [Commit Tests](../.github/workflows/commit_tests.yml) | `push`, `pull_request` | **Simulated DHT only (`FakeDht`):** Kotlin/JVM unit tests + JaCoCo Step Summary, Android Lint + Detekt + ktlint, Room schema check, `pytest`, formal conformance (`docs/formal/check_conformance.py`), language/changelog hygiene, fast debug APK build. Zero emulators and zero live DHT calls. |
| **Tier 2:** [Nightly Emulated DHT](../.github/workflows/nightly.yml) | Nightly (`22:00 UTC`), manual | **Local emulated DHT + Byzantine nodes:** Multi-node BEP-44 + local Go libp2p + Tor stack with lying storage (`ack_and_drop`), data tampering, stale replay, Sybil/eclipse/blackhole, packet loss, and NAT churn; slow/Jazzer suites; API `26`/`29`/`33`/`35`/`36` emulator matrix + Monkey fuzzing + Logcat audit; Doze & blind cooperative republish E2E. Zero live DHT calls and no release publishing. |
| **Tier 3:** [Live DHT Test & Release](../.github/workflows/live_dht_release.yml) | Manual (`workflow_dispatch`) only | **Serialized live DHT (`max-parallel: 1`):** 4 sequential multi-hour emulator phases against Mainline DHT / libp2p / Tor (signed upgrade check, Live Core, Groups/Media/RS/Privacy/Duress, Doze/Republish + Logcat audit) gated before Phase 5 signed GitHub Release + SHA-256 checksums + consolidated report. |
| **Tier 4:** [Research DHT Campaign](../.github/workflows/research_dht_study.yml) & [Ticker](../.github/workflows/research_dht_ticker.yml) | Manual start + `*/15 * * * *` cron ticker | **Multi-day live measurement campaign:** Default 7 days / 30 min sampling persisted on orphan branch `research-campaign-state` (`campaign_state.json` without private seeds), computing Turnbull interval-censored survival, minimum republish intervals, LaTeX tables, and 300 DPI thesis plots. |
| **Tier 5** [Android Performance](PERFORMANCE.md) | Weekly, manual | Paired loopback delivery trials on API 35, with optional physical Android energy measurements. Compare Strict Poisson rates, coding, polling and refresh policies. |
| **Standing Checks:** [Formal Verification](../.github/workflows/formal_verification.yml), [libp2p Interop](../.github/workflows/libp2p_interop.yml), [Docs](../.github/workflows/docs.yml) | Path-filtered / PR / push | ProVerif symbolic proofs, Go libp2p transport interop, and Dokka + `pydoctor` API documentation builds. |

See [release integrity](SUPPLY_CHAIN.md) for workflow permissions, dependency verification, isolated signing and attestation checks.

### JUnit evidence for Tiers 1 and 2

Tier 1 runs Jazzer in JUnit regression mode during the JVM suite. Each of the five targets has
a uniquely named, versioned input in `JazzerFuzzTestInputs`. Tier 2 archives the JVM XML before
running continuous fuzzing separately. Room reopening, a 140-record queue, lookahead and lost ACK
recovery run on the JVM. The four-hour absence is simulated by aging a replica beyond its TTL.
The Android matrix disables Wi-Fi and mobile data, force-stops the receiver, sends while it is
stopped, checks the new process and conversation before reconnecting, then checks delivery.
The separate three- and four-device shards require all directed group deliveries and post-rekey
reception. The emulator shards run sequentially with cached images and Gradle dependencies.

The [reusable report check](../.github/workflows/check_junit.yml) validates every planned shard.
To repeat it, download the run's `tier2-junit-*` artifacts into separate directories named after
each artifact under `evidence/` and run `python3 -m scripts.check_ci_junit tier2 evidence`.
Use `tier1` for the smoke corpus. Missing, empty, skipped, failed or dry-run evidence cannot
satisfy a required check.

See the [changelog](../CHANGELOG.md) for user-facing changes and [verification](verification.md) for local verification commands.
