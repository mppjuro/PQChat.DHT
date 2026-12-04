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

## GitHub Actions

| Workflow | Scope |
| --- | --- |
| [Commit Tests](../.github/workflows/commit_tests.yml) | Lint, fast unit tests, Room schema consistency and emulator checks. |
| [Nightly Tests & Release](../.github/workflows/nightly.yml) | Slow tests, Jazzer fuzzing, transport faults, emulator suites and nightly APK. Scheduled at 22:00 UTC. |
| [libp2p Interop](../.github/workflows/libp2p_interop.yml) | Transport checks against Go peers and fail-closed Tor tests. |
| [Formal Verification](../.github/workflows/formal_verification.yml) | ProVerif checks against all models. |
| [DHT Retention](../.github/workflows/dht_retention_24h.yml) | Hourly scheduled live Mainline DHT retention probe. |
| [Manual Release](../.github/workflows/release.yml) | Signed APK build and release verification. |

See the [changelog](../CHANGELOG.md) for user-facing changes and [verification](verification.md) for individual test commands.
