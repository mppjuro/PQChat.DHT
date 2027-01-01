# Release integrity

## Trust boundaries

GitHub Actions start without repository permissions. Each job declares its own token scope.
Pull requests use read-only jobs on hosted runners, including dependency review with a
moderate severity threshold. The workflows avoid `pull_request_target` and do not pass Firebase
configuration or signing secrets to PR builds. CodeQL runs on main for Kotlin/Java, Go,
Python and Actions. Only its analysis job can write security events. The optional Android
lab runner accepts main only. The campaign controller and active ticker retain the write
access needed to checkpoint the state branch, dispatch ticks and open the results PR.
The ticker preflight can only read repository content.

Keep branch protection and review rules on main. A workflow change merged to main can
change the workflow's own access checks. Use GitHub environment protection rules and
restricted runner groups for additional administrator-enforced controls. Workflow SHA
pins identify upstream revisions. Review the upstream diff before accepting a new pin,
including Dependabot PRs.

## Extended checks on main

Include `[tier2]` or `[tier5]` in a main push's head commit message to run the nightly
matrix or the Android performance emulators on the same revision after all Tier 1 checks
pass. Both markers can be used together. These read-only calls receive no signing secrets,
cannot start the physical lab job and do not publish releases. Scheduled and manual runs
remain independent. Each suite downloads only its own artifacts.

The Kotlin CodeQL build uses `scripts/codeql.gradle` to select a compiler and matching
Compose plugin supported by the extractor. Normal builds and tests use the project compiler.
Review the override when upgrading CodeQL. The Python analysis also checks the SARIF results
for wildcard socket bindings and cleartext storage before the job can pass.

## Release path

1. A main-only job runs lint and tests, generates the test receiver and builds the unsigned
   application with its resolved version and release configuration. It emits
   `release.cdx.json`, a CycloneDX 1.6 inventory of resolved release runtime modules,
   Tor archives and the hashes of native libraries in the candidate. The module list can
   include dependencies removed by R8. It excludes build tools and Python CI dependencies.
2. A fresh hosted runner downloads the inputs, aligns the APK and signs it with Android
   build tools. It has no checkout, Gradle cache, project execution or repository write
   permissions. Only the signing step receives keystore credentials. A trap removes the
   temporary keystore on exit.
3. Another runner checks the application ID, release flags, version, certificate fingerprint,
   signature and previous installed APK upgrade path. The live test phases verify the
   installed bytes against the signed APK digest. Missing evidence blocks publication.
4. An isolated job checks the final digest and issues GitHub build provenance and SBOM
   attestations for the tested APK. The publication job verifies the checksum again
   and attaches the CycloneDX inventory alongside the APK and report.

For a downloaded release, place the APK and checksum file in an otherwise empty directory.
Use a trusted copy of the maintainer's certificate fingerprint for comparison.

```bash
sha256sum --check SHA256SUMS.txt
apksigner verify --verbose --print-certs PQChat.DHT-*.apk
gh attestation verify PQChat.DHT-*.apk --repo mppjuro/PQChat.DHT --signer-workflow mppjuro/PQChat.DHT/.github/workflows/live_dht_release.yml
gh attestation verify PQChat.DHT-*.apk --repo mppjuro/PQChat.DHT --predicate-type https://cyclonedx.org/bom
```

Check the returned source revision and compare the attested predicate with the downloaded
SBOM. Attestations identify the workflow and artifact digest. They do not prove the absence
of implementation bugs.

## Dependency changes

Gradle verifies downloaded artifacts and dependency metadata against
`gradle/verification-metadata.xml`. The wrapper distribution is pinned in
`gradle/wrapper/gradle-wrapper.properties`. Check the wrapper JAR and distribution against
the [published Gradle checksums](https://gradle.org/release-checksums/) on upgrades.

Resolve an intentional dependency change in a clean trusted environment. Generate a candidate
diff with `--write-verification-metadata sha256` for the affected Gradle tasks. Include
release, test, lint, documentation and Android instrumentation configurations when changing
the toolchain. Check newly introduced hashes against trusted publisher data where available,
investigate alternate hashes for the same coordinates and review all removed entries.
Run the build again under strict verification. CI never writes or approves new checksums.
A generated baseline records the bytes observed at bootstrap and requires a trusted initial
download. It does not authenticate the upstream publisher by itself.

Rebuild the unsigned release and inventory locally with
`./gradlew --no-configuration-cache -I scripts/release_sbom.gradle :app:releaseSbom`
without signing variables. Keep generated APKs, credentials and inventories outside Git.

## Tool-only advisories

The ktlint CLI resolves Logback Classic and Core separately from the APK. Keep both
at 1.5.34 or later to cover GHSA-jhq6-gfmj-v8fx, GHSA-p47f-322f-whfh and
GHSA-qqpg-mvqg-649v. Check the resolved configuration with
`./gradlew :app:dependencyInsight --configuration ktlintCli --dependency ch.qos.logback`.

[GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) affects
integer division and modulo in Pillow ImageMath through 13.0.0. The host-side E2E
tools do not evaluate ImageMath expressions. Their decoders accept only PNG input
from the synthetic device and pairing fixtures. The PNG restriction limits decoder
exposure and does not patch ImageMath. Keep the advisory under review and raise the
minimum version in `tools/requirements-e2e.txt` when a fixed release is available.
