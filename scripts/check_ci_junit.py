"""Reject incomplete or simulated CI evidence, including missing matrix shards."""

import argparse
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from tools.nightly_steps import BLIND_REPUBLISH_ASSERTIONS, FOURTH_MEMBER_ASSERTIONS
from tools.release_checks import release_steps

#: One uniquely named classpath corpus entry for each Jazzer target.
SMOKE = {f"smoke-fuzz{name}" for name in ("Bencode", "KrpcMessage", "BinaryFrameCodec", "Png8Compressor", "KeystoreCrypto")}

#: Nightly regression cases whose execution must be visible even when the suite is filtered.
RESILIENCE = {
    "DirectDhtOutboxRestartTest": {
        "four simulated hours offline and a lost ACK preserve exactly one delivery",
        "direct outbox drains concurrently with priority",
        "epoch rotation defers old epoch outbox and drains new epoch without starvation",
    },
    "AckLookaheadDeliveryRegressionTest": {
        "unreceived message 0 remains pending and untombstoned after lookahead message 1 and reply",
        "gap state and unconfirmed outbox survive full database reopen",
    },
    "NetworkChaosResilienceTest": {
        "testCgnatPortRebindingRecoversWithAdaptiveReplicationAndLiveSocketRebind",
        "testMultiChunkTransferSurvivesPacketLossAndTemporaryPartition",
        "testPqcRekeySurvivesUdpLossAndNetworkPartition",
        "testTorCircuitRestartEnforcesFailClosedAndResumesTransport",
    },
    "ThreeNodeGroupTest": {
        "testThreeNodeGroupFullInviteAndMessaging",
        "testFourNodeGroupStarTopologyFullSyncAndMessaging",
    },
}


def read_cases(path: Path) -> set[tuple[str, str]]:
    """Check suite totals and collect successful cases without advisory warnings."""
    root = ET.parse(path).getroot()
    # AGP connected tests wrap one suite per class in a testsuites element.
    suites = root.findall("testsuite") if root.tag == "testsuites" else [root]
    cases = root.findall(".//testcase")
    if not cases or len(cases) != sum(len(s.findall("testcase")) for s in suites):
        raise ValueError(f"{path}: missing or nested cases")
    for suite in ([root] + suites if root.tag == "testsuites" else suites):
        count = len(cases) if suite is root else len(suite.findall("testcase"))
        if suite.tag not in ("testsuite", "testsuites") or not count or int(suite.get("tests", "0")) != count:
            raise ValueError(f"{path}: missing or inconsistent test count")
        if any(int(suite.get(key, "0")) for key in ("errors", "failures", "skipped", "disabled")):
            raise ValueError(f"{path}: unsuccessful suite")
    passed = set()
    for case in cases:
        if case.get("simulation") or any(case.find(tag) is not None for tag in ("error", "failure", "skipped")):
            raise ValueError(f"{path}: failed, skipped or dry-run case {case.get('name')}")
        if case.findtext("system-out") != "Advisory warning":
            passed.add((case.attrib["classname"].split(".")[-1], case.attrib["name"].removesuffix("()")))
    return passed


def require(directory: Path, pattern: str, expected: dict[str, set[str]]) -> None:
    """Validate all matching reports and require case names within the intended class."""
    reports = list(directory.rglob(pattern))
    if not reports:
        raise ValueError(f"{directory}: no {pattern} report")
    passed = set().union(*(read_cases(path) for path in reports))
    for suite, names in expected.items():
        missing = names - {name for cls, name in passed if cls == suite}
        if missing or not names:
            raise ValueError(f"{directory}: missing {suite} cases {sorted(missing)}")
    print(f"{directory.name}: {len(passed)} distinct passing cases in {len(reports)} reports")


def declared_tests(path: Path) -> set[str]:
    """Collect named Kotlin JUnit tests from the checked-out instrumentation or Room suite."""
    return set(re.findall(r"@Test\s+(?:@\w+(?:\([^)]*\))?\s+)*fun\s+(\w+)\(", path.read_text(encoding="utf-8")))


def check_nightly(root: Path) -> None:
    """Require the scheduled JVM suites, five Android shards and all multi-device scenarios."""
    jvm = root / "tier2-junit-jvm"
    migration = Path("app/src/test/java/org/pqchat/dht/data/db/AppDatabaseMigrationTest.kt")
    for suite, names in {**RESILIENCE, migration.stem: declared_tests(migration)}.items():
        require(jvm, f"TEST-*.{suite}.xml", {suite: names})
    android = Path("app/src/androidTest/java/org/pqchat/dht")
    instrumentation = {p.stem: declared_tests(p) for p in android.rglob("*Test.kt")}
    if not instrumentation:
        raise ValueError("No instrumentation test sources")
    core = {*release_steps("core"), "Byzantine DHT Faults Bypassed",
            "Group Created by Alice", "Group Received on Bob", "Bob Received Msg 1",
            "Alice Received Msg 2", "Group Multi-Turn Complete", "Duress PIN & DecoyNotesScreen"}
    recovery = {*core, *release_steps("background_audit"), "Network Loss Recovery"}
    group = {*core, *release_steps("groups_media_privacy")}
    scenarios = {
        "byzantine_lying_storage": group,
        "four_party_group": {*group, *FOURTH_MEMBER_ASSERTIONS},
        "blind_republish": set(BLIND_REPUBLISH_ASSERTIONS),
        "eclipse_blackhole": recovery,
    }
    for api in (26, 29, 33, 35, 36):
        require(root / f"tier2-junit-api-{api}", "TEST-*.xml", instrumentation)
        scenarios[f"api-{api}"] = {*recovery, "Offline process restart", "Monkey UI Fuzz Clean"}
    for mode, names in scenarios.items():
        require(root / f"tier2-junit-{mode}", "junit-e2e.xml", {"MultiEmulatorOrchestrator": names})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tier", choices=["tier1", "tier2"])
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    if args.tier == "tier1":
        # download-artifact places a single matching artifact directly under path.
        require(args.root, "TEST-*.JazzerFuzzTest.xml", {"JazzerFuzzTest": SMOKE})
    else:
        check_nightly(args.root)
