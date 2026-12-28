#!/usr/bin/env python3
"""
Dynamic ProVerif Lemma Verifier & Traceability Report Generator.

Parses live ProVerif output per model, verifies security lemmas, authentication
reachability sanity checks, and negative control-model falsification, and maps
every formal result to its corresponding Kotlin function(s), JVM unit test(s),
observer assumptions, and empirical timing experiments.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Tuple


#: Traceability metadata mapping each ProVerif model filename to its Kotlin functions, JVM tests, and scope.
MODEL_TRACEABILITY: Dict[str, Dict[str, Any]] = {
    "pqchat_protocol.pv": {
        "title": "Unified Protocol (Hybrid KEM, SAS, Cover ACKs, Resync, SQIsign)",
        "kotlin_functions": [
            "HybridKemEngine.kt::encapsulate/decapsulate",
            "HandshakeManager.kt::computeSas",
            "CoverAckProtocol.kt::createAckPayload/parseAckPayload",
            "BinaryFrameCodec.kt::packIntroducerQrPayload/unpackIntroducerQrPayload",
            "HandshakeRepository.kt::pollRatchetResyncFallbackInternal",
            "BinaryFrameCodec.kt::encodeTextMessage/readTextSignature",
            "BinaryFrameCodec.kt::encodeKeyRevocationV2/verifyKeyRevocationSignature",
            "KeyRevocationManager.kt::registerHybridRecoveryBinding/completePendingEpochTransition",
            "DurableDirectDelivery.kt::storeIncomingText",
        ],
        "jvm_tests": [
            "HandshakeVerificationTest",
            "CryptoEngineTest",
            "CoverTrafficAckTest",
            "ChatRepositoryRekeyIntegrationTest",
            "SqiSignEngineTest",
            "SqiSignKatAndRevocationV2Test",
            "KeyRevocationV2PersistenceAndRsTest",
        ],
        "observer_assumptions": "Active Dolev-Yao network adversary on public DHT; out-of-band SAS and Bob<->Charlie QR channels; symbolic timing abstraction.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_secrecy.pv": {
        "title": "Secrecy & Key Confirmation (Dual Ratchet Chains)",
        "kotlin_functions": [
            "RatchetChain.kt::deriveSlot",
            "HandshakeManager.kt::bobProcessQr/aliceFinalize",
        ],
        "jvm_tests": ["CryptoEngineTest", "MlKemKatAndUniquenessTest"],
        "observer_assumptions": "Dolev-Yao passive/active network observer; uncompromised endpoint key material.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_forward_secrecy.pv": {
        "title": "Forward Secrecy upon Chain Compromise",
        "kotlin_functions": [
            "RatchetChain.kt::deriveSlot/fastForwardChain",
        ],
        "jvm_tests": ["CryptoEngineTest", "ChatRepositoryRekeyIntegrationTest"],
        "observer_assumptions": "Adversary compromises future chain state after step 0 memory zeroization.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_post_compromise.pv": {
        "title": "Post-Compromise Security (PCS) via 50-Message Hybrid KEM Rekey & Key Confirmation",
        "kotlin_functions": [
            "RekeyCoordinator.kt::createRekeyOffer/processOfferAndCreateResponse/processResponse/buildRekeyTranscript",
            "HybridKemEngine.kt::encapsulate/decapsulate/buildCombinerInfo",
        ],
        "jvm_tests": ["ChatRepositoryRekeyIntegrationTest", "SqiSignKatAndRevocationV2Test"],
        "observer_assumptions": "Adversary compromised prior ratchet state but cannot forge fresh ephemeral X25519+ML-KEM-512 randomness.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_replay.pv": {
        "title": "Anti-Replay Injective Agreement",
        "kotlin_functions": [
            "SlidingWindowBitmap.kt::markReceived",
            "Bep44MutableStorage.kt::updateHighestVerifiedSeq",
        ],
        "jvm_tests": ["ChunkTransferResumptionTest", "AdversarialDhtSecurityTest"],
        "observer_assumptions": "Active Dolev-Yao adversary replaying or reordering BEP-44 records.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_unlinkability.pv": {
        "title": "Target Unlinkability & 900B Real/Cover/Blind-Republish/Tombstone Indistinguishability",
        "kotlin_functions": [
            "RatchetChain.kt::deriveSlot",
            "BinaryFrameCodec.kt::packAeadFrame/createTombstonePayload",
            "BlindRepublishPool.kt::verifyAndAdd/sampleRandomEntry",
        ],
        "jvm_tests": [
            "StrictPoissonTrafficShapingTest",
            "CoverTrafficAckTest",
            "RepublishAndKeepaliveTest",
            "AdversarialDhtSecurityTest",
        ],
        "observer_assumptions": (
            "Symbolic Dolev-Yao equivalence over 900B BEP-44 packets (real, cover, Blind Republish, tombstone) "
            "and SHA-1(pk_i) targets only; wall-clock timing, burstiness, and Doze window alignment are evaluated "
            "empirically in docs/measurements/blinded_private_dht_experiment.md."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_group_protocol.pv": {
        "title": "Group Chat Protocol (0x06), AAD Binding & Key Rotation",
        "kotlin_functions": [
            "BinaryFrameCodec.kt::packGroupAeadFrame",
            "RatchetChain.kt::deriveGroupRecipientSlot",
            "GroupChatRepository.kt::rotateGroupSenderKey",
        ],
        "jvm_tests": ["ThreeNodeGroupTest", "GroupChatRepositoryTest", "GroupChatCryptoTest"],
        "observer_assumptions": "Active DHT adversary plus revoked/departed group member after epoch rotation.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_duress_wipe.pv": {
        "title": "Duress Wipe & Row-Bound V2 Storage Integrity",
        "kotlin_functions": [
            "KeystoreCrypto.kt::encrypt/decryptRowBoundV2",
            "KeystoreCrypto.kt::deleteMasterKey",
        ],
        "jvm_tests": ["DuressPinKeystoreTest"],
        "observer_assumptions": "Physical device seizure after Duress PIN entry; attacker can inspect/swap SQLite rows.",
        "timing_experiment": "N/A (at-rest storage model)",
    },
    "pqchat_dht_public_ops_and_reachability.pv": {
        "title": "Public BEP-44 GET/PUT, Target/Value/Seq Equality, Groups, Resync 0x0E & Reachability",
        "kotlin_functions": [
            "DhtLeafNode.kt::putMutable/getMutable",
            "BinaryFrameCodec.kt::packGroupAeadFrame",
            "HandshakeRepository.kt::pollRatchetResyncFallbackInternal",
        ],
        "jvm_tests": [
            "DhtLeafNodePutLookupTest",
            "AdversarialDhtSecurityTest",
            "ThreeNodeGroupTest",
        ],
        "observer_assumptions": "Active Dolev-Yao adversary on public DHT channel; includes reachability sanity queries proving authentication events are reachable.",
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_control_weakened_assumption.pv": {
        "title": "Negative Control Model (Weakened pk Equality Check -> Expected Falsification)",
        "kotlin_functions": [
            "Bep44MutableStorage.kt::parseAndVerifyGetResult",
            "dht_retention_cli.py::verify_bep44_probe_response",
        ],
        "jvm_tests": ["AdversarialDhtSecurityTest", "tests/test_dht_retention_cli.py"],
        "observer_assumptions": "Control check: deliberately drops pk == expected_pk; ProVerif MUST falsify authentication to prove model non-vacuity.",
        "timing_experiment": "N/A (control falsification model)",
    },
}

#: Required passing query substrings per ProVerif model to prevent silent lemma omissions.
REQUIRED_LEMMA_PATTERNS: Dict[str, List[str]] = {
    "pqchat_protocol.pv": [
        "secret_read_bitmap",
        "secret_read_base_seq",
        "AliceRecvReadReceipt",
        "BobSentReadReceipt",
        "secret_introducer_card",
        "secret_introducer_seed_C",
        "AliceAcceptedIntroducer",
        "BobIntroducedContact",
        "AliceIssuedHybridRevocation",
        "BobAcceptedHybridRevocation",
    ],
    "pqchat_post_compromise.pv": [
        "AliceAcceptedRekey",
        "BobConfirmedRekey",
    ],
    "pqchat_unlinkability.pv": [
        "Observational equivalence",
    ],
}

#: Compiled regex matching ProVerif RESULT lines and extracting the query expression and verdict.
RESULT_LINE_RE = re.compile(r"^RESULT\s+(.+?)\s+is\s+(true|false|cannot be proved)\.$")
#: Compiled regex matching explicit model section delimiter headers in ProVerif output logs.
MODEL_HEADER_RE = re.compile(r"===\s*MODEL:\s*([A-Za-z0-9_.\-]+\.pv)\s*===")
#: Legacy header token to canonical .pv filename mapping for older verification log formats.
LEGACY_SECTION_MAP = [
    ("pqchat_protocol.pv", "pqchat_protocol.pv"),
    ("pqchat_secrecy.pv", "pqchat_secrecy.pv"),
    ("pqchat_forward_secrecy.pv", "pqchat_forward_secrecy.pv"),
    ("pqchat_post_compromise.pv", "pqchat_post_compromise.pv"),
    ("pqchat_replay.pv", "pqchat_replay.pv"),
    ("pqchat_unlinkability.pv", "pqchat_unlinkability.pv"),
    ("pqchat_group_protocol.pv", "pqchat_group_protocol.pv"),
    ("pqchat_duress_wipe.pv", "pqchat_duress_wipe.pv"),
    ("pqchat_dht_public_ops_and_reachability.pv", "pqchat_dht_public_ops_and_reachability.pv"),
    ("pqchat_control_weakened_assumption.pv", "pqchat_control_weakened_assumption.pv"),
]


def parse_proverif_report_by_model(report_text: str) -> Dict[str, List[Tuple[str, str]]]:
    """Parses live ProVerif RESULT lines grouped by .pv model filename."""
    by_model: Dict[str, List[Tuple[str, str]]] = {}
    current_model: Optional[str] = None

    for raw_line in report_text.splitlines():
        line = raw_line.strip()
        m_hdr = MODEL_HEADER_RE.search(line)
        if m_hdr:
            current_model = m_hdr.group(1)
            by_model.setdefault(current_model, [])
            continue

        for token, model_name in LEGACY_SECTION_MAP:
            if token in line and (
                f"({token})" in line
                or "Running" in line
                or "Model" in line
                or line.startswith("---")
                or line.startswith("===")
            ):
                current_model = model_name
                by_model.setdefault(current_model, [])
                break

        m_res = RESULT_LINE_RE.match(line)
        if m_res:
            key = current_model or "unknown_model.pv"
            by_model.setdefault(key, []).append((m_res.group(1), m_res.group(2)))

    return by_model


def is_expected_false_query(model_name: str, query_expr: str) -> bool:
    """
    Identifies queries where ProVerif 'is false' is the expected passing outcome:
      - Reachability sanity queries: `not event(...)` -> false means event IS reachable.
      - Soundness compromise checks: `not attacker(secret_msg_1[])` in forward secrecy.
      - Negative control model: `pqchat_control_weakened_assumption.pv`.
    """
    if model_name == "pqchat_control_weakened_assumption.pv":
        return True
    if "secret_msg_1[]" in query_expr:
        return True
    # Reachability sanity queries in ProVerif output appear as `not event(X)` -> is false (event reachable)
    if model_name == "pqchat_dht_public_ops_and_reachability.pv" and query_expr.startswith("not event("):
        return True
    return False


def evaluate_models(by_model: Dict[str, List[Tuple[str, str]]]) -> Dict[str, Any]:
    """Evaluates per-model pass/fail status and lemma counts dynamically from ProVerif output."""
    model_summaries: List[Dict[str, Any]] = []
    total_queries = 0
    total_passed = 0
    total_failed = 0

    for model_name, results in by_model.items():
        passed = 0
        failed = 0
        reachability_verified = 0
        control_falsified = 0
        failures: List[str] = []

        passing_exprs: List[str] = []
        for expr, verdict in results:
            expected_false = is_expected_false_query(model_name, expr)
            ok = (verdict == "false") if expected_false else (verdict == "true")
            if ok:
                passed += 1
                passing_exprs.append(expr)
                if expected_false and model_name == "pqchat_control_weakened_assumption.pv":
                    control_falsified += 1
                elif expected_false and expr.startswith("not event("):
                    reachability_verified += 1
            else:
                failed += 1
                failures.append(f"Expected {'false' if expected_false else 'true'}, got '{verdict}' for: {expr}")

        for required_pat in REQUIRED_LEMMA_PATTERNS.get(model_name, []):
            if not any(required_pat in expr for expr in passing_exprs):
                failed += 1
                failures.append(f"Missing required passing lemma matching '{required_pat}' in {model_name}")

        total_queries += len(results)
        total_passed += passed
        total_failed += failed

        meta = MODEL_TRACEABILITY.get(model_name, {})
        status = "PASS" if (len(results) > 0 and failed == 0) else "FAIL"
        model_summaries.append(
            {
                "model": model_name,
                "title": meta.get("title", model_name),
                "status": status,
                "total_lemmas": len(results),
                "passed_lemmas": passed,
                "failed_lemmas": failed,
                "reachability_checks_passed": reachability_verified,
                "control_falsifications_passed": control_falsified,
                "kotlin_functions": meta.get("kotlin_functions", []),
                "jvm_tests": meta.get("jvm_tests", []),
                "observer_assumptions": meta.get("observer_assumptions", ""),
                "timing_experiment": meta.get("timing_experiment", ""),
                "failures": failures,
            }
        )

    return {
        "overall_status": "PASS" if (total_queries > 0 and total_failed == 0) else "FAIL",
        "models_count": len(model_summaries),
        "total_lemmas": total_queries,
        "passed_lemmas": total_passed,
        "failed_lemmas": total_failed,
        "models": model_summaries,
    }


def render_markdown_summary(evaluation: Dict[str, Any]) -> str:
    """Renders a Markdown traceability & live status table from parsed ProVerif results."""
    lines = [
        "## Formal Protocol Verification Summary (Generated Dynamically from ProVerif Output)",
        "",
        "| Model (.pv) | Lemmas (Passed/Total) | Status | Kotlin Linkage | JVM Tests | Observer Assumptions & Timing Scope |",
        "| :--- | :---: | :---: | :--- | :--- | :--- |",
    ]
    for m in evaluation["models"]:
        badge = "PASS" if m["status"] == "PASS" else "FAIL"
        kotlin_str = ", ".join(f"`{fn}`" for fn in m["kotlin_functions"]) or "-"
        tests_str = ", ".join(f"`{t}`" for t in m["jvm_tests"]) or "-"
        obs = m["observer_assumptions"] or "-"
        lines.append(
            f"| **{m['model']}** | {m['passed_lemmas']}/{m['total_lemmas']} | {badge} | {kotlin_str} | {tests_str} | {obs} |"
        )
    lines.extend([
        "",
        f"**Overall Verdict:** `{evaluation['overall_status']}` "
        f"({evaluation['passed_lemmas']}/{evaluation['total_lemmas']} queries verified across {evaluation['models_count']} models).",
        "",
        "> **Timing & Traffic-Analysis Boundary:** ProVerif verifies symbolic cryptographic properties under the Dolev-Yao model and abstracts away wall-clock timing. "
        "Empirical timing, burstiness, group size (2–10), and Android Doze are evaluated separately in the "
        "[blinded private-DHT experiment](../measurements/blinded_private_dht_experiment.md).",
        "",
    ])
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point that parses ProVerif results, renders summaries, and returns an exit code."""
    parser = argparse.ArgumentParser(description="Verify ProVerif output dynamically and generate traceability summary")
    parser.add_argument("report_file", nargs="?", default="docs/formal/report.txt", help="Path to ProVerif report.txt")
    parser.add_argument("--summary-md", default=None, help="Optional path to write dynamic Markdown summary")
    parser.add_argument("--json", dest="json_out", default=None, help="Optional path to write JSON summary")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.report_file):
        print(f"[-] Error: report file not found: {args.report_file}", file=sys.stderr)
        return 1

    with open(args.report_file, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()

    by_model = parse_proverif_report_by_model(text)
    evaluation = evaluate_models(by_model)
    md = render_markdown_summary(evaluation)

    if args.summary_md:
        os.makedirs(os.path.dirname(os.path.abspath(args.summary_md)), exist_ok=True)
        with open(args.summary_md, "w", encoding="utf-8") as f:
            f.write(md)

    if args.json_out:
        os.makedirs(os.path.dirname(os.path.abspath(args.json_out)), exist_ok=True)
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(evaluation, f, indent=2)

    print(md)
    return 0 if evaluation["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
