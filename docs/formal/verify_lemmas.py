#!/usr/bin/env python3
"""
Dynamic ProVerif Lemma Verifier & Traceability Report Generator.

Parses live ProVerif output per model in fail-closed mode, enforces complete
model coverage, rejects unrecognized RESULT lines and ProVerif syntax/type/fatal
errors, verifies security lemmas, authentication reachability sanity checks, and
negative control-model falsification, and maps every formal result to its
corresponding Kotlin function(s), JVM unit test(s), observer assumptions, and
empirical timing experiments.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple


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
        "observer_assumptions": (
            "Active Dolev-Yao network adversary on public DHT; out-of-band SAS and Bob<->Charlie QR channels; "
            "symbolic timing abstraction."
        ),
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
        "title": "Forward Secrecy upon Chain Compromise & Bounded Retention Boundary",
        "kotlin_functions": [
            "RatchetChain.kt::deriveSlot/fastForwardChain",
            "RepublishAndPollingCoordinator.kt::purgeStaleKeyMaterial",
        ],
        "jvm_tests": ["CryptoEngineTest", "ChatRepositoryRekeyIntegrationTest", "KeyLifecycleAndZeroingTest"],
        "observer_assumptions": (
            "Adversary compromises future chain state after step 0 scrubbing; retained in-flight/48h/pre-TTL "
            "ackRatchetKey is modeled explicitly as exposed under full device and Keystore seizure."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_post_compromise.pv": {
        "title": "Post-Compromise Security (PCS) via 50-Message Hybrid KEM Rekey & Key Confirmation",
        "kotlin_functions": [
            "RekeyCoordinator.kt::createRekeyOffer/processOfferAndCreateResponse/processResponse/buildRekeyTranscript",
            "HybridKemEngine.kt::encapsulate/decapsulate/buildCombinerInfo",
        ],
        "jvm_tests": ["ChatRepositoryRekeyIntegrationTest", "SqiSignKatAndRevocationV2Test"],
        "observer_assumptions": (
            "Adversary compromised prior ratchet state but cannot forge fresh ephemeral X25519+ML-KEM-512 randomness."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_replay.pv": {
        "title": "Anti-Replay Injective Agreement, Selective PQSA ACK & Epoch Consistency",
        "kotlin_functions": [
            "SlidingWindowBitmap.kt::markReceived",
            "Bep44MutableStorage.kt::updateHighestVerifiedSeq",
            "CoverAckProtocol.kt::createAckPayload/parseAckPayload",
        ],
        "jvm_tests": ["ChunkTransferResumptionTest", "AdversarialDhtSecurityTest", "CoverTrafficAckTest"],
        "observer_assumptions": (
            "Active Dolev-Yao adversary replaying or reordering BEP-44 records across lookahead gaps and epochs."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_unlinkability.pv": {
        "title": "Target Unlinkability, Multi-Op Slot Lifecycle & Group/Real/Cover/Republish/Tombstone Equivalence",
        "kotlin_functions": [
            "RatchetChain.kt::deriveSlot/deriveGroupRecipientSlot",
            "BinaryFrameCodec.kt::packAeadFrame/createTombstonePayload/packGroupAeadFrame",
            "BlindRepublishPool.kt::verifyAndAdd/sampleRandomEntry",
        ],
        "jvm_tests": [
            "StrictPoissonTrafficShapingTest",
            "CoverTrafficAckTest",
            "RepublishAndKeepaliveTest",
            "AdversarialDhtSecurityTest",
            "GroupChatCryptoTest",
        ],
        "observer_assumptions": (
            "Symbolic Dolev-Yao equivalence over 900B BEP-44 packets (real, cover, Blind Republish, tombstone, "
            "publish->republish->tombstone lifecycle, and group sender slots) and SHA-1(pk_i) targets only; "
            "wall-clock timing, burstiness, and Doze window alignment are evaluated empirically in "
            "docs/measurements/blinded_private_dht_experiment.md."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_group_protocol.pv": {
        "title": "Group Chat Protocol (0x06), Epoch-Bound AAD, Post-Leave Membership & Key Rotation",
        "kotlin_functions": [
            "BinaryFrameCodec.kt::packGroupAeadFrame",
            "RatchetChain.kt::deriveGroupRecipientSlot",
            "GroupChatRepository.kt::rotateGroupSenderKey",
        ],
        "jvm_tests": ["ThreeNodeGroupTest", "GroupChatRepositoryTest", "GroupChatCryptoTest"],
        "observer_assumptions": (
            "Active DHT adversary plus revoked/departed group member after epoch rotation and membership exclusion."
        ),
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
        "observer_assumptions": (
            "Active Dolev-Yao adversary on public DHT channel; includes reachability sanity queries proving "
            "authentication events are reachable."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
    },
    "pqchat_control_weakened_assumption.pv": {
        "title": "Negative Control Model (Weakened pk Equality Check -> Expected Falsification)",
        "kotlin_functions": [
            "Bep44MutableStorage.kt::parseAndVerifyGetResult",
            "dht_retention_cli.py::verify_bep44_probe_response",
        ],
        "jvm_tests": ["AdversarialDhtSecurityTest", "tests/test_dht_retention_cli.py"],
        "observer_assumptions": (
            "Control check: deliberately drops pk == expected_pk; ProVerif MUST falsify authentication to prove "
            "model non-vacuity."
        ),
        "timing_experiment": "N/A (control falsification model)",
    },
    "pqchat_ecc_broken.pv": {
        "title": "Broken-ECC Post-Quantum Security (Leaked X25519 + Ed25519, ML-KEM-512 & Hybrid Revocation)",
        "kotlin_functions": [
            "HybridKemEngine.kt::encapsulate/decapsulate/buildCombinerInfo",
            "RekeyCoordinator.kt::createRekeyOffer/processOfferAndCreateResponse/processResponse",
            "BinaryFrameCodec.kt::encodeKeyRevocationV2/verifyKeyRevocationSignature",
            "KeyRevocationManager.kt::registerHybridRecoveryBinding/completePendingEpochTransition",
        ],
        "jvm_tests": [
            "CryptoEngineTest",
            "MlKemKatAndUniquenessTest",
            "ChatRepositoryRekeyIntegrationTest",
            "SqiSignKatAndRevocationV2Test",
            "KeyRevocationV2PersistenceAndRsTest",
        ],
        "observer_assumptions": (
            "Quantum adversary (Shor/HNDL) leaks all classical X25519 (handshake/rekey) and Ed25519 (BEP-44 slot "
            "and revocation) private keys onto public channel; relies on ML-KEM-512 + AES-256-GCM + SQIsign Level III "
            "(experimental NIST Round 3 candidate). Outer BEP-44 availability/DoS is excluded."
        ),
        "timing_experiment": "docs/measurements/blinded_private_dht_experiment.md",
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
    "pqchat_secrecy.pv": [
        "secret_chain_A2B",
        "secret_chain_B2A",
        "secret_msg_A2B",
        "secret_msg_B2A",
        "AliceFinished",
    ],
    "pqchat_forward_secrecy.pv": [
        "secret_msg_0",
        "secret_msg_retained",
        "secret_msg_1",
    ],
    "pqchat_post_compromise.pv": [
        "secret_new_chain_key",
        "secret_msg_post_rekey",
        "AliceAcceptedRekey",
        "BobConfirmedRekey",
        "not event(AliceAcceptedRekey(",
    ],
    "pqchat_replay.pv": [
        "HandshakeAccepted",
        "MessageAccepted",
        "AliceConfirmedDelivered",
        "AliceFalseConfirmedSkippedSlot",
        "BobAcceptedEpochMsg",
        "OldEpochAcceptedInNewEpoch",
        "not event(AliceConfirmedDelivered(",
        "not event(BobAcceptedEpochMsg(",
    ],
    "pqchat_unlinkability.pv": [
        "Observational equivalence",
    ],
    "pqchat_group_protocol.pv": [
        "secret_sender_group_chain_key",
        "BobRecvGroupMsg",
        "secret_group_msg_pre_leave",
        "secret_group_msg_post_leave",
        "CharlieRecvGroupMsgEpoch2",
        "DepartedMemberMsgAccepted",
        "not event(BobRecvGroupMsg(",
        "not event(CharlieRecvGroupMsgEpoch2(",
    ],
    "pqchat_duress_wipe.pv": [
        "secret_db_payload",
        "DecoyModeActivated",
        "SwappedRecordDecrypted",
        "LegacyDowngradeAccepted",
    ],
    "pqchat_dht_public_ops_and_reachability.pv": [
        "secret_group_payload",
        "secret_resync_state",
        "DhtGetVerified",
        "GroupFrameAccepted",
        "Resync0x0EAccepted",
        "not event(DhtGetVerified(",
        "not event(GroupFrameAccepted(",
        "not event(Resync0x0EAccepted(",
    ],
    "pqchat_control_weakened_assumption.pv": [
        "WeakGetAccepted",
    ],
    "pqchat_ecc_broken.pv": [
        "secret_master_key_pq",
        "secret_chain_A2B_pq",
        "secret_chain_B2A_pq",
        "secret_msg_A2B_pq",
        "secret_msg_post_rekey_pq",
        "BobAcceptedRevocationBrokenEcc",
        "AliceIssuedRevocationBrokenEcc",
        "not event(AliceFinishedBrokenEcc(",
        "not event(BobRecvMsgBrokenEcc(",
        "not event(AliceAcceptedRekeyBrokenEcc(",
        "not event(BobAcceptedRevocationBrokenEcc(",
    ],
}

#: Strict per-model allowlist of query prefixes/substrings where ProVerif 'is false' is the expected passing verdict.
EXPECTED_FALSE_QUERY_PATTERNS: Dict[str, List[str]] = {
    "pqchat_control_weakened_assumption.pv": [
        "WeakGetAccepted",
    ],
    "pqchat_forward_secrecy.pv": [
        "not attacker(secret_msg_retained[])",
        "not attacker(secret_msg_1[])",
    ],
    "pqchat_dht_public_ops_and_reachability.pv": [
        "not event(DhtGetVerified(",
        "not event(GroupFrameAccepted(",
        "not event(Resync0x0EAccepted(",
    ],
    "pqchat_ecc_broken.pv": [
        "not event(AliceFinishedBrokenEcc(",
        "not event(BobRecvMsgBrokenEcc(",
        "not event(AliceAcceptedRekeyBrokenEcc(",
        "not event(BobAcceptedRevocationBrokenEcc(",
    ],
    "pqchat_group_protocol.pv": [
        "not event(BobRecvGroupMsg(",
        "not event(CharlieRecvGroupMsgEpoch2(",
    ],
    "pqchat_replay.pv": [
        "not event(AliceConfirmedDelivered(",
        "not event(BobAcceptedEpochMsg(",
    ],
    "pqchat_post_compromise.pv": [
        "not event(AliceAcceptedRekey(",
    ],
}

#: Compiled regex matching ProVerif RESULT lines and extracting the query expression and verdict.
RESULT_LINE_RE = re.compile(r"^RESULT\s+(.+?)\s+(?:is\s+(true|false|cannot be proved)|(cannot be proved))\.$")
#: Compiled regex matching ProVerif 2.05 parenthetical corollary RESULT notes (e.g. non-injective falsification).
RESULT_PAREN_RE = re.compile(r"^RESULT\s+\(even\s+.+?\s+is\s+(true|false)\.\)$")
#: Compiled regex matching explicit model section delimiter headers in ProVerif output logs.
MODEL_HEADER_RE = re.compile(r"===\s*MODEL:\s*([A-Za-z0-9_.\-]+\.pv)\s*===")
#: Compiled regex matching ProVerif syntax, type, or fatal error lines.
PROVERIF_ERROR_RE = re.compile(
    r"^(?:Syntax error\b|Error:|Fatal error\b|Type error\b|Internal error\b)"
)
#: Compiled regex matching ProVerif source-location lines (which precede either a Warning or an Error).
PROVERIF_FILE_LOC_RE = re.compile(r'^File\s+"[^"]+",\s+line\s+\d+')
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
    ("pqchat_ecc_broken.pv", "pqchat_ecc_broken.pv"),
]


def parse_proverif_report_detailed(
    report_text: str,
) -> Tuple[Dict[str, List[Tuple[str, str]]], Dict[str, List[str]]]:
    """Parse live ProVerif RESULT lines and fail-closed parser/syntax errors grouped by model."""
    by_model: Dict[str, List[Tuple[str, str]]] = {}
    parse_errors: Dict[str, List[str]] = {}
    current_model: Optional[str] = None
    lines = report_text.splitlines()

    for idx, raw_line in enumerate(lines):
        line = raw_line.strip()
        m_hdr = MODEL_HEADER_RE.search(line)
        if m_hdr:
            current_model = m_hdr.group(1)
            by_model.setdefault(current_model, [])
            continue

        matched_legacy = False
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
                matched_legacy = True
                break
        if matched_legacy:
            continue

        if line.startswith("RESULT "):
            m_res = RESULT_LINE_RE.match(line)
            key = current_model or "unknown_model.pv"
            by_model.setdefault(key, [])
            if m_res:
                verdict = m_res.group(2) or m_res.group(3)
                by_model[key].append((m_res.group(1), verdict))
            elif RESULT_PAREN_RE.match(line):
                continue
            else:
                parse_errors.setdefault(key, []).append(f"Unrecognized ProVerif RESULT line: {line}")
            continue

        if PROVERIF_ERROR_RE.match(line):
            key = current_model or "unknown_model.pv"
            by_model.setdefault(key, [])
            parse_errors.setdefault(key, []).append(f"ProVerif error output: {line}")
            continue

        if PROVERIF_FILE_LOC_RE.match(line):
            next_line = lines[idx + 1].strip() if idx + 1 < len(lines) else ""
            if not next_line.startswith("Warning:"):
                key = current_model or "unknown_model.pv"
                by_model.setdefault(key, [])
                parse_errors.setdefault(key, []).append(f"ProVerif error output: {line}")

    return by_model, parse_errors


def parse_proverif_report_by_model(report_text: str) -> Dict[str, List[Tuple[str, str]]]:
    """Parse live ProVerif RESULT lines grouped by .pv model filename."""
    by_model, _ = parse_proverif_report_detailed(report_text)
    return by_model


def is_expected_false_query(model_name: str, query_expr: str) -> bool:
    """
    Identify queries where ProVerif 'is false' is the expected passing outcome
    using a strict per-model allowlist so security invariants can never be
    misclassified as reachability sanity checks.
    """
    patterns = EXPECTED_FALSE_QUERY_PATTERNS.get(model_name, [])
    for pat in patterns:
        if pat.startswith("not "):
            if query_expr.startswith(pat):
                return True
        elif pat in query_expr:
            return True
    return False


def evaluate_models(
    by_model: Dict[str, List[Tuple[str, str]]],
    expected_models: Optional[Sequence[str]] = None,
    parse_errors: Optional[Dict[str, List[str]]] = None,
) -> Dict[str, Any]:
    """Evaluate per-model pass/fail status and lemma counts in fail-closed mode."""
    model_summaries: List[Dict[str, Any]] = []
    total_queries = 0
    total_passed = 0
    total_failed = 0
    errors_map = parse_errors or {}

    for model_name, results in by_model.items():
        passed = 0
        failed = 0
        reachability_verified = 0
        control_falsified = 0
        failures: List[str] = []

        if model_name == "unknown_model.pv":
            failed += 1
            failures.append("Parsed ProVerif output outside any recognized '=== MODEL: <name>.pv ===' section")
        elif model_name not in MODEL_TRACEABILITY:
            failed += 1
            failures.append(f"Model '{model_name}' is not registered in MODEL_TRACEABILITY")

        model_parse_errors = errors_map.get(model_name, [])
        for perr in model_parse_errors:
            failed += 1
            failures.append(perr)

        if len(results) == 0:
            failed += 1
            failures.append(f"No ProVerif RESULT lines parsed for {model_name} (empty or failed run)")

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

        if model_name == "pqchat_control_weakened_assumption.pv" and control_falsified < 1:
            failed += 1
            failures.append("Negative control model must record at least one expected falsification")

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

    if expected_models is not None:
        present = set(by_model.keys())
        for expected in expected_models:
            if expected not in present:
                meta = MODEL_TRACEABILITY.get(expected, {})
                total_failed += 1
                model_summaries.append(
                    {
                        "model": expected,
                        "title": meta.get("title", expected),
                        "status": "FAIL",
                        "total_lemmas": 0,
                        "passed_lemmas": 0,
                        "failed_lemmas": 1,
                        "reachability_checks_passed": 0,
                        "control_falsifications_passed": 0,
                        "kotlin_functions": meta.get("kotlin_functions", []),
                        "jvm_tests": meta.get("jvm_tests", []),
                        "observer_assumptions": meta.get("observer_assumptions", ""),
                        "timing_experiment": meta.get("timing_experiment", ""),
                        "failures": [f"Missing expected model in report: {expected}"],
                    }
                )

    all_models_pass = bool(model_summaries) and all(m["status"] == "PASS" for m in model_summaries)
    overall_status = "PASS" if (total_queries > 0 and total_failed == 0 and all_models_pass) else "FAIL"
    return {
        "overall_status": overall_status,
        "models_count": len(model_summaries),
        "total_lemmas": total_queries,
        "passed_lemmas": total_passed,
        "failed_lemmas": total_failed,
        "models": model_summaries,
    }


def render_markdown_summary(evaluation: Dict[str, Any]) -> str:
    """Render a Markdown traceability & live status table from parsed ProVerif results."""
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
    parser.add_argument(
        "--allow-partial",
        action="store_true",
        help="Allow reports containing only a subset of MODEL_TRACEABILITY models (unit tests/debugging only).",
    )
    parser.add_argument(
        "--expected-models",
        default=None,
        help="Optional comma-separated list of model filenames required in the report.",
    )
    args = parser.parse_args(argv)

    if not os.path.isfile(args.report_file):
        print(f"[-] Error: report file not found: {args.report_file}", file=sys.stderr)
        return 1

    with open(args.report_file, "r", encoding="utf-8", errors="ignore") as f:
        text = f.read()

    expected_models: Optional[List[str]]
    if args.expected_models:
        expected_models = [item.strip() for item in args.expected_models.split(",") if item.strip()]
    elif args.allow_partial:
        expected_models = None
    else:
        expected_models = list(MODEL_TRACEABILITY.keys())

    by_model, parse_errors = parse_proverif_report_detailed(text)
    evaluation = evaluate_models(by_model, expected_models=expected_models, parse_errors=parse_errors)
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
    if evaluation["overall_status"] != "PASS":
        for m in evaluation["models"]:
            for failure in m["failures"]:
                print(f"[-] {m['model']}: {failure}", file=sys.stderr)
    return 0 if evaluation["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
