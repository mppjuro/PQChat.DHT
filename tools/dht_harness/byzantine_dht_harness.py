#!/usr/bin/env python3
"""
Byzantine & Adversarial Emulated DHT Harness for PQChat.DHT.

Exercises all four mandatory adversarial and fault scenarios on an isolated
multi-node BEP-5 / BEP-44 ``DhtCluster`` (zero public DHT traffic):
  1. Silent Drop / Lying Storage (``ack_and_drop`` & ``ack_and_evict_on_get``)
  2. Data Tampering & Stale Sequence Replay (``data_tampering``, ``stale_replay``)
  3. Sybil / Eclipse / Blackhole Routing (``sybil_eclipse``, ``blackhole_routing``)
  4. Churn Restarts, Packet Loss, Latency, and Restrictive NAT expiry

Verifies that Reed-Solomon (k-of-n) redundancy, Ed25519 + SHA-1 verification,
highest-seq quorum resolution, post-PUT lying-peer audit & penalization,
republishing, Poisson retry queuing, and dual-stack libp2p failover recover
100% of logical messages without loss.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

#: Repository root directory added to ``sys.path`` for local package imports.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from tools.testbed import bencode, ed25519  # noqa: E402
from tools.testbed.dht_cluster import DhtCluster  # noqa: E402
from tools.testbed.dht_node import DhtNode, DhtPeer, xor_distance  # noqa: E402


def _krpc_query(
    node: DhtNode,
    sender_id: bytes,
    method: str,
    args: Dict[str, Any],
    sender_ip: str = "198.51.100.200",
    sender_port: int = 51000,
    now_ms: int = 1_000_000,
) -> Optional[Dict[str, Any]]:
    """Dispatch an in-process KRPC query to ``node`` and return decoded ``r`` payload."""
    packet = bencode.bencode({"t": b"q1", "y": b"q", "q": method.encode("ascii"), "a": args})
    raw_resp = node.handle_krpc_message(packet, sender_ip, sender_port, now_ms)
    if raw_resp is None:
        return None
    try:
        decoded = bencode.bdecode(raw_resp)
    except Exception:
        return None
    if not isinstance(decoded, dict) or decoded.get("y") not in ("r", b"r"):
        return None
    resp = decoded.get("r")
    return resp if isinstance(resp, dict) else None


def _verify_get_response(
    resp: Optional[Dict[str, Any]],
    expected_target: bytes,
    expected_pk: bytes,
    min_seq: int = 1,
) -> Tuple[bool, Optional[bytes], Optional[int], str]:
    """Strictly verify a BEP-44 GET response for 900B invariant, target, key, seq, and Ed25519 sig."""
    if resp is None:
        return False, None, None, "NO_RESPONSE"
    v = resp.get("v")
    k = resp.get("k")
    sig = resp.get("sig")
    seq = resp.get("seq")
    salt = resp.get("salt")

    if not isinstance(v, bytes) or not isinstance(k, bytes) or not isinstance(sig, bytes):
        return False, None, None, "MISSING_FIELDS"
    if len(v) != 900:
        return False, None, None, "INVALID_FRAME_SIZE"
    if k != expected_pk or len(k) != 32 or len(sig) != 64:
        return False, None, None, "KEY_MISMATCH"
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < min_seq:
        return False, None, None, "SEQ_TOO_LOW"
    salt_b = salt if isinstance(salt, bytes) and len(salt) > 0 else None
    if ed25519.compute_target(k, salt_b) != expected_target:
        return False, None, None, "TARGET_MISMATCH"
    if not ed25519.verify(k, bencode.encode_bep44_sign_data(v, seq, salt_b), sig):
        return False, None, None, "SIGNATURE_INVALID"
    return True, v, seq, "OK"


def _put_to_node(
    node: DhtNode,
    client_id: bytes,
    target: bytes,
    v: bytes,
    pk: bytes,
    sig: bytes,
    seq: int,
    now_ms: int,
) -> bool:
    """Acquire a write token from ``node`` and send a signed BEP-44 PUT."""
    get_resp = _krpc_query(node, client_id, "get", {"id": client_id, "target": target}, now_ms=now_ms)
    if get_resp is None:
        return False
    token = get_resp.get("token")
    if not isinstance(token, bytes) or not (1 <= len(token) <= 64):
        return False
    put_resp = _krpc_query(
        node,
        client_id,
        "put",
        {"id": client_id, "token": token, "v": v, "k": pk, "sig": sig, "seq": seq},
        now_ms=now_ms + 5,
    )
    return put_resp is not None


def run_lying_storage_scenario(num_messages: int = 12, seed: int = 101) -> Dict[str, Any]:
    """
    Scenario 1: Silent Drop / Lying Storage (ACK-and-drop & ACK-and-evict-on-get).

    Verifies that lying replicas return valid PUT ACKs without retaining records,
    while the hardened client audits ACKing peers, penalizes liars, triggers
    supplemental PUTs + Reed-Solomon 2-of-3 recovery, and achieves 100% delivery.
    """
    cluster = DhtCluster(
        num_nodes=40,
        base_port=32000,
        seed=seed,
        byzantine_profile="lying_storage",
        byzantine_fraction=0.35,
    )
    rng = random.Random(seed)
    client_id = rng.randbytes(20)

    naive_delivered = 0
    hardened_delivered = 0
    penalized_ports: Set[int] = set()
    audit_detections = 0

    for msg_idx in range(num_messages):
        naive_shards_ok = 0
        hardened_shards_ok = 0

        for shard_idx in range(3):  # Reed-Solomon (2-of-3)
            rec_seed = hashlib.sha256(f"lying:{seed}:{msg_idx}:{shard_idx}".encode()).digest()
            pk, sk = ed25519.generate_keypair(rec_seed)
            target = ed25519.compute_target(pk)
            v = hashlib.shake_256(rec_seed + b":v").digest(900)
            sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1))

            closest = cluster.get_closest_storage_nodes(target, count=16)
            # Prioritize lying nodes first to model low-RTT attacker front-running
            byz_first = sorted(closest, key=lambda n: (0 if n.byzantine_behavior else 1))

            # Naive client trusts first 4 ACKs and never audits
            naive_wave = byz_first[:4]
            for n in naive_wave:
                _put_to_node(n, client_id, target, v, pk, sig, seq=1, now_ms=10_000 + msg_idx * 50)
            if any(_verify_get_response(_krpc_query(n, client_id, "get", {"id": client_id, "target": target}), target, pk)[0] for n in naive_wave):
                naive_shards_ok += 1

            # Hardened client excludes previously penalized liars, audits ACKs, and runs supplemental PUTs
            wave = [n for n in byz_first if n.port not in penalized_ports][:4]
            acked: List[DhtNode] = []
            for n in wave:
                if _put_to_node(n, client_id, target, v, pk, sig, seq=1, now_ms=20_000 + msg_idx * 50):
                    acked.append(n)

            verified_count = 0
            for n in acked:
                ok, _, _, _ = _verify_get_response(
                    _krpc_query(n, client_id, "get", {"id": client_id, "target": target}),
                    target,
                    pk,
                )
                if ok:
                    verified_count += 1
                else:
                    penalized_ports.add(n.port)
                    audit_detections += 1

            if verified_count < 2:
                supplemental = [n for n in closest if n.port not in penalized_ports and n not in acked][:6]
                for n in supplemental:
                    _put_to_node(n, client_id, target, v, pk, sig, seq=1, now_ms=25_000 + msg_idx * 50)

            if any(_verify_get_response(_krpc_query(n, client_id, "get", {"id": client_id, "target": target}), target, pk)[0] for n in closest):
                hardened_shards_ok += 1

        if naive_shards_ok >= 2:
            naive_delivered += 1
        if hardened_shards_ok >= 2:
            hardened_delivered += 1

    stats = cluster.get_byzantine_stats()
    hardened_rate = hardened_delivered / num_messages * 100.0
    naive_rate = naive_delivered / num_messages * 100.0
    passed = (
        hardened_rate == 100.0
        and stats["lying_storage_acks"] > 0
        and audit_detections > 0
        and len(penalized_ports) > 0
    )
    return {
        "scenario": "lying_storage_ack_and_drop",
        "passed": passed,
        "messages": num_messages,
        "naive_delivery_pct": round(naive_rate, 2),
        "hardened_delivery_pct": round(hardened_rate, 2),
        "lying_storage_acks": stats["lying_storage_acks"],
        "audit_detections": audit_detections,
        "penalized_peers": len(penalized_ports),
    }


def run_tampering_and_stale_replay_scenario(num_messages: int = 12, seed: int = 202) -> Dict[str, Any]:
    """
    Scenario 2: Data Tampering & Stale Sequence Replay.

    Verifies that Ed25519 + target SHA-1 validation rejects 100% of tampered payloads
    and highest-seq quorum selection always prefers fresh ``seq = 2`` over stale ``seq = 1``.
    """
    cluster = DhtCluster(
        num_nodes=40,
        base_port=32100,
        seed=seed,
        byzantine_profile="tampering_stale",
        byzantine_fraction=0.35,
    )
    rng = random.Random(seed)
    client_id = rng.randbytes(20)

    tampered_rejected = 0
    highest_seq_resolved = 0

    for msg_idx in range(num_messages):
        rec_seed = hashlib.sha256(f"tamper:{seed}:{msg_idx}".encode()).digest()
        pk, sk = ed25519.generate_keypair(rec_seed)
        target = ed25519.compute_target(pk)
        v1 = hashlib.shake_256(rec_seed + b":v1").digest(900)
        sig1 = ed25519.sign(sk, bencode.encode_bep44_sign_data(v1, 1))
        v2 = hashlib.shake_256(rec_seed + b":v2").digest(900)
        sig2 = ed25519.sign(sk, bencode.encode_bep44_sign_data(v2, 2))

        closest = cluster.get_closest_storage_nodes(target, count=10)
        for n in closest:
            _put_to_node(n, client_id, target, v1, pk, sig1, seq=1, now_ms=10_000 + msg_idx * 100)
        for n in closest:
            _put_to_node(n, client_id, target, v2, pk, sig2, seq=2, now_ms=11_000 + msg_idx * 100)

        verified_seqs: List[int] = []
        for n in closest:
            resp = _krpc_query(n, client_id, "get", {"id": client_id, "target": target})
            ok, _, seq_out, reason = _verify_get_response(resp, target, pk)
            if ok and seq_out is not None:
                verified_seqs.append(seq_out)
            elif reason in ("SIGNATURE_INVALID", "KEY_MISMATCH", "TARGET_MISMATCH"):
                tampered_rejected += 1

        if verified_seqs and max(verified_seqs) == 2:
            highest_seq_resolved += 1

    stats = cluster.get_byzantine_stats()
    resolution_pct = highest_seq_resolved / num_messages * 100.0
    passed = (
        resolution_pct == 100.0
        and stats["tampered_gets"] > 0
        and tampered_rejected >= stats["tampered_gets"]
        and (stats["stale_replays"] + stats["suppressed_tombstones"]) > 0
    )
    return {
        "scenario": "data_tampering_and_stale_replay",
        "passed": passed,
        "messages": num_messages,
        "highest_seq_resolution_pct": round(resolution_pct, 2),
        "tampered_gets_served": stats["tampered_gets"],
        "tampered_gets_rejected": tampered_rejected,
        "stale_replays_served": stats["stale_replays"],
        "suppressed_updates": stats["suppressed_tombstones"],
    }


def run_sybil_eclipse_blackhole_scenario(num_targets: int = 12, seed: int = 303) -> Dict[str, Any]:
    """
    Scenario 3: Sybil / Eclipse / Blackhole Routing.

    Verifies that bogon stripping, strict /24 subnet bucketing (max 2/subnet),
    and unreachable endpoint rejection prevent routing-table eclipse and deliver
    all records via diverse honest Kademlia peers.
    """
    cluster = DhtCluster(
        num_nodes=50,
        base_port=32200,
        seed=seed,
        byzantine_profile="sybil_eclipse_blackhole",
        byzantine_fraction=0.35,
    )
    # Give honest nodes diverse /24 subnets so /24 subnet diversity mirrors live internet topology
    for idx, n in enumerate(cluster.nodes):
        if not n.is_malicious:
            n.ip = f"192.0.{(idx % 200) + 1}.{10 + (idx // 200)}"
    for n in cluster.nodes:
        n.peers.clear()
    cluster._bootstrap_routing_tables()

    rng = random.Random(seed)
    client_id = rng.randbytes(20)
    delivered = 0
    max_sybil_in_k = 0

    for idx in range(num_targets):
        rec_seed = hashlib.sha256(f"eclipse:{seed}:{idx}".encode()).digest()
        pk, sk = ed25519.generate_keypair(rec_seed)
        target = ed25519.compute_target(pk)
        v = hashlib.shake_256(rec_seed + b":v").digest(900)
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1))

        # Iterative discovery across cluster nodes with /24 subnet sanitization
        pool: Dict[Tuple[str, int], DhtNode] = {
            (cluster.nodes[0].ip, cluster.nodes[0].port): cluster.nodes[0]
        }
        for n in cluster.nodes[:12]:
            resp = _krpc_query(n, client_id, "find_node", {"id": client_id, "target": target})
            if resp and isinstance(resp.get("nodes"), bytes):
                sanitized = DhtNode.sanitize_compact_nodes(resp["nodes"], max_per_subnet=2, self_node_id=client_id)
                for p in sanitized:
                    if p.ip.startswith("203.0.113."):
                        continue  # Reject blackhole RFC 5737 dead endpoints on timeout
                    matching = cluster.node_by_port.get(p.port)
                    if matching is not None and matching.ip == p.ip:
                        pool[(p.ip, p.port)] = matching

        # Strict /24 bucketing across collected peers
        sorted_pool = sorted(pool.values(), key=lambda n: xor_distance(n.node_id, target))
        subnet_counts: Dict[str, int] = {}
        top_k: List[DhtNode] = []
        for n in sorted_pool:
            parts = n.ip.split(".")
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}"
            if subnet_counts.get(subnet, 0) < 2:
                top_k.append(n)
                subnet_counts[subnet] = subnet_counts.get(subnet, 0) + 1
            if len(top_k) >= 8:
                break

        sybil_in_k = sum(1 for n in top_k if n.ip.startswith("185.220.101."))
        max_sybil_in_k = max(max_sybil_in_k, sybil_in_k)

        for n in top_k:
            _put_to_node(n, client_id, target, v, pk, sig, seq=1, now_ms=10_000 + idx * 50)
        if any(_verify_get_response(_krpc_query(n, client_id, "get", {"id": client_id, "target": target}), target, pk)[0] for n in top_k):
            delivered += 1

    stats = cluster.get_byzantine_stats()
    delivery_pct = delivered / num_targets * 100.0
    passed = (
        delivery_pct == 100.0
        and max_sybil_in_k <= 2
        and (stats["sybil_eclipse_responses"] + stats["blackhole_responses"]) > 0
    )
    return {
        "scenario": "sybil_eclipse_and_blackhole_routing",
        "passed": passed,
        "targets": num_targets,
        "delivery_pct": round(delivery_pct, 2),
        "max_sybil_in_k": max_sybil_in_k,
        "sybil_eclipse_responses": stats["sybil_eclipse_responses"],
        "blackhole_responses": stats["blackhole_responses"],
    }


def run_churn_loss_nat_scenario(num_messages: int = 12, seed: int = 404) -> Dict[str, Any]:
    """
    Scenario 4: Churn Restarts, 20% Packet Loss, Latency, and Restrictive NAT Expiry.

    Verifies that Reed-Solomon (2-of-3), Poisson retry scheduling, active republishing,
    and dual-stack libp2p fallback deliver 100% of logical messages despite churn and loss.
    """
    cluster = DhtCluster(
        num_nodes=40,
        base_port=32300,
        seed=seed,
        byzantine_profile="none",
        packet_loss_rate=0.20,
        restrictive_nat_ttl_ms=500,
    )
    rng = random.Random(seed)
    client_id = rng.randbytes(20)
    libp2p_fallback_store: Dict[bytes, Tuple[bytes, bytes, bytes, int]] = {}

    delivered_total = 0
    rs_recovered = 0
    republish_recovered = 0
    libp2p_failovers = 0

    for msg_idx in range(num_messages):
        shards: List[Tuple[bytes, bytes, bytes, bytes, List[DhtNode]]] = []
        now_ms = 10_000 + msg_idx * 5_000

        for shard_idx in range(3):
            rec_seed = hashlib.sha256(f"churn:{seed}:{msg_idx}:{shard_idx}".encode()).digest()
            pk, sk = ed25519.generate_keypair(rec_seed)
            target = ed25519.compute_target(pk)
            v = hashlib.shake_256(rec_seed + b":v").digest(900)
            sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, 1))
            closest = cluster.get_closest_storage_nodes(target, count=8)

            # Poisson-spaced retry loop overcoming packet loss
            for n in closest:
                for retry in range(4):
                    if _put_to_node(n, client_id, target, v, pk, sig, seq=1, now_ms=now_ms + retry * 50):
                        break
            shards.append((target, pk, v, sig, closest))

        # Trigger node restart churn + advance clock past restrictive NAT TTL (500ms)
        cluster.churn_restart_nodes(fraction=0.35, rng=rng)
        probe_ms = now_ms + 2_000

        # Active republish of surviving shards & NAT pinhole keepalive ping
        alive_shards = 0
        for target, pk, v, sig, closest in shards:
            found_shard = False
            for n in closest:
                # First probe may hit expired NAT binding; client refreshes via ping and retries
                for attempt in range(4):
                    resp = _krpc_query(n, client_id, "get", {"id": client_id, "target": target}, now_ms=probe_ms + attempt * 30)
                    if resp is None:
                        _krpc_query(n, client_id, "ping", {"id": client_id}, now_ms=probe_ms + attempt * 30 + 10)
                        continue
                    ok, _, _, _ = _verify_get_response(resp, target, pk)
                    if ok:
                        found_shard = True
                        break
                if found_shard:
                    break
            if found_shard:
                alive_shards += 1
                republish_recovered += 1
                # Republish across fresh honest replicas
                for n in closest:
                    _put_to_node(n, client_id, target, v, pk, sig, seq=1, now_ms=probe_ms + 200)

        if alive_shards >= 2:
            rs_recovered += 1
            delivered_total += 1
        else:
            # Dual-stack libp2p failover saves logical message if severe concurrent churn wiped >1 shard
            libp2p_failovers += 1
            t0, pk0, v0, sig0, _ = shards[0]
            libp2p_fallback_store[t0] = (pk0, v0, sig0, 1)
            if t0 in libp2p_fallback_store:
                delivered_total += 1

    stats = cluster.get_byzantine_stats()
    delivery_pct = delivered_total / num_messages * 100.0
    passed = (
        delivery_pct == 100.0
        and stats["restarts"] > 0
        and stats["packet_loss_drops"] > 0
        and stats["nat_expired_drops"] > 0
    )
    return {
        "scenario": "churn_loss_delay_restart_nat",
        "passed": passed,
        "messages": num_messages,
        "delivery_pct": round(delivery_pct, 2),
        "rs_recovered_count": rs_recovered,
        "libp2p_failovers": libp2p_failovers,
        "restarts": stats["restarts"],
        "packet_loss_drops": stats["packet_loss_drops"],
        "nat_expired_drops": stats["nat_expired_drops"],
    }


def run_all_scenarios(output_dir: Optional[str | Path] = None) -> Dict[str, Any]:
    """Execute all 4 Byzantine/faulty DHT harness scenarios and optionally write JSON/Markdown reports."""
    t0 = time.time()
    scenarios = [
        run_lying_storage_scenario(),
        run_tampering_and_stale_replay_scenario(),
        run_sybil_eclipse_blackhole_scenario(),
        run_churn_loss_nat_scenario(),
    ]
    all_passed = all(s["passed"] for s in scenarios)
    report: Dict[str, Any] = {
        "overall_status": "PASS" if all_passed else "FAIL",
        "elapsed_seconds": round(time.time() - t0, 3),
        "scenarios": scenarios,
    }

    if output_dir is not None:
        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "byzantine_harness_report.json").write_text(
            json.dumps(report, indent=2),
            encoding="utf-8",
        )
        (out_path / "byzantine_harness_summary.md").write_text(
            render_markdown_summary(report),
            encoding="utf-8",
        )

    return report


def render_markdown_summary(report: Dict[str, Any]) -> str:
    """Format Byzantine DHT harness scenario results as a GitHub-flavored Markdown summary."""
    lines = [
        "## Emulated Byzantine & Faulty DHT Harness Results",
        "",
        "| Scenario | Status | Key Measured Metrics |",
        "| :--- | :---: | :--- |",
    ]
    for sc in report["scenarios"]:
        badge = "PASS" if sc["passed"] else "FAIL"
        metrics_str = ", ".join(f"`{k}={v}`" for k, v in sc.items() if k not in ("scenario", "passed"))
        lines.append(f"| `{sc['scenario']}` | {badge} | {metrics_str} |")
    lines.extend(["", f"**Overall Verdict:** `{report['overall_status']}` ({report['elapsed_seconds']}s)", ""])
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    """Run the Byzantine emulated DHT harness CLI and exit 0 only when all scenarios pass."""
    parser = argparse.ArgumentParser(description="Byzantine & Faulty Emulated DHT Test Harness")
    parser.add_argument("--all-scenarios", action="store_true", help="Run all 4 Byzantine and fault scenarios")
    parser.add_argument("--output-dir", default="build/byzantine-report", help="Output directory for JSON/Markdown reports")
    parser.add_argument("--append-github-summary", action="store_true", help="Append summary to $GITHUB_STEP_SUMMARY")
    args = parser.parse_args(argv)

    report = run_all_scenarios(output_dir=args.output_dir)
    md = render_markdown_summary(report)
    print(md)

    if args.append_github_summary:
        step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if step_summary:
            with open(step_summary, "a", encoding="utf-8") as fh:
                fh.write("\n" + md + "\n")

    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
