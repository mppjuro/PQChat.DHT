#!/usr/bin/env python3
"""
Blinded Traffic-Analysis Experiment on Synthetic Python Clients in a Private BEP-44 DHT.

IMPORTANT PROVENANCE NOTICE:
  All traffic traces and transport metrics produced by this module come from
  SYNTHETIC PYTHON HEADLESS CLIENTS running against an isolated private BEP-5/BEP-44
  DhtCluster in memory. They are NOT Android APK measurements.

Compares eight traffic policies:
  1. SILENCE            - No chat traffic (silent baseline).
  2. VANILLA_DHT        - Standard Kademlia DHT client (random lookups only).
  3. NO_MASKING         - Unmasked direct messaging over BEP-44 (immediate PUTs & GETs).
  4. DECOY_POLLING      - Immediate PUTs with constant-cadence decoy-padded GET polling.
  5. CONSTANT_POISSON   - Constant-rate memoryless Poisson PUT stream + constant decoy polling.
  6. STRICT_POISSON_RS  - Constant Poisson PUT stream carrying RS(n=3, k=2) shards per message.
  7. TOR_STRICT_POISSON - Constant Poisson + decoy polling relayed via shared Tor exit pseudonyms.
  8. EPOCH_POLICY       - Adaptive epochal Poisson & polling (faster in active hours, slower idle).

Evaluates four inference tasks mapped to H1, H2, and H3:
  - activity_frequency_detection (H1) : Distinguish high-activity vs low-activity clients.
  - active_hour_detection        (H2) : Identify which hours a client is actively chatting.
  - pair_identification          (H3a): Identify a client's 1-on-1 conversation partner.
  - group_membership_2_10        (H3b): Identify co-members of synthetic groups (size 2..10).

Evaluates from three adversary perspectives:
  - ACCESS_OPERATOR         : Per-client link-level timestamps/directions only (no DHT targets).
  - DHT_NODE                : Partial Kademlia node visibility (10% of private DHT nodes).
  - GLOBAL_TESTBED_OBSERVER : Full visibility across all KRPC packets in the private DHT cluster.

Enforces authentic BEP-44 write-token acquisition, per-record RFC 8032 Ed25519 signing
including optional BEP-44 salt, mandatory positive/negative control checks, and fail-fast
rejection of any session with zero accepted storage replicas or zero delivered messages.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
import random
import sys
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

#: Absolute path to the repository root directory.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from tools.testbed import bencode, ed25519
from tools.testbed.dht_cluster import DhtCluster

#: Traffic-shaping policies evaluated in the blinded experiment.
POLICIES = (
    "SILENCE",
    "VANILLA_DHT",
    "NO_MASKING",
    "DECOY_POLLING",
    "CONSTANT_POISSON",
    "STRICT_POISSON_RS",
    "TOR_STRICT_POISSON",
    "EPOCH_POLICY",
)
#: Inference tasks evaluated per regime, policy, and adversary perspective (H1, H2, H3a, H3b).
TASKS = (
    "activity_frequency_detection",
    "active_hour_detection",
    "pair_identification",
    "group_membership_2_10",
)
#: Adversary observation perspectives tested against blinded traces.
PERSPECTIVES = (
    "ACCESS_OPERATOR",
    "DHT_NODE",
    "GLOBAL_TESTBED_OBSERVER",
)
#: Android power/network operating regimes simulated across sessions.
REGIMES = ("NORMAL", "DOZE")
#: Synthetic group conversation sizes evaluated in the experiment.
GROUP_SIZES = (2, 4, 6, 8, 10)
#: Fixed BEP 44 frame size in bytes emitted for every DHT record.
FRAME_BYTES = 900
#: Number of shared Tor exit gateways used by TOR_STRICT_POISSON.
TOR_EXIT_COUNT = 4
#: Number of coded shards emitted per real message under STRICT_POISSON_RS.
RS_N = 3
#: Minimum verified shards required to reconstruct a message under STRICT_POISSON_RS.
RS_K = 2
#: Number of closest storage nodes targeted per BEP-44 PUT and GET operation.
REPLICA_COUNT = 4
#: Maximum number of populated targets kept in the shared decoy target pool.
DECOY_POOL_CAPACITY = 200
#: Uniform constant Poisson emission rate (events/sec) used by strict Poisson policies.
CONSTANT_POISSON_LAMBDA = 1.0 / 180.0
#: Polling cadence (seconds) for DECOY_POLLING and strict Poisson policies.
CONSTANT_POLL_INTERVAL_SEC = 240.0
#: Constant GET query budget per polling tick for strict Poisson policies.
CONSTANT_POLL_BUDGET = 3


@dataclass(frozen=True)
class TraceEvent:
    """Single blinded KRPC/link observation emitted by the private DHT testbed."""

    #: Event timestamp in seconds relative to session start.
    timestamp_sec: float
    #: Opaque pseudonym identifying the emitting client at the access link.
    opaque_client_id: str
    #: Packet direction and RPC kind (e.g., OUT_PUT, OUT_GET).
    direction: str
    #: Observed packet or frame size in bytes.
    size_bytes: int
    #: Hex-encoded 20-byte DHT target visible to DHT observers, or None when redacted.
    target_hex: Optional[str] = None
    #: Whether an adversary-controlled DHT node observed this packet.
    observed_by_dht_node: bool = False
    #: Endpoint pseudonym visible to DHT observers (Tor exit ID when Tor-routed).
    observer_endpoint_id: Optional[str] = None
    #: Number of storage nodes that accepted and persisted this PUT record.
    accepted_replicas: int = 0
    #: Whether this GET returned a cryptographically verified 900-byte BEP-44 record.
    verified_get_hit: bool = False


@dataclass
class SessionTransportStats:
    """Aggregate working-DHT transport and delivery statistics for one session."""

    #: Total logical BEP-44 PUT operations attempted in the session.
    logical_puts: int = 0
    #: Logical BEP-44 PUT operations carrying real message or RS shard payloads.
    real_logical_puts: int = 0
    #: Logical BEP-44 PUT operations carrying uncoordinated dummy cover traffic.
    cover_logical_puts: int = 0
    #: Total node-level KRPC PUT packets transmitted across closest replicas.
    put_node_requests: int = 0
    #: Total node-level PUTs verified present in virtual DHT node storage.
    accepted_storage_replicas: int = 0
    #: Total node-level PUTs rejected or missing from virtual DHT node storage.
    rejected_put_requests: int = 0
    #: Number of distinct 20-byte DHT target hashes confirmed stored on the cluster.
    unique_stored_targets: int = 0
    #: Total logical BEP-44 GET operations issued in the session.
    logical_gets: int = 0
    #: Total node-level KRPC GET packets transmitted across closest replicas.
    get_node_requests: int = 0
    #: Logical GET operations that returned a signature-verified 900-byte record.
    verified_get_hits: int = 0
    #: Total logical real messages (1:1 and group recipient copies) scheduled.
    real_messages_sent: int = 0
    #: Total real messages successfully retrieved and verified by recipient.
    real_messages_delivered: int = 0
    #: Fraction of scheduled real messages delivered before session horizon.
    delivery_rate: float = 0.0
    #: Median (p50) end-to-end delivery latency in seconds across delivered messages.
    delivery_latency_p50_sec: float = 0.0
    #: 95th percentile (p95) end-to-end delivery latency in seconds.
    delivery_latency_p95_sec: float = 0.0
    #: Total wire bytes sent in KRPC token-GET, PUT, and poll-GET packets.
    total_bytes_sent: int = 0
    #: Total wire bytes sent divided by delivered real messages (0.0 if none delivered).
    bytes_per_delivered_msg: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        """Serializes transport statistics into a plain JSON-safe dictionary."""
        return {
            "logical_puts": self.logical_puts,
            "real_logical_puts": self.real_logical_puts,
            "cover_logical_puts": self.cover_logical_puts,
            "put_node_requests": self.put_node_requests,
            "accepted_storage_replicas": self.accepted_storage_replicas,
            "rejected_put_requests": self.rejected_put_requests,
            "unique_stored_targets": self.unique_stored_targets,
            "logical_gets": self.logical_gets,
            "get_node_requests": self.get_node_requests,
            "verified_get_hits": self.verified_get_hits,
            "real_messages_sent": self.real_messages_sent,
            "real_messages_delivered": self.real_messages_delivered,
            "delivery_rate": self.delivery_rate,
            "delivery_latency_p50_sec": self.delivery_latency_p50_sec,
            "delivery_latency_p95_sec": self.delivery_latency_p95_sec,
            "total_bytes_sent": self.total_bytes_sent,
            "bytes_per_delivered_msg": self.bytes_per_delivered_msg,
        }


@dataclass
class BlindedSessionBundle:
    """Blinded trace passed to adversary evaluators (contains ZERO ground-truth labels)."""

    #: Opaque pseudonym identifying the simulated session.
    opaque_session_id: str
    #: Operating regime under which the session was generated (NORMAL or DOZE).
    regime: str
    #: Total simulated session duration in hours.
    num_hours: int
    #: List of opaque client pseudonyms participating in the session.
    client_ids: List[str]
    #: Chronologically ordered trace observations visible to the evaluator.
    events: List[TraceEvent]
    #: Mapping from opaque group query ID to one known seed member pseudonym.
    seed_group_members: Dict[str, str]
    #: Non-identifying aggregate working-DHT transport statistics for the session.
    transport_stats: Optional[SessionTransportStats] = None


@dataclass
class SealedGroundTruth:
    """Ground truth kept sealed from evaluators and used only for post-prediction scoring."""

    #: Opaque pseudonym identifying the simulated session.
    opaque_session_id: str
    #: Traffic policy name used to generate this session.
    policy: str
    #: Operating regime name used to generate this session.
    regime: str
    #: Mapping from opaque client ID to the set of active hour indices.
    active_hours: Dict[str, Set[int]]
    #: Mapping from each paired opaque client ID to its partner's opaque ID.
    pairs: Dict[str, str]
    #: Mapping from opaque group query ID to (group_size, member_set).
    groups: Dict[str, Tuple[int, Set[str]]]
    #: Set of opaque client IDs assigned to the high-activity cohort for H1 scoring.
    high_activity_clients: Set[str]


def compute_roc_auc(labels: Sequence[int], scores: Sequence[float]) -> float:
    """Computes exact ROC-AUC via Mann-Whitney U with midrank tie handling."""
    n = len(labels)
    if n == 0 or len(scores) != n:
        return 0.5
    n_pos = sum(1 for y in labels if y == 1)
    n_neg = n - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5

    paired = sorted(zip(scores, labels), key=lambda x: x[0])
    rank_sum_pos = 0.0
    i = 0
    while i < n:
        j = i + 1
        while j < n and paired[j][0] == paired[i][0]:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        for k in range(i, j):
            if paired[k][1] == 1:
                rank_sum_pos += avg_rank
        i = j

    u_stat = rank_sum_pos - (n_pos * (n_pos + 1)) / 2.0
    return max(0.0, min(1.0, u_stat / (n_pos * n_neg)))


def compute_normalized_entropy(scores_map: Dict[str, float]) -> float:
    """Computes normalized Shannon entropy H / log2(K) in [0, 1] over candidate scores."""
    k = len(scores_map)
    if k <= 1:
        return 1.0
    positive = [max(0.0, float(v)) for v in scores_map.values()]
    total = sum(positive)
    if total <= 0.0:
        return 1.0
    entropy = 0.0
    for val in positive:
        if val > 0.0:
            p = val / total
            entropy -= p * math.log2(p)
    return max(0.0, min(1.0, entropy / math.log2(k)))


def _percentile(values: Sequence[float], q: float) -> float:
    """Computes linear-interpolated percentile q in [0, 1] over values."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    pos = max(0.0, min(1.0, q)) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(ordered[lo])
    frac = pos - lo
    return float(ordered[lo] + frac * (ordered[hi] - ordered[lo]))


def compute_bootstrap_ci95(values: Sequence[float], n_boot: int = 500, seed: int = 42) -> Dict[str, float]:
    """Computes mean and session-level bootstrap 95% confidence interval."""
    vals = [float(v) for v in values]
    n = len(vals)
    if n == 0:
        return {"mean": 0.0, "ci95_low": 0.0, "ci95_high": 0.0, "ci95_half": 0.0, "n": 0}
    mean_v = sum(vals) / n
    if n == 1:
        return {"mean": mean_v, "ci95_low": mean_v, "ci95_high": mean_v, "ci95_half": 0.0, "n": 1}
    rng = random.Random(seed)
    boots: List[float] = []
    for _ in range(n_boot):
        s = sum(vals[rng.randrange(n)] for _ in range(n)) / n
        boots.append(s)
    boots.sort()
    lo = boots[max(0, int(0.025 * n_boot))]
    hi = boots[min(n_boot - 1, int(0.975 * n_boot))]
    return {
        "mean": mean_v,
        "ci95_low": lo,
        "ci95_high": hi,
        "ci95_half": (hi - lo) / 2.0,
        "n": n,
    }


def _apply_doze_quantization(ts_sec: float, rng: random.Random, window_sec: float = 900.0) -> float:
    """Quantizes timestamps into Android Doze maintenance windows with small wake-up jitter."""
    slot = math.floor(ts_sec / window_sec) * window_sec
    jitter = rng.uniform(0.0, 12.0)
    return slot + jitter


def _create_signed_slot(
    rng: random.Random,
    seq: int = 1,
    salt: Optional[bytes] = None,
) -> Tuple[bytes, bytes, bytes, bytes, Optional[bytes]]:
    """Generates a fresh Ed25519 keypair, 900 B payload, target, and valid BEP-44 signature."""
    seed = rng.randbytes(32)
    pk, sk = ed25519.generate_keypair(seed)
    payload = rng.randbytes(FRAME_BYTES)
    target = ed25519.compute_target(pk, salt)
    sign_data = bencode.encode_bep44_sign_data(payload, seq, salt)
    sig = ed25519.sign(sk, sign_data)
    return target, pk, sig, payload, salt


def _acquire_write_token(
    cluster: DhtCluster,
    node_port: int,
    sender_id: bytes,
    target: bytes,
    sender_ip: str,
    sender_port: int,
    tx_bytes: bytes,
    timestamp_ms: int,
) -> Tuple[Optional[bytes], int]:
    """Issues a BEP-44 GET query to obtain a valid write token bound to sender_ip."""
    pkt = bencode.bencode({
        b"t": tx_bytes,
        b"y": b"q",
        b"q": b"get",
        b"ro": 1,
        b"a": {b"id": sender_id, b"target": target},
    })
    resp_bytes = cluster.process_packet(pkt, node_port, sender_ip, sender_port, timestamp_ms)
    if not resp_bytes:
        return None, len(pkt)
    try:
        resp = bencode.bdecode(resp_bytes)
        r_dict = resp.get("r", {})
        token = r_dict.get("token")
        if isinstance(token, bytes) and 1 <= len(token) <= 64:
            return token, len(pkt)
    except Exception:
        return None, len(pkt)
    return None, len(pkt)


def _verify_bep44_get_response(resp_bytes: Optional[bytes], expected_target: bytes) -> bool:
    """Validates BEP-44 GET response payload length, target binding, and Ed25519 signature."""
    if not resp_bytes:
        return False
    try:
        resp = bencode.bdecode(resp_bytes)
        r_dict = resp.get("r", {})
        if "v" not in r_dict or "k" not in r_dict or "sig" not in r_dict or "seq" not in r_dict:
            return False
        v = r_dict["v"]
        k = r_dict["k"]
        sig = r_dict["sig"]
        seq = int(r_dict["seq"])
        salt_raw = r_dict.get("salt")
        salt = salt_raw if isinstance(salt_raw, bytes) and len(salt_raw) > 0 else None
        if not (isinstance(v, bytes) and len(v) == FRAME_BYTES):
            return False
        if not (isinstance(k, bytes) and len(k) == 32):
            return False
        if not (isinstance(sig, bytes) and len(sig) == 64):
            return False
        if ed25519.compute_target(k, salt) != expected_target:
            return False
        sign_data = bencode.encode_bep44_sign_data(v, seq, salt)
        return ed25519.verify(k, sign_data, sig)
    except Exception:
        return False


def verify_cluster_positive_control(cluster: DhtCluster, seed: int = 1) -> Dict[str, Any]:
    """
    Verifies both positive and negative BEP-44 storage controls on a private DhtCluster.

    Positive control: acquires a real write token, signs a salted 900 B record, stores it,
    and confirms a distinct client IP can retrieve and cryptographically verify it.
    Negative controls: confirms both a bogus fixed token (b"tok") and a stale signature
    computed without salt are rejected by cluster storage nodes.
    """
    rng = random.Random(seed)
    pos_salt = b"posctrl1"
    pos_target, pos_pk, pos_sig, pos_payload, _ = _create_signed_slot(rng, seq=1, salt=pos_salt)
    writer_ip = "10.250.0.1"
    reader_ip = "10.250.0.2"
    sender_id = hashlib.sha1(b"posctrl_writer").digest()
    reader_id = hashlib.sha1(b"posctrl_reader").digest()
    now_ms = 1_000_000

    closest = cluster.get_closest_storage_nodes(pos_target, count=REPLICA_COUNT)
    stored_replicas = 0
    for idx, node in enumerate(closest):
        token, _ = _acquire_write_token(
            cluster, node.port, sender_id, pos_target, writer_ip, 51000, (idx + 1).to_bytes(2, "big"), now_ms
        )
        if token is None:
            continue
        put_pkt = bencode.bencode({
            b"t": (idx + 10).to_bytes(2, "big"),
            b"y": b"q",
            b"q": b"put",
            b"ro": 1,
            b"a": {
                b"id": sender_id,
                b"token": token,
                b"v": pos_payload,
                b"k": pos_pk,
                b"seq": 1,
                b"sig": pos_sig,
                b"salt": pos_salt,
            },
        })
        cluster.process_packet(put_pkt, node.port, writer_ip, 51000, now_ms)
        rec = node.storage.get(pos_target.hex())
        if rec is not None and rec.v == pos_payload and rec.seq == 1:
            stored_replicas += 1

    verified_read = False
    for idx, node in enumerate(closest):
        get_pkt = bencode.bencode({
            b"t": (idx + 20).to_bytes(2, "big"),
            b"y": b"q",
            b"q": b"get",
            b"ro": 1,
            b"a": {b"id": reader_id, b"target": pos_target},
        })
        resp = cluster.process_packet(get_pkt, node.port, reader_ip, 51001, now_ms + 500)
        if _verify_bep44_get_response(resp, pos_target):
            verified_read = True
            break

    # Negative control 1: fixed bogus token b"tok" with valid signature MUST be rejected.
    bad_tok_target, bad_tok_pk, bad_tok_sig, bad_tok_payload, bad_tok_salt = _create_signed_slot(
        rng, seq=1, salt=b"badtok01"
    )
    bad_tok_stored = 0
    for idx, node in enumerate(cluster.get_closest_storage_nodes(bad_tok_target, count=REPLICA_COUNT)):
        put_pkt = bencode.bencode({
            b"t": (idx + 30).to_bytes(2, "big"),
            b"y": b"q",
            b"q": b"put",
            b"ro": 1,
            b"a": {
                b"id": sender_id,
                b"token": b"tok",
                b"v": bad_tok_payload,
                b"k": bad_tok_pk,
                b"seq": 1,
                b"sig": bad_tok_sig,
                b"salt": bad_tok_salt,
            },
        })
        cluster.process_packet(put_pkt, node.port, writer_ip, 51002, now_ms)
        if bad_tok_target.hex() in node.storage:
            bad_tok_stored += 1

    # Negative control 2: valid token with stale signature signed WITHOUT salt MUST be rejected.
    stale_seed = rng.randbytes(32)
    stale_pk, stale_sk = ed25519.generate_keypair(stale_seed)
    stale_payload = rng.randbytes(FRAME_BYTES)
    stale_salt = b"staleslt"
    stale_target = ed25519.compute_target(stale_pk, stale_salt)
    stale_sig = ed25519.sign(stale_sk, bencode.encode_bep44_sign_data(stale_payload, 1, None))
    stale_stored = 0
    for idx, node in enumerate(cluster.get_closest_storage_nodes(stale_target, count=REPLICA_COUNT)):
        token, _ = _acquire_write_token(
            cluster, node.port, sender_id, stale_target, writer_ip, 51003, (idx + 40).to_bytes(2, "big"), now_ms
        )
        if token is None:
            continue
        put_pkt = bencode.bencode({
            b"t": (idx + 50).to_bytes(2, "big"),
            b"y": b"q",
            b"q": b"put",
            b"ro": 1,
            b"a": {
                b"id": sender_id,
                b"token": token,
                b"v": stale_payload,
                b"k": stale_pk,
                b"seq": 1,
                b"sig": stale_sig,
                b"salt": stale_salt,
            },
        })
        cluster.process_packet(put_pkt, node.port, writer_ip, 51003, now_ms)
        if stale_target.hex() in node.storage:
            stale_stored += 1

    # Clean up probe target records.
    for node in closest:
        node.storage.pop(pos_target.hex(), None)

    passed = (
        stored_replicas > 0
        and verified_read
        and bad_tok_stored == 0
        and stale_stored == 0
    )
    summary = {
        "passed": passed,
        "positive_stored_replicas": stored_replicas,
        "positive_verified_read": verified_read,
        "bogus_token_rejected": bad_tok_stored == 0,
        "stale_salt_sig_rejected": stale_stored == 0,
    }
    if not passed:
        raise RuntimeError(f"BEP-44 cluster positive/negative control failed: {summary}")
    return summary


def validate_session_transport_integrity(policy: str, stats: SessionTransportStats) -> None:
    """Raises RuntimeError if an active-messaging policy records zero accepted writes or deliveries."""
    if policy in ("SILENCE", "VANILLA_DHT"):
        return
    if stats.logical_puts <= 0:
        raise RuntimeError(f"Policy {policy} emitted zero logical PUTs")
    if stats.accepted_storage_replicas <= 0 or stats.unique_stored_targets <= 0:
        raise RuntimeError(
            f"Policy {policy} achieved zero accepted BEP-44 writes "
            f"(put_requests={stats.put_node_requests}, rejected={stats.rejected_put_requests})"
        )
    if stats.real_messages_sent > 0 and stats.real_messages_delivered <= 0:
        raise RuntimeError(
            f"Policy {policy} delivered zero real messages "
            f"(sent={stats.real_messages_sent}, verified_get_hits={stats.verified_get_hits})"
        )


def _select_tor_exit(cid: str, ts_sec: float) -> Tuple[str, str]:
    """Maps a client and 10-minute circuit epoch onto a shared Tor exit IP and pseudonym."""
    circuit_epoch = int(max(0.0, ts_sec) // 600.0)
    digest = hashlib.sha256(f"{cid}:{circuit_epoch}".encode("utf-8")).digest()
    exit_idx = digest[0] % TOR_EXIT_COUNT
    return f"198.51.100.{10 + exit_idx}", f"tor_exit_{exit_idx}"


def generate_blinded_private_dht_session(
    policy: str,
    regime: str,
    session_seed: int,
    num_clients: int = 20,
    num_hours: int = 4,
    cluster_nodes: int = 40,
) -> Tuple[BlindedSessionBundle, SealedGroundTruth]:
    """
    Executes causal synthetic 1-on-1 and group (2..10) conversations over an isolated
    BEP-5/BEP-44 DhtCluster using authentic write tokens and RFC 8032 Ed25519 signatures.
    """
    if policy not in POLICIES:
        raise ValueError(f"Unknown policy: {policy}")
    if regime not in REGIMES:
        raise ValueError(f"Unknown regime: {regime}")

    rng = random.Random(session_seed)
    cluster = DhtCluster(
        num_nodes=cluster_nodes,
        sybil_fraction=0.10,
        base_port=32000 + (session_seed % 500) * 50,
        seed=session_seed,
    )

    opaque_session_id = hashlib.sha256(f"sess:{session_seed}:{policy}:{regime}".encode()).hexdigest()[:12]
    raw_indices = list(range(num_clients))
    rng.shuffle(raw_indices)
    opaque_ids = [
        hashlib.sha256(f"cli:{session_seed}:{idx}".encode()).hexdigest()[:10]
        for idx in raw_indices
    ]
    client_ips = {cid: f"10.{(session_seed % 200) + 1}.0.{i + 10}" for i, cid in enumerate(opaque_ids)}
    client_ports = {cid: 40000 + i for i, cid in enumerate(opaque_ids)}
    client_node_ids = {cid: hashlib.sha1(f"nid:{session_seed}:{cid}".encode()).digest() for cid in opaque_ids}

    # Partition clients into high-activity (paired communicators) vs low-activity cohorts for H1.
    high_count = min(12, max(2, (num_clients // 2) * 2)) if num_clients > 12 else max(1, num_clients // 2)
    if high_count >= num_clients:
        high_count = max(1, num_clients - 1)
    high_activity_clients: Set[str] = set(opaque_ids[:high_count])

    pairs: Dict[str, str] = {}
    pair_list: List[Tuple[str, str]] = []
    pair_limit = high_count if high_count % 2 == 0 else high_count - 1
    for p_idx in range(0, pair_limit, 2):
        a, b = opaque_ids[p_idx], opaque_ids[p_idx + 1]
        pairs[a] = b
        pairs[b] = a
        pair_list.append((a, b))

    groups: Dict[str, Tuple[int, Set[str]]] = {}
    seed_group_members: Dict[str, str] = {}
    for g_idx, g_size in enumerate(GROUP_SIZES):
        actual_size = min(g_size, num_clients)
        members = set(rng.sample(opaque_ids, actual_size))
        gid = hashlib.sha256(f"grp:{session_seed}:{g_idx}:{actual_size}".encode()).hexdigest()[:10]
        groups[gid] = (actual_size, members)
        seed_group_members[gid] = sorted(members)[0]

    active_hours: Dict[str, Set[int]] = {}
    for cid in opaque_ids:
        k_active = 1 if num_hours <= 2 else rng.choice([1, 2])
        active_hours[cid] = set(rng.sample(range(num_hours), min(k_active, num_hours)))
    for a, b in pair_list:
        shared_h = rng.randrange(num_hours)
        active_hours[a].add(shared_h)
        active_hours[b].add(shared_h)

    events: List[TraceEvent] = []
    stats = SessionTransportStats()
    unique_stored_target_set: Set[str] = set()
    populated_decoy_pool: List[bytes] = []
    horizon_sec = num_hours * 3600.0
    send_cutoff_sec = horizon_sec * 0.72
    tx_counter = 1
    use_tor = (policy == "TOR_STRICT_POISSON")
    use_rs = (policy == "STRICT_POISSON_RS")

    def _endpoint_for(cid: str, ts_sec: float) -> Tuple[str, str]:
        if use_tor:
            return _select_tor_exit(cid, ts_sec)
        return client_ips[cid], cid

    def _record_decoy_target(target: bytes) -> None:
        if len(populated_decoy_pool) < DECOY_POOL_CAPACITY:
            populated_decoy_pool.append(target)
        else:
            populated_decoy_pool[rng.randrange(DECOY_POOL_CAPACITY)] = target

    def _pick_decoy_target(use_populated: bool) -> bytes:
        if use_populated and populated_decoy_pool:
            return rng.choice(populated_decoy_pool)
        return rng.randbytes(20)

    def _emit_krpc_put(
        cid: str,
        ts_sec: float,
        target: bytes,
        pk: bytes,
        sig: bytes,
        payload: bytes,
        salt: Optional[bytes],
        is_real: bool = False,
        seq: int = 1,
    ) -> Tuple[float, int]:
        nonlocal tx_counter
        actual_ts = _apply_doze_quantization(ts_sec, rng) if regime == "DOZE" else ts_sec
        actual_ts = max(0.0, min(horizon_sec - 0.5, actual_ts))
        eff_ip, obs_endpoint = _endpoint_for(cid, actual_ts)
        closest = cluster.get_closest_storage_nodes(target, count=REPLICA_COUNT)
        obs_by_node = False
        accepted_here = 0
        ts_ms = int(actual_ts * 1000)
        sender_id = client_node_ids[cid]

        for node in closest:
            tx_counter += 1
            token, tok_bytes = _acquire_write_token(
                cluster,
                node.port,
                sender_id,
                target,
                eff_ip,
                client_ports[cid],
                (tx_counter % 65535 + 1).to_bytes(2, "big"),
                ts_ms,
            )
            stats.total_bytes_sent += tok_bytes
            if node.is_malicious:
                obs_by_node = True

            tx_counter += 1
            args_dict: Dict[bytes, Any] = {
                b"id": sender_id,
                b"token": token if token is not None else b"",
                b"v": payload,
                b"k": pk,
                b"seq": seq,
                b"sig": sig,
            }
            if salt is not None and len(salt) > 0:
                args_dict[b"salt"] = salt
            pkt = bencode.bencode({
                b"t": (tx_counter % 65535 + 1).to_bytes(2, "big"),
                b"y": b"q",
                b"q": b"put",
                b"ro": 1,
                b"a": args_dict,
            })
            stats.put_node_requests += 1
            stats.total_bytes_sent += len(pkt)
            cluster.process_packet(pkt, node.port, eff_ip, client_ports[cid], ts_ms)
            if node.is_malicious:
                obs_by_node = True
            stored = node.storage.get(target.hex())
            if stored is not None and stored.seq == seq and stored.v == payload:
                accepted_here += 1
                unique_stored_target_set.add(target.hex())
            else:
                stats.rejected_put_requests += 1

        stats.logical_puts += 1
        if is_real:
            stats.real_logical_puts += 1
        else:
            stats.cover_logical_puts += 1
        stats.accepted_storage_replicas += accepted_here
        if accepted_here > 0:
            _record_decoy_target(target)

        events.append(
            TraceEvent(
                timestamp_sec=actual_ts,
                opaque_client_id=cid,
                direction="OUT_PUT",
                size_bytes=FRAME_BYTES,
                target_hex=target.hex(),
                observed_by_dht_node=obs_by_node,
                observer_endpoint_id=obs_endpoint,
                accepted_replicas=accepted_here,
            )
        )
        return actual_ts, accepted_here

    def _emit_krpc_get(cid: str, ts_sec: float, target: bytes) -> Tuple[float, bool]:
        nonlocal tx_counter
        actual_ts = _apply_doze_quantization(ts_sec, rng) if regime == "DOZE" else ts_sec
        actual_ts = max(0.0, min(horizon_sec - 0.1, actual_ts))
        eff_ip, obs_endpoint = _endpoint_for(cid, actual_ts)
        closest = cluster.get_closest_storage_nodes(target, count=REPLICA_COUNT)
        obs_by_node = False
        verified_hit = False
        ts_ms = int(actual_ts * 1000)
        sender_id = client_node_ids[cid]

        for node in closest:
            tx_counter += 1
            pkt = bencode.bencode({
                b"t": (tx_counter % 65535 + 1).to_bytes(2, "big"),
                b"y": b"q",
                b"q": b"get",
                b"ro": 1,
                b"a": {b"id": sender_id, b"target": target},
            })
            stats.get_node_requests += 1
            stats.total_bytes_sent += len(pkt)
            resp = cluster.process_packet(pkt, node.port, eff_ip, client_ports[cid], ts_ms)
            if node.is_malicious:
                obs_by_node = True
            if not verified_hit and _verify_bep44_get_response(resp, target):
                verified_hit = True

        stats.logical_gets += 1
        if verified_hit:
            stats.verified_get_hits += 1

        events.append(
            TraceEvent(
                timestamp_sec=actual_ts,
                opaque_client_id=cid,
                direction="OUT_GET",
                size_bytes=96,
                target_hex=target.hex(),
                observed_by_dht_node=obs_by_node,
                observer_endpoint_id=obs_endpoint,
                verified_get_hit=verified_hit,
            )
        )
        return actual_ts, verified_hit

    def _build_logical_messages() -> List[Dict[str, Any]]:
        """Builds causal 1:1 and group (2..10) logical messages for this session."""
        msgs: List[Dict[str, Any]] = []
        msg_id = 0
        n_shards = RS_N if use_rs else 1
        req_k = RS_K if use_rs else 1
        pair_msgs_per_shared_hour = 2 if num_hours >= 4 else 1

        def _make_msg(sender: str, recipient: str, t_create: float) -> Dict[str, Any]:
            nonlocal msg_id
            msg_id += 1
            shards = [
                _create_signed_slot(rng, seq=1, salt=rng.randbytes(8))
                for _ in range(n_shards)
            ]
            return {
                "id": msg_id,
                "sender": sender,
                "recipient": recipient,
                "t_create": min(send_cutoff_sec, max(15.0, t_create)),
                "required_k": req_k,
                "shards": shards,
                "published_targets": {},  # target -> t_put
                "hit_targets": set(),
                "delivered": False,
                "delivery_latency": None,
            }

        for a, b in pair_list:
            shared_hours = sorted(active_hours[a] & active_hours[b]) or [0]
            for h in shared_hours:
                for _ in range(pair_msgs_per_shared_hour):
                    t_send = h * 3600.0 + rng.uniform(30.0, 3200.0)
                    msgs.append(_make_msg(a, b, t_send))
                    if num_hours >= 3:
                        msgs.append(_make_msg(b, a, t_send + rng.uniform(30.0, 120.0)))

        # Spread group senders across distinct high-activity clients when possible.
        used_group_senders: Set[str] = set()
        for gid, (_g_size, members) in groups.items():
            m_list = sorted(members)
            preferred = [m for m in m_list if m in high_activity_clients and m not in used_group_senders]
            sender = rng.choice(preferred) if preferred else rng.choice(m_list)
            used_group_senders.add(sender)
            g_hours = sorted(active_hours[sender]) or [0]
            g_hour = rng.choice(g_hours)
            t_send = g_hour * 3600.0 + rng.uniform(45.0, 2400.0)
            for rec in m_list:
                if rec == sender:
                    continue
                msgs.append(_make_msg(sender, rec, t_send + rng.uniform(0.0, 1.5)))

        msgs.sort(key=lambda m: m["t_create"])
        return msgs

    delivery_latencies: List[float] = []

    if policy == "SILENCE":
        pass

    elif policy == "VANILLA_DHT":
        for cid in opaque_ids:
            t = rng.uniform(5.0, 120.0)
            while t < horizon_sec:
                _emit_krpc_get(cid, t, rng.randbytes(20))
                t += rng.expovariate(1.0 / 240.0)

    elif policy == "NO_MASKING":
        messages = _build_logical_messages()
        stats.real_messages_sent = len(messages)
        for msg in messages:
            t_base = msg["t_create"]
            for s_idx, (tgt, pk, sig, pl, salt) in enumerate(msg["shards"]):
                t_put, acc = _emit_krpc_put(
                    msg["sender"], t_base + s_idx * 0.2, tgt, pk, sig, pl, salt, is_real=True
                )
                if acc > 0:
                    msg["published_targets"][tgt] = t_put
                    t_get, ok = _emit_krpc_get(msg["recipient"], t_put + rng.uniform(1.0, 8.0), tgt)
                    if ok:
                        msg["hit_targets"].add(tgt)
                        if not msg["delivered"] and len(msg["hit_targets"]) >= msg["required_k"]:
                            msg["delivered"] = True
                            msg["delivery_latency"] = max(0.0, t_get - msg["t_create"])
                            stats.real_messages_delivered += 1
                            delivery_latencies.append(msg["delivery_latency"])

    elif policy == "DECOY_POLLING":
        messages = _build_logical_messages()
        stats.real_messages_sent = len(messages)
        pending_gets_by_rec: Dict[str, List[Tuple[float, bytes, Dict[str, Any]]]] = defaultdict(list)

        # Publish immediately, then poll causally on a constant cadence padded with populated decoys.
        for msg in messages:
            for s_idx, (tgt, pk, sig, pl, salt) in enumerate(msg["shards"]):
                t_put, acc = _emit_krpc_put(
                    msg["sender"], msg["t_create"] + s_idx * 0.2, tgt, pk, sig, pl, salt, is_real=True
                )
                if acc > 0:
                    msg["published_targets"][tgt] = t_put
                    pending_gets_by_rec[msg["recipient"]].append((t_put, tgt, msg))

        for cid in opaque_ids:
            rec_queue = sorted(pending_gets_by_rec[cid], key=lambda item: item[0])
            t_poll = rng.uniform(10.0, CONSTANT_POLL_INTERVAL_SEC)
            while t_poll < horizon_sec:
                queried_now = 0
                remaining: List[Tuple[float, bytes, Dict[str, Any]]] = []
                for t_pub, tgt, msg in rec_queue:
                    if t_pub <= t_poll and queried_now < CONSTANT_POLL_BUDGET:
                        t_get, ok = _emit_krpc_get(cid, t_poll + queried_now * 0.1, tgt)
                        queried_now += 1
                        if ok:
                            msg["hit_targets"].add(tgt)
                            if not msg["delivered"] and len(msg["hit_targets"]) >= msg["required_k"]:
                                msg["delivered"] = True
                                msg["delivery_latency"] = max(0.0, t_get - msg["t_create"])
                                stats.real_messages_delivered += 1
                                delivery_latencies.append(msg["delivery_latency"])
                        else:
                            remaining.append((t_pub, tgt, msg))
                    else:
                        remaining.append((t_pub, tgt, msg))
                rec_queue = remaining
                while queried_now < CONSTANT_POLL_BUDGET:
                    _emit_krpc_get(cid, t_poll + queried_now * 0.1, _pick_decoy_target(use_populated=True))
                    queried_now += 1
                t_poll += CONSTANT_POLL_INTERVAL_SEC

    elif policy in ("CONSTANT_POISSON", "STRICT_POISSON_RS", "TOR_STRICT_POISSON", "EPOCH_POLICY"):
        messages = _build_logical_messages()
        stats.real_messages_sent = len(messages)
        pending_puts_by_sender: Dict[str, List[Tuple[float, Tuple[bytes, bytes, bytes, bytes, Optional[bytes]], Dict[str, Any]]]] = defaultdict(list)
        for msg in messages:
            for shard in msg["shards"]:
                pending_puts_by_sender[msg["sender"]].append((msg["t_create"], shard, msg))

        # Build unified chronological PUT and POLL schedule across all clients so
        # every GET executes strictly AFTER its corresponding BEP-44 PUT.
        scheduled_ops: List[Tuple[float, int, str, str]] = []
        for cid in opaque_ids:
            if policy == "EPOCH_POLICY":
                for h in range(num_hours):
                    is_active = h in active_hours[cid]
                    lam_h = (1.0 / 120.0) if is_active else (1.0 / 600.0)
                    poll_step = 120.0 if is_active else 600.0
                    end_h = (h + 1) * 3600.0
                    t = h * 3600.0 + rng.expovariate(lam_h)
                    while t < end_h:
                        scheduled_ops.append((t, 0, "PUT", cid))
                        t += rng.expovariate(lam_h)
                    t_poll = h * 3600.0 + rng.uniform(5.0, poll_step)
                    while t_poll < end_h:
                        scheduled_ops.append((t_poll, 1, "POLL", cid))
                        t_poll += poll_step
            else:
                t = rng.expovariate(CONSTANT_POISSON_LAMBDA)
                while t < horizon_sec:
                    scheduled_ops.append((t, 0, "PUT", cid))
                    t += rng.expovariate(CONSTANT_POISSON_LAMBDA)
                t_poll = rng.uniform(10.0, CONSTANT_POLL_INTERVAL_SEC)
                while t_poll < horizon_sec:
                    scheduled_ops.append((t_poll, 1, "POLL", cid))
                    t_poll += CONSTANT_POLL_INTERVAL_SEC

        scheduled_ops.sort(key=lambda item: (item[0], item[1]))
        pending_gets_by_rec: Dict[str, List[Tuple[float, bytes, Dict[str, Any]]]] = defaultdict(list)

        for t_op, _prio, kind, cid in scheduled_ops:
            if kind == "PUT":
                q = pending_puts_by_sender[cid]
                ready_idx: Optional[int] = None
                for idx, (t_create, _shard, _msg) in enumerate(q):
                    if t_create <= t_op:
                        ready_idx = idx
                        break
                if ready_idx is not None:
                    _t_create, (tgt, pk, sig, pl, salt), msg = q.pop(ready_idx)
                    t_put, acc = _emit_krpc_put(cid, t_op, tgt, pk, sig, pl, salt, is_real=True)
                    if acc > 0:
                        msg["published_targets"][tgt] = t_put
                        pending_gets_by_rec[msg["recipient"]].append((t_put, tgt, msg))
                else:
                    tgt, pk, sig, pl, salt = _create_signed_slot(rng, seq=1, salt=rng.randbytes(8))
                    _emit_krpc_put(cid, t_op, tgt, pk, sig, pl, salt, is_real=False)
            else:
                rec_queue = pending_gets_by_rec[cid]
                queried_now = 0
                remaining: List[Tuple[float, bytes, Dict[str, Any]]] = []
                for t_pub, tgt, msg in rec_queue:
                    if t_pub <= t_op and queried_now < CONSTANT_POLL_BUDGET:
                        t_get, ok = _emit_krpc_get(cid, t_op + queried_now * 0.1, tgt)
                        queried_now += 1
                        if ok:
                            msg["hit_targets"].add(tgt)
                            if not msg["delivered"] and len(msg["hit_targets"]) >= msg["required_k"]:
                                msg["delivered"] = True
                                msg["delivery_latency"] = max(0.0, t_get - msg["t_create"])
                                stats.real_messages_delivered += 1
                                delivery_latencies.append(msg["delivery_latency"])
                        else:
                            remaining.append((t_pub, tgt, msg))
                    else:
                        remaining.append((t_pub, tgt, msg))
                pending_gets_by_rec[cid] = remaining
                while queried_now < CONSTANT_POLL_BUDGET:
                    _emit_krpc_get(cid, t_op + queried_now * 0.1, _pick_decoy_target(use_populated=True))
                    queried_now += 1

    stats.unique_stored_targets = len(unique_stored_target_set)
    if stats.real_messages_sent > 0:
        stats.delivery_rate = stats.real_messages_delivered / stats.real_messages_sent
    if delivery_latencies:
        stats.delivery_latency_p50_sec = _percentile(delivery_latencies, 0.50)
        stats.delivery_latency_p95_sec = _percentile(delivery_latencies, 0.95)
    if stats.real_messages_delivered > 0:
        stats.bytes_per_delivered_msg = stats.total_bytes_sent / stats.real_messages_delivered

    validate_session_transport_integrity(policy, stats)

    events.sort(key=lambda e: e.timestamp_sec)
    bundle = BlindedSessionBundle(
        opaque_session_id=opaque_session_id,
        regime=regime,
        num_hours=num_hours,
        client_ids=list(opaque_ids),
        events=events,
        seed_group_members=seed_group_members,
        transport_stats=stats,
    )
    truth = SealedGroundTruth(
        opaque_session_id=opaque_session_id,
        policy=policy,
        regime=regime,
        active_hours=active_hours,
        pairs=pairs,
        groups=groups,
        high_activity_clients=high_activity_clients,
    )
    return bundle, truth


def project_perspective(bundle: BlindedSessionBundle, perspective: str) -> List[TraceEvent]:
    """Filters/redacts a blinded session trace to what the specified adversary can legally observe."""
    if perspective == "ACCESS_OPERATOR":
        return [
            TraceEvent(
                timestamp_sec=e.timestamp_sec,
                opaque_client_id=e.opaque_client_id,
                direction=e.direction,
                size_bytes=e.size_bytes,
                target_hex=None,
                observed_by_dht_node=False,
                observer_endpoint_id=e.opaque_client_id,
                accepted_replicas=0,
                verified_get_hit=False,
            )
            for e in bundle.events
        ]
    if perspective == "DHT_NODE":
        return [
            TraceEvent(
                timestamp_sec=e.timestamp_sec,
                opaque_client_id=e.observer_endpoint_id or e.opaque_client_id,
                direction=e.direction,
                size_bytes=e.size_bytes,
                target_hex=e.target_hex,
                observed_by_dht_node=True,
                observer_endpoint_id=e.observer_endpoint_id or e.opaque_client_id,
                accepted_replicas=e.accepted_replicas,
                verified_get_hit=e.verified_get_hit,
            )
            for e in bundle.events
            if e.observed_by_dht_node
        ]
    if perspective == "GLOBAL_TESTBED_OBSERVER":
        return [
            TraceEvent(
                timestamp_sec=e.timestamp_sec,
                opaque_client_id=e.observer_endpoint_id or e.opaque_client_id,
                direction=e.direction,
                size_bytes=e.size_bytes,
                target_hex=e.target_hex,
                observed_by_dht_node=e.observed_by_dht_node,
                observer_endpoint_id=e.observer_endpoint_id or e.opaque_client_id,
                accepted_replicas=e.accepted_replicas,
                verified_get_hit=e.verified_get_hit,
            )
            for e in bundle.events
        ]
    raise ValueError(f"Unknown perspective: {perspective}")


class BlindedAdversaryEvaluator:
    """
    Blinded statistical adversary operating strictly on BlindedSessionBundle + perspective view.
    Never accesses SealedGroundTruth.
    """

    def predict_activity_frequency(
        self,
        bundle: BlindedSessionBundle,
        view: List[TraceEvent],
    ) -> Dict[str, float]:
        """Scores each client by total observed packet volume (H1 activity frequency task)."""
        counts: Dict[str, float] = {cid: 0.0 for cid in bundle.client_ids}
        for e in view:
            if e.opaque_client_id in counts:
                counts[e.opaque_client_id] += 1.0
        return counts

    def predict_active_hours(
        self,
        bundle: BlindedSessionBundle,
        view: List[TraceEvent],
    ) -> Dict[Tuple[str, int], float]:
        """Scores each (client, hour) by relative activity volume above the client's mean (H2)."""
        counts: Dict[Tuple[str, int], int] = defaultdict(int)
        for e in view:
            h = max(0, min(bundle.num_hours - 1, int(e.timestamp_sec // 3600.0)))
            counts[(e.opaque_client_id, h)] += 1

        scores: Dict[Tuple[str, int], float] = {}
        for cid in bundle.client_ids:
            vals = [counts[(cid, h)] for h in range(bundle.num_hours)]
            mean_v = sum(vals) / max(1, len(vals))
            for h in range(bundle.num_hours):
                scores[(cid, h)] = float(counts[(cid, h)] - mean_v)
        return scores

    def predict_pair_scores(
        self,
        bundle: BlindedSessionBundle,
        view: List[TraceEvent],
        perspective: str,
    ) -> Dict[str, Dict[str, float]]:
        """Scores candidate partners for every client using target matching and temporal proximity (H3a)."""
        puts_by_target: Dict[str, List[Tuple[str, float]]] = defaultdict(list)
        gets_by_target: Dict[str, List[Tuple[str, float]]] = defaultdict(list)
        puts_by_client: Dict[str, List[float]] = defaultdict(list)
        gets_by_client: Dict[str, List[float]] = defaultdict(list)

        for e in view:
            if e.direction == "OUT_PUT":
                puts_by_client[e.opaque_client_id].append(e.timestamp_sec)
                if e.target_hex is not None:
                    puts_by_target[e.target_hex].append((e.opaque_client_id, e.timestamp_sec))
            elif e.direction == "OUT_GET":
                gets_by_client[e.opaque_client_id].append(e.timestamp_sec)
                if e.target_hex is not None:
                    gets_by_target[e.target_hex].append((e.opaque_client_id, e.timestamp_sec))

        scores: Dict[str, Dict[str, float]] = {
            c: {other: 0.0 for other in bundle.client_ids if other != c}
            for c in bundle.client_ids
        }

        if perspective in ("DHT_NODE", "GLOBAL_TESTBED_OBSERVER"):
            for tgt, p_list in puts_by_target.items():
                g_list = gets_by_target.get(tgt)
                if not g_list:
                    continue
                for sender, t_put in p_list:
                    if sender not in scores:
                        continue
                    for receiver, t_get in g_list:
                        if receiver not in scores or sender == receiver:
                            continue
                        if 0.0 <= (t_get - t_put) <= 1800.0:
                            weight = 10.0 / (1.0 + abs(t_get - t_put) / 30.0)
                            scores[sender][receiver] += weight
                            scores[receiver][sender] += weight

        window = 60.0 if bundle.regime == "NORMAL" else 30.0
        for a in bundle.client_ids:
            a_puts = puts_by_client.get(a, [])
            if not a_puts:
                continue
            for b in bundle.client_ids:
                if b == a:
                    continue
                b_gets = gets_by_client.get(b, [])
                if not b_gets:
                    continue
                coincidences = 0.0
                j = 0
                for tp in a_puts:
                    while j < len(b_gets) and b_gets[j] < tp:
                        j += 1
                    k = j
                    while k < len(b_gets) and (b_gets[k] - tp) <= window:
                        coincidences += 1.0 / (1.0 + (b_gets[k] - tp) / 5.0)
                        k += 1
                scores[a][b] += coincidences
                scores[b][a] += coincidences

        return scores

    def predict_group_membership(
        self,
        bundle: BlindedSessionBundle,
        view: List[TraceEvent],
        perspective: str,
    ) -> Dict[str, Dict[str, float]]:
        """Scores candidate co-members for each blinded group query given one seed member (H3b)."""
        pair_scores = self.predict_pair_scores(bundle, view, perspective)
        result: Dict[str, Dict[str, float]] = {}
        for gid, seed_cid in bundle.seed_group_members.items():
            base = pair_scores.get(seed_cid, {})
            result[gid] = {
                cid: base.get(cid, 0.0)
                for cid in bundle.client_ids
                if cid != seed_cid
            }
        return result


def score_blinded_session(
    bundle: BlindedSessionBundle,
    truth: SealedGroundTruth,
    perspective: str,
    evaluator: BlindedAdversaryEvaluator,
    tie_seed: int,
) -> Dict[str, Any]:
    """Scores blinded adversary predictions against sealed ground truth for one session."""
    assert bundle.opaque_session_id == truth.opaque_session_id
    view = project_perspective(bundle, perspective)
    rng = random.Random(tie_seed)

    # --- Task 0 (H1): Activity frequency detection ---
    af_preds = evaluator.predict_activity_frequency(bundle, view)
    af_labels = [1 if cid in truth.high_activity_clients else 0 for cid in bundle.client_ids]
    af_scores = [af_preds[cid] for cid in bundle.client_ids]
    af_auc = compute_roc_auc(af_labels, af_scores)
    k_high = len(truth.high_activity_clients)
    af_ranked = sorted(
        [(af_preds[cid] + rng.uniform(-1e-9, 1e-9), cid) for cid in bundle.client_ids],
        reverse=True,
    )
    af_hits = sum(1 for _, cid in af_ranked[:k_high] if cid in truth.high_activity_clients)
    af_topk = af_hits / max(1, k_high)
    af_rand = k_high / max(1, len(bundle.client_ids))
    af_entropy = compute_normalized_entropy(af_preds)

    # --- Task 1 (H2): Active-hour detection ---
    ah_preds = evaluator.predict_active_hours(bundle, view)
    ah_labels: List[int] = []
    ah_scores: List[float] = []
    ah_top1_hits = 0
    ah_clients = 0
    ah_random_sum = 0.0
    ah_entropies: List[float] = []
    for cid in bundle.client_ids:
        true_hrs = truth.active_hours[cid]
        ah_clients += 1
        ah_random_sum += len(true_hrs) / bundle.num_hours
        hour_map = {str(h): ah_preds[(cid, h)] for h in range(bundle.num_hours)}
        shifted = {k: v - min(hour_map.values()) for k, v in hour_map.items()}
        ah_entropies.append(compute_normalized_entropy(shifted))
        hour_ranks = [
            (ah_preds[(cid, h)] + rng.uniform(-1e-9, 1e-9), h)
            for h in range(bundle.num_hours)
        ]
        hour_ranks.sort(reverse=True)
        if hour_ranks[0][1] in true_hrs:
            ah_top1_hits += 1
        for h in range(bundle.num_hours):
            ah_labels.append(1 if h in true_hrs else 0)
            ah_scores.append(ah_preds[(cid, h)])

    ah_auc = compute_roc_auc(ah_labels, ah_scores)
    ah_top1 = ah_top1_hits / max(1, ah_clients)
    ah_rand = ah_random_sum / max(1, ah_clients)
    ah_entropy = sum(ah_entropies) / max(1, len(ah_entropies))

    # --- Task 2 (H3a): Pair identification ---
    pair_preds = evaluator.predict_pair_scores(bundle, view, perspective)
    pair_labels: List[int] = []
    pair_scores: List[float] = []
    pair_top1_hits = 0
    pair_top3_hits = 0
    pair_entropies: List[float] = []
    n_candidates = max(1, len(bundle.client_ids) - 1)
    pair_rand_top1 = 1.0 / n_candidates
    pair_rand_top3 = min(1.0, 3.0 / n_candidates)
    for sender, true_partner in truth.pairs.items():
        cand_scores = pair_preds[sender]
        pair_entropies.append(compute_normalized_entropy(cand_scores))
        ranked = sorted(
            [(sc + rng.uniform(-1e-9, 1e-9), cid) for cid, sc in cand_scores.items()],
            reverse=True,
        )
        if ranked and ranked[0][1] == true_partner:
            pair_top1_hits += 1
        if any(cid == true_partner for _, cid in ranked[:3]):
            pair_top3_hits += 1
        for cid, sc in cand_scores.items():
            pair_labels.append(1 if cid == true_partner else 0)
            pair_scores.append(sc)

    n_pairs_eval = max(1, len(truth.pairs))
    pair_auc = compute_roc_auc(pair_labels, pair_scores)
    pair_top1 = pair_top1_hits / n_pairs_eval
    pair_top3 = pair_top3_hits / n_pairs_eval
    pair_entropy = sum(pair_entropies) / max(1, len(pair_entropies))

    # --- Task 3 (H3b): Group membership (2..10 participants) ---
    grp_preds = evaluator.predict_group_membership(bundle, view, perspective)
    grp_labels_all: List[int] = []
    grp_scores_all: List[float] = []
    grp_topk_precisions: List[float] = []
    grp_rand_baselines: List[float] = []
    grp_entropies: List[float] = []
    by_size: Dict[int, Dict[str, float]] = {}

    for gid, (g_size, members) in truth.groups.items():
        seed_cid = bundle.seed_group_members[gid]
        true_others = members - {seed_cid}
        k_need = len(true_others)
        cand_scores = grp_preds[gid]
        grp_entropies.append(compute_normalized_entropy(cand_scores))
        ranked = sorted(
            [(sc + rng.uniform(-1e-9, 1e-9), cid) for cid, sc in cand_scores.items()],
            reverse=True,
        )
        hits_topk = sum(1 for _, cid in ranked[:k_need] if cid in true_others)
        prec_topk = hits_topk / max(1, k_need)
        rand_prec = k_need / max(1, len(cand_scores))
        grp_topk_precisions.append(prec_topk)
        grp_rand_baselines.append(rand_prec)

        g_labels = [1 if cid in true_others else 0 for cid in cand_scores]
        g_scores = [cand_scores[cid] for cid in cand_scores]
        grp_labels_all.extend(g_labels)
        grp_scores_all.extend(g_scores)
        by_size[g_size] = {
            "auc": compute_roc_auc(g_labels, g_scores),
            "topk": prec_topk,
            "random_baseline": rand_prec,
        }

    grp_auc = compute_roc_auc(grp_labels_all, grp_scores_all)
    grp_topk = sum(grp_topk_precisions) / max(1, len(grp_topk_precisions))
    grp_rand = sum(grp_rand_baselines) / max(1, len(grp_rand_baselines))
    grp_entropy = sum(grp_entropies) / max(1, len(grp_entropies))

    return {
        "activity_frequency_detection": {
            "auc": af_auc,
            "topk": af_topk,
            "entropy": af_entropy,
            "random_baseline": af_rand,
            "topk_lift": af_topk / max(1e-9, af_rand),
        },
        "active_hour_detection": {
            "auc": ah_auc,
            "topk": ah_top1,
            "entropy": ah_entropy,
            "random_baseline": ah_rand,
            "topk_lift": ah_top1 / max(1e-9, ah_rand),
        },
        "pair_identification": {
            "auc": pair_auc,
            "top1": pair_top1,
            "top3": pair_top3,
            "entropy": pair_entropy,
            "random_top1": pair_rand_top1,
            "random_top3": pair_rand_top3,
            "top1_lift": pair_top1 / max(1e-9, pair_rand_top1),
            "top3_lift": pair_top3 / max(1e-9, pair_rand_top3),
        },
        "group_membership_2_10": {
            "auc": grp_auc,
            "topk": grp_topk,
            "entropy": grp_entropy,
            "random_baseline": grp_rand,
            "topk_lift": grp_topk / max(1e-9, grp_rand),
            "by_size": by_size,
        },
    }


def _aggregate_transport_stats(
    regime: str,
    policy: str,
    session_stats: List[SessionTransportStats],
    seed: int,
) -> Dict[str, Any]:
    """Aggregates working-DHT transport and delivery statistics across held-out sessions."""
    delivery_ci = compute_bootstrap_ci95([s.delivery_rate for s in session_stats], seed=seed + 11)
    p50_ci = compute_bootstrap_ci95([s.delivery_latency_p50_sec for s in session_stats], seed=seed + 12)
    p95_ci = compute_bootstrap_ci95([s.delivery_latency_p95_sec for s in session_stats], seed=seed + 13)
    bytes_ci = compute_bootstrap_ci95([s.total_bytes_sent for s in session_stats], seed=seed + 14)
    bpd_vals = [s.bytes_per_delivered_msg for s in session_stats if s.real_messages_delivered > 0]
    bpd_ci = compute_bootstrap_ci95(bpd_vals, seed=seed + 15) if bpd_vals else compute_bootstrap_ci95([0.0], seed=seed + 15)

    return {
        "regime": regime,
        "policy": policy,
        "sessions": len(session_stats),
        "logical_puts_total": sum(s.logical_puts for s in session_stats),
        "real_logical_puts_total": sum(s.real_logical_puts for s in session_stats),
        "cover_logical_puts_total": sum(s.cover_logical_puts for s in session_stats),
        "put_node_requests_total": sum(s.put_node_requests for s in session_stats),
        "accepted_storage_replicas_total": sum(s.accepted_storage_replicas for s in session_stats),
        "rejected_put_requests_total": sum(s.rejected_put_requests for s in session_stats),
        "unique_stored_targets_total": sum(s.unique_stored_targets for s in session_stats),
        "logical_gets_total": sum(s.logical_gets for s in session_stats),
        "get_node_requests_total": sum(s.get_node_requests for s in session_stats),
        "verified_get_hits_total": sum(s.verified_get_hits for s in session_stats),
        "real_messages_sent_total": sum(s.real_messages_sent for s in session_stats),
        "real_messages_delivered_total": sum(s.real_messages_delivered for s in session_stats),
        "delivery_rate_mean": delivery_ci["mean"],
        "delivery_rate_ci95_low": delivery_ci["ci95_low"],
        "delivery_rate_ci95_high": delivery_ci["ci95_high"],
        "delivery_latency_p50_sec_mean": p50_ci["mean"],
        "delivery_latency_p50_ci95_low": p50_ci["ci95_low"],
        "delivery_latency_p50_ci95_high": p50_ci["ci95_high"],
        "delivery_latency_p95_sec_mean": p95_ci["mean"],
        "delivery_latency_p95_ci95_low": p95_ci["ci95_low"],
        "delivery_latency_p95_ci95_high": p95_ci["ci95_high"],
        "total_bytes_sent_mean": bytes_ci["mean"],
        "total_bytes_sent_ci95_low": bytes_ci["ci95_low"],
        "total_bytes_sent_ci95_high": bytes_ci["ci95_high"],
        "bytes_per_delivered_msg_mean": bpd_ci["mean"],
        "bytes_per_delivered_msg_ci95_low": bpd_ci["ci95_low"],
        "bytes_per_delivered_msg_ci95_high": bpd_ci["ci95_high"],
    }


def _generate_session_worker(
    task: Tuple[str, str, int, int, int, int],
) -> Tuple[BlindedSessionBundle, SealedGroundTruth]:
    """Picklable worker wrapper executing one isolated private-DHT session."""
    policy, regime, session_seed, num_clients, num_hours, cluster_nodes = task
    return generate_blinded_private_dht_session(
        policy=policy,
        regime=regime,
        session_seed=session_seed,
        num_clients=num_clients,
        num_hours=num_hours,
        cluster_nodes=cluster_nodes,
    )


def run_blinded_experiment(
    heldout_sessions: int = 8,
    train_sessions: int = 2,
    num_clients: int = 20,
    num_hours: int = 4,
    cluster_nodes: int = 40,
    base_seed: int = 2026,
    workers: int = 1,
) -> Dict[str, Any]:
    """
    Runs the full blinded working-DHT experiment across all 8 policies, 2 regimes,
    3 adversary perspectives, and 4 inference tasks (H1, H2, H3a, H3b) on held-out sessions.

    When workers > 1, session simulations execute in parallel via ProcessPoolExecutor
    while results are reassembled in exact deterministic (regime, policy, session) order.
    """
    ctrl_cluster = DhtCluster(num_nodes=cluster_nodes, sybil_fraction=0.10, base_port=31500, seed=base_seed)
    positive_control = verify_cluster_positive_control(ctrl_cluster, seed=base_seed)

    evaluator = BlindedAdversaryEvaluator()
    results: List[Dict[str, Any]] = []
    transport_summary: List[Dict[str, Any]] = []

    job_keys: List[Tuple[int, int, int]] = []
    job_args: List[Tuple[str, str, int, int, int, int]] = []
    for regime_idx, regime in enumerate(REGIMES):
        for pol_idx, policy in enumerate(POLICIES):
            for s in range(train_sessions, train_sessions + heldout_sessions):
                seed = base_seed + regime_idx * 10_000 + pol_idx * 1_000 + s
                job_keys.append((regime_idx, pol_idx, s))
                job_args.append((policy, regime, seed, num_clients, num_hours, cluster_nodes))

    if workers > 1:
        with ProcessPoolExecutor(max_workers=workers) as executor:
            completed = list(executor.map(_generate_session_worker, job_args))
    else:
        completed = [_generate_session_worker(task) for task in job_args]

    bundles_by_cell: Dict[Tuple[int, int], List[Tuple[BlindedSessionBundle, SealedGroundTruth]]] = defaultdict(list)
    for (regime_idx, pol_idx, _s), item in zip(job_keys, completed):
        bundles_by_cell[(regime_idx, pol_idx)].append(item)

    for regime_idx, regime in enumerate(REGIMES):
        for pol_idx, policy in enumerate(POLICIES):
            heldout_bundles = bundles_by_cell[(regime_idx, pol_idx)]

            session_stats = [
                b.transport_stats for b, _ in heldout_bundles if b.transport_stats is not None
            ]
            transport_summary.append(
                _aggregate_transport_stats(
                    regime=regime,
                    policy=policy,
                    session_stats=session_stats,
                    seed=base_seed + regime_idx * 1000 + pol_idx * 100,
                )
            )

            for persp_idx, perspective in enumerate(PERSPECTIVES):
                per_session = [
                    score_blinded_session(
                        bundle,
                        truth,
                        perspective,
                        evaluator,
                        tie_seed=base_seed + regime_idx * 1000 + pol_idx * 100 + persp_idx * 10 + idx,
                    )
                    for idx, (bundle, truth) in enumerate(heldout_bundles)
                ]

                for task_name in TASKS:
                    aucs = [r[task_name]["auc"] for r in per_session]
                    entropies = [r[task_name]["entropy"] for r in per_session]
                    if task_name == "pair_identification":
                        topks = [r[task_name]["top1"] for r in per_session]
                        rands = [r[task_name]["random_top1"] for r in per_session]
                        lifts = [r[task_name]["top1_lift"] for r in per_session]
                        top3s = [r[task_name]["top3"] for r in per_session]
                        top3_ci = compute_bootstrap_ci95(top3s, seed=base_seed + 3)
                    else:
                        topks = [r[task_name]["topk"] for r in per_session]
                        rands = [r[task_name]["random_baseline"] for r in per_session]
                        lifts = [r[task_name]["topk_lift"] for r in per_session]
                        top3_ci = None

                    auc_ci = compute_bootstrap_ci95(aucs, seed=base_seed + 1)
                    topk_ci = compute_bootstrap_ci95(topks, seed=base_seed + 2)
                    lift_ci = compute_bootstrap_ci95(lifts, seed=base_seed + 4)
                    ent_ci = compute_bootstrap_ci95(entropies, seed=base_seed + 5)
                    rand_mean = sum(rands) / max(1, len(rands))

                    row: Dict[str, Any] = {
                        "regime": regime,
                        "policy": policy,
                        "perspective": perspective,
                        "task": task_name,
                        "heldout_sessions": heldout_sessions,
                        "auc_mean": auc_ci["mean"],
                        "auc_ci95_low": auc_ci["ci95_low"],
                        "auc_ci95_high": auc_ci["ci95_high"],
                        "topk_mean": topk_ci["mean"],
                        "topk_ci95_low": topk_ci["ci95_low"],
                        "topk_ci95_high": topk_ci["ci95_high"],
                        "entropy_mean": ent_ci["mean"],
                        "entropy_ci95_low": ent_ci["ci95_low"],
                        "entropy_ci95_high": ent_ci["ci95_high"],
                        "random_baseline": rand_mean,
                        "topk_delta_vs_random": topk_ci["mean"] - rand_mean,
                        "topk_lift_vs_random": lift_ci["mean"],
                        "topk_lift_ci95_low": lift_ci["ci95_low"],
                        "topk_lift_ci95_high": lift_ci["ci95_high"],
                    }
                    if top3_ci is not None:
                        row["top3_mean"] = top3_ci["mean"]
                        row["top3_ci95_low"] = top3_ci["ci95_low"]
                        row["top3_ci95_high"] = top3_ci["ci95_high"]
                    if task_name == "group_membership_2_10":
                        row["by_group_size"] = {
                            str(sz): compute_bootstrap_ci95(
                                [r[task_name]["by_size"][sz]["auc"] for r in per_session if sz in r[task_name]["by_size"]],
                                seed=base_seed + sz,
                            )
                            for sz in GROUP_SIZES
                        }
                    results.append(row)

    return {
        "experiment": "blinded_private_dht_traffic_analysis",
        "data_source": "TESTBED",
        "client_implementation": "SYNTHETIC_PYTHON_HEADLESS_NOT_APK",
        "network_environment": "ISOLATED_PRIVATE_BEP44_DHT_CLUSTER",
        "blinded": True,
        "positive_control": positive_control,
        "train_sessions": train_sessions,
        "heldout_sessions": heldout_sessions,
        "num_clients": num_clients,
        "num_hours": num_hours,
        "cluster_nodes": cluster_nodes,
        "policies": list(POLICIES),
        "tasks": list(TASKS),
        "perspectives": list(PERSPECTIVES),
        "regimes": list(REGIMES),
        "group_sizes": list(GROUP_SIZES),
        "transport_summary": transport_summary,
        "results": results,
    }


def _tex_escape(text: str) -> str:
    """Escapes LaTeX special characters inside table text cells."""
    return text.replace("_", "\\_")


def write_latex_tables(report: Dict[str, Any], out_dir: str) -> str:
    """Writes booktabs LaTeX tables for transport overhead and H1/H2/H3 inference."""
    os.makedirs(out_dir, exist_ok=True)
    tex_path = os.path.join(out_dir, "blinded_private_dht_experiment.tex")
    lines = [
        "% Auto-generated by tools/testbed/blinded_experiment.py",
        "% Data source: SYNTHETIC_PYTHON_HEADLESS_NOT_APK on ISOLATED_PRIVATE_BEP44_DHT_CLUSTER",
        "\\begin{table}[htbp]",
        "\\centering",
        "\\caption{Working-DHT Transport, Delivery, and Overhead on the Isolated Private BEP-44 Cluster (Synthetic Python Clients, Not Android APK).}",
        "\\label{tab:blinded-dht-transport}",
        "\\resizebox{\\textwidth}{!}{%",
        "\\begin{tabular}{llrrrrrrr}",
        "\\toprule",
        "Regime & Policy & Log. PUT & Stored Rep. & Verif. GET & Deliv. Rate & p50 (s) & p95 (s) & KB/Deliv. \\\\",
        "\\midrule",
    ]
    for ts in report.get("transport_summary", []):
        kb_per_msg = ts["bytes_per_delivered_msg_mean"] / 1024.0
        lines.append(
            f"{_tex_escape(ts['regime'])} & \\texttt{{{_tex_escape(ts['policy'])}}} & "
            f"{ts['logical_puts_total']} & {ts['accepted_storage_replicas_total']} & "
            f"{ts['verified_get_hits_total']} & {ts['delivery_rate_mean']*100:.1f}\\% & "
            f"{ts['delivery_latency_p50_sec_mean']:.1f} & {ts['delivery_latency_p95_sec_mean']:.1f} & "
            f"{kb_per_msg:.1f} \\\\"
        )
    lines.extend([
        "\\bottomrule",
        "\\end{tabular}%",
        "}",
        "\\end{table}",
        "",
    ])

    for regime in report["regimes"]:
        lines.extend([
            "\\begin{table}[htbp]",
            "\\centering",
            f"\\caption{{Blinded Adversary Traffic-Analysis Results ({regime} Regime; Synthetic Python Clients, 95\\% Bootstrap CIs).}}",
            f"\\label{{tab:blinded-inference-{regime.lower()}}}",
            "\\resizebox{\\textwidth}{!}{%",
            "\\begin{tabular}{lllrrrr}",
            "\\toprule",
            "Task & Policy & Perspective & ROC-AUC (95\\% CI) & Top-k & Entropy & Lift \\\\",
            "\\midrule",
        ])
        for r in report["results"]:
            if r["regime"] != regime:
                continue
            lines.append(
                f"\\texttt{{{_tex_escape(r['task'])}}} & \\texttt{{{_tex_escape(r['policy'])}}} & "
                f"\\texttt{{{_tex_escape(r['perspective'])}}} & "
                f"{r['auc_mean']:.3f} [{r['auc_ci95_low']:.3f}, {r['auc_ci95_high']:.3f}] & "
                f"{r['topk_mean']:.3f} & {r['entropy_mean']:.3f} & {r['topk_lift_vs_random']:.2f}$\\times$ \\\\"
            )
        lines.extend([
            "\\bottomrule",
            "\\end{tabular}%",
            "}",
            "\\end{table}",
            "",
        ])

    with open(tex_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return tex_path


def write_experiment_outputs(report: Dict[str, Any], out_dir: str) -> Tuple[str, str, str]:
    """Writes JSON, CSV, Markdown, and LaTeX booktabs summary outputs to out_dir."""
    os.makedirs(out_dir, exist_ok=True)
    json_path = os.path.join(out_dir, "blinded_private_dht_experiment.json")
    csv_path = os.path.join(out_dir, "blinded_private_dht_experiment.csv")
    md_path = os.path.join(out_dir, "blinded_private_dht_experiment.md")

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    csv_fields = [
        "regime", "policy", "perspective", "task", "heldout_sessions",
        "auc_mean", "auc_ci95_low", "auc_ci95_high",
        "topk_mean", "topk_ci95_low", "topk_ci95_high",
        "top3_mean", "entropy_mean", "random_baseline",
        "topk_delta_vs_random", "topk_lift_vs_random",
    ]
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for row in report["results"]:
            writer.writerow({k: row.get(k, "") for k in csv_fields})

    pc = report.get("positive_control", {})
    lines = [
        "# Blinded Private-DHT Traffic Analysis Experiment Report",
        "",
        "> **Provenance Notice:** These measurements come exclusively from **synthetic Python headless clients**",
        "> executing authentic BEP-44 KRPC operations on an **isolated private DHT cluster** (`TESTBED`).",
        "> They are **not** Android APK or public Mainline DHT measurements.",
        "",
        f"- **Data Source**: `{report['data_source']}` (`{report['network_environment']}`)",
        f"- **Client Implementation**: `{report['client_implementation']}`",
        f"- **Blinding**: Sealed ground truth, opaque client/session IDs, `{report['heldout_sessions']}` strictly held-out sessions (disjoint from `{report['train_sessions']}` calibration sessions).",
        f"- **Topology**: `{report['cluster_nodes']}` private BEP-5/BEP-44 Kademlia nodes (10% observer nodes), `{report['num_clients']}` clients, `{report['num_hours']}`-hour timeline, groups `{report['group_sizes']}`.",
        f"- **Regimes**: `{', '.join(report['regimes'])}`",
        "",
        "## Positive & Negative BEP-44 Storage Control",
        "",
        "| Check | Result |",
        "| :--- | :---: |",
        f"| Overall control passed | `{pc.get('passed', False)}` |",
        f"| Positive salted PUT stored replicas | `{pc.get('positive_stored_replicas', 0)}` |",
        f"| Positive cross-IP GET signature verified | `{pc.get('positive_verified_read', False)}` |",
        f"| Negative fixed bogus token `b\"tok\"` rejected | `{pc.get('bogus_token_rejected', False)}` |",
        f"| Negative stale un-salted signature rejected | `{pc.get('stale_salt_sig_rejected', False)}` |",
        "",
        "## 1. Working-DHT Transport, Delivery, Latency & Bandwidth Overhead",
        "",
        "| Regime | Policy | Logical PUTs (Real/Cover) | Node PUT Reqs | Stored Replicas | Unique Targets | Verified GET Hits | Delivered / Sent | Delivery Rate (95% CI) | p50 / p95 (s) | KB / Delivered Msg |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]

    for ts in report.get("transport_summary", []):
        kb_msg = ts["bytes_per_delivered_msg_mean"] / 1024.0
        lines.append(
            f"| `{ts['regime']}` | `{ts['policy']}` | "
            f"{ts['logical_puts_total']} ({ts['real_logical_puts_total']}/{ts['cover_logical_puts_total']}) | "
            f"{ts['put_node_requests_total']} | {ts['accepted_storage_replicas_total']} | "
            f"{ts['unique_stored_targets_total']} | {ts['verified_get_hits_total']} | "
            f"{ts['real_messages_delivered_total']}/{ts['real_messages_sent_total']} | "
            f"{ts['delivery_rate_mean']*100:.1f}% [{ts['delivery_rate_ci95_low']*100:.1f}%, {ts['delivery_rate_ci95_high']*100:.1f}%] | "
            f"{ts['delivery_latency_p50_sec_mean']:.1f} / {ts['delivery_latency_p95_sec_mean']:.1f} | "
            f"{kb_msg:.1f} |"
        )
    lines.append("")
    lines.append("## 2. Adversary Traffic-Analysis Results (H1, H2, H3a, H3b)")
    lines.append("")

    task_titles = {
        "activity_frequency_detection": "H1 — Activity Frequency Detection (`activity_frequency_detection`)",
        "active_hour_detection": "H2 — Active-Hour Detection (`active_hour_detection`)",
        "pair_identification": "H3a — 1-on-1 Pair Identification (`pair_identification`)",
        "group_membership_2_10": "H3b — Group Membership 2..10 (`group_membership_2_10`)",
    }

    for regime in report["regimes"]:
        lines.append(f"### Regime: {regime}")
        lines.append("")
        for task in report.get("tasks", TASKS):
            lines.append(f"#### {task_titles.get(task, task)}")
            lines.append("")
            if task == "pair_identification":
                lines.append("| Policy | Perspective | ROC-AUC (95% CI) | Top-1 (95% CI) | Top-3 | Entropy | Random | Lift |")
                lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
            else:
                lines.append("| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |")
                lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
            for r in report["results"]:
                if r["regime"] == regime and r["task"] == task:
                    if task == "pair_identification":
                        lines.append(
                            f"| `{r['policy']}` | `{r['perspective']}` | "
                            f"{r['auc_mean']:.3f} [{r['auc_ci95_low']:.3f}, {r['auc_ci95_high']:.3f}] | "
                            f"{r['topk_mean']:.3f} [{r['topk_ci95_low']:.3f}, {r['topk_ci95_high']:.3f}] | "
                            f"{r.get('top3_mean', 0.0):.3f} | {r['entropy_mean']:.3f} | "
                            f"{r['random_baseline']:.3f} | {r['topk_lift_vs_random']:.2f}x |"
                        )
                    else:
                        lines.append(
                            f"| `{r['policy']}` | `{r['perspective']}` | "
                            f"{r['auc_mean']:.3f} [{r['auc_ci95_low']:.3f}, {r['auc_ci95_high']:.3f}] | "
                            f"{r['topk_mean']:.3f} [{r['topk_ci95_low']:.3f}, {r['topk_ci95_high']:.3f}] | "
                            f"{r['entropy_mean']:.3f} | {r['random_baseline']:.3f} | {r['topk_lift_vs_random']:.2f}x |"
                        )
            lines.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    write_latex_tables(report, out_dir)
    return json_path, csv_path, md_path


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for running the blinded private-DHT experiment and writing reports."""
    parser = argparse.ArgumentParser(description="Blinded Private-DHT Synthetic Conversation Experiment")
    parser.add_argument("--heldout-sessions", type=int, default=8, help="Number of held-out sessions per policy/regime")
    parser.add_argument("--train-sessions", type=int, default=2, help="Number of disjoint calibration sessions")
    parser.add_argument("--clients", type=int, default=20, help="Clients per session")
    parser.add_argument("--hours", type=int, default=4, help="Synthetic conversation hours per session")
    parser.add_argument("--cluster-nodes", type=int, default=40, help="Private DHT cluster node count")
    parser.add_argument("--workers", type=int, default=0, help="Worker processes (0 = auto up to 4)")
    parser.add_argument("--output-dir", default=os.path.join(PROJECT_ROOT, "docs", "measurements"), help="Output directory")
    args = parser.parse_args(argv)

    resolved_workers = args.workers if args.workers > 0 else min(4, os.cpu_count() or 1)
    report = run_blinded_experiment(
        heldout_sessions=args.heldout_sessions,
        train_sessions=args.train_sessions,
        num_clients=args.clients,
        num_hours=args.hours,
        cluster_nodes=args.cluster_nodes,
        workers=resolved_workers,
    )
    json_p, csv_p, md_p = write_experiment_outputs(report, args.output_dir)
    tex_p = os.path.join(args.output_dir, "blinded_private_dht_experiment.tex")
    print(f"[OK] Blinded experiment completed. Outputs:\n  {json_p}\n  {csv_p}\n  {md_p}\n  {tex_p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
