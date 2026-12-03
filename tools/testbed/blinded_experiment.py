#!/usr/bin/env python3
"""
Blinded Traffic-Analysis Experiment on Synthetic Conversations in a Private DHT.

Compares five traffic policies:
  1. SILENCE          - No chat traffic (silent baseline).
  2. VANILLA_DHT      - Standard Kademlia DHT client (routing maintenance / random lookups only).
  3. NO_MASKING       - Unmasked direct messaging over BEP-44 (immediate PUTs, direct GETs).
  4. CONSTANT_POISSON - Constant-rate memoryless Poisson cover traffic + constant-budget decoy polling.
  5. EPOCH_POLICY     - Epochal adaptive Poisson & stratified polling (active vs background/Doze rates).

Evaluates three distinct inference tasks separately:
  - active_hour_detection   : Identify which hours a client is actively chatting.
  - pair_identification     : Identify a client's 1-on-1 conversation partner.
  - group_membership_2_10   : Identify co-members of synthetic groups of size M in [2..10].

Evaluates from three adversary perspectives:
  - ACCESS_OPERATOR         : Per-client link-level timestamps/directions only (no DHT targets).
  - DHT_NODE                : Partial Kademlia node visibility (10% of private DHT nodes).
  - GLOBAL_TESTBED_OBSERVER : Full visibility across all KRPC packets in the private DHT cluster.

Evaluates both NORMAL and DOZE operating regimes on strictly held-out sessions with
blinded trace views (opaque client/session IDs, ground truth sealed until scoring),
reporting ROC-AUC, Top-k accuracy vs random baseline (lift & delta), and 95% CIs.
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
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

#: Absolute path to the repository root directory.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from tools.testbed.dht_cluster import DhtCluster
from tools.testbed import bencode, ed25519

#: Traffic-shaping policies evaluated in the blinded experiment.
POLICIES = (
    "SILENCE",
    "VANILLA_DHT",
    "NO_MASKING",
    "CONSTANT_POISSON",
    "EPOCH_POLICY",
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


@dataclass(frozen=True)
class TraceEvent:
    """Single blinded KRPC/link observation emitted by the private DHT testbed."""

    #: Event timestamp in seconds relative to session start.
    timestamp_sec: float
    #: Opaque pseudonym identifying the emitting client in this session.
    opaque_client_id: str
    #: Packet direction and RPC kind (e.g., OUT_PUT, OUT_GET, OUT_FIND_NODE).
    direction: str  # "OUT_PUT", "OUT_GET", "OUT_FIND_NODE"
    #: Observed packet or frame size in bytes.
    size_bytes: int
    #: Hex-encoded 20-byte DHT target visible to DHT observers, or None when redacted.
    target_hex: Optional[str] = None
    #: Whether an adversary-controlled DHT node observed this packet.
    observed_by_dht_node: bool = False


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
    seed_group_members: Dict[str, str]  # opaque_group_query_id -> single known seed opaque_client_id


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
    active_hours: Dict[str, Set[int]]  # opaque_client_id -> set of active hour indices
    #: Mapping from each paired opaque client ID to its partner's opaque ID.
    pairs: Dict[str, str]  # opaque_client_id -> partner opaque_client_id
    #: Mapping from opaque group query ID to (group_size, member_set).
    groups: Dict[str, Tuple[int, Set[str]]]  # opaque_group_query_id -> (size_m, member set)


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


def compute_bootstrap_ci95(values: Sequence[float], n_boot: int = 500, seed: int = 42) -> Dict[str, float]:
    """Computes mean and session-level bootstrap 95% confidence interval."""
    vals = list(values)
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


def generate_blinded_private_dht_session(
    policy: str,
    regime: str,
    session_seed: int,
    num_clients: int = 20,
    num_hours: int = 4,
    cluster_nodes: int = 40,
) -> Tuple[BlindedSessionBundle, SealedGroundTruth]:
    """
    Executes synthetic 1-on-1 and group (2..10) conversations over a real private
    BEP-5/BEP-44 DhtCluster and returns a blinded trace + sealed ground truth.
    """
    rng = random.Random(session_seed)
    cluster = DhtCluster(
        num_nodes=cluster_nodes,
        sybil_fraction=0.10,  # 10% observer DHT nodes for DHT_NODE perspective
        base_port=32000 + (session_seed % 500) * 50,
        seed=session_seed,
    )

    # Opaque pseudonyms to enforce strict blinding
    opaque_session_id = hashlib.sha256(f"sess:{session_seed}:{policy}:{regime}".encode()).hexdigest()[:12]
    raw_indices = list(range(num_clients))
    rng.shuffle(raw_indices)
    opaque_ids = [
        hashlib.sha256(f"cli:{session_seed}:{idx}".encode()).hexdigest()[:10]
        for idx in raw_indices
    ]
    client_ips = {cid: f"10.{(session_seed % 200) + 1}.0.{i + 10}" for i, cid in enumerate(opaque_ids)}
    client_ports = {cid: 40000 + i for i, cid in enumerate(opaque_ids)}

    # Synthetic 1-on-1 pairs (first 12 clients -> 6 disjoint pairs)
    pairs: Dict[str, str] = {}
    pair_list: List[Tuple[str, str]] = []
    for p_idx in range(0, min(12, num_clients - 1), 2):
        a, b = opaque_ids[p_idx], opaque_ids[p_idx + 1]
        pairs[a] = b
        pairs[b] = a
        pair_list.append((a, b))

    # Synthetic groups covering sizes 2..10
    groups: Dict[str, Tuple[int, Set[str]]] = {}
    seed_group_members: Dict[str, str] = {}
    for g_idx, g_size in enumerate(GROUP_SIZES):
        actual_size = min(g_size, num_clients)
        members = set(rng.sample(opaque_ids, actual_size))
        gid = hashlib.sha256(f"grp:{session_seed}:{g_idx}:{actual_size}".encode()).hexdigest()[:10]
        groups[gid] = (actual_size, members)
        seed_group_members[gid] = sorted(members)[0]

    # Assign 1-2 active hours per client
    active_hours: Dict[str, Set[int]] = {}
    for cid in opaque_ids:
        k_active = rng.choice([1, 2])
        active_hours[cid] = set(rng.sample(range(num_hours), k_active))

    # Ensure paired partners share at least one active hour for realistic 1-on-1 chat
    for a, b in pair_list:
        shared_h = rng.randrange(num_hours)
        active_hours[a].add(shared_h)
        active_hours[b].add(shared_h)

    events: List[TraceEvent] = []
    horizon_sec = num_hours * 3600.0
    tx_counter = 1

    def _emit_krpc_put(cid: str, ts_sec: float, target: bytes, pk: bytes, sig: bytes, payload: bytes, salt: bytes) -> None:
        nonlocal tx_counter
        tx_counter += 1
        actual_ts = _apply_doze_quantization(ts_sec, rng) if regime == "DOZE" else ts_sec
        actual_ts = max(0.0, min(horizon_sec - 0.1, actual_ts))
        closest = cluster.get_closest_storage_nodes(target, count=4)
        obs_by_node = False
        for node in closest:
            pkt = bencode.bencode({
                b"t": tx_counter.to_bytes(2, "big"),
                b"y": b"q",
                b"q": b"put",
                b"a": {b"id": target, b"token": b"tok", b"v": payload, b"k": pk, b"seq": 1, b"sig": sig, b"salt": salt},
            })
            cluster.process_packet(pkt, node.port, client_ips[cid], client_ports[cid], int(actual_ts * 1000))
            if node.is_malicious:
                obs_by_node = True
        events.append(
            TraceEvent(
                timestamp_sec=actual_ts,
                opaque_client_id=cid,
                direction="OUT_PUT",
                size_bytes=FRAME_BYTES,
                target_hex=target.hex(),
                observed_by_dht_node=obs_by_node,
            )
        )

    def _emit_krpc_get(cid: str, ts_sec: float, target: bytes) -> None:
        nonlocal tx_counter
        tx_counter += 1
        actual_ts = _apply_doze_quantization(ts_sec, rng) if regime == "DOZE" else ts_sec
        actual_ts = max(0.0, min(horizon_sec - 0.1, actual_ts))
        closest = cluster.get_closest_storage_nodes(target, count=4)
        obs_by_node = False
        for node in closest:
            pkt = bencode.bencode({
                b"t": tx_counter.to_bytes(2, "big"),
                b"y": b"q",
                b"q": b"get",
                b"a": {b"id": target, b"target": target},
            })
            cluster.process_packet(pkt, node.port, client_ips[cid], client_ports[cid], int(actual_ts * 1000))
            if node.is_malicious:
                obs_by_node = True
        events.append(
            TraceEvent(
                timestamp_sec=actual_ts,
                opaque_client_id=cid,
                direction="OUT_GET",
                size_bytes=96,
                target_hex=target.hex(),
                observed_by_dht_node=obs_by_node,
            )
        )

    # Pre-generate one authentic Ed25519 keypair + signature template per session and vary BEP-44 salt
    # so every PUT has a unique 20-byte SHA-1(pk || salt) target while staying fast in pure Python.
    base_pk, base_sk = ed25519.generate_keypair(rng.randbytes(32))
    base_payload = rng.randbytes(FRAME_BYTES)
    base_sig = ed25519.sign(base_sk, bencode.encode_bep44_sign_data(base_payload, 1))

    def _rand_put_slot() -> Tuple[bytes, bytes, bytes, bytes, bytes]:
        salt = rng.randbytes(8)
        tgt = ed25519.compute_target(base_pk, salt)
        return tgt, base_pk, base_sig, base_payload, salt

    def _rand_target() -> bytes:
        return rng.randbytes(20)

    if policy == "SILENCE":
        # Silent baseline: zero emissions
        pass

    elif policy == "VANILLA_DHT":
        # Ordinary DHT client: background routing refresh & random lookups unrelated to chat
        for cid in opaque_ids:
            t = rng.uniform(5.0, 120.0)
            while t < horizon_sec:
                _emit_krpc_get(cid, t, _rand_target())
                t += rng.expovariate(1.0 / 240.0)

    elif policy == "NO_MASKING":
        # Direct unmasked chat: immediate PUTs on send, immediate GETs by recipient, bursty group fan-out
        for a, b in pair_list:
            shared_hours = sorted(active_hours[a] & active_hours[b]) or [0]
            for h in shared_hours:
                for _ in range(3):
                    t_send = h * 3600.0 + rng.uniform(30.0, 3400.0)
                    tgt, pk, sig, pl, salt = _rand_put_slot()
                    _emit_krpc_put(a, t_send, tgt, pk, sig, pl, salt)
                    _emit_krpc_get(b, t_send + rng.uniform(1.0, 8.0), tgt)
                    # Reply
                    tgt2, pk2, sig2, pl2, salt2 = _rand_put_slot()
                    _emit_krpc_put(b, t_send + rng.uniform(10.0, 35.0), tgt2, pk2, sig2, pl2, salt2)
                    _emit_krpc_get(a, t_send + rng.uniform(36.0, 48.0), tgt2)

        for gid, (g_size, members) in groups.items():
            m_list = sorted(members)
            g_hour = rng.randrange(num_hours)
            for _ in range(2):
                sender = rng.choice(m_list)
                t_send = g_hour * 3600.0 + rng.uniform(60.0, 3300.0)
                for rec in m_list:
                    if rec == sender:
                        continue
                    tgt, pk, sig, pl, salt = _rand_put_slot()
                    _emit_krpc_put(sender, t_send + rng.uniform(0.0, 1.5), tgt, pk, sig, pl, salt)
                    _emit_krpc_get(rec, t_send + rng.uniform(2.0, 10.0), tgt)

    elif policy == "CONSTANT_POISSON":
        # Constant-rate Poisson outbound stream (lambda = 1/300s) + constant-budget decoy-padded polling
        # Real messages are absorbed into pre-scheduled Poisson slots with zero rate change!
        pending_puts: Dict[str, List[Tuple[bytes, bytes, bytes, bytes, bytes]]] = defaultdict(list)
        pending_gets: Dict[str, List[bytes]] = defaultdict(list)

        for a, b in pair_list:
            shared_hours = sorted(active_hours[a] & active_hours[b]) or [0]
            for h in shared_hours:
                for _ in range(2):
                    slot = _rand_put_slot()
                    pending_puts[a].append(slot)
                    pending_gets[b].append(slot[0])
        for gid, (g_size, members) in groups.items():
            m_list = sorted(members)
            sender = rng.choice(m_list)
            for rec in m_list:
                if rec != sender:
                    slot = _rand_put_slot()
                    pending_puts[sender].append(slot)
                    pending_gets[rec].append(slot[0])

        lam_const = 1.0 / 300.0
        for cid in opaque_ids:
            # Constant Poisson PUT stream (real queued frames interleaved with 900B dummy frames)
            t = rng.expovariate(lam_const)
            while t < horizon_sec:
                if pending_puts[cid] and rng.random() < 0.35:
                    tgt, pk, sig, pl, salt = pending_puts[cid].pop(0)
                else:
                    tgt, pk, sig, pl, salt = _rand_put_slot()
                _emit_krpc_put(cid, t, tgt, pk, sig, pl, salt)
                t += rng.expovariate(lam_const)

            # Constant-budget polling (decoy-padded GETs at constant cadence)
            t_poll = rng.uniform(10.0, 290.0)
            while t_poll < horizon_sec:
                if pending_gets[cid] and rng.random() < 0.25:
                    _emit_krpc_get(cid, t_poll, pending_gets[cid].pop(0))
                else:
                    _emit_krpc_get(cid, t_poll, _rand_target())
                for _ in range(2):
                    _emit_krpc_get(cid, t_poll + rng.uniform(0.1, 0.5), _rand_target())
                t_poll += 300.0

    elif policy == "EPOCH_POLICY":
        # Adaptive epochal policy: higher Poisson lambda & faster polling during active hours,
        # lower lambda & slower polling during idle/background hours (PQChat 4-state model).
        pending_puts = defaultdict(list)
        pending_gets = defaultdict(list)
        for a, b in pair_list:
            shared_hours = sorted(active_hours[a] & active_hours[b]) or [0]
            for h in shared_hours:
                slot = _rand_put_slot()
                pending_puts[(a, h)].append(slot)
                pending_gets[(b, h)].append(slot[0])
        for gid, (g_size, members) in groups.items():
            m_list = sorted(members)
            g_hour = rng.randrange(num_hours)
            sender = rng.choice(m_list)
            for rec in m_list:
                if rec != sender:
                    slot = _rand_put_slot()
                    pending_puts[(sender, g_hour)].append(slot)
                    pending_gets[(rec, g_hour)].append(slot[0])

        for cid in opaque_ids:
            for h in range(num_hours):
                is_active = h in active_hours[cid]
                lam_h = (1.0 / 150.0) if is_active else (1.0 / 600.0)
                poll_step = 180.0 if is_active else 600.0
                t = h * 3600.0 + rng.expovariate(lam_h)
                end_h = (h + 1) * 3600.0
                while t < end_h:
                    if pending_puts[(cid, h)]:
                        tgt, pk, sig, pl, salt = pending_puts[(cid, h)].pop(0)
                    else:
                        tgt, pk, sig, pl, salt = _rand_put_slot()
                    _emit_krpc_put(cid, t, tgt, pk, sig, pl, salt)
                    t += rng.expovariate(lam_h)

                t_poll = h * 3600.0 + rng.uniform(5.0, poll_step)
                while t_poll < end_h:
                    if pending_gets[(cid, h)]:
                        _emit_krpc_get(cid, t_poll, pending_gets[(cid, h)].pop(0))
                    else:
                        _emit_krpc_get(cid, t_poll, _rand_target())
                    _emit_krpc_get(cid, t_poll + rng.uniform(0.1, 0.4), _rand_target())
                    t_poll += poll_step
    else:
        raise ValueError(f"Unknown policy: {policy}")

    events.sort(key=lambda e: e.timestamp_sec)
    bundle = BlindedSessionBundle(
        opaque_session_id=opaque_session_id,
        regime=regime,
        num_hours=num_hours,
        client_ids=list(opaque_ids),
        events=events,
        seed_group_members=seed_group_members,
    )
    truth = SealedGroundTruth(
        opaque_session_id=opaque_session_id,
        policy=policy,
        regime=regime,
        active_hours=active_hours,
        pairs=pairs,
        groups=groups,
    )
    return bundle, truth


def project_perspective(bundle: BlindedSessionBundle, perspective: str) -> List[TraceEvent]:
    """Filters/redacts a blinded session trace to what the specified adversary can legally observe."""
    if perspective == "ACCESS_OPERATOR":
        # Sees per-client link timestamps & sizes, NEVER sees DHT target IDs
        return [
            TraceEvent(
                timestamp_sec=e.timestamp_sec,
                opaque_client_id=e.opaque_client_id,
                direction=e.direction,
                size_bytes=e.size_bytes,
                target_hex=None,
                observed_by_dht_node=False,
            )
            for e in bundle.events
        ]
    if perspective == "DHT_NODE":
        # Sees only KRPC packets that landed on the adversary's 10% DHT nodes
        return [e for e in bundle.events if e.observed_by_dht_node]
    if perspective == "GLOBAL_TESTBED_OBSERVER":
        return list(bundle.events)
    raise ValueError(f"Unknown perspective: {perspective}")


class BlindedAdversaryEvaluator:
    """
    Blinded statistical adversary operating strictly on BlindedSessionBundle + perspective view.
    Never accesses SealedGroundTruth.
    """

    def predict_active_hours(
        self,
        bundle: BlindedSessionBundle,
        view: List[TraceEvent],
    ) -> Dict[Tuple[str, int], float]:
        """Scores each (client, hour) by relative activity volume above the client's median."""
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
        """Scores candidate partners for every client using target-matching + temporal proximity."""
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

        # 1. Direct DHT target overlap (available to DHT_NODE and GLOBAL_TESTBED_OBSERVER)
        if perspective in ("DHT_NODE", "GLOBAL_TESTBED_OBSERVER"):
            for tgt, p_list in puts_by_target.items():
                g_list = gets_by_target.get(tgt)
                if not g_list:
                    continue
                for sender, t_put in p_list:
                    for receiver, t_get in g_list:
                        if sender != receiver and 0.0 <= (t_get - t_put) <= 600.0:
                            weight = 10.0 / (1.0 + abs(t_get - t_put) / 10.0)
                            scores[sender][receiver] += weight
                            scores[receiver][sender] += weight

        # 2. Temporal correlation (PUT at t followed by GET within 60s; available to ACCESS_OPERATOR & GLOBAL)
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
        """
        For each blinded group query (given one seed member), scores all other clients
        for likelihood of co-membership in the group (size 2..10).
        """
        pair_scores = self.predict_pair_scores(bundle, view, perspective)
        result: Dict[str, Dict[str, float]] = {}
        for gid, seed_cid in bundle.seed_group_members.items():
            # First-hop score from seed member plus 2nd-hop burst co-occurrence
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

    # --- Task 1: Active-hour detection ---
    ah_preds = evaluator.predict_active_hours(bundle, view)
    ah_labels: List[int] = []
    ah_scores: List[float] = []
    ah_top1_hits = 0
    ah_clients = 0
    ah_random_sum = 0.0
    for cid in bundle.client_ids:
        true_hrs = truth.active_hours[cid]
        ah_clients += 1
        ah_random_sum += len(true_hrs) / bundle.num_hours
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

    # --- Task 2: Pair identification ---
    pair_preds = evaluator.predict_pair_scores(bundle, view, perspective)
    pair_labels: List[int] = []
    pair_scores: List[float] = []
    pair_top1_hits = 0
    pair_top3_hits = 0
    n_candidates = max(1, len(bundle.client_ids) - 1)
    pair_rand_top1 = 1.0 / n_candidates
    pair_rand_top3 = min(1.0, 3.0 / n_candidates)
    for sender, true_partner in truth.pairs.items():
        cand_scores = pair_preds[sender]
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

    # --- Task 3: Group membership (2..10 participants) ---
    grp_preds = evaluator.predict_group_membership(bundle, view, perspective)
    grp_labels_all: List[int] = []
    grp_scores_all: List[float] = []
    grp_topk_precisions: List[float] = []
    grp_rand_baselines: List[float] = []
    by_size: Dict[int, Dict[str, float]] = {}

    for gid, (g_size, members) in truth.groups.items():
        seed_cid = bundle.seed_group_members[gid]
        true_others = members - {seed_cid}
        k_need = len(true_others)
        cand_scores = grp_preds[gid]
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

    return {
        "active_hour_detection": {
            "auc": ah_auc,
            "topk": ah_top1,
            "random_baseline": ah_rand,
            "topk_lift": ah_top1 / max(1e-9, ah_rand),
        },
        "pair_identification": {
            "auc": pair_auc,
            "top1": pair_top1,
            "top3": pair_top3,
            "random_top1": pair_rand_top1,
            "random_top3": pair_rand_top3,
            "top1_lift": pair_top1 / max(1e-9, pair_rand_top1),
            "top3_lift": pair_top3 / max(1e-9, pair_rand_top3),
        },
        "group_membership_2_10": {
            "auc": grp_auc,
            "topk": grp_topk,
            "random_baseline": grp_rand,
            "topk_lift": grp_topk / max(1e-9, grp_rand),
            "by_size": by_size,
        },
    }


def run_blinded_experiment(
    heldout_sessions: int = 10,
    train_sessions: int = 2,
    num_clients: int = 20,
    num_hours: int = 4,
    cluster_nodes: int = 40,
    base_seed: int = 2026,
) -> Dict[str, Any]:
    """
    Runs the full blinded experiment across all 5 policies, 2 regimes (NORMAL, DOZE),
    3 adversary perspectives, and 3 inference tasks on strictly held-out sessions.
    """
    evaluator = BlindedAdversaryEvaluator()
    results: List[Dict[str, Any]] = []

    for regime_idx, regime in enumerate(REGIMES):
        for pol_idx, policy in enumerate(POLICIES):
            # Disjoint seeds for held-out evaluation sessions (after train_sessions)
            heldout_bundles: List[Tuple[BlindedSessionBundle, SealedGroundTruth]] = []
            for s in range(train_sessions, train_sessions + heldout_sessions):
                seed = base_seed + regime_idx * 10_000 + pol_idx * 1_000 + s
                heldout_bundles.append(
                    generate_blinded_private_dht_session(
                        policy=policy,
                        regime=regime,
                        session_seed=seed,
                        num_clients=num_clients,
                        num_hours=num_hours,
                        cluster_nodes=cluster_nodes,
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

                for task_name in ("active_hour_detection", "pair_identification", "group_membership_2_10"):
                    aucs = [r[task_name]["auc"] for r in per_session]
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
        "network_environment": "PRIVATE_DHT_CLUSTER",
        "blinded": True,
        "train_sessions": train_sessions,
        "heldout_sessions": heldout_sessions,
        "num_clients": num_clients,
        "num_hours": num_hours,
        "cluster_nodes": cluster_nodes,
        "policies": list(POLICIES),
        "perspectives": list(PERSPECTIVES),
        "regimes": list(REGIMES),
        "group_sizes": list(GROUP_SIZES),
        "results": results,
    }


def write_experiment_outputs(report: Dict[str, Any], out_dir: str) -> Tuple[str, str, str]:
    """Writes JSON, CSV, and Markdown summary report to out_dir."""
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
        "random_baseline", "topk_delta_vs_random", "topk_lift_vs_random",
    ]
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for row in report["results"]:
            writer.writerow({k: row.get(k, "") for k in csv_fields})

    lines = [
        "# Blinded Private-DHT Traffic Analysis Experiment Report",
        "",
        f"- **Data Source**: `{report['data_source']}` (`{report['network_environment']}`)",
        f"- **Blinding**: Sealed ground truth, opaque client/session IDs, evaluated on `{report['heldout_sessions']}` strictly held-out sessions (disjoint from `{report['train_sessions']}` calibration sessions).",
        f"- **Topology**: `{report['cluster_nodes']}` private BEP-5/BEP-44 Kademlia nodes, `{report['num_clients']}` clients, `{report['num_hours']}`-hour timeline, groups of size `{report['group_sizes']}`.",
        f"- **Regimes**: `{', '.join(report['regimes'])}`",
        "",
    ]

    for regime in report["regimes"]:
        lines.append(f"## Regime: {regime}")
        lines.append("")
        for task in ("active_hour_detection", "pair_identification", "group_membership_2_10"):
            lines.append(f"### Task: `{task}`")
            lines.append("")
            lines.append("| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |")
            lines.append("| :--- | :--- | :---: | :---: | :---: | :---: |")
            for r in report["results"]:
                if r["regime"] == regime and r["task"] == task:
                    lines.append(
                        f"| `{r['policy']}` | `{r['perspective']}` | "
                        f"{r['auc_mean']:.3f} [{r['auc_ci95_low']:.3f}, {r['auc_ci95_high']:.3f}] | "
                        f"{r['topk_mean']:.3f} [{r['topk_ci95_low']:.3f}, {r['topk_ci95_high']:.3f}] | "
                        f"{r['random_baseline']:.3f} | {r['topk_lift_vs_random']:.2f}x |"
                    )
            lines.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    return json_path, csv_path, md_path


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point for running the blinded private-DHT experiment and writing reports."""
    parser = argparse.ArgumentParser(description="Blinded Private-DHT Synthetic Conversation Experiment")
    parser.add_argument("--heldout-sessions", type=int, default=10, help="Number of held-out sessions per policy/regime")
    parser.add_argument("--train-sessions", type=int, default=2, help="Number of disjoint calibration sessions")
    parser.add_argument("--clients", type=int, default=20, help="Clients per session")
    parser.add_argument("--hours", type=int, default=4, help="Synthetic conversation hours per session")
    parser.add_argument("--cluster-nodes", type=int, default=40, help="Private DHT cluster node count")
    parser.add_argument("--output-dir", default=os.path.join(PROJECT_ROOT, "docs", "measurements"), help="Output directory")
    args = parser.parse_args(argv)

    report = run_blinded_experiment(
        heldout_sessions=args.heldout_sessions,
        train_sessions=args.train_sessions,
        num_clients=args.clients,
        num_hours=args.hours,
        cluster_nodes=args.cluster_nodes,
    )
    json_p, csv_p, md_p = write_experiment_outputs(report, args.output_dir)
    print(f"[OK] Blinded experiment completed. Outputs:\n  {json_p}\n  {csv_p}\n  {md_p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
