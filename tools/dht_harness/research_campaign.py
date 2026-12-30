#!/usr/bin/env python3
"""
Longitudinal DHT Survival & Republishing Campaign Orchestrator (Tier 4).

Manages multi-day research campaigns (default 7 days, 30-minute sampling) across
control cohorts (without republishing) and treatment cohorts (owner republish vs.
BlindRepublishPool across multiple intervals and Reed-Solomon redundancies).

The public campaign state stored in ``campaign_state.json`` is strictly free of
private cryptographic seeds so it can reside safely in a dedicated state branch.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import dataclasses
import hashlib
import json
import math
import os
import random
import secrets
import statistics
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    from tools.dht_harness.dht_retention_cli import (
        AsyncRateLimiter,
        DEFAULT_BOOTSTRAP_NODES,
        DEFAULT_LIBP2P_PEERS,
        DEFAULT_TESTBED_BOOTSTRAP_NODES,
        FRAME_PAYLOAD_BYTES,
        LiveDhtClient,
        LiveLibp2pProbeClient,
        MockDhtCluster,
        _is_private_or_loopback_host,
        bencode,
        classify_probe_error,
        derive_probe_material,
        ed25519,
    )
    from tools.dht_harness.whole_record_coding import (
        WholeRecordCoding,
        pack_probe_aead_frame,
        unpack_probe_aead_frame,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tools.dht_harness.dht_retention_cli import (
        AsyncRateLimiter,
        DEFAULT_BOOTSTRAP_NODES,
        DEFAULT_LIBP2P_PEERS,
        DEFAULT_TESTBED_BOOTSTRAP_NODES,
        FRAME_PAYLOAD_BYTES,
        LiveDhtClient,
        LiveLibp2pProbeClient,
        MockDhtCluster,
        _is_private_or_loopback_host,
        bencode,
        classify_probe_error,
        derive_probe_material,
        ed25519,
    )
    from tools.dht_harness.whole_record_coding import (
        WholeRecordCoding,
        pack_probe_aead_frame,
        unpack_probe_aead_frame,
    )


def resolve_master_seed(env_var: str = "DHT_PROBE_MASTER_SEED") -> bytes:
    """Resolve a 32-byte campaign master seed from an environment variable or generate one."""
    raw = os.environ.get(env_var, "").strip()
    if raw:
        if len(raw) == 64:
            try:
                return bytes.fromhex(raw)
            except ValueError:
                pass
        return hashlib.sha256(raw.encode("utf-8")).digest()
    return secrets.token_bytes(32)

#: Forbidden JSON keys that must never appear in the public campaign state file.
FORBIDDEN_STATE_KEYS: Tuple[str, ...] = (
    "seed_hex",
    "sk_hex",
    "private_key",
    "master_seed",
    "private_seed",
    "secret_key",
)

#: Legacy Tier 4 longitudinal campaign protocol version (v1).
PROTOCOL_VERSION_V1: int = 1
#: Methodologically hardened Tier 4 campaign protocol version (v2: WholeRecordCoding + AEAD + same-seq + waves).
PROTOCOL_VERSION_V2: int = 2

#: CSV schema for periodic slot/message availability observations (v2 fields appended for v1 compatibility).
OBSERVATION_CSV_FIELDS: List[str] = [
    "campaign_id",
    "data_source",
    "probe_utc",
    "scheduled_utc",
    "elapsed_hours",
    "sample_index",
    "cohort_id",
    "strategy",
    "republish_interval_hours",
    "rs_k",
    "rs_n",
    "transport",
    "record_id",
    "msg_id",
    "slot_index",
    "target_hex",
    "alive",
    "slots_alive",
    "msg_recoverable",
    "latency_ms",
    "seq_observed",
    "peer_count",
    "nodes_responded",
    "error",
    "protocol_version",
    "wave_id",
    "error_category",
    "rs_threshold_met",
    "rs_decoded_ok",
    "aead_verified_ok",
    "e2e_delivered",
    "actual_bytes_sent",
    "actual_queries_sent",
]

#: CSV schema for owner and BlindRepublishPool republish operations (v2 fields appended for v1 compatibility).
REPUBLISH_CSV_FIELDS: List[str] = [
    "campaign_id",
    "data_source",
    "event_utc",
    "elapsed_hours",
    "cohort_id",
    "strategy",
    "republish_interval_hours",
    "transport",
    "record_id",
    "msg_id",
    "slot_index",
    "target_hex",
    "new_seq",
    "success",
    "latency_ms",
    "nodes_stored",
    "bytes_sent",
    "queries_sent",
    "error",
    "protocol_version",
    "wave_id",
    "actual_bytes_sent",
    "actual_queries_sent",
    "estimated_bytes_sent",
    "estimated_queries_sent",
]

#: Default minimum initial publish success rate required before activating a campaign.
DEFAULT_MIN_INITIAL_PUBLISH_RATE: float = 0.50

#: Default maximum concurrent slot operations during campaign start/tick phases.
DEFAULT_MAX_CONCURRENCY: int = 32

#: Default bounded session duration for self-chaining Tier 4 ticker runs (minutes).
DEFAULT_SESSION_MINUTES: float = 300.0

#: Worst-case time reserved for one tick, finalization, and git push before session handoff (seconds).
DEFAULT_TICK_BUDGET_SECONDS: int = 1200

#: Number of random nonexistent BEP-44 GET probes used to classify runner UDP health.
DEFAULT_HEALTH_PROBE_COUNT: int = 5

#: Minimum median responding peers across random BEP-44 probes for a healthy runner VM.
#: Empirically separates healthy Group A runners (median 17-19) from UDP-degraded Group B VMs (median 4-7).
DEFAULT_MIN_HEALTH_MEDIAN_RESPONDED: int = 12

#: Approximate KRPC/libp2p query overhead per slot GET/PUT operation (bytes).
ESTIMATED_GET_QUERY_BYTES: int = 384
#: Approximate serialized frame + Bencode/PQL1 PUT bytes per slot write.
ESTIMATED_PUT_WIRE_BYTES: int = 1280


@dataclasses.dataclass(frozen=True)
class CohortSpec:
    """Definition of an experimental or control cohort in a DHT study."""

    #: Unique identifier of the cohort.
    cohort_id: str
    #: Republishing strategy: ``none``, ``owner``, ``owner_refresh_same_seq``, or ``blind_pool``.
    strategy: str
    #: Republish interval in hours (0.0 for control cohorts without republishing).
    republish_interval_hours: float
    #: Reed-Solomon data threshold $k$.
    rs_k: int
    #: Reed-Solomon total slots $n$ ($k$ of $n$ needed for recovery).
    rs_n: int
    #: Human-readable description for reports and LaTeX tables.
    description: str


#: Default suite of cohorts for Tier 4 thesis campaigns (v1 compatibility).
DEFAULT_COHORTS: Tuple[CohortSpec, ...] = (
    CohortSpec("control_single", "none", 0.0, 1, 1, "Control (no republish, 1-of-1)"),
    CohortSpec("control_rs_2of3", "none", 0.0, 2, 3, "Control (no republish, RS 2-of-3)"),
    CohortSpec("control_rs_3of5", "none", 0.0, 3, 5, "Control (no republish, RS 3-of-5)"),
    CohortSpec("owner_30m", "owner", 0.5, 1, 1, "Owner republish every 30 min"),
    CohortSpec("owner_1h", "owner", 1.0, 1, 1, "Owner republish every 1 h"),
    CohortSpec("owner_2h", "owner", 2.0, 1, 1, "Owner republish every 2 h"),
    CohortSpec("owner_4h", "owner", 4.0, 1, 1, "Owner republish every 4 h"),
    CohortSpec("owner_6h", "owner", 6.0, 1, 1, "Owner republish every 6 h"),
    CohortSpec("owner_12h", "owner", 12.0, 1, 1, "Owner republish every 12 h"),
    CohortSpec("owner_24h", "owner", 24.0, 1, 1, "Owner republish every 24 h"),
    CohortSpec("blind_pool_1h", "blind_pool", 1.0, 1, 1, "BlindRepublishPool every 1 h"),
    CohortSpec("blind_pool_2h", "blind_pool", 2.0, 1, 1, "BlindRepublishPool every 2 h"),
    CohortSpec("blind_pool_6h", "blind_pool", 6.0, 1, 1, "BlindRepublishPool every 6 h"),
    CohortSpec("owner_2h_rs_2of3", "owner", 2.0, 2, 3, "Owner republish 2 h + RS 2-of-3"),
    CohortSpec("blind_pool_2h_rs_2of3", "blind_pool", 2.0, 2, 3, "BlindRepublishPool 2 h + RS 2-of-3"),
)

#: Default suite of cohorts for Tier 4 v2 campaigns including Android-faithful same-seq refresh.
DEFAULT_COHORTS_V2: Tuple[CohortSpec, ...] = (
    CohortSpec("control_single", "none", 0.0, 1, 1, "Control (no republish, 1-of-1)"),
    CohortSpec("control_rs_2of3", "none", 0.0, 2, 3, "Control (no republish, RS 2-of-3)"),
    CohortSpec("control_rs_3of5", "none", 0.0, 3, 5, "Control (no republish, RS 3-of-5)"),
    CohortSpec("owner_same_seq_40m", "owner_refresh_same_seq", 2.0 / 3.0, 1, 1, "Owner same-seq refresh 40 min (equal budget to 2h RS 2/3)"),
    CohortSpec("owner_same_seq_1h", "owner_refresh_same_seq", 1.0, 1, 1, "Owner same-seq refresh every 1 h"),
    CohortSpec("owner_same_seq_2h", "owner_refresh_same_seq", 2.0, 1, 1, "Owner same-seq refresh every 2 h"),
    CohortSpec("owner_same_seq_6h", "owner_refresh_same_seq", 6.0, 1, 1, "Owner same-seq refresh every 6 h"),
    CohortSpec("owner_same_seq_2h_rs_2of3", "owner_refresh_same_seq", 2.0, 2, 3, "Owner same-seq refresh 2 h + RS 2-of-3"),
    CohortSpec("owner_2h", "owner", 2.0, 1, 1, "Legacy owner republish (seq+1) every 2 h"),
    CohortSpec("owner_2h_rs_2of3", "owner", 2.0, 2, 3, "Legacy owner republish (seq+1) 2 h + RS 2-of-3"),
    CohortSpec("blind_pool_1h", "blind_pool", 1.0, 1, 1, "BlindRepublishPool every 1 h"),
    CohortSpec("blind_pool_2h", "blind_pool", 2.0, 1, 1, "BlindRepublishPool every 2 h"),
    CohortSpec("blind_pool_6h", "blind_pool", 6.0, 1, 1, "BlindRepublishPool every 6 h"),
    CohortSpec("blind_pool_2h_rs_2of3", "blind_pool", 2.0, 2, 3, "BlindRepublishPool 2 h + RS 2-of-3"),
)


def parse_utc(value: str) -> datetime:
    """Parse an ISO-8601 UTC timestamp string into an aware ``datetime``."""
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc(dt: datetime) -> str:
    """Format an aware or naive UTC ``datetime`` as an ISO-8601 ``Z`` string."""
    aware = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
    return aware.strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_transports(transports_arg: str) -> List[str]:
    """Expand ``both``, ``bep44``, or ``libp2p`` into concrete transport names."""
    normalized = (transports_arg or "bep44").strip().lower()
    if normalized == "both":
        return ["bep44", "libp2p"]
    if normalized in ("bep44", "libp2p"):
        return [normalized]
    raise ValueError(f"Unsupported transports value: {transports_arg!r}")


def resolve_transport_data_source(environment: str, transport: str) -> str:
    """Return an explicit data-provenance tag distinguishing live, overlay, testbed, and simulated runs."""
    env_norm = (environment or "live").strip().lower()
    tr_norm = (transport or "bep44").strip().lower()
    if env_norm == "simulated":
        return "SIMULATED"
    if env_norm == "testbed":
        return "TESTBED_BEP44" if tr_norm == "bep44" else "TESTBED_LIBP2P"
    if env_norm == "live":
        return "LIVE_MAINLINE_BEP44" if tr_norm == "bep44" else "LIVE_LIBP2P_OVERLAY"
    raise ValueError(f"Unsupported campaign environment: {environment!r}")


def validate_campaign_transport_config(
    environment: str,
    transports: Sequence[str],
    libp2p_peers: Sequence[Tuple[str, int]],
) -> None:
    """
    Validate that live multi-day libp2p campaigns never target ephemeral loopback bridges.

    In ``environment == 'live'``, ``libp2p`` requires explicit non-loopback persistent overlay
    endpoints; local ephemeral ``127.0.0.1`` bridges are restricted to ``environment == 'testbed'``.
    """
    env_norm = (environment or "live").strip().lower()
    if env_norm == "live" and "libp2p" in transports:
        if not libp2p_peers:
            raise ValueError(
                "Live Tier-4 libp2p campaigns require persistent external --libp2p-peers endpoints. "
                "Use --transports bep44 for public Mainline DHT or --environment testbed for a local cluster."
            )
        if any(_is_private_or_loopback_host(host) for host, _ in libp2p_peers):
            raise ValueError(
                "Refusing to run a 'live' longitudinal libp2p campaign against loopback/private peers "
                f"({libp2p_peers}); ephemeral runner processes reset between ticks. "
                "Use --environment testbed for a local multi-node cluster or supply persistent public overlay peers."
            )


def select_cohorts(
    cohort_ids: Optional[Sequence[str]] = None,
    protocol_version: int = PROTOCOL_VERSION_V1,
) -> List[CohortSpec]:
    """Select cohort specs from v1 or v2 defaults; explicit IDs resolve across the combined catalog."""
    if not cohort_ids:
        return list(DEFAULT_COHORTS_V2 if protocol_version >= PROTOCOL_VERSION_V2 else DEFAULT_COHORTS)
    by_id = {c.cohort_id: c for c in DEFAULT_COHORTS}
    by_id.update({c.cohort_id: c for c in DEFAULT_COHORTS_V2})
    selected: List[CohortSpec] = []
    for cid in cohort_ids:
        if cid not in by_id:
            raise ValueError(f"Unknown cohort id: {cid!r}")
        selected.append(by_id[cid])
    return selected


def assert_no_private_seeds_in_campaign_state(obj: Any, path: str = "root") -> None:
    """Recursively verify that no secret seed or private key fields exist in state JSON."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            lower_key = str(key).lower()
            if lower_key in FORBIDDEN_STATE_KEYS:
                raise ValueError(
                    f"Refusing to persist secret field '{key}' at {path}.{key} in public campaign state"
                )
            assert_no_private_seeds_in_campaign_state(value, f"{path}.{key}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            assert_no_private_seeds_in_campaign_state(item, f"{path}[{idx}]")


def compute_next_sample_utc(
    scheduled_sample_utc: datetime,
    actual_utc: datetime,
    interval_minutes: float,
) -> datetime:
    """
    Compute the next scheduled sample time while correcting cron jitter.

    Advances from ``scheduled_sample_utc`` in multiples of ``interval_minutes`` until
    strictly in the future relative to ``actual_utc``.
    """
    step = timedelta(minutes=float(interval_minutes))
    candidate = scheduled_sample_utc + step
    while candidate <= actual_utc:
        candidate += step
    return candidate


def evaluate_ticker_action(state: Optional[Dict[str, Any]], now_utc: datetime) -> str:
    """
    Decide what the lightweight cron ticker should execute for a given state and clock.

    Returns one of: ``noop_no_campaign``, ``noop_inactive``, ``finalize_due``,
    ``sample_due``, or ``noop_not_due``.
    """
    if not state:
        return "noop_no_campaign"
    if not bool(state.get("active", False)):
        return "noop_inactive"

    end_utc = parse_utc(state["end_utc"])
    next_sample_utc = parse_utc(state["next_sample_utc"])

    if now_utc >= end_utc:
        return "finalize_due"
    if now_utc >= next_sample_utc:
        return "sample_due"
    return "noop_not_due"


def evaluate_session_step(
    state: Optional[Dict[str, Any]],
    now_utc: datetime,
    session_deadline_utc: datetime,
    initial_campaign_id: str = "",
    session_mode: bool = True,
    force_sample: bool = False,
    tick_budget_seconds: int = DEFAULT_TICK_BUDGET_SECONDS,
) -> Dict[str, Any]:
    """
    Decide the next action for a bounded Tier 4 ticker runner session.

    Returns a dictionary containing ``action`` (one of ``exit``, ``handoff``,
    ``sleep``, or ``tick``), ``wait_seconds``, ``chain_next``, ``campaign_id``,
    ``ticker_action``, and ``reason``.
    """
    if not state:
        return {
            "action": "exit",
            "wait_seconds": 0,
            "chain_next": False,
            "campaign_id": "",
            "ticker_action": "noop_no_campaign",
            "reason": "no_campaign_state",
        }
    if not bool(state.get("active", False)):
        return {
            "action": "exit",
            "wait_seconds": 0,
            "chain_next": False,
            "campaign_id": str(state.get("campaign_id", "")),
            "ticker_action": "noop_inactive",
            "reason": "campaign_inactive",
        }

    cid = str(state.get("campaign_id", ""))
    if initial_campaign_id and cid != initial_campaign_id:
        return {
            "action": "exit",
            "wait_seconds": 0,
            "chain_next": False,
            "campaign_id": cid,
            "ticker_action": "noop_replaced",
            "reason": "campaign_replaced",
        }

    ticker_action = evaluate_ticker_action(state, now_utc)
    if not session_mode:
        if ticker_action in ("sample_due", "finalize_due") or force_sample:
            return {
                "action": "tick",
                "wait_seconds": 0,
                "chain_next": False,
                "campaign_id": cid,
                "ticker_action": ticker_action,
                "reason": "single_shot_due" if not force_sample else "single_shot_forced",
            }
        return {
            "action": "exit",
            "wait_seconds": 0,
            "chain_next": False,
            "campaign_id": cid,
            "ticker_action": ticker_action,
            "reason": "single_shot_not_due",
        }

    remaining_session = (session_deadline_utc - now_utc).total_seconds()
    budget = max(60, int(tick_budget_seconds))

    if ticker_action in ("sample_due", "finalize_due") or force_sample:
        if not force_sample and remaining_session < budget:
            return {
                "action": "handoff",
                "wait_seconds": 0,
                "chain_next": True,
                "campaign_id": cid,
                "ticker_action": ticker_action,
                "reason": "insufficient_session_time_for_tick",
            }
        return {
            "action": "tick",
            "wait_seconds": 0,
            "chain_next": False,
            "campaign_id": cid,
            "ticker_action": ticker_action,
            "reason": "tick_forced" if force_sample else ticker_action,
        }

    next_sample_dt = parse_utc(state["next_sample_utc"])
    end_dt = parse_utc(state["end_utc"])
    wake_dt = min(next_sample_dt, end_dt)
    wait_seconds = max(0, int(math.ceil((wake_dt - now_utc).total_seconds())))
    if wait_seconds + budget > remaining_session:
        return {
            "action": "handoff",
            "wait_seconds": 0,
            "chain_next": True,
            "campaign_id": cid,
            "ticker_action": ticker_action,
            "reason": "next_tick_exceeds_session_window",
        }
    return {
        "action": "sleep",
        "wait_seconds": wait_seconds,
        "chain_next": False,
        "campaign_id": cid,
        "ticker_action": ticker_action,
        "reason": "await_next_sample",
    }


async def check_runner_dht_health(
    probes: int = DEFAULT_HEALTH_PROBE_COUNT,
    min_median_responded: int = DEFAULT_MIN_HEALTH_MEDIAN_RESPONDED,
    bootstrap_nodes: Sequence[Tuple[str, int]] = (),
    client_override: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Probe independent random nonexistent BEP-44 targets to detect UDP-degraded runner VMs.

    Using random targets avoids any survivorship or cherry-picking bias toward campaign slots.
    A healthy public Mainline runner typically sees a median of 17-19 responding peers per
    miss lookup, whereas degraded GitHub-hosted VMs collapse to 4-7 responding peers.
    """
    probe_count = max(1, int(probes))
    threshold = max(0, int(min_median_responded))
    own_client = client_override is None
    if own_client:
        nodes = list(bootstrap_nodes) if bootstrap_nodes else list(DEFAULT_BOOTSTRAP_NODES)
        client = LiveDhtClient(bootstrap_nodes=nodes, timeout=8.0)
        await client.start()
        bootstrap_peers = await client.bootstrap()
    else:
        client = client_override
        bootstrap_peers = await client.bootstrap()

    try:
        results = await asyncio.gather(
            *(
                client.iterative_get_lookup(
                    target=os.urandom(20),
                    k=8,
                    alpha=6,
                    max_hops=6,
                    collect_tokens=False,
                )
                for _ in range(probe_count)
            ),
            return_exceptions=True,
        )
    finally:
        if own_client:
            client.close()

    responded_counts: List[int] = []
    for res in results:
        if isinstance(res, dict):
            responded_counts.append(int(res.get("responded", 0)))
        else:
            responded_counts.append(0)

    median_responded = float(statistics.median(responded_counts)) if responded_counts else 0.0
    healthy = bool(bootstrap_peers > 0 and median_responded >= threshold)
    return {
        "healthy": healthy,
        "bootstrap_peers": int(bootstrap_peers),
        "responded_counts": responded_counts,
        "median_responded": round(median_responded, 2),
        "min_median_responded": threshold,
    }


def is_republish_due(next_republish_utc: Optional[str], now_utc: datetime) -> bool:
    """Return True when a record's scheduled republish timestamp is at or before ``now_utc``."""
    if not next_republish_utc:
        return False
    return now_utc >= parse_utc(next_republish_utc)


def advance_next_republish_utc(
    previous_scheduled_utc: str,
    now_utc: datetime,
    interval_hours: float,
) -> str:
    """Advance a record's next republish timestamp strictly past ``now_utc``."""
    step = timedelta(hours=float(interval_hours))
    candidate = parse_utc(previous_scheduled_utc) + step
    while candidate <= now_utc:
        candidate += step
    return format_utc(candidate)


def derive_campaign_slot_material(
    master_seed: bytes,
    campaign_id: str,
    cohort_id: str,
    transport: str,
    record_id: int,
    slot_index: int,
) -> Tuple[bytes, bytes, bytes, bytes, bytes]:
    """
    Deterministically derive ``(seed, pk, sk, target, salt_or_empty)`` for a slot.

    All BEP-44 and libp2p slots use valid 900-byte frames and Ed25519 targets.
    """
    series_key = f"{campaign_id}:{cohort_id}:{transport}:slot{slot_index}"
    seed, _ = derive_probe_material(master_seed, series_key, record_id)
    pk, sk = ed25519.generate_keypair(seed)
    salt = hashlib.sha256(f"{series_key}:{record_id}".encode("utf-8")).digest()[:8] if transport == "bep44" else b""
    target = ed25519.compute_target(pk, salt=salt if salt else None)
    return seed, pk, sk, target, salt


def build_slot_payload(
    campaign_id: str,
    cohort_id: str,
    transport: str,
    record_id: int,
    slot_index: int,
    seq: int,
) -> bytes:
    """Build a deterministic 900-byte probe frame matching PQChat frame constraints."""
    header = (
        f"PQDR|{campaign_id}|{cohort_id}|{transport}|r{record_id}|s{slot_index}|q{seq}|"
    ).encode("utf-8")
    digest = hashlib.sha256(header + b":payload").digest()
    raw = bytearray(FRAME_PAYLOAD_BYTES)
    prefix = header[: min(len(header), FRAME_PAYLOAD_BYTES - 32)]
    raw[: len(prefix)] = prefix
    # Deterministic PRNG-like stream derived from SHA-256 chain fills remaining bytes.
    pos = len(prefix)
    counter = 0
    while pos < FRAME_PAYLOAD_BYTES:
        block = hashlib.sha256(digest + counter.to_bytes(4, "big")).digest()
        take = min(len(block), FRAME_PAYLOAD_BYTES - pos)
        raw[pos : pos + take] = block[:take]
        pos += take
        counter += 1
    return bytes(raw)


class SimulatedDhtBackend:
    """
    Stateful in-memory DHT backend for unit tests and dry runs of ``research_campaign``.

    Simulates BEP-44 and libp2p retention decay without requiring live network access,
    tracking each target's latest write timestamp so both owner and BlindRepublishPool
    republishing extend slot lifetime accurately.
    """

    def __init__(self, ttl_hours: float = 2.0, decay_rate_per_hour: float = 0.08) -> None:
        """Initialize empty simulated slot store with configurable TTL baseline."""
        #: Nominal slot lifetime threshold in hours before deterministic expiration.
        self.ttl_hours: float = float(ttl_hours)
        #: Simulated hourly expiration hazard rate used for baseline telemetry.
        self.decay_rate_per_hour: float = float(decay_rate_per_hour)
        #: In-memory simulated slot dictionary keyed by 20-byte target hash.
        self._records: Dict[bytes, Dict[str, Any]] = {}
        #: Simulated wire bytes written during the most recent PUT call.
        self._last_put_bytes_sent: int = 0
        #: Simulated query count during the most recent PUT call.
        self._last_put_queries_sent: int = 0

    def get_last_put_io_stats(self) -> Tuple[int, int]:
        """Return ``(bytes_sent, queries_sent)`` for the most recent simulated PUT."""
        return self._last_put_bytes_sent, self._last_put_queries_sent

    async def start(self) -> None:
        """No-op startup hook matching live client lifecycle."""

    def close(self) -> None:
        """No-op shutdown hook matching live client lifecycle."""

    async def bootstrap(self) -> int:
        """Return a fixed healthy simulated peer count."""
        return 12

    async def put_record_detailed(
        self,
        target: bytes,
        pk: bytes,
        sk: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
        timestamp_utc: Optional[datetime] = None,
    ) -> Tuple[bool, float, int, int, int]:
        """Store or update a simulated slot record and return wire IO telemetry."""
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, seq, salt=salt))
        return await self.put_presigned_record_detailed(
            target=target, pk=pk, sig=sig, v=v, seq=seq, salt=salt, timestamp_utc=timestamp_utc
        )

    async def put_record(
        self,
        target: bytes,
        pk: bytes,
        sk: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
        timestamp_utc: Optional[datetime] = None,
    ) -> Tuple[bool, float, int]:
        """Store or update a simulated slot record and return latency and stored peers."""
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, seq, salt=salt))
        return await self.put_presigned_record(
            target=target,
            pk=pk,
            sig=sig,
            v=v,
            seq=seq,
            salt=salt,
            timestamp_utc=timestamp_utc,
        )

    async def put_presigned_record_detailed(
        self,
        target: bytes,
        pk: bytes,
        sig: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
        timestamp_utc: Optional[datetime] = None,
    ) -> Tuple[bool, float, int, int, int]:
        """Store a presigned record in simulated memory and report simulated wire bytes/queries."""
        ok, latency_ms, stored = await self.put_presigned_record(
            target=target, pk=pk, sig=sig, v=v, seq=seq, salt=salt, timestamp_utc=timestamp_utc
        )
        queries = max(1, stored)
        bytes_sent = queries * ESTIMATED_PUT_WIRE_BYTES
        self._last_put_bytes_sent = bytes_sent
        self._last_put_queries_sent = queries
        return ok, latency_ms, stored, bytes_sent, queries

    async def put_presigned_record(
        self,
        target: bytes,
        pk: bytes,
        sig: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
        timestamp_utc: Optional[datetime] = None,
    ) -> Tuple[bool, float, int]:
        """Store a presigned record in simulated memory."""
        ts = timestamp_utc or datetime.now(timezone.utc)
        existing = self._records.get(target)
        if existing is not None and seq < int(existing["seq"]):
            self._last_put_bytes_sent = ESTIMATED_GET_QUERY_BYTES
            self._last_put_queries_sent = 1
            return False, 4.0, 0
        self._records[target] = {
            "pk": pk,
            "v": v,
            "sha256": hashlib.sha256(v).hexdigest(),
            "seq": seq,
            "salt": salt,
            "sig": sig,
            "updated_at": ts,
            "evicted": False,
        }
        self._last_put_bytes_sent = 6 * ESTIMATED_PUT_WIRE_BYTES
        self._last_put_queries_sent = 6
        return True, 18.5, 6

    async def get_record_detailed(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
        expected_salt: Optional[bytes] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[bool, float, int, int, str, int, Optional[bytes], int, int]:
        """Retrieve a simulated record returning payload, observed seq, error code, and wire IO counts."""
        queries_sent = 8
        bytes_sent = queries_sent * ESTIMATED_GET_QUERY_BYTES
        rec = self._records.get(target)
        if rec is None or rec.get("evicted"):
            return False, 14.0, -1, 0, "VALUE_NOT_FOUND", -1, None, bytes_sent, queries_sent
        if rec["pk"] != expected_pk:
            return False, 14.0, int(rec["seq"]), 0, "KEY_MISMATCH", int(rec["seq"]), None, bytes_sent, queries_sent
        if expected_salt is not None and rec.get("salt") != expected_salt:
            return False, 14.0, int(rec["seq"]), 0, "SALT_MISMATCH", int(rec["seq"]), None, bytes_sent, queries_sent

        ref_now = now_utc or datetime.now(timezone.utc)
        age_hours = max(0.0, (ref_now - rec["updated_at"]).total_seconds() / 3600.0)
        # Deterministic per-target lifetime modifier derived from target hash.
        jitter_factor = 0.5 + (int.from_bytes(target[:2], "big") / 65535.0)
        effective_ttl = self.ttl_hours * jitter_factor
        if age_hours > effective_ttl:
            rec["evicted"] = True
            return False, 22.0, 8, 4, "RETENTION_EXPIRED", -1, None, bytes_sent, queries_sent

        obs_seq = int(rec["seq"])
        v = rec["v"]
        exact_ok = expected_payload is None or v == expected_payload
        hash_ok = expected_payload_sha256 is None or rec["sha256"] == expected_payload_sha256.lower()
        if obs_seq < min_seq:
            reason = "SEQ_TOO_LOW" if (exact_ok and hash_ok) else "STALE_VALID_SEQ"
            return False, 14.0, obs_seq, 4, reason, obs_seq, v, bytes_sent, queries_sent
        if not exact_ok:
            return False, 14.0, obs_seq, 4, "PAYLOAD_MISMATCH", obs_seq, v, bytes_sent, queries_sent
        if not hash_ok:
            return False, 14.0, obs_seq, 4, "PAYLOAD_HASH_MISMATCH", obs_seq, v, bytes_sent, queries_sent

        return True, 21.0 + min(age_hours * 1.5, 40.0), 8, 6, "", obs_seq, v, bytes_sent, queries_sent

    async def get_record(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
        expected_salt: Optional[bytes] = None,
        now_utc: Optional[datetime] = None,
    ) -> Tuple[bool, float, int, int, str]:
        """Retrieve a simulated record, applying deterministic TTL expiry beyond ``ttl_hours``."""
        ok, lat, p_cnt, n_resp, err, _seq, _val, _bs, _qs = await self.get_record_detailed(
            target=target,
            expected_pk=expected_pk,
            expected_payload=expected_payload,
            expected_payload_sha256=expected_payload_sha256,
            min_seq=min_seq,
            expected_salt=expected_salt,
            now_utc=now_utc,
        )
        return ok, lat, p_cnt, n_resp, err


def _derive_v2_message_material(
    master_seed: bytes,
    campaign_id: str,
    cohort_id: str,
    transport: str,
    wave_id: str,
    record_id: int,
) -> Tuple[bytes, bytes, bytes, bytes, bytes, bytes, int]:
    """
    Deterministically derive ``(base_seed, base_pk, base_sk, base_target, msg_key, frame_iv, rng_seed)``
    for one Tier-4 v2 message without persisting any private key material to ``campaign_state.json``.
    """
    base_tag = f"v2|{campaign_id}|{cohort_id}|{transport}|{wave_id}|r{record_id}"
    base_seed = hashlib.sha256(master_seed + f"|slot|{base_tag}".encode("utf-8")).digest()
    base_pk, base_sk = ed25519.generate_keypair(base_seed)
    base_target = ed25519.compute_target(base_pk, salt=None)
    msg_key = hashlib.sha256(master_seed + f"|aead|{base_tag}".encode("utf-8")).digest()
    frame_iv = hashlib.sha256(master_seed + f"|iv|{base_tag}".encode("utf-8")).digest()[:12]
    rng_seed = int.from_bytes(
        hashlib.sha256(master_seed + f"|wrcrng|{base_tag}".encode("utf-8")).digest()[:8], "big"
    )
    return base_seed, base_pk, base_sk, base_target, msg_key, frame_iv, rng_seed


def _default_cohort_records(
    campaign_id: str,
    master_seed: bytes,
    start_utc: datetime,
    cohorts: Sequence[CohortSpec],
    transports: Sequence[str],
    cohort_size: int,
    protocol_version: int = PROTOCOL_VERSION_V1,
    launch_waves: int = 1,
    wave_spacing_hours: float = 6.0,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Build initial slot descriptors and runtime secrets without placing seeds in state JSON."""
    public_slots: List[Dict[str, Any]] = []
    runtime_slots: List[Dict[str, Any]] = []
    n_waves = max(1, int(launch_waves))

    for cohort in cohorts:
        for transport in transports:
            for record_id in range(cohort_size):
                wave_idx = record_id % n_waves if n_waves > 1 else 0
                wave_id = f"w{wave_idx}"
                publish_dt = start_utc + timedelta(hours=wave_idx * float(wave_spacing_hours))
                publish_iso = format_utc(publish_dt)
                next_republish: Optional[str] = None
                if (
                    cohort.strategy in ("owner", "owner_refresh_same_seq", "blind_pool")
                    and cohort.republish_interval_hours > 0.0
                ):
                    next_republish = format_utc(publish_dt + timedelta(hours=cohort.republish_interval_hours))
                msg_id = f"{cohort.cohort_id}:{transport}:r{record_id}"

                if protocol_version >= PROTOCOL_VERSION_V2:
                    base_seed, base_pk, base_sk, base_target, msg_key, frame_iv, rng_seed = _derive_v2_message_material(
                        master_seed=master_seed,
                        campaign_id=campaign_id,
                        cohort_id=cohort.cohort_id,
                        transport=transport,
                        wave_id=wave_id,
                        record_id=record_id,
                    )
                    logical_frame = pack_probe_aead_frame(
                        msg_key=msg_key,
                        base_target=base_target,
                        msg_id=msg_id,
                        seq_num=1,
                        timestamp_sec=int(publish_dt.timestamp()),
                        iv=frame_iv,
                    )
                    logical_sha = hashlib.sha256(logical_frame).hexdigest()
                    write_shards = WholeRecordCoding.encode_record(
                        frame=logical_frame,
                        base_target=base_target,
                        base_seed=base_seed,
                        seq=1,
                        data_shards=cohort.rs_k,
                        total_shards=cohort.rs_n,
                        deterministic_rng=random.Random(rng_seed),
                    )
                    for ws in write_shards:
                        pk_s = ws.public_key
                        _pk_chk, sk_s = ed25519.generate_keypair(ws.signing_seed)
                        payload = ws.value
                        target = ws.target
                        payload_sha256 = hashlib.sha256(payload).hexdigest()
                        sign_bytes = bencode.encode_bep44_sign_data(payload, 1, salt=None)
                        presigned_sig = ed25519.sign(sk_s, sign_bytes)
                        public_slot: Dict[str, Any] = {
                            "cohort_id": cohort.cohort_id,
                            "strategy": cohort.strategy,
                            "republish_interval_hours": cohort.republish_interval_hours,
                            "rs_k": cohort.rs_k,
                            "rs_n": cohort.rs_n,
                            "transport": transport,
                            "record_id": record_id,
                            "msg_id": msg_id,
                            "slot_index": ws.index,
                            "target_hex": target.hex(),
                            "base_target_hex": base_target.hex(),
                            "logical_frame_sha256": logical_sha,
                            "pk_hex": pk_s.hex(),
                            "salt_hex": "",
                            "current_seq": 1,
                            "expected_sha256": payload_sha256,
                            "next_republish_utc": next_republish,
                            "initial_publish_ok": False,
                            "protocol_version": protocol_version,
                            "wave_id": wave_id,
                            "publish_scheduled_utc": publish_iso,
                            "published": (wave_idx == 0),
                        }
                        if cohort.strategy == "blind_pool":
                            public_slot["presigned_payload_b64"] = base64.b64encode(payload).decode("ascii")
                            public_slot["presigned_sig_hex"] = presigned_sig.hex()

                        runtime_slots.append(
                            {
                                "slot_key": f"{msg_id}:{ws.index}",
                                "pk": pk_s,
                                "sk": sk_s,
                                "target": target,
                                "salt": None,
                                "initial_payload": payload,
                                "presigned_sig": presigned_sig,
                                "seed_len": len(ws.signing_seed),
                                "wave_idx": wave_idx,
                                "published": (wave_idx == 0),
                                "base_target": base_target,
                                "base_seed": base_seed,
                                "msg_key": msg_key,
                            }
                        )
                        public_slots.append(public_slot)
                else:
                    for slot_index in range(cohort.rs_n):
                        seed, pk, sk, target, salt = derive_campaign_slot_material(
                            master_seed=master_seed,
                            campaign_id=campaign_id,
                            cohort_id=cohort.cohort_id,
                            transport=transport,
                            record_id=record_id,
                            slot_index=slot_index,
                        )
                        payload = build_slot_payload(
                            campaign_id=campaign_id,
                            cohort_id=cohort.cohort_id,
                            transport=transport,
                            record_id=record_id,
                            slot_index=slot_index,
                            seq=1,
                        )
                        payload_sha256 = hashlib.sha256(payload).hexdigest()
                        salt_hex = salt.hex() if salt else ""
                        sign_bytes = bencode.encode_bep44_sign_data(payload, 1, salt=salt if salt else None)
                        presigned_sig = ed25519.sign(sk, sign_bytes)

                        public_slot = {
                            "cohort_id": cohort.cohort_id,
                            "strategy": cohort.strategy,
                            "republish_interval_hours": cohort.republish_interval_hours,
                            "rs_k": cohort.rs_k,
                            "rs_n": cohort.rs_n,
                            "transport": transport,
                            "record_id": record_id,
                            "msg_id": msg_id,
                            "slot_index": slot_index,
                            "target_hex": target.hex(),
                            "pk_hex": pk.hex(),
                            "salt_hex": salt_hex,
                            "current_seq": 1,
                            "expected_sha256": payload_sha256,
                            "next_republish_utc": next_republish,
                            "initial_publish_ok": False,
                            "protocol_version": PROTOCOL_VERSION_V1,
                            "wave_id": wave_id,
                            "publish_scheduled_utc": publish_iso,
                            "published": (wave_idx == 0),
                        }
                        if cohort.strategy == "blind_pool":
                            # Public presigned envelope/payload for blind third-party republishers.
                            public_slot["presigned_payload_b64"] = base64.b64encode(payload).decode("ascii")
                            public_slot["presigned_sig_hex"] = presigned_sig.hex()

                        runtime_slots.append(
                            {
                                "slot_key": f"{msg_id}:{slot_index}",
                                "pk": pk,
                                "sk": sk,
                                "target": target,
                                "salt": salt if salt else None,
                                "initial_payload": payload,
                                "presigned_sig": presigned_sig,
                                "seed_len": len(seed),
                                "wave_idx": wave_idx,
                                "published": (wave_idx == 0),
                            }
                        )
                        public_slots.append(public_slot)

    return public_slots, runtime_slots


def append_csv_rows(csv_path: Path, fieldnames: List[str], rows: List[Dict[str, Any]]) -> None:
    """
    Append dictionaries to a CSV file, writing the header if new or empty.

    If an existing CSV uses an older header schema (for example, lacking ``data_source``),
    the file is atomically migrated to ``fieldnames`` before appending. Existing rows whose
    column count already matches ``len(fieldnames)`` are re-mapped directly so previously
    shifted rows self-heal without losing data.
    """
    if not rows:
        return
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    file_exists = csv_path.exists() and csv_path.stat().st_size > 0
    if not file_exists:
        with csv_path.open("a", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)
        return

    with csv_path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        existing_header = next(reader, None)
        if existing_header == fieldnames:
            handle.close()
            with csv_path.open("a", encoding="utf-8", newline="") as out_handle:
                writer = csv.DictWriter(out_handle, fieldnames=fieldnames)
                writer.writerows(rows)
            return
        existing_rows = list(reader)

    tmp_path = csv_path.with_suffix(csv_path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8", newline="") as out_handle:
        writer = csv.DictWriter(out_handle, fieldnames=fieldnames)
        writer.writeheader()
        old_header = existing_header or []
        for raw_row in existing_rows:
            if not raw_row:
                continue
            if len(raw_row) == len(fieldnames):
                mapped = dict(zip(fieldnames, raw_row))
            else:
                mapped = {col: "" for col in fieldnames}
                for col, val in zip(old_header, raw_row):
                    if col in mapped:
                        mapped[col] = val
            writer.writerow(mapped)
        writer.writerows(rows)
    tmp_path.replace(csv_path)


def save_campaign_state(state_path: Path, state: Dict[str, Any]) -> None:
    """Validate and atomically write public ``campaign_state.json`` without private seeds."""
    assert_no_private_seeds_in_campaign_state(state)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = state_path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    tmp_path.replace(state_path)


def load_campaign_state(state_path: Path) -> Optional[Dict[str, Any]]:
    """Load ``campaign_state.json`` if present and validate it contains no secrets."""
    if not state_path.exists():
        return None
    data = json.loads(state_path.read_text(encoding="utf-8"))
    assert_no_private_seeds_in_campaign_state(data)
    return data


async def _create_clients(
    environment: str,
    transports: Sequence[str],
    qps: float,
    bootstrap_nodes: Sequence[Tuple[str, int]],
    libp2p_peers: Sequence[Tuple[str, int]],
    sim_ttl_hours: float = 2.0,
) -> Dict[str, Any]:
    """Instantiate, start, and bootstrap probe clients per configured transport."""
    clients: Dict[str, Any] = {}
    if environment == "simulated":
        for transport in transports:
            client = SimulatedDhtBackend(ttl_hours=sim_ttl_hours)
            await client.start()
            await client.bootstrap()
            clients[transport] = client
        return clients

    if "bep44" in transports:
        nodes = list(bootstrap_nodes) if bootstrap_nodes else (
            list(DEFAULT_TESTBED_BOOTSTRAP_NODES) if environment == "testbed" else list(DEFAULT_BOOTSTRAP_NODES)
        )
        client = LiveDhtClient(bootstrap_nodes=nodes, timeout=8.0)
        await client.start()
        await client.bootstrap()
        clients["bep44"] = client

    if "libp2p" in transports:
        peers = list(libp2p_peers) if libp2p_peers else list(DEFAULT_LIBP2P_PEERS)
        client = LiveLibp2pProbeClient(peers=peers, timeout=8.0)
        await client.start()
        await client.bootstrap()
        clients["libp2p"] = client

    return clients


def _reconstruct_runtime_slot(
    public_slot: Dict[str, Any],
    campaign_id: str,
    master_seed: Optional[bytes],
) -> Dict[str, Any]:
    """Recompute signing keys, AEAD keys, or presigned envelope for a persisted public slot."""
    salt = bytes.fromhex(public_slot["salt_hex"]) if public_slot.get("salt_hex") else None
    target = bytes.fromhex(public_slot["target_hex"])
    pk = bytes.fromhex(public_slot["pk_hex"])
    proto_ver = int(public_slot.get("protocol_version") or PROTOCOL_VERSION_V1)
    wave_id = str(public_slot.get("wave_id") or "w0")
    sk = b""
    base_seed = b""
    base_target = bytes.fromhex(public_slot["base_target_hex"]) if public_slot.get("base_target_hex") else b""
    msg_key = b""
    initial_payload: Optional[bytes] = None

    if master_seed is not None:
        if proto_ver >= PROTOCOL_VERSION_V2:
            base_seed, _base_pk, _base_sk, derived_base_target, msg_key, frame_iv, rng_seed = _derive_v2_message_material(
                master_seed=master_seed,
                campaign_id=campaign_id,
                cohort_id=public_slot["cohort_id"],
                transport=public_slot["transport"],
                wave_id=wave_id,
                record_id=int(public_slot["record_id"]),
            )
            if base_target and derived_base_target != base_target:
                raise ValueError(f"Base target mismatch for v2 slot {public_slot['msg_id']}")
            base_target = derived_base_target
            slot_idx = int(public_slot["slot_index"])
            derived_seed, derived_target = WholeRecordCoding.derive_shard_address(base_target, base_seed, slot_idx)
            derived_pk, sk = ed25519.generate_keypair(derived_seed)
            if derived_pk != pk or derived_target != target:
                raise ValueError(f"Derived v2 key mismatch for slot {public_slot['msg_id']}#{slot_idx}")
            pub_ts = int(parse_utc(public_slot["publish_scheduled_utc"]).timestamp()) if public_slot.get("publish_scheduled_utc") else 0
            logical_frame = pack_probe_aead_frame(
                msg_key=msg_key,
                base_target=base_target,
                msg_id=public_slot["msg_id"],
                seq_num=1,
                timestamp_sec=pub_ts,
                iv=frame_iv,
            )
            shards = WholeRecordCoding.encode_record(
                frame=logical_frame,
                base_target=base_target,
                base_seed=base_seed,
                seq=1,
                data_shards=int(public_slot["rs_k"]),
                total_shards=int(public_slot["rs_n"]),
                deterministic_rng=random.Random(rng_seed),
            )
            initial_payload = shards[slot_idx].value
            salt = None
        else:
            _, derived_pk, sk, derived_target, derived_salt = derive_campaign_slot_material(
                master_seed=master_seed,
                campaign_id=campaign_id,
                cohort_id=public_slot["cohort_id"],
                transport=public_slot["transport"],
                record_id=int(public_slot["record_id"]),
                slot_index=int(public_slot["slot_index"]),
            )
            if derived_pk != pk or derived_target != target:
                raise ValueError(f"Derived key mismatch for slot {public_slot['msg_id']}#{public_slot['slot_index']}")
            salt = derived_salt if derived_salt else None
            if public_slot.get("strategy") == "owner_refresh_same_seq":
                initial_payload = build_slot_payload(
                    campaign_id=campaign_id,
                    cohort_id=public_slot["cohort_id"],
                    transport=public_slot["transport"],
                    record_id=int(public_slot["record_id"]),
                    slot_index=int(public_slot["slot_index"]),
                    seq=1,
                )

    payload = (
        base64.b64decode(public_slot["presigned_payload_b64"])
        if public_slot.get("presigned_payload_b64")
        else initial_payload
    )
    presigned_sig = (
        bytes.fromhex(public_slot["presigned_sig_hex"])
        if public_slot.get("presigned_sig_hex")
        else None
    )
    return {
        "pk": pk,
        "sk": sk,
        "target": target,
        "salt": salt,
        "payload": payload,
        "presigned_sig": presigned_sig,
        "base_target": base_target,
        "base_seed": base_seed,
        "msg_key": msg_key,
    }


def _supports_detailed_put(client: Any) -> bool:
    """Return True when ``put_record_detailed`` will not bypass a subclass override of ``put_record``."""
    if not hasattr(client, "put_record_detailed"):
        return False
    if isinstance(client, SimulatedDhtBackend):
        return type(client).put_record is SimulatedDhtBackend.put_record and (
            type(client).put_presigned_record is SimulatedDhtBackend.put_presigned_record
        )
    return True


def _supports_detailed_get(client: Any) -> bool:
    """Return True when ``get_record_detailed`` will not bypass a subclass override of ``get_record``."""
    if not hasattr(client, "get_record_detailed"):
        return False
    if isinstance(client, SimulatedDhtBackend):
        return type(client).get_record is SimulatedDhtBackend.get_record
    return True


async def _call_put_record(
    client: Any,
    environment: str,
    target: bytes,
    pk: bytes,
    sk: bytes,
    v: bytes,
    seq: int,
    salt: Optional[bytes],
    timestamp_utc: datetime,
) -> Tuple[bool, float, int, Optional[int], Optional[int]]:
    """Invoke PUT on ``client`` and return ``(ok, latency_ms, stored, actual_bytes, actual_queries)``."""
    if _supports_detailed_put(client):
        if environment == "simulated":
            ok, lat, stored, bs, qs = await client.put_record_detailed(
                target, pk, sk, v, seq, salt=salt, timestamp_utc=timestamp_utc
            )
        else:
            ok, lat, stored, bs, qs = await client.put_record_detailed(
                target, pk, sk, v, seq, salt=salt
            )
        return bool(ok), float(lat), int(stored), int(bs), int(qs)

    if environment == "simulated":
        ok, lat, stored = await client.put_record(target, pk, sk, v, seq, salt=salt, timestamp_utc=timestamp_utc)
    else:
        ok, lat, stored = await client.put_record(target, pk, sk, v, seq, salt=salt)
    if hasattr(client, "get_last_put_io_stats"):
        bs, qs = client.get_last_put_io_stats()
        return bool(ok), float(lat), int(stored), int(bs), int(qs)
    return bool(ok), float(lat), int(stored), None, None


async def _call_put_presigned_record(
    client: Any,
    environment: str,
    target: bytes,
    pk: bytes,
    sig: bytes,
    v: bytes,
    seq: int,
    salt: Optional[bytes],
    timestamp_utc: datetime,
) -> Tuple[bool, float, int, Optional[int], Optional[int]]:
    """Invoke presigned PUT on ``client`` and return ``(ok, latency_ms, stored, actual_bytes, actual_queries)``."""
    if _supports_detailed_put(client):
        if environment == "simulated":
            ok, lat, stored, bs, qs = await client.put_presigned_record_detailed(
                target, pk, sig, v, seq, salt=salt, timestamp_utc=timestamp_utc
            )
        else:
            ok, lat, stored, bs, qs = await client.put_presigned_record_detailed(
                target, pk, sig, v, seq, salt=salt
            )
        return bool(ok), float(lat), int(stored), int(bs), int(qs)

    if environment == "simulated":
        ok, lat, stored = await client.put_presigned_record(
            target, pk, sig, v, seq, salt=salt, timestamp_utc=timestamp_utc
        )
    else:
        ok, lat, stored = await client.put_presigned_record(target, pk, sig, v, seq, salt=salt)
    if hasattr(client, "get_last_put_io_stats"):
        bs, qs = client.get_last_put_io_stats()
        return bool(ok), float(lat), int(stored), int(bs), int(qs)
    return bool(ok), float(lat), int(stored), None, None


async def _call_get_record(
    client: Any,
    environment: str,
    target: bytes,
    expected_pk: bytes,
    expected_payload_sha256: str,
    min_seq: int,
    expected_salt: Optional[bytes],
    now_utc: datetime,
) -> Tuple[bool, float, int, int, str, int, Optional[bytes], Optional[int], Optional[int]]:
    """Invoke GET on ``client`` returning ``(alive, lat, peers, resp, err, seq_obs, payload, actual_bytes, actual_queries)``."""
    if _supports_detailed_get(client):
        if environment == "simulated":
            ok, lat, peers, resp, err, seq_obs, payload, bs, qs = await client.get_record_detailed(
                target,
                expected_pk,
                expected_payload_sha256=expected_payload_sha256,
                min_seq=min_seq,
                expected_salt=expected_salt,
                now_utc=now_utc,
            )
        else:
            ok, lat, peers, resp, err, seq_obs, payload, bs, qs = await client.get_record_detailed(
                target,
                expected_pk,
                expected_payload_sha256=expected_payload_sha256,
                min_seq=min_seq,
                expected_salt=expected_salt,
            )
        return bool(ok), float(lat), int(peers), int(resp), str(err), int(seq_obs), payload, int(bs), int(qs)

    if environment == "simulated":
        ok, lat, peers, resp, err = await client.get_record(
            target,
            expected_pk,
            expected_payload_sha256=expected_payload_sha256,
            min_seq=min_seq,
            expected_salt=expected_salt,
            now_utc=now_utc,
        )
    else:
        ok, lat, peers, resp, err = await client.get_record(
            target,
            expected_pk,
            expected_payload_sha256=expected_payload_sha256,
            min_seq=min_seq,
            expected_salt=expected_salt,
        )
    seq_obs = min_seq if ok else -1
    return bool(ok), float(lat), int(peers), int(resp), str(err), seq_obs, None, None, None


async def start_campaign(
    state_dir: Path,
    duration_days: float = 7.0,
    sample_interval_minutes: float = 30.0,
    cohort_size: int = 20,
    transports_arg: str = "bep44",
    environment: str = "live",
    campaign_id: Optional[str] = None,
    master_seed_hex: Optional[str] = None,
    qps: float = 4.0,
    bootstrap_nodes: Sequence[Tuple[str, int]] = (),
    libp2p_peers: Sequence[Tuple[str, int]] = (),
    cohort_ids: Optional[Sequence[str]] = None,
    now_utc: Optional[datetime] = None,
    clients_override: Optional[Dict[str, Any]] = None,
    min_initial_publish_rate: float = DEFAULT_MIN_INITIAL_PUBLISH_RATE,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    protocol_version: int = PROTOCOL_VERSION_V1,
    launch_waves: int = 1,
    wave_spacing_hours: float = 6.0,
) -> Dict[str, Any]:
    """Initialize a longitudinal campaign, publish wave-0 cohorts, enforce fail-fast, and write state + CSVs."""
    start_dt = now_utc or datetime.now(timezone.utc)
    proto_ver = max(PROTOCOL_VERSION_V1, int(protocol_version))
    n_waves = max(1, int(launch_waves))
    cid = campaign_id or f"dht-study-{start_dt.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
    transports = resolve_transports(transports_arg)
    if clients_override is None:
        validate_campaign_transport_config(environment, transports, libp2p_peers)
    data_sources = {t: resolve_transport_data_source(environment, t) for t in transports}
    cohorts = select_cohorts(cohort_ids, protocol_version=proto_ver)
    master_seed = (
        bytes.fromhex(master_seed_hex)
        if master_seed_hex
        else resolve_master_seed(env_var="DHT_PROBE_MASTER_SEED")
    )

    public_slots, runtime_slots = _default_cohort_records(
        campaign_id=cid,
        master_seed=master_seed,
        start_utc=start_dt,
        cohorts=cohorts,
        transports=transports,
        cohort_size=cohort_size,
        protocol_version=proto_ver,
        launch_waves=n_waves,
        wave_spacing_hours=wave_spacing_hours,
    )

    wave0_pairs = [
        (ps, rs) for ps, rs in zip(public_slots, runtime_slots) if bool(ps.get("published", True))
    ]
    limiter = AsyncRateLimiter(qps=qps)
    concurrency = max(1, int(max_concurrency))
    sem = asyncio.Semaphore(concurrency)
    own_clients = clients_override is None
    clients = clients_override or await _create_clients(
        environment=environment,
        transports=transports,
        qps=qps,
        bootstrap_nodes=bootstrap_nodes,
        libp2p_peers=libp2p_peers,
    )

    total_slots = len(wave0_pairs)
    progress_step = 50
    done_count = 0
    ok_total = 0

    async def _publish_one(
        pub_slot: Dict[str, Any], run_slot: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        nonlocal done_count, ok_total
        async with sem:
            await limiter.wait()
            transport_name = pub_slot["transport"]
            slot_source = data_sources[transport_name]
            client = clients[transport_name]
            payload = run_slot["initial_payload"]
            salt = run_slot["salt"]
            target = run_slot["target"]
            pk = run_slot["pk"]
            sk = run_slot["sk"]

            err_msg = ""
            ok = False
            latency_ms = 0.0
            stored = 0
            actual_bytes: Optional[int] = None
            actual_queries: Optional[int] = None
            try:
                ok, latency_ms, stored, actual_bytes, actual_queries = await _call_put_record(
                    client=client,
                    environment=environment,
                    target=target,
                    pk=pk,
                    sk=sk,
                    v=payload,
                    seq=1,
                    salt=salt,
                    timestamp_utc=start_dt,
                )
            except Exception as exc:
                err_msg = str(exc)

            pub_slot["initial_publish_ok"] = bool(ok)
            pub_slot["last_put_utc"] = format_utc(start_dt)
            done_count += 1
            if ok:
                ok_total += 1
            if environment != "simulated" and (done_count % progress_step == 0 or done_count == total_slots):
                print(
                    f"[start] published {done_count}/{total_slots} slots (ok={ok_total}, concurrency={concurrency})",
                    flush=True,
                )
            est_queries = max(1, stored)
            repub_row: Dict[str, Any] = {
                "campaign_id": cid,
                "data_source": slot_source,
                "event_utc": format_utc(start_dt),
                "elapsed_hours": "0.0000",
                "cohort_id": pub_slot["cohort_id"],
                "strategy": "initial_publish",
                "republish_interval_hours": pub_slot["republish_interval_hours"],
                "transport": transport_name,
                "record_id": pub_slot["record_id"],
                "msg_id": pub_slot["msg_id"],
                "slot_index": pub_slot["slot_index"],
                "target_hex": pub_slot["target_hex"],
                "new_seq": 1,
                "success": int(bool(ok)),
                "latency_ms": f"{latency_ms:.2f}",
                "nodes_stored": stored,
                "bytes_sent": actual_bytes if actual_bytes is not None else ESTIMATED_PUT_WIRE_BYTES,
                "queries_sent": actual_queries if actual_queries is not None else est_queries,
                "error": err_msg,
                "protocol_version": proto_ver,
                "wave_id": pub_slot.get("wave_id", "w0"),
                "actual_bytes_sent": "" if actual_bytes is None else actual_bytes,
                "actual_queries_sent": "" if actual_queries is None else actual_queries,
                "estimated_bytes_sent": ESTIMATED_PUT_WIRE_BYTES,
                "estimated_queries_sent": est_queries,
            }
            obs_row: Dict[str, Any] = {
                "campaign_id": cid,
                "data_source": slot_source,
                "probe_utc": format_utc(start_dt),
                "scheduled_utc": format_utc(start_dt),
                "elapsed_hours": "0.0000",
                "sample_index": 0,
                "cohort_id": pub_slot["cohort_id"],
                "strategy": pub_slot["strategy"],
                "republish_interval_hours": pub_slot["republish_interval_hours"],
                "rs_k": pub_slot["rs_k"],
                "rs_n": pub_slot["rs_n"],
                "transport": transport_name,
                "record_id": pub_slot["record_id"],
                "msg_id": pub_slot["msg_id"],
                "slot_index": pub_slot["slot_index"],
                "target_hex": pub_slot["target_hex"],
                "alive": int(bool(ok)),
                "slots_alive": int(bool(ok)),
                "msg_recoverable": int(bool(ok)) if pub_slot["rs_k"] == 1 else 0,
                "latency_ms": f"{latency_ms:.2f}",
                "seq_observed": 1 if ok else -1,
                "peer_count": stored,
                "nodes_responded": stored,
                "error": err_msg,
                "protocol_version": proto_ver,
                "wave_id": pub_slot.get("wave_id", "w0"),
                "error_category": classify_probe_error(err_msg, bool(ok)),
                "rs_threshold_met": int(bool(ok)) if pub_slot["rs_k"] == 1 else 0,
                "rs_decoded_ok": (int(bool(ok)) if pub_slot["rs_k"] == 1 else 0) if proto_ver >= PROTOCOL_VERSION_V2 else "",
                "aead_verified_ok": (int(bool(ok)) if pub_slot["rs_k"] == 1 else 0) if proto_ver >= PROTOCOL_VERSION_V2 else "",
                "e2e_delivered": (int(bool(ok)) if pub_slot["rs_k"] == 1 else 0) if proto_ver >= PROTOCOL_VERSION_V2 else "",
                "actual_bytes_sent": "" if actual_bytes is None else actual_bytes,
                "actual_queries_sent": "" if actual_queries is None else actual_queries,
            }
            return repub_row, obs_row

    republish_rows: List[Dict[str, Any]] = []
    observation_rows: List[Dict[str, Any]] = []
    try:
        pairs = await asyncio.gather(*(_publish_one(ps, rs) for ps, rs in wave0_pairs))
        for repub_row, obs_row in pairs:
            republish_rows.append(repub_row)
            observation_rows.append(obs_row)
    finally:
        if own_clients:
            for client in clients.values():
                client.close()

    # Fail-fast guard: abort startup before persisting state if wave-0 initial publish rate < threshold.
    initial_publish_summary: Dict[str, Dict[str, Any]] = {}
    for transport_name in transports:
        t_slots = [ps for ps, _rs in wave0_pairs if ps["transport"] == transport_name]
        ok_cnt = sum(1 for s in t_slots if s["initial_publish_ok"])
        tot_cnt = len(t_slots)
        rate = (ok_cnt / tot_cnt) if tot_cnt else 0.0
        initial_publish_summary[transport_name] = {
            "data_source": data_sources[transport_name],
            "ok": ok_cnt,
            "total": tot_cnt,
            "rate": round(rate, 4),
        }
        if min_initial_publish_rate > 0.0 and rate < float(min_initial_publish_rate):
            raise RuntimeError(
                f"Initial publish fail-fast triggered for transport '{transport_name}' "
                f"({data_sources[transport_name]}): {ok_cnt}/{tot_cnt} ({rate * 100.0:.1f}%) "
                f"< minimum required {float(min_initial_publish_rate) * 100.0:.1f}%. "
                "Campaign was NOT activated."
            )

    # Recompute initial msg_recoverable and v2 verification flags across multi-slot RS cohorts.
    msg_alive_counts: Dict[str, int] = {}
    for row in observation_rows:
        if row["alive"]:
            msg_alive_counts[row["msg_id"]] = msg_alive_counts.get(row["msg_id"], 0) + 1
    for row in observation_rows:
        alive_cnt = msg_alive_counts.get(row["msg_id"], 0)
        met = int(alive_cnt >= int(row["rs_k"]))
        row["slots_alive"] = alive_cnt
        row["msg_recoverable"] = met
        row["rs_threshold_met"] = met
        if proto_ver >= PROTOCOL_VERSION_V2:
            row["rs_decoded_ok"] = met
            row["aead_verified_ok"] = met
            row["e2e_delivered"] = met

    end_dt = start_dt + timedelta(days=float(duration_days))
    next_sample_dt = start_dt + timedelta(minutes=float(sample_interval_minutes))

    state: Dict[str, Any] = {
        "schema_version": 2 if proto_ver == PROTOCOL_VERSION_V1 else 3,
        "protocol_version": proto_ver,
        "launch_waves": n_waves,
        "wave_spacing_hours": float(wave_spacing_hours),
        "active": True,
        "status": "running",
        "campaign_id": cid,
        "environment": environment,
        "data_sources": data_sources,
        "initial_publish_summary": initial_publish_summary,
        "libp2p_peers": [f"{h}:{p}" for h, p in libp2p_peers],
        "start_utc": format_utc(start_dt),
        "end_utc": format_utc(end_dt),
        "duration_days": float(duration_days),
        "sample_interval_minutes": float(sample_interval_minutes),
        "next_sample_utc": format_utc(next_sample_dt),
        "last_sample_utc": format_utc(start_dt),
        "sample_index": 0,
        "cohort_size": int(cohort_size),
        "transports": transports,
        "qps": float(qps),
        "master_seed_fingerprint": hashlib.sha256(master_seed).hexdigest()[:16],
        "cohorts": [dataclasses.asdict(c) for c in cohorts],
        "slots": public_slots,
    }

    append_csv_rows(state_dir / "republish_events.csv", REPUBLISH_CSV_FIELDS, republish_rows)
    append_csv_rows(state_dir / "observations.csv", OBSERVATION_CSV_FIELDS, observation_rows)
    save_campaign_state(state_dir / "campaign_state.json", state)
    return state


async def tick_campaign(
    state_dir: Path,
    now_utc: Optional[datetime] = None,
    master_seed_hex: Optional[str] = None,
    bootstrap_nodes: Sequence[Tuple[str, int]] = (),
    libp2p_peers: Sequence[Tuple[str, int]] = (),
    clients_override: Optional[Dict[str, Any]] = None,
    force_sample: bool = False,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
) -> Dict[str, Any]:
    """
    Evaluate campaign schedule and execute at most one probe + republish cycle if due.

    Executes Phase 1 (Probe all tracked slots to measure true pre-renewal survival)
    strictly BEFORE Phase 2 (Republish due owner and BlindRepublishPool slots).
    Exits immediately without network calls when no campaign is active or when
    ``now_utc < next_sample_utc`` unless ``force_sample=True``.
    """
    state_path = state_dir / "campaign_state.json"
    state = load_campaign_state(state_path)
    check_utc = now_utc or datetime.now(timezone.utc)
    action = evaluate_ticker_action(state, check_utc)

    if action in ("noop_no_campaign", "noop_inactive") or (action == "noop_not_due" and not force_sample):
        return {
            "action": action,
            "sampled": False,
            "finalized": False,
            "active": bool(state.get("active", False)) if state else False,
            "campaign_id": state.get("campaign_id", "") if state else "",
        }

    assert state is not None
    cid = state["campaign_id"]
    proto_ver = int(state.get("protocol_version") or PROTOCOL_VERSION_V1)
    environment = state.get("environment", "live")
    transports = state.get("transports", ["bep44"])
    state_sources = state.get("data_sources") or {
        t: resolve_transport_data_source(environment, t) for t in transports
    }
    effective_libp2p_peers = list(libp2p_peers) if libp2p_peers else _parse_host_port_list(
        ",".join(state.get("libp2p_peers", []))
    )
    if clients_override is None:
        validate_campaign_transport_config(environment, transports, effective_libp2p_peers)

    qps = float(state.get("qps", 4.0))
    start_dt = parse_utc(state["start_utc"])
    scheduled_dt = parse_utc(state["next_sample_utc"])
    sample_index = int(state.get("sample_index", 0)) + 1

    env_seed = os.environ.get("DHT_PROBE_MASTER_SEED", "").strip()
    master_seed: Optional[bytes] = None
    if master_seed_hex:
        master_seed = bytes.fromhex(master_seed_hex)
    elif env_seed:
        master_seed = resolve_master_seed(env_var="DHT_PROBE_MASTER_SEED")
    elif environment == "simulated" and any(
        s.get("strategy") in ("owner", "owner_refresh_same_seq")
        or not bool(s.get("published", True))
        for s in state["slots"]
    ):
        raise RuntimeError("DHT_PROBE_MASTER_SEED is required to derive owner/wave keys")

    limiter = AsyncRateLimiter(qps=qps)
    concurrency = max(1, int(max_concurrency))
    sem = asyncio.Semaphore(concurrency)
    own_clients = clients_override is None
    clients = clients_override or await _create_clients(
        environment=environment,
        transports=transports,
        qps=qps,
        bootstrap_nodes=bootstrap_nodes,
        libp2p_peers=effective_libp2p_peers,
    )

    observation_rows: List[Dict[str, Any]] = []
    republish_rows: List[Dict[str, Any]] = []
    msg_slots_alive: Dict[str, int] = {}
    msg_v2_samples: Dict[str, List[Dict[str, Any]]] = {}
    msg_v2_meta: Dict[str, Dict[str, Any]] = {}
    v2_material_cache: Dict[str, Tuple[bytes, bytes, bytes, bytes, bytes, bytes, bytes]] = {}

    def _get_v2_material(pub_slot: Dict[str, Any]) -> Tuple[bytes, bytes, bytes, bytes, bytes, bytes, bytes]:
        assert master_seed is not None
        msg_id = pub_slot["msg_id"]
        if msg_id not in v2_material_cache:
            v2_material_cache[msg_id] = _derive_v2_message_material(
                master_seed=master_seed,
                campaign_id=cid,
                cohort_id=pub_slot["cohort_id"],
                transport=pub_slot["transport"],
                wave_id=str(pub_slot.get("wave_id") or "w0"),
                record_id=int(pub_slot["record_id"]),
            )
        return v2_material_cache[msg_id]

    published_slots = [pub_slot for pub_slot in state["slots"] if bool(pub_slot.get("published", True))]
    total_probe_slots = len(published_slots)
    probed_count = 0
    alive_total = 0

    async def _probe_one(pub_slot: Dict[str, Any]) -> Tuple[str, bool, Dict[str, Any], Optional[Dict[str, Any]]]:
        nonlocal probed_count, alive_total
        async with sem:
            await limiter.wait()
            probe_dt = datetime.now(timezone.utc) if now_utc is None else check_utc
            elapsed_h = max(0.0, (probe_dt - start_dt).total_seconds() / 3600.0)
            transport_name = pub_slot["transport"]
            slot_source = state_sources.get(transport_name, resolve_transport_data_source(environment, transport_name))
            client = clients[transport_name]
            salt = bytes.fromhex(pub_slot["salt_hex"]) if pub_slot.get("salt_hex") else None
            target = bytes.fromhex(pub_slot["target_hex"])
            pk = bytes.fromhex(pub_slot["pk_hex"])
            alive = False
            latency_ms = 0.0
            peer_count = 0
            nodes_resp = 0
            err_msg = ""
            seq_obs = -1
            payload_bytes: Optional[bytes] = None
            actual_bytes: Optional[int] = None
            actual_queries: Optional[int] = None

            try:
                (
                    alive,
                    latency_ms,
                    peer_count,
                    nodes_resp,
                    err_msg,
                    seq_obs,
                    payload_bytes,
                    actual_bytes,
                    actual_queries,
                ) = await _call_get_record(
                    client=client,
                    environment=environment,
                    target=target,
                    expected_pk=pk,
                    expected_payload_sha256=pub_slot["expected_sha256"],
                    min_seq=int(pub_slot["current_seq"]),
                    expected_salt=salt,
                    now_utc=probe_dt,
                )
            except Exception as exc:
                err_msg = str(exc)

            err_cat = classify_probe_error(err_msg, alive)
            probed_count += 1
            if alive:
                alive_total += 1
            if environment != "simulated" and (probed_count % 100 == 0 or probed_count == total_probe_slots):
                print(
                    f"[tick] probed {probed_count}/{total_probe_slots} slots (alive={alive_total}, concurrency={concurrency})",
                    flush=True,
                )

            slot_sample: Optional[Dict[str, Any]] = None
            if proto_ver >= PROTOCOL_VERSION_V2 and alive and payload_bytes is not None and master_seed is not None:
                base_seed, _bpk, _bsk, base_target, msg_key, _iv, _rng = _get_v2_material(pub_slot)
                slot_sample = {
                    "slot_index": int(pub_slot["slot_index"]),
                    "payload": payload_bytes,
                    "pk": pk,
                    "seq": int(seq_obs),
                    "salt": salt,
                    "base_target": base_target,
                    "base_seed": base_seed,
                    "msg_key": msg_key,
                    "logical_frame_sha256": str(pub_slot.get("logical_frame_sha256") or ""),
                    "rs_k": int(pub_slot["rs_k"]),
                    "rs_n": int(pub_slot["rs_n"]),
                }

            obs_row: Dict[str, Any] = {
                "campaign_id": cid,
                "data_source": slot_source,
                "probe_utc": format_utc(probe_dt),
                "scheduled_utc": format_utc(scheduled_dt),
                "elapsed_hours": f"{elapsed_h:.4f}",
                "sample_index": sample_index,
                "cohort_id": pub_slot["cohort_id"],
                "strategy": pub_slot["strategy"],
                "republish_interval_hours": pub_slot["republish_interval_hours"],
                "rs_k": pub_slot["rs_k"],
                "rs_n": pub_slot["rs_n"],
                "transport": transport_name,
                "record_id": pub_slot["record_id"],
                "msg_id": pub_slot["msg_id"],
                "slot_index": pub_slot["slot_index"],
                "target_hex": pub_slot["target_hex"],
                "alive": int(bool(alive)),
                "slots_alive": 0,
                "msg_recoverable": 0,
                "latency_ms": f"{latency_ms:.2f}",
                "seq_observed": seq_obs,
                "peer_count": peer_count,
                "nodes_responded": nodes_resp,
                "error": err_msg,
                "protocol_version": proto_ver,
                "wave_id": str(pub_slot.get("wave_id") or "w0"),
                "error_category": err_cat,
                "rs_threshold_met": 0,
                "rs_decoded_ok": "",
                "aead_verified_ok": "",
                "e2e_delivered": "",
                "actual_bytes_sent": "" if actual_bytes is None else actual_bytes,
                "actual_queries_sent": "" if actual_queries is None else actual_queries,
            }
            return pub_slot["msg_id"], bool(alive), obs_row, slot_sample

    due_slots = [
        pub_slot
        for pub_slot in published_slots
        if action != "finalize_due"
        and pub_slot.get("strategy", "none") in ("owner", "owner_refresh_same_seq", "blind_pool")
        and is_republish_due(pub_slot.get("next_republish_utc"), check_utc)
    ]
    due_wave_slots = [
        pub_slot
        for pub_slot in state["slots"]
        if action != "finalize_due"
        and not bool(pub_slot.get("published", True))
        and pub_slot.get("publish_scheduled_utc")
        and parse_utc(pub_slot["publish_scheduled_utc"]) <= check_utc
    ]
    total_repub_slots = len(due_slots)
    repub_done = 0
    repub_ok = 0

    async def _republish_one(pub_slot: Dict[str, Any]) -> Dict[str, Any]:
        nonlocal repub_done, repub_ok
        async with sem:
            await limiter.wait()
            strategy = pub_slot.get("strategy", "none")
            event_dt = datetime.now(timezone.utc) if now_utc is None else check_utc
            elapsed_h = max(0.0, (event_dt - start_dt).total_seconds() / 3600.0)
            transport_name = pub_slot["transport"]
            slot_source = state_sources.get(transport_name, resolve_transport_data_source(environment, transport_name))
            client = clients[transport_name]
            rt = _reconstruct_runtime_slot(pub_slot, cid, master_seed)
            ok = False
            latency_ms = 0.0
            stored = 0
            actual_bytes: Optional[int] = None
            actual_queries: Optional[int] = None
            err_msg = ""
            seq_used = int(pub_slot["current_seq"])

            try:
                if strategy == "owner_refresh_same_seq":
                    if not rt["sk"] or rt["payload"] is None:
                        raise RuntimeError("owner_refresh_same_seq requires DHT_PROBE_MASTER_SEED")
                    # Re-PUT the immutable original payload at its fixed seq (matches Android outbox semantics).
                    ok, latency_ms, stored, actual_bytes, actual_queries = await _call_put_record(
                        client=client,
                        environment=environment,
                        target=rt["target"],
                        pk=rt["pk"],
                        sk=rt["sk"],
                        v=rt["payload"],
                        seq=seq_used,
                        salt=rt["salt"],
                        timestamp_utc=event_dt,
                    )
                elif strategy == "owner":
                    if not rt["sk"]:
                        raise RuntimeError("Owner republish requires DHT_PROBE_MASTER_SEED")
                    seq_used = int(pub_slot["current_seq"]) + 1
                    new_logical_sha = ""
                    if proto_ver >= PROTOCOL_VERSION_V2:
                        base_seed, _bpk, _bsk, base_target, msg_key, frame_iv, rng_seed = _get_v2_material(pub_slot)
                        pub_ts = int(parse_utc(pub_slot["publish_scheduled_utc"]).timestamp()) if pub_slot.get("publish_scheduled_utc") else int(event_dt.timestamp())
                        logical_frame = pack_probe_aead_frame(
                            msg_key=msg_key,
                            base_target=base_target,
                            msg_id=pub_slot["msg_id"],
                            seq_num=seq_used,
                            timestamp_sec=pub_ts,
                            iv=frame_iv,
                        )
                        new_logical_sha = hashlib.sha256(logical_frame).hexdigest()
                        shards = WholeRecordCoding.encode_record(
                            frame=logical_frame,
                            base_target=base_target,
                            base_seed=base_seed,
                            seq=seq_used,
                            data_shards=int(pub_slot["rs_k"]),
                            total_shards=int(pub_slot["rs_n"]),
                            deterministic_rng=random.Random(rng_seed),
                        )
                        new_payload = shards[int(pub_slot["slot_index"])].value
                    else:
                        new_payload = build_slot_payload(
                            campaign_id=cid,
                            cohort_id=pub_slot["cohort_id"],
                            transport=transport_name,
                            record_id=int(pub_slot["record_id"]),
                            slot_index=int(pub_slot["slot_index"]),
                            seq=seq_used,
                        )
                    ok, latency_ms, stored, actual_bytes, actual_queries = await _call_put_record(
                        client=client,
                        environment=environment,
                        target=rt["target"],
                        pk=rt["pk"],
                        sk=rt["sk"],
                        v=new_payload,
                        seq=seq_used,
                        salt=rt["salt"],
                        timestamp_utc=event_dt,
                    )
                    if ok:
                        pub_slot["current_seq"] = seq_used
                        pub_slot["expected_sha256"] = hashlib.sha256(new_payload).hexdigest()
                        if new_logical_sha:
                            pub_slot["logical_frame_sha256"] = new_logical_sha
                else:
                    # BlindRepublishPool re-broadcasts the original presigned payload + signature.
                    presigned_payload = rt["payload"]
                    presigned_sig = rt["presigned_sig"]
                    if not presigned_payload or not presigned_sig:
                        raise RuntimeError("Missing presigned payload/signature for blind_pool slot")
                    ok, latency_ms, stored, actual_bytes, actual_queries = await _call_put_presigned_record(
                        client=client,
                        environment=environment,
                        target=rt["target"],
                        pk=rt["pk"],
                        sig=presigned_sig,
                        v=presigned_payload,
                        seq=seq_used,
                        salt=rt["salt"],
                        timestamp_utc=event_dt,
                    )
            except Exception as exc:
                err_msg = str(exc)

            if ok:
                pub_slot["last_put_utc"] = format_utc(event_dt)
            pub_slot["next_republish_utc"] = advance_next_republish_utc(
                pub_slot["next_republish_utc"],
                check_utc,
                float(pub_slot["republish_interval_hours"]),
            )
            repub_done += 1
            if ok:
                repub_ok += 1
            if environment != "simulated" and (repub_done % 50 == 0 or repub_done == total_repub_slots):
                print(
                    f"[tick] republished {repub_done}/{total_repub_slots} slots (ok={repub_ok}, concurrency={concurrency})",
                    flush=True,
                )
            est_queries = max(1, stored)
            return {
                "campaign_id": cid,
                "data_source": slot_source,
                "event_utc": format_utc(event_dt),
                "elapsed_hours": f"{elapsed_h:.4f}",
                "cohort_id": pub_slot["cohort_id"],
                "strategy": strategy,
                "republish_interval_hours": pub_slot["republish_interval_hours"],
                "transport": transport_name,
                "record_id": pub_slot["record_id"],
                "msg_id": pub_slot["msg_id"],
                "slot_index": pub_slot["slot_index"],
                "target_hex": pub_slot["target_hex"],
                "new_seq": seq_used,
                "success": int(bool(ok)),
                "latency_ms": f"{latency_ms:.2f}",
                "nodes_stored": stored,
                "bytes_sent": actual_bytes if actual_bytes is not None else ESTIMATED_PUT_WIRE_BYTES,
                "queries_sent": actual_queries if actual_queries is not None else est_queries,
                "error": err_msg,
                "protocol_version": proto_ver,
                "wave_id": str(pub_slot.get("wave_id") or "w0"),
                "actual_bytes_sent": "" if actual_bytes is None else actual_bytes,
                "actual_queries_sent": "" if actual_queries is None else actual_queries,
                "estimated_bytes_sent": ESTIMATED_PUT_WIRE_BYTES,
                "estimated_queries_sent": est_queries,
            }

    async def _publish_wave_slot(pub_slot: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        async with sem:
            await limiter.wait()
            event_dt = datetime.now(timezone.utc) if now_utc is None else check_utc
            elapsed_h = max(0.0, (event_dt - start_dt).total_seconds() / 3600.0)
            transport_name = pub_slot["transport"]
            slot_source = state_sources.get(transport_name, resolve_transport_data_source(environment, transport_name))
            client = clients[transport_name]
            rt = _reconstruct_runtime_slot(pub_slot, cid, master_seed)
            ok = False
            latency_ms = 0.0
            stored = 0
            actual_bytes: Optional[int] = None
            actual_queries: Optional[int] = None
            err_msg = ""
            try:
                if not rt["sk"] or rt["payload"] is None:
                    raise RuntimeError("Wave initial publish requires DHT_PROBE_MASTER_SEED")
                ok, latency_ms, stored, actual_bytes, actual_queries = await _call_put_record(
                    client=client,
                    environment=environment,
                    target=rt["target"],
                    pk=rt["pk"],
                    sk=rt["sk"],
                    v=rt["payload"],
                    seq=1,
                    salt=rt["salt"],
                    timestamp_utc=event_dt,
                )
            except Exception as exc:
                err_msg = str(exc)

            pub_slot["published"] = True
            pub_slot["initial_publish_ok"] = bool(ok)
            pub_slot["last_put_utc"] = format_utc(event_dt)
            if pub_slot.get("strategy") in ("owner", "owner_refresh_same_seq", "blind_pool") and float(pub_slot.get("republish_interval_hours", 0.0)) > 0.0:
                pub_slot["next_republish_utc"] = format_utc(
                    event_dt + timedelta(hours=float(pub_slot["republish_interval_hours"]))
                )
            est_queries = max(1, stored)
            repub_row: Dict[str, Any] = {
                "campaign_id": cid,
                "data_source": slot_source,
                "event_utc": format_utc(event_dt),
                "elapsed_hours": f"{elapsed_h:.4f}",
                "cohort_id": pub_slot["cohort_id"],
                "strategy": "initial_publish",
                "republish_interval_hours": pub_slot["republish_interval_hours"],
                "transport": transport_name,
                "record_id": pub_slot["record_id"],
                "msg_id": pub_slot["msg_id"],
                "slot_index": pub_slot["slot_index"],
                "target_hex": pub_slot["target_hex"],
                "new_seq": 1,
                "success": int(bool(ok)),
                "latency_ms": f"{latency_ms:.2f}",
                "nodes_stored": stored,
                "bytes_sent": actual_bytes if actual_bytes is not None else ESTIMATED_PUT_WIRE_BYTES,
                "queries_sent": actual_queries if actual_queries is not None else est_queries,
                "error": err_msg,
                "protocol_version": proto_ver,
                "wave_id": str(pub_slot.get("wave_id") or "w0"),
                "actual_bytes_sent": "" if actual_bytes is None else actual_bytes,
                "actual_queries_sent": "" if actual_queries is None else actual_queries,
                "estimated_bytes_sent": ESTIMATED_PUT_WIRE_BYTES,
                "estimated_queries_sent": est_queries,
            }
            obs_row: Dict[str, Any] = {
                "campaign_id": cid,
                "data_source": slot_source,
                "probe_utc": format_utc(event_dt),
                "scheduled_utc": format_utc(scheduled_dt),
                "elapsed_hours": f"{elapsed_h:.4f}",
                "sample_index": sample_index,
                "cohort_id": pub_slot["cohort_id"],
                "strategy": pub_slot["strategy"],
                "republish_interval_hours": pub_slot["republish_interval_hours"],
                "rs_k": pub_slot["rs_k"],
                "rs_n": pub_slot["rs_n"],
                "transport": transport_name,
                "record_id": pub_slot["record_id"],
                "msg_id": pub_slot["msg_id"],
                "slot_index": pub_slot["slot_index"],
                "target_hex": pub_slot["target_hex"],
                "alive": int(bool(ok)),
                "slots_alive": int(bool(ok)),
                "msg_recoverable": int(bool(ok)) if int(pub_slot["rs_k"]) == 1 else 0,
                "latency_ms": f"{latency_ms:.2f}",
                "seq_observed": 1 if ok else -1,
                "peer_count": stored,
                "nodes_responded": stored,
                "error": err_msg,
                "protocol_version": proto_ver,
                "wave_id": str(pub_slot.get("wave_id") or "w0"),
                "error_category": classify_probe_error(err_msg, bool(ok)),
                "rs_threshold_met": int(bool(ok)) if int(pub_slot["rs_k"]) == 1 else 0,
                "rs_decoded_ok": (int(bool(ok)) if int(pub_slot["rs_k"]) == 1 else 0) if proto_ver >= PROTOCOL_VERSION_V2 else "",
                "aead_verified_ok": (int(bool(ok)) if int(pub_slot["rs_k"]) == 1 else 0) if proto_ver >= PROTOCOL_VERSION_V2 else "",
                "e2e_delivered": (int(bool(ok)) if int(pub_slot["rs_k"]) == 1 else 0) if proto_ver >= PROTOCOL_VERSION_V2 else "",
                "actual_bytes_sent": "" if actual_bytes is None else actual_bytes,
                "actual_queries_sent": "" if actual_queries is None else actual_queries,
            }
            return repub_row, obs_row

    wave_obs_rows: List[Dict[str, Any]] = []
    try:
        # Phase 1: Probe every already-published slot BEFORE republishing to observe true pre-renewal survival.
        if published_slots:
            probe_results = await asyncio.gather(*(_probe_one(pub_slot) for pub_slot in published_slots))
            for msg_id, alive, obs_row, slot_sample in probe_results:
                if alive:
                    msg_slots_alive[msg_id] = msg_slots_alive.get(msg_id, 0) + 1
                if slot_sample is not None:
                    msg_v2_samples.setdefault(msg_id, []).append(slot_sample)
                if msg_id not in msg_v2_meta:
                    msg_v2_meta[msg_id] = {
                        "rs_k": int(obs_row["rs_k"]),
                        "rs_n": int(obs_row["rs_n"]),
                    }
                observation_rows.append(obs_row)

        # Phase 2a: Execute due republishes (owner, owner_refresh_same_seq, BlindRepublishPool) strictly AFTER probing.
        if due_slots:
            republish_rows.extend(await asyncio.gather(*(_republish_one(pub_slot) for pub_slot in due_slots)))

        # Phase 2b: Publish any newly due staggered wave cohorts.
        if due_wave_slots:
            wave_pairs = await asyncio.gather(*(_publish_wave_slot(pub_slot) for pub_slot in due_wave_slots))
            for w_repub, w_obs in wave_pairs:
                republish_rows.append(w_repub)
                wave_obs_rows.append(w_obs)
    finally:
        if own_clients:
            for client in clients.values():
                client.close()

    # Evaluate separated v2 metrics (threshold vs real RS decode vs AEAD vs E2E) per message.
    msg_v2_outcomes: Dict[str, Tuple[Any, Any, Any]] = {}
    if proto_ver >= PROTOCOL_VERSION_V2:
        for msg_id, meta in msg_v2_meta.items():
            alive_cnt = msg_slots_alive.get(msg_id, 0)
            samples = msg_v2_samples.get(msg_id, [])
            if alive_cnt == 0:
                msg_v2_outcomes[msg_id] = (0, 0, 0)
                continue
            if not samples:
                # Master seed unavailable or client did not return raw payloads; leave unverified flags empty.
                msg_v2_outcomes[msg_id] = ("", "", "")
                continue
            rs_k = meta["rs_k"]
            rs_n = meta["rs_n"]
            first = samples[0]
            expected_logical_sha = first["logical_frame_sha256"]
            recovered_frame: Optional[bytes] = None
            if rs_n == 1:
                candidate = first["payload"]
                if not expected_logical_sha or hashlib.sha256(candidate).hexdigest() == expected_logical_sha:
                    recovered_frame = candidate
            else:
                decoded_shards = []
                for s in samples:
                    dec = WholeRecordCoding.decode_shard(
                        base_target=s["base_target"],
                        base_seed=s["base_seed"],
                        index=s["slot_index"],
                        value=s["payload"],
                        pk=s["pk"],
                        sig=None,  # Ed25519 signature was already verified by get_record_detailed.
                        seq=s["seq"],
                        salt=s["salt"],
                    )
                    if dec is not None:
                        decoded_shards.append(dec)
                if len(decoded_shards) >= rs_k:
                    rec = WholeRecordCoding.recover_record(decoded_shards)
                    if rec is not None:
                        candidate_frame, _rec_seq, _used_parity = rec
                        if not expected_logical_sha or hashlib.sha256(candidate_frame).hexdigest() == expected_logical_sha:
                            recovered_frame = candidate_frame
            if recovered_frame is None:
                msg_v2_outcomes[msg_id] = (0, 0, 0)
            else:
                aead_ok, decoded_msg_id = unpack_probe_aead_frame(
                    msg_key=first["msg_key"],
                    base_target=first["base_target"],
                    frame=recovered_frame,
                )
                msg_v2_outcomes[msg_id] = (
                    1,
                    int(bool(aead_ok)),
                    int(bool(aead_ok and decoded_msg_id == msg_id)),
                )

    for row in observation_rows:
        msg_id = row["msg_id"]
        cnt = msg_slots_alive.get(msg_id, 0)
        met = int(cnt >= int(row["rs_k"]))
        row["slots_alive"] = cnt
        row["msg_recoverable"] = met
        row["rs_threshold_met"] = met
        if proto_ver >= PROTOCOL_VERSION_V2:
            rs_dec, aead_v, e2e_d = msg_v2_outcomes.get(msg_id, ("", "", ""))
            row["rs_decoded_ok"] = rs_dec
            row["aead_verified_ok"] = aead_v
            row["e2e_delivered"] = e2e_d

    if wave_obs_rows:
        wave_alive: Dict[str, int] = {}
        for row in wave_obs_rows:
            if row["alive"]:
                wave_alive[row["msg_id"]] = wave_alive.get(row["msg_id"], 0) + 1
        for row in wave_obs_rows:
            cnt = wave_alive.get(row["msg_id"], 0)
            met = int(cnt >= int(row["rs_k"]))
            row["slots_alive"] = cnt
            row["msg_recoverable"] = met
            row["rs_threshold_met"] = met
            if proto_ver >= PROTOCOL_VERSION_V2:
                row["rs_decoded_ok"] = met
                row["aead_verified_ok"] = met
                row["e2e_delivered"] = met
        observation_rows.extend(wave_obs_rows)

    append_csv_rows(state_dir / "republish_events.csv", REPUBLISH_CSV_FIELDS, republish_rows)
    append_csv_rows(state_dir / "observations.csv", OBSERVATION_CSV_FIELDS, observation_rows)

    next_sample_dt = compute_next_sample_utc(scheduled_dt, check_utc, float(state["sample_interval_minutes"]))
    state["sample_index"] = sample_index
    state["last_sample_utc"] = format_utc(check_utc)
    state["next_sample_utc"] = format_utc(next_sample_dt)

    finalized_now = action == "finalize_due"
    if finalized_now:
        state["active"] = False
        state["status"] = "completed"
        state["completed_utc"] = format_utc(check_utc)

    save_campaign_state(state_path, state)
    return {
        "action": action,
        "sampled": True,
        "finalized": finalized_now,
        "active": bool(state["active"]),
        "campaign_id": cid,
        "sample_index": sample_index,
        "observations_written": len(observation_rows),
        "republishes_written": len(republish_rows),
        "wave_slots_launched": len(due_wave_slots),
    }


def finalize_campaign(
    state_dir: Path,
    output_dir: Optional[Path] = None,
    generate_plots: bool = True,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Finalize a campaign, mark state inactive, and run survival/LaTeX/plot analysis.
    """
    from tools.republish_study import analyze_longitudinal_campaign
    from tools.research_analyzer import generate_longitudinal_campaign_plots

    state_path = state_dir / "campaign_state.json"
    state = load_campaign_state(state_path)
    if state is None:
        raise FileNotFoundError(f"Campaign state not found: {state_path}")

    done_utc = now_utc or datetime.now(timezone.utc)
    state["active"] = False
    if state.get("status") != "aborted":
        state["status"] = "completed"
    state["completed_utc"] = format_utc(done_utc)
    save_campaign_state(state_path, state)

    results_dir = output_dir or (state_dir / "results" / state["campaign_id"])
    results_dir.mkdir(parents=True, exist_ok=True)
    summary = analyze_longitudinal_campaign(state_dir=state_dir, output_dir=results_dir)
    if generate_plots:
        plots = generate_longitudinal_campaign_plots(
            observations_csv=state_dir / "observations.csv",
            republish_events_csv=state_dir / "republish_events.csv",
            analysis_summary=summary,
            output_dir=results_dir / "figures",
        )
        summary["figures"] = plots
        (results_dir / "campaign_analysis_summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
    return summary


def abort_campaign(state_dir: Path, reason: str = "manual_abort", now_utc: Optional[datetime] = None) -> Dict[str, Any]:
    """Mark an active campaign as aborted without discarding collected observations."""
    state_path = state_dir / "campaign_state.json"
    state = load_campaign_state(state_path)
    if state is None:
        raise FileNotFoundError(f"Campaign state not found: {state_path}")
    abort_dt = now_utc or datetime.now(timezone.utc)
    state["active"] = False
    state["status"] = "aborted"
    state["abort_reason"] = reason
    state["completed_utc"] = format_utc(abort_dt)
    save_campaign_state(state_path, state)
    return state


def get_campaign_status(state_dir: Path, now_utc: Optional[datetime] = None) -> Dict[str, Any]:
    """Return a concise status snapshot for a campaign directory."""
    state = load_campaign_state(state_dir / "campaign_state.json")
    ref_now = now_utc or datetime.now(timezone.utc)
    if state is None:
        return {"active": False, "status": "none", "action_due": "noop_no_campaign"}

    cid = state["campaign_id"]
    obs_path = state_dir / "observations.csv"
    rep_path = state_dir / "republish_events.csv"
    obs_rows = (
        sum(1 for row in csv.DictReader(obs_path.open("r", encoding="utf-8")) if row.get("campaign_id") == cid)
        if obs_path.exists()
        else 0
    )
    rep_rows = (
        sum(1 for row in csv.DictReader(rep_path.open("r", encoding="utf-8")) if row.get("campaign_id") == cid)
        if rep_path.exists()
        else 0
    )
    start_dt = parse_utc(state["start_utc"])
    elapsed_hours = max(0.0, (ref_now - start_dt).total_seconds() / 3600.0)
    return {
        "campaign_id": cid,
        "active": bool(state.get("active", False)),
        "status": state.get("status", "unknown"),
        "environment": state.get("environment", "unknown"),
        "data_sources": state.get("data_sources", {}),
        "start_utc": state["start_utc"],
        "end_utc": state["end_utc"],
        "next_sample_utc": state["next_sample_utc"],
        "sample_index": state.get("sample_index", 0),
        "elapsed_hours": round(elapsed_hours, 3),
        "slot_count": len(state.get("slots", [])),
        "observation_rows": obs_rows,
        "republish_rows": rep_rows,
        "action_due": evaluate_ticker_action(state, ref_now),
    }


def _write_github_outputs(path: Path, mapping: Dict[str, Any]) -> None:
    """Write key=value lines to ``GITHUB_OUTPUT`` when provided."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for key, value in mapping.items():
            handle.write(f"{key}={value}\n")


def _parse_host_port_list(raw: str) -> List[Tuple[str, int]]:
    """Parse comma-separated ``host:port`` endpoints."""
    items: List[Tuple[str, int]] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        host, port_str = token.rsplit(":", 1)
        items.append((host.strip(), int(port_str.strip())))
    return items


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for Tier 4 longitudinal DHT campaign management."""
    parser = argparse.ArgumentParser(description="PQChat.DHT Longitudinal DHT Research Campaign CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_start = sub.add_parser("start", help="Start a new multi-day research campaign")
    p_start.add_argument("--state-dir", required=True, help="Directory holding campaign_state.json and CSVs")
    p_start.add_argument("--duration-days", type=float, default=7.0, help="Campaign duration in days (default: 7)")
    p_start.add_argument("--sample-interval-minutes", type=float, default=30.0, help="Sampling interval in minutes (default: 30)")
    p_start.add_argument("--cohort-size", type=int, default=20, help="Records per cohort/transport")
    p_start.add_argument("--transports", choices=["both", "bep44", "libp2p"], default="bep44")
    p_start.add_argument("--environment", choices=["live", "testbed", "simulated"], default="live")
    p_start.add_argument("--campaign-id", default=None)
    p_start.add_argument("--qps", type=float, default=4.0, help="Max DHT requests per second")
    p_start.add_argument(
        "--max-concurrency",
        type=int,
        default=DEFAULT_MAX_CONCURRENCY,
        help=f"Max concurrent slot operations (default: {DEFAULT_MAX_CONCURRENCY})",
    )
    p_start.add_argument(
        "--min-initial-publish-rate",
        type=float,
        default=DEFAULT_MIN_INITIAL_PUBLISH_RATE,
        help="Minimum initial publish success fraction required to activate campaign (default: 0.50)",
    )
    p_start.add_argument("--bootstrap-nodes", default="", help="Comma-separated BEP-44 host:port list")
    p_start.add_argument("--libp2p-peers", default="", help="Comma-separated persistent libp2p bridge host:port list")
    p_start.add_argument(
        "--protocol-version",
        type=int,
        choices=[PROTOCOL_VERSION_V1, PROTOCOL_VERSION_V2],
        default=PROTOCOL_VERSION_V2,
        help="Campaign protocol version (default: 2; 1 preserves legacy probes)",
    )
    p_start.add_argument(
        "--launch-waves",
        type=int,
        default=1,
        help="Number of staggered launch waves for independent cohorts (default: 1)",
    )
    p_start.add_argument(
        "--wave-spacing-hours",
        type=float,
        default=6.0,
        help="Spacing in hours between staggered launch waves (default: 6.0)",
    )
    p_start.add_argument("--github-output", default=None)

    p_tick = sub.add_parser("tick", help="Run a scheduled cron tick if due")
    p_tick.add_argument("--state-dir", required=True)
    p_tick.add_argument("--bootstrap-nodes", default="")
    p_tick.add_argument("--libp2p-peers", default="")
    p_tick.add_argument(
        "--max-concurrency",
        type=int,
        default=DEFAULT_MAX_CONCURRENCY,
        help=f"Max concurrent slot operations (default: {DEFAULT_MAX_CONCURRENCY})",
    )
    p_tick.add_argument("--force", action="store_true", help="Sample even if now < next_sample_utc")
    p_tick.add_argument("--github-output", default=None)

    p_status = sub.add_parser("status", help="Inspect campaign status")
    p_status.add_argument("--state-dir", required=True)
    p_status.add_argument("--github-output", default=None)

    p_fin = sub.add_parser("finalize", help="Finalize campaign and generate survival/LaTeX/plot outputs")
    p_fin.add_argument("--state-dir", required=True)
    p_fin.add_argument("--output-dir", default=None)
    p_fin.add_argument("--no-plots", action="store_true")
    p_fin.add_argument("--github-output", default=None)

    p_abort = sub.add_parser("abort", help="Abort active campaign")
    p_abort.add_argument("--state-dir", required=True)
    p_abort.add_argument("--reason", default="manual_abort")
    p_abort.add_argument("--github-output", default=None)

    p_step = sub.add_parser("session-step", help="Evaluate the next action in a bounded ticker session")
    p_step.add_argument("--state-dir", required=True)
    p_step.add_argument("--session-deadline-epoch", type=int, required=True)
    p_step.add_argument("--initial-campaign-id", default="")
    p_step.add_argument("--single-shot", action="store_true")
    p_step.add_argument("--force", action="store_true")
    p_step.add_argument("--tick-budget-seconds", type=int, default=DEFAULT_TICK_BUDGET_SECONDS)

    p_health = sub.add_parser("check-runner-health", help="Probe random nonexistent BEP-44 targets to verify runner UDP health")
    p_health.add_argument("--probes", type=int, default=DEFAULT_HEALTH_PROBE_COUNT)
    p_health.add_argument("--min-median-responded", type=int, default=DEFAULT_MIN_HEALTH_MEDIAN_RESPONDED)
    p_health.add_argument("--bootstrap-nodes", default="")

    args = parser.parse_args(argv)

    if args.command == "check-runner-health":
        health = asyncio.run(
            check_runner_dht_health(
                probes=int(args.probes),
                min_median_responded=int(args.min_median_responded),
                bootstrap_nodes=_parse_host_port_list(args.bootstrap_nodes),
            )
        )
        print(json.dumps(health))
        return 0

    state_dir = Path(args.state_dir)

    if args.command == "start":
        state = asyncio.run(
            start_campaign(
                state_dir=state_dir,
                duration_days=args.duration_days,
                sample_interval_minutes=args.sample_interval_minutes,
                cohort_size=args.cohort_size,
                transports_arg=args.transports,
                environment=args.environment,
                campaign_id=args.campaign_id,
                qps=args.qps,
                bootstrap_nodes=_parse_host_port_list(args.bootstrap_nodes),
                libp2p_peers=_parse_host_port_list(args.libp2p_peers),
                min_initial_publish_rate=float(args.min_initial_publish_rate),
                max_concurrency=int(args.max_concurrency),
                protocol_version=int(args.protocol_version),
                launch_waves=int(args.launch_waves),
                wave_spacing_hours=float(args.wave_spacing_hours),
            )
        )
        print(
            json.dumps(
                {
                    "campaign_id": state["campaign_id"],
                    "status": state["status"],
                    "protocol_version": state.get("protocol_version", PROTOCOL_VERSION_V1),
                    "launch_waves": state.get("launch_waves", 1),
                    "slots": len(state["slots"]),
                },
                indent=2,
            )
        )
        if args.github_output:
            _write_github_outputs(Path(args.github_output), {"campaign_id": state["campaign_id"], "active": "true"})
        return 0

    if args.command == "tick":
        res = asyncio.run(
            tick_campaign(
                state_dir=state_dir,
                bootstrap_nodes=_parse_host_port_list(args.bootstrap_nodes),
                libp2p_peers=_parse_host_port_list(args.libp2p_peers),
                force_sample=bool(args.force),
                max_concurrency=int(args.max_concurrency),
            )
        )
        print(json.dumps(res, indent=2))
        if args.github_output:
            _write_github_outputs(
                Path(args.github_output),
                {
                    "ticker_action": res["action"],
                    "sampled": str(res["sampled"]).lower(),
                    "finalized": str(res["finalized"]).lower(),
                    "active": str(res["active"]).lower(),
                    "campaign_id": res.get("campaign_id", ""),
                },
            )
        return 0

    if args.command == "status":
        status = get_campaign_status(state_dir)
        print(json.dumps(status, indent=2))
        if args.github_output:
            _write_github_outputs(
                Path(args.github_output),
                {
                    "active": str(status["active"]).lower(),
                    "status": status["status"],
                    "action_due": status["action_due"],
                    "campaign_id": status.get("campaign_id", ""),
                },
            )
        return 0

    if args.command == "finalize":
        summary = finalize_campaign(
            state_dir=state_dir,
            output_dir=Path(args.output_dir) if args.output_dir else None,
            generate_plots=not args.no_plots,
        )
        print(json.dumps({"campaign_id": summary.get("campaign_id"), "cohorts_analyzed": len(summary.get("cohorts", []))}, indent=2))
        if args.github_output:
            _write_github_outputs(
                Path(args.github_output),
                {"campaign_id": summary.get("campaign_id", ""), "finalized": "true"},
            )
        return 0

    if args.command == "abort":
        state = abort_campaign(state_dir, reason=args.reason)
        print(json.dumps({"campaign_id": state["campaign_id"], "status": state["status"]}, indent=2))
        if args.github_output:
            _write_github_outputs(
                Path(args.github_output),
                {"campaign_id": state["campaign_id"], "active": "false", "status": state["status"]},
            )
        return 0

    if args.command == "session-step":
        state = load_campaign_state(state_dir / "campaign_state.json")
        now_dt = datetime.now(timezone.utc)
        deadline_dt = datetime.fromtimestamp(int(args.session_deadline_epoch), tz=timezone.utc)
        decision = evaluate_session_step(
            state=state,
            now_utc=now_dt,
            session_deadline_utc=deadline_dt,
            initial_campaign_id=str(args.initial_campaign_id),
            session_mode=not bool(args.single_shot),
            force_sample=bool(args.force),
            tick_budget_seconds=int(args.tick_budget_seconds),
        )
        print(json.dumps(decision))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
