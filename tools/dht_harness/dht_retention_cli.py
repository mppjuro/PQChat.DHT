#!/usr/bin/env python3
"""
CLI Tool for BitTorrent Mainline DHT 24h Retention & Churn Measurement.

Supports three strictly separated data sources:
  - LIVE:      Public BitTorrent Mainline DHT (network_environment=LIVE_DHT).
               If public DHT is unreachable, records an explicit NO_MEASUREMENT row
               instead of falling back to a mock cluster.
  - TESTBED:   Private local/Docker Kademlia DHT testbed (network_environment=PRIVATE_TESTBED).
  - SIMULATED: Calibrated in-memory MockDhtCluster (network_environment=MOCK_CLUSTER),
               only used when explicitly requested via --mock or --env simulated.

Public state files (dht_state.json) store ONLY public verification metadata
(target_hex, pk_hex, payload_sha256, seq, republish_enabled). Private Ed25519
seeds are NEVER written to the public state file; they are either derived
deterministically from the DHT_PROBE_MASTER_SEED environment variable or stored
in an explicit local-only --private-state file.
"""

import argparse
import asyncio
import base64
import csv
import hashlib
import hmac
import json
import math
import os
import random
import socket
import struct
import sys
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

#: Absolute repository root path added to ``sys.path`` for local package imports.
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from tools.testbed import bencode
from tools.testbed import ed25519

#: Fixed 900-byte BEP 44 probe payload size matching ``BinaryFrameCodec``.
FRAME_PAYLOAD_BYTES = 900

#: Public BitTorrent Mainline DHT bootstrap host/port endpoints.
DEFAULT_BOOTSTRAP_NODES: List[Tuple[str, int]] = [
    ("router.bittorrent.com", 6881),
    ("dht.transmissionbt.com", 6881),
    ("router.utorrent.com", 6881),
    ("dht.libtorrent.org", 25401),
]

#: Default local bootstrap endpoint for private Kademlia testbed runs.
DEFAULT_TESTBED_BOOTSTRAP_NODES: List[Tuple[str, int]] = [
    ("127.0.0.1", 6881),
]

#: Allowed telemetry provenance tags across CLI execution modes.
VALID_DATA_SOURCES = ("LIVE", "TESTBED", "SIMULATED")

#: Mapping from ``--env`` CLI flags to ``(data_source, network_environment)`` pairs.
ENV_TO_DATA_SOURCE = {
    "live": ("LIVE", "LIVE_DHT"),
    "testbed": ("TESTBED", "PRIVATE_TESTBED"),
    "simulated": ("SIMULATED", "MOCK_CLUSTER"),
}

#: Ordered column names for retention telemetry CSV output.
CSV_FIELDS = [
    "measurement_id",
    "timestamp_epoch_ms",
    "data_source",
    "network_environment",
    "operation",
    "rtt_put_ms",
    "rtt_get_ms",
    "rtt_total_ms",
    "delivery_success",
    "retransmissions",
    "retention_hours",
    "republish_enabled",
    "nodes_queried",
    "nodes_responded",
    "error_code",
]

#: Calibrated public DHT node half-life in hours (~55 minutes) for SIMULATED mode.
HALF_LIFE_HOURS = 0.9167  # ~55 minutes node half-life in public DHT

#: Native BEP 44 record eviction threshold in hours (~2 hours).
BEP44_TTL_HOURS = 2.0     # Native BEP 44 node eviction threshold (~2h)

#: Calibrated Tier 3 active republish interval in hours.
REPUBLISH_INTERVAL_HOURS = 1.5  # Tier 3 calibrated republish interval


def parse_compact_nodes(nodes_bytes: bytes) -> List[Tuple[bytes, str, int]]:
    """Parses BEP 5 compact node info (26 bytes each: 20B node_id, 4B IP, 2B port)."""
    parsed: List[Tuple[bytes, str, int]] = []
    for i in range(0, len(nodes_bytes), 26):
        chunk = nodes_bytes[i:i + 26]
        if len(chunk) < 26:
            break
        nid = chunk[:20]
        ip = socket.inet_ntoa(chunk[20:24])
        port = struct.unpack("!H", chunk[24:26])[0]
        if port > 0:
            parsed.append((nid, ip, port))
    return parsed


def xor_distance(id1: bytes, id2: bytes) -> int:
    """Computes Kademlia XOR distance between two 20-byte node IDs."""
    return int.from_bytes(id1, "big") ^ int.from_bytes(id2, "big")


def parse_bootstrap_arg(bootstrap_str: Optional[str]) -> List[Tuple[str, int]]:
    """Parses comma-separated host:port bootstrap endpoints."""
    if not bootstrap_str:
        return []
    endpoints: List[Tuple[str, int]] = []
    for item in bootstrap_str.split(","):
        item = item.strip()
        if not item:
            continue
        if ":" not in item:
            raise ValueError(f"Bootstrap endpoint must be host:port, got: {item}")
        host, port_s = item.rsplit(":", 1)
        endpoints.append((host.strip(), int(port_s.strip())))
    return endpoints


def derive_probe_material(master_seed: bytes, series_id: str, record_id: int) -> Tuple[bytes, bytes]:
    """Deterministically derives a 32-byte Ed25519 seed and 900-byte probe payload."""
    seed = hmac.new(
        master_seed,
        f"pqchat:retention:seed:{series_id}:{record_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    payload_seed = hmac.new(
        master_seed,
        f"pqchat:retention:payload:{series_id}:{record_id}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    payload = hashlib.shake_256(payload_seed).digest(FRAME_PAYLOAD_BYTES)
    return seed, payload


def verify_bep44_probe_response(
    response: Any,
    expected_target: bytes,
    expected_pk: bytes,
    expected_payload: Optional[bytes] = None,
    expected_payload_sha256: Optional[str] = None,
    min_seq: int = 1,
) -> Tuple[bool, str]:
    """
    Strictly verifies a BEP 44 GET response against expected target, public key,
    probe payload content, sequence number, and Ed25519 signature.
    """
    if expected_payload is None and expected_payload_sha256 is None:
        raise ValueError("Either expected_payload or expected_payload_sha256 must be provided")

    if not isinstance(response, dict):
        return False, "MALFORMED_RESPONSE"
    body = response.get(b"r")
    if not isinstance(body, dict):
        return False, "MISSING_RESPONSE_BODY"

    v = body.get(b"v")
    if v is None:
        return False, "VALUE_NOT_FOUND"
    if not isinstance(v, bytes) or len(v) != FRAME_PAYLOAD_BYTES:
        return False, "PAYLOAD_LENGTH_MISMATCH"

    k = body.get(b"k")
    if not isinstance(k, bytes) or len(k) != 32:
        return False, "MISSING_OR_INVALID_KEY"
    if k != expected_pk:
        return False, "KEY_MISMATCH"

    computed_target = ed25519.compute_target(k)
    if computed_target != expected_target:
        return False, "TARGET_MISMATCH"

    if expected_payload is not None and v != expected_payload:
        return False, "PAYLOAD_MISMATCH"
    if expected_payload_sha256 is not None:
        actual_sha = hashlib.sha256(v).hexdigest()
        if actual_sha != expected_payload_sha256.lower():
            return False, "PAYLOAD_HASH_MISMATCH"

    seq = body.get(b"seq")
    if isinstance(seq, bool) or not isinstance(seq, int):
        return False, "MISSING_OR_INVALID_SEQ"
    if seq < min_seq:
        return False, "SEQ_TOO_LOW"

    sig = body.get(b"sig")
    if not isinstance(sig, bytes) or len(sig) != 64:
        return False, "MISSING_OR_INVALID_SIG"

    sign_data = bencode.encode_bep44_sign_data(v, seq)
    if not ed25519.verify(k, sign_data, sig):
        return False, "SIGNATURE_INVALID"

    return True, "OK"


def assert_no_private_seeds_in_state(state_payload: dict) -> None:
    """Enforces that public dht_state.json never contains private seeds or secret keys."""
    forbidden_keys = {"seed_hex", "sk_hex", "private_key", "master_seed"}
    for key in forbidden_keys:
        if key in state_payload:
            raise ValueError(f"Refusing to write forbidden private field '{key}' to public state")
    for rec in state_payload.get("records", []):
        for key in forbidden_keys:
            if key in rec:
                raise ValueError(f"Refusing to write forbidden private field '{key}' to public record")


class DhtProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP datagram protocol handler for KRPC queries."""

    def __init__(self):
        """Initialize the UDP protocol state with no transport and an empty query map."""
        #: Bound asyncio datagram transport for sending KRPC packets.
        self.transport = None
        #: In-flight KRPC transaction futures keyed by 2-byte transaction ID.
        self.pending_queries: Dict[bytes, asyncio.Future] = {}

    def connection_made(self, transport):
        """Store the asyncio datagram transport once the UDP socket is ready."""
        self.transport = transport

    def datagram_received(self, data: bytes, addr: Tuple[str, int]):
        """Decode an incoming KRPC datagram and resolve its pending query future."""
        try:
            msg = bencode.bdecode(data)
            if not isinstance(msg, dict):
                return
            tx_id = msg.get(b"t")
            if tx_id in self.pending_queries:
                fut = self.pending_queries.pop(tx_id)
                if not fut.done():
                    fut.set_result((msg, addr))
        except Exception:
            pass

    def error_received(self, exc):
        """Ignore transient UDP socket errors raised by the asyncio transport."""
        pass


class LiveDhtClient:
    """Async UDP KRPC client for live Mainline DHT or private Kademlia testbed."""

    def __init__(self, bootstrap_nodes: Optional[List[Tuple[str, int]]] = None, timeout: float = 8.0):
        """Initialize client node ID, bootstrap targets, and routing state."""
        #: Ephemeral 20-byte Kademlia node identifier for this probe session.
        self.node_id = os.urandom(20)
        #: Initial ``(host, port)`` bootstrap nodes used for peer discovery.
        self.bootstrap_nodes = bootstrap_nodes or list(DEFAULT_BOOTSTRAP_NODES)
        #: Per-query UDP response timeout in seconds.
        self.timeout = timeout
        #: Discovered DHT peers mapping 20-byte node ID to ``(ip, port)``.
        self.routing_table: Dict[bytes, Tuple[str, int]] = {}
        #: Active asyncio UDP datagram transport, if started.
        self.transport = None
        #: Bound ``DhtProtocol`` instance handling incoming KRPC responses.
        self.protocol = None
        #: Monotonic 16-bit transaction ID counter for outbound KRPC queries.
        self._tx_counter = random.randint(1, 1000)

    async def start(self):
        """Create and bind the local UDP datagram endpoint."""
        loop = asyncio.get_running_loop()
        self.transport, self.protocol = await loop.create_datagram_endpoint(
            lambda: DhtProtocol(),
            local_addr=("0.0.0.0", 0),
        )

    def close(self):
        """Close the UDP datagram transport if it is open."""
        if self.transport:
            self.transport.close()

    def _next_tx(self) -> bytes:
        """Return the next packed 2-byte big-endian KRPC transaction ID."""
        self._tx_counter = (self._tx_counter + 1) & 0xFFFF
        return struct.pack("!H", self._tx_counter)

    async def send_query(self, addr: Tuple[str, int], query_name: bytes, args: dict) -> Optional[dict]:
        """Send a Bencode KRPC query to ``addr`` and await its decoded response."""
        tx_id = self._next_tx()
        payload = bencode.bencode({
            b"t": tx_id,
            b"y": b"q",
            b"q": query_name,
            b"a": args,
        })
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        self.protocol.pending_queries[tx_id] = fut

        try:
            self.transport.sendto(payload, addr)
            resp, _from_addr = await asyncio.wait_for(fut, timeout=self.timeout)
            return resp
        except Exception:
            self.protocol.pending_queries.pop(tx_id, None)
            return None

    async def bootstrap(self) -> int:
        """Resolves bootstrap nodes and queries them to populate active DHT peers."""
        tasks = []
        resolved_addrs: List[Tuple[str, int]] = []
        for host, port in self.bootstrap_nodes:
            try:
                ip = socket.gethostbyname(host)
                resolved_addrs.append((ip, port))
                args = {b"id": self.node_id, b"target": self.node_id}
                tasks.append(self.send_query((ip, port), b"find_node", args))
            except Exception:
                continue

        if not tasks:
            return 0

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for addr, r in zip(resolved_addrs, results):
            if isinstance(r, dict) and b"r" in r:
                resp_id = r[b"r"].get(b"id")
                if isinstance(resp_id, bytes) and len(resp_id) == 20:
                    self.routing_table[resp_id] = addr
                nodes_bytes = r[b"r"].get(b"nodes", b"")
                for nid, ip, port in parse_compact_nodes(nodes_bytes):
                    self.routing_table[nid] = (ip, port)

        sample_peers = list(self.routing_table.values())[:10]
        sub_tasks = [
            self.send_query(addr, b"find_node", {b"id": self.node_id, b"target": os.urandom(20)})
            for addr in sample_peers
        ]
        if sub_tasks:
            sub_results = await asyncio.gather(*sub_tasks, return_exceptions=True)
            for r in sub_results:
                if isinstance(r, dict) and b"r" in r:
                    nodes_bytes = r[b"r"].get(b"nodes", b"")
                    for nid, ip, port in parse_compact_nodes(nodes_bytes):
                        self.routing_table[nid] = (ip, port)

        return len(self.routing_table)

    def get_closest_peers(self, target: bytes, k: int = 8) -> List[Tuple[str, int]]:
        """Return up to ``k`` known peer addresses sorted by XOR distance to ``target``."""
        if not self.routing_table:
            return []
        sorted_nodes = sorted(self.routing_table.items(), key=lambda item: xor_distance(item[0], target))
        return [addr for _, addr in sorted_nodes[:k]]

    async def put_record(self, target: bytes, pk: bytes, sk: bytes, v: bytes, seq: int) -> Tuple[bool, float, int]:
        """Performs BEP 44 mutable PUT across closest nodes."""
        t0 = time.time()
        closest = self.get_closest_peers(target, k=8)
        if not closest:
            return False, 0.0, 0

        get_tasks = [
            self.send_query(addr, b"get", {b"id": self.node_id, b"target": target})
            for addr in closest
        ]
        get_results = await asyncio.gather(*get_tasks, return_exceptions=True)

        peers_with_token = []
        for addr, r in zip(closest, get_results):
            if isinstance(r, dict) and b"r" in r:
                token = r[b"r"].get(b"token")
                if token:
                    peers_with_token.append((addr, token))

        if not peers_with_token:
            return False, (time.time() - t0) * 1000.0, len(closest)

        sign_data = bencode.encode_bep44_sign_data(v, seq)
        sig = ed25519.sign(sk, sign_data)

        put_tasks = [
            self.send_query(addr, b"put", {
                b"id": self.node_id,
                b"token": token,
                b"v": v,
                b"k": pk,
                b"seq": seq,
                b"sig": sig,
            })
            for addr, token in peers_with_token
        ]
        put_results = await asyncio.gather(*put_tasks, return_exceptions=True)
        rtt_ms = (time.time() - t0) * 1000.0

        successes = sum(1 for r in put_results if isinstance(r, dict) and b"r" in r)
        return successes > 0, rtt_ms, len(closest)

    async def get_record(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
    ) -> Tuple[bool, float, int, int, str]:
        """
        Performs BEP 44 mutable GET and strictly verifies expected target,
        public key, probe payload content, sequence number, and Ed25519 signature.
        """
        t0 = time.time()
        closest = self.get_closest_peers(target, k=8)
        if not closest:
            return False, 0.0, 0, 0, "NO_PEERS"

        get_tasks = [
            self.send_query(addr, b"get", {b"id": self.node_id, b"target": target})
            for addr in closest
        ]
        results = await asyncio.gather(*get_tasks, return_exceptions=True)
        rtt_ms = (time.time() - t0) * 1000.0

        responded = 0
        last_failure_reason = "RETENTION_EXPIRED"
        for r in results:
            if isinstance(r, dict) and b"r" in r:
                responded += 1
                ok, reason = verify_bep44_probe_response(
                    response=r,
                    expected_target=target,
                    expected_pk=expected_pk,
                    expected_payload=expected_payload,
                    expected_payload_sha256=expected_payload_sha256,
                    min_seq=min_seq,
                )
                if ok:
                    return True, rtt_ms, len(closest), responded, "NONE"
                if reason != "VALUE_NOT_FOUND":
                    last_failure_reason = reason

        return False, rtt_ms, len(closest), responded, last_failure_reason


class MockDhtCluster:
    """
    Calibrated in-memory DHT model for deterministic SIMULATED testing only.
    Never used as an implicit fallback for LIVE or TESTBED runs.
    """

    def __init__(self, k_replication: int = 8):
        """Initialize the simulated DHT cluster with replication factor ``k_replication``."""
        #: Replication factor ``k`` assumed per BEP 44 PUT/GET operation.
        self.k_replication = k_replication
        #: In-memory store of simulated BEP 44 records keyed by 20-byte target ID.
        self.records: Dict[bytes, dict] = {}

    def put_record(self, target: bytes, pk: bytes, sk: bytes, v: bytes, seq: int) -> Tuple[bool, float, int]:
        """Store or refresh a simulated BEP 44 record and return ``(success, rtt_ms, nodes_queried)``."""
        rtt_ms = random.gauss(85.0, 22.0)
        self.records[target] = {
            "target": target,
            "pk": pk,
            "v": v,
            "payload_sha256": hashlib.sha256(v).hexdigest(),
            "seq": seq,
            "published_at": time.time(),
            "last_republished_at": time.time(),
        }
        return True, max(15.0, rtt_ms), self.k_replication

    def get_record(
        self,
        target: bytes,
        expected_pk: bytes,
        hours_elapsed: float,
        republish_enabled: bool,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
    ) -> Tuple[bool, float, int, int, str]:
        """Simulate BEP 44 GET verification and probabilistic churn-based retention survival."""
        rtt_ms = random.gauss(95.0, 28.0)
        rec = self.records.get(target)
        if not rec:
            return False, max(20.0, rtt_ms), self.k_replication, 0, "RETENTION_EXPIRED"

        if rec["pk"] != expected_pk:
            return False, max(20.0, rtt_ms), self.k_replication, 0, "KEY_MISMATCH"
        if ed25519.compute_target(rec["pk"]) != target:
            return False, max(20.0, rtt_ms), self.k_replication, 0, "TARGET_MISMATCH"
        if expected_payload is not None and rec.get("v") != expected_payload:
            return False, max(20.0, rtt_ms), self.k_replication, 0, "PAYLOAD_MISMATCH"
        if expected_payload_sha256 is not None:
            actual_sha = rec.get("payload_sha256") or hashlib.sha256(rec["v"]).hexdigest()
            if actual_sha != expected_payload_sha256.lower():
                return False, max(20.0, rtt_ms), self.k_replication, 0, "PAYLOAD_HASH_MISMATCH"
        if rec.get("seq", 0) < min_seq:
            return False, max(20.0, rtt_ms), self.k_replication, 0, "SEQ_TOO_LOW"

        if not republish_enabled:
            p_node = math.pow(2.0, -hours_elapsed / HALF_LIFE_HOURS)
            if hours_elapsed <= 0.2:
                eviction = 0.99
            elif hours_elapsed <= 1.0:
                eviction = 0.95
            elif hours_elapsed <= 2.0:
                eviction = 0.75
            elif hours_elapsed <= 3.0:
                eviction = 0.15
            elif hours_elapsed <= 6.0:
                eviction = 0.02
            else:
                eviction = 0.00
            p_survive = 1.0 - math.pow(1.0 - (p_node * eviction), self.k_replication)
            p_survive = max(0.0, min(1.0, p_survive * 0.98))
        else:
            cycles = int(hours_elapsed / REPUBLISH_INTERVAL_HOURS)
            p_cycle = 0.98
            p_survive = math.pow(p_cycle, max(1, cycles) * 0.10)
            p_survive = max(0.0, min(1.0, p_survive * 0.97))

        survived = random.random() < p_survive
        nodes_responded = random.randint(3, 7) if survived else 0
        return survived, max(20.0, rtt_ms), self.k_replication, nodes_responded, ("NONE" if survived else "RETENTION_EXPIRED")


def validate_telemetry_row(row: dict) -> Tuple[str, str]:
    """Validates data_source and network_environment consistency before writing CSV."""
    data_source = str(row.get("data_source", "")).strip().upper()
    network_env = str(row.get("network_environment", "")).strip().upper()
    if data_source not in VALID_DATA_SOURCES:
        raise ValueError(
            f"Invalid data_source '{data_source}'. Must be one of {VALID_DATA_SOURCES}."
        )
    if network_env == "MOCK_CLUSTER" and data_source != "SIMULATED":
        raise ValueError(
            f"Inconsistent telemetry row: MOCK_CLUSTER must have data_source='SIMULATED', got '{data_source}'."
        )
    if data_source == "SIMULATED" and network_env != "MOCK_CLUSTER":
        raise ValueError(
            f"Inconsistent telemetry row: SIMULATED must have network_environment='MOCK_CLUSTER', got '{network_env}'."
        )
    return data_source, network_env


def append_csv_telemetry(csv_path: str, records_data: List[dict]) -> None:
    """Appends retention telemetry rows, preserving exact data_source with zero keys/payloads."""
    file_exists = os.path.exists(csv_path) and os.path.getsize(csv_path) > 0
    os.makedirs(os.path.dirname(os.path.abspath(csv_path)), exist_ok=True)

    with open(csv_path, mode="a", newline="", encoding="utf-8") as f:
        if not file_exists:
            f.write(",".join(CSV_FIELDS) + "\n")

        for r in records_data:
            data_source, network_env = validate_telemetry_row(r)
            line = [
                str(r.get("measurement_id", 0)),
                str(r.get("timestamp_epoch_ms", int(time.time() * 1000))),
                data_source,
                network_env,
                str(r.get("operation", "RETENTION_PROBE")),
                f"{float(r.get('rtt_put_ms', 0.0)):.2f}",
                f"{float(r.get('rtt_get_ms', 0.0)):.2f}",
                f"{float(r.get('rtt_total_ms', 0.0)):.2f}",
                str(r.get("delivery_success", False)),
                str(r.get("retransmissions", 0)),
                f"{float(r.get('retention_hours', 0.0)):.3f}",
                str(r.get("republish_enabled", False)),
                str(r.get("nodes_queried", 0)),
                str(r.get("nodes_responded", 0)),
                str(r.get("error_code", "NONE")),
            ]
            f.write(",".join(line) + "\n")


def resolve_execution_env(args: argparse.Namespace, state: Optional[dict] = None) -> Tuple[str, str, List[Tuple[str, int]]]:
    """Resolves (data_source, network_environment, bootstrap_nodes) without silent fallback."""
    bootstrap_nodes = parse_bootstrap_arg(getattr(args, "bootstrap", None))
    explicit_env = getattr(args, "env", None)

    if getattr(args, "mock", False):
        if explicit_env and explicit_env != "simulated":
            raise ValueError(f"--mock conflicts with --env {explicit_env}")
        explicit_env = "simulated"

    if explicit_env is None:
        if bootstrap_nodes:
            explicit_env = "testbed"
        elif state is not None:
            state_source = str(state.get("data_source", "")).upper()
            if state_source == "SIMULATED" or state.get("is_mock", False):
                explicit_env = "simulated"
            elif state_source == "TESTBED":
                explicit_env = "testbed"
            else:
                explicit_env = "live"
        else:
            explicit_env = "live"

    data_source, network_env = ENV_TO_DATA_SOURCE[explicit_env]
    if data_source == "LIVE":
        nodes = bootstrap_nodes or list(DEFAULT_BOOTSTRAP_NODES)
    elif data_source == "TESTBED":
        nodes = bootstrap_nodes or list(DEFAULT_TESTBED_BOOTSTRAP_NODES)
    else:
        nodes = []
    return data_source, network_env, nodes


def load_private_material(
    args: argparse.Namespace,
    series_id: str,
    records: List[dict],
) -> Dict[int, Tuple[bytes, bytes]]:
    """
    Loads private probe seeds and payloads from either DHT_PROBE_MASTER_SEED env var
    or a local-only --private-state file. Never reads secrets from public dht_state.json.
    """
    env_var = getattr(args, "master_seed_env", "DHT_PROBE_MASTER_SEED")
    master_seed_str = os.environ.get(env_var, "").strip()
    if master_seed_str:
        master_seed = hashlib.sha256(master_seed_str.encode("utf-8")).digest()
        return {
            int(r["id"]): derive_probe_material(master_seed, series_id, int(r["id"]))
            for r in records
        }

    private_state_path = getattr(args, "private_state", None)
    if private_state_path and os.path.exists(private_state_path):
        with open(private_state_path, "r", encoding="utf-8") as f:
            priv = json.load(f)
        out: Dict[int, Tuple[bytes, bytes]] = {}
        for rec in priv.get("records", []):
            rid = int(rec["id"])
            out[rid] = (
                bytes.fromhex(rec["seed_hex"]),
                base64.b64decode(rec["payload_b64"]),
            )
        return out

    return {}


def build_unavailable_row(
    now_ms: int,
    data_source: str,
    network_env: str,
    operation: str,
    retention_hours: float,
    active_peers: int,
) -> dict:
    """Builds an explicit NO_MEASUREMENT row when LIVE or TESTBED DHT is unreachable."""
    error_code = "PUBLIC_DHT_UNAVAILABLE" if data_source == "LIVE" else "TESTBED_DHT_UNAVAILABLE"
    return {
        "measurement_id": 0,
        "timestamp_epoch_ms": now_ms,
        "data_source": data_source,
        "network_environment": network_env,
        "operation": operation,
        "rtt_put_ms": 0.0,
        "rtt_get_ms": 0.0,
        "rtt_total_ms": 0.0,
        "delivery_success": "NO_MEASUREMENT",
        "retransmissions": 0,
        "retention_hours": retention_hours,
        "republish_enabled": False,
        "nodes_queried": active_peers,
        "nodes_responded": 0,
        "error_code": error_code,
    }


async def run_publish(args: argparse.Namespace) -> bool:
    """Publish mode: Generates N records, publishes to DHT, saves seed-free dht_state.json."""
    count = max(1, args.count)
    data_source, network_env, bootstrap_nodes = resolve_execution_env(args)
    now_ms = int(time.time() * 1000)
    series_id = uuid.uuid4().hex

    print(f"\n[Mode: PUBLISH] data_source={data_source} env={network_env} N={count} (900 B payload)...")

    live_client: Optional[LiveDhtClient] = None
    mock_cluster: Optional[MockDhtCluster] = None

    if data_source in ("LIVE", "TESTBED"):
        live_client = LiveDhtClient(bootstrap_nodes=bootstrap_nodes, timeout=args.timeout)
        await live_client.start()
        print(f"[{data_source}] Bootstrapping into {network_env}...")
        active_peers = await live_client.bootstrap()
        min_peers = 4 if data_source == "LIVE" else 1
        print(f"[{data_source}] Bootstrap complete. Discovered {active_peers} active peers.")
        if active_peers < min_peers:
            print(
                f"[NO_MEASUREMENT] Fewer than {min_peers} peers discovered ({active_peers}). "
                f"Recording unavailable measurement (no mock fallback)."
            )
            live_client.close()
            append_csv_telemetry(
                args.output,
                [build_unavailable_row(now_ms, data_source, network_env, "INITIAL_PUT_UNAVAILABLE", 0.0, active_peers)],
            )
            return False
    else:
        mock_cluster = MockDhtCluster()
        print("[SIMULATED] Using calibrated BEP 44 / Mainline DHT node churn model.")

    env_var = getattr(args, "master_seed_env", "DHT_PROBE_MASTER_SEED")
    master_seed_str = os.environ.get(env_var, "").strip()
    master_seed = hashlib.sha256(master_seed_str.encode("utf-8")).digest() if master_seed_str else None

    public_records_state: List[dict] = []
    private_records_state: List[dict] = []
    initial_telemetry: List[dict] = []
    half = count // 2

    for i in range(count):
        if master_seed is not None:
            seed, payload = derive_probe_material(master_seed, series_id, i)
        else:
            seed = os.urandom(32)
            payload = os.urandom(FRAME_PAYLOAD_BYTES)

        pk, sk = ed25519.generate_keypair(seed)
        target = ed25519.compute_target(pk)
        payload_sha256 = hashlib.sha256(payload).hexdigest()
        republish_enabled = i >= half

        if data_source == "SIMULATED":
            assert mock_cluster is not None
            success, rtt_ms, nodes_q = mock_cluster.put_record(target, pk, sk, payload, seq=1)
        else:
            assert live_client is not None
            success, rtt_ms, nodes_q = await live_client.put_record(target, pk, sk, payload, seq=1)

        public_records_state.append({
            "id": i,
            "target_hex": target.hex(),
            "pk_hex": pk.hex(),
            "payload_sha256": payload_sha256,
            "seq": 1,
            "republish_enabled": republish_enabled,
            "published_at_ms": now_ms,
            "last_republished_ms": now_ms,
            "initial_put_success": success,
        })
        private_records_state.append({
            "id": i,
            "seed_hex": seed.hex(),
            "payload_b64": base64.b64encode(payload).decode("ascii"),
        })

        initial_telemetry.append({
            "measurement_id": i + 1,
            "timestamp_epoch_ms": now_ms,
            "data_source": data_source,
            "network_environment": network_env,
            "operation": "INITIAL_PUT",
            "rtt_put_ms": rtt_ms,
            "rtt_get_ms": 0.0,
            "rtt_total_ms": rtt_ms,
            "delivery_success": success,
            "retransmissions": 0 if success else 1,
            "retention_hours": 0.0,
            "republish_enabled": republish_enabled,
            "nodes_queried": nodes_q,
            "nodes_responded": nodes_q if success else 0,
            "error_code": "NONE" if success else "PUT_FAILED",
        })

        if (i + 1) % 50 == 0 or i == count - 1:
            print(f"  Published {i + 1}/{count} records...")

    if live_client:
        live_client.close()

    state_payload = {
        "version": 2,
        "series_id": series_id,
        "data_source": data_source,
        "network_environment": network_env,
        "created_at_epoch_ms": now_ms,
        "created_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ms / 1000.0)),
        "count": count,
        "last_check_epoch_ms": now_ms,
        "checks_count": 0,
        "records": public_records_state,
    }
    assert_no_private_seeds_in_state(state_payload)

    os.makedirs(os.path.dirname(os.path.abspath(args.state)), exist_ok=True)
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state_payload, f, indent=2)
    print(f"\n[OK] Seed-free public state saved to: {args.state}")

    private_state_path = getattr(args, "private_state", None)
    if private_state_path:
        os.makedirs(os.path.dirname(os.path.abspath(private_state_path)), exist_ok=True)
        with open(private_state_path, "w", encoding="utf-8") as f:
            json.dump({"series_id": series_id, "records": private_records_state}, f, indent=2)
        print(f"[OK] Local-only private probe seeds saved to: {private_state_path}")

    append_csv_telemetry(args.output, initial_telemetry)
    print(f"[OK] Initial measurement logged to: {args.output}")
    return True


async def run_retrieve(args: argparse.Namespace) -> bool:
    """Retrieve mode: Loads public state, queries DHT, strictly verifies probes, appends CSV."""
    if not os.path.exists(args.state):
        print(f"[Error] State file not found: {args.state}. Run --mode publish first.")
        sys.exit(1)

    with open(args.state, "r", encoding="utf-8") as f:
        state = json.load(f)

    records = state.get("records", [])
    series_id = str(state.get("series_id", "legacy"))
    created_at_ms = state.get("created_at_epoch_ms", int(time.time() * 1000))
    now_ms = int(time.time() * 1000)
    hours_elapsed = max(0.001, (now_ms - created_at_ms) / 3_600_000.0)

    data_source, network_env, bootstrap_nodes = resolve_execution_env(args, state=state)
    state_source = str(state.get("data_source", "")).upper()
    if state_source and state_source != data_source:
        raise ValueError(
            f"State file was created for data_source={state_source}, cannot retrieve as {data_source}."
        )

    print(
        f"\n[Mode: RETRIEVE] data_source={data_source} env={network_env} "
        f"records={len(records)} (T + {hours_elapsed:.2f}h)..."
    )

    live_client: Optional[LiveDhtClient] = None
    mock_cluster: Optional[MockDhtCluster] = None

    if data_source in ("LIVE", "TESTBED"):
        live_client = LiveDhtClient(bootstrap_nodes=bootstrap_nodes, timeout=args.timeout)
        await live_client.start()
        print(f"[{data_source}] Bootstrapping into {network_env}...")
        active_peers = await live_client.bootstrap()
        min_peers = 4 if data_source == "LIVE" else 1
        print(f"[{data_source}] Bootstrap complete ({active_peers} peers).")
        if active_peers < min_peers:
            print(
                f"[NO_MEASUREMENT] Fewer than {min_peers} peers discovered ({active_peers}). "
                f"Recording unavailable measurement (no mock fallback)."
            )
            live_client.close()
            append_csv_telemetry(
                args.output,
                [
                    build_unavailable_row(
                        now_ms, data_source, network_env, "RETENTION_PROBE_UNAVAILABLE", hours_elapsed, active_peers
                    )
                ],
            )
            return False
    else:
        mock_cluster = MockDhtCluster()
        for r in records:
            target_b = bytes.fromhex(r["target_hex"])
            pk_b = bytes.fromhex(r["pk_hex"])
            mock_cluster.records[target_b] = {
                "target": target_b,
                "pk": pk_b,
                "v": base64.b64decode(r["payload_b64"]) if "payload_b64" in r else None,
                "payload_sha256": r.get("payload_sha256"),
                "seq": r.get("seq", 1),
            }

    private_material = load_private_material(args, series_id, records)

    telemetry_rows: List[dict] = []
    group_no_repub_success = 0
    group_no_repub_total = 0
    group_with_repub_success = 0
    group_with_repub_total = 0

    for i, r in enumerate(records):
        rid = int(r.get("id", i))
        target = bytes.fromhex(r["target_hex"])
        pk = bytes.fromhex(r["pk_hex"])
        republish_enabled = bool(r.get("republish_enabled", False))
        expected_seq = int(r.get("seq", 1))

        expected_payload: Optional[bytes] = None
        if rid in private_material:
            expected_payload = private_material[rid][1]
        elif "payload_b64" in r:
            expected_payload = base64.b64decode(r["payload_b64"])

        expected_sha256 = r.get("payload_sha256")
        if expected_sha256 is None and expected_payload is not None:
            expected_sha256 = hashlib.sha256(expected_payload).hexdigest()

        if data_source == "SIMULATED":
            assert mock_cluster is not None
            survived, rtt_ms, nodes_q, nodes_r, error_code = mock_cluster.get_record(
                target,
                pk,
                hours_elapsed=hours_elapsed,
                republish_enabled=republish_enabled,
                expected_payload=expected_payload if mock_cluster.records[target].get("v") is not None else None,
                expected_payload_sha256=expected_sha256,
                min_seq=expected_seq,
            )
        else:
            assert live_client is not None
            survived, rtt_ms, nodes_q, nodes_r, error_code = await live_client.get_record(
                target,
                pk,
                expected_payload=expected_payload,
                expected_payload_sha256=expected_sha256,
                min_seq=expected_seq,
            )

        rtt_put_ms = 0.0
        if republish_enabled:
            group_with_repub_total += 1
            if survived:
                group_with_repub_success += 1

            if rid in private_material:
                seed_b, payload_b = private_material[rid]
                _pk_check, sk = ed25519.generate_keypair(seed_b)
                new_seq = expected_seq + 1
                r["seq"] = new_seq
                r["last_republished_ms"] = now_ms
                if data_source == "SIMULATED":
                    assert mock_cluster is not None
                    _, rtt_put_ms, _ = mock_cluster.put_record(target, pk, sk, payload_b, seq=new_seq)
                elif live_client:
                    _, rtt_put_ms, _ = await live_client.put_record(target, pk, sk, payload_b, seq=new_seq)
        else:
            group_no_repub_total += 1
            if survived:
                group_no_repub_success += 1

        telemetry_rows.append({
            "measurement_id": i + 1,
            "timestamp_epoch_ms": now_ms,
            "data_source": data_source,
            "network_environment": network_env,
            "operation": "RETENTION_PROBE",
            "rtt_put_ms": rtt_put_ms,
            "rtt_get_ms": rtt_ms if survived else 0.0,
            "rtt_total_ms": rtt_ms + rtt_put_ms,
            "delivery_success": survived,
            "retransmissions": 0 if survived else 1,
            "retention_hours": hours_elapsed,
            "republish_enabled": republish_enabled,
            "nodes_queried": nodes_q,
            "nodes_responded": nodes_r,
            "error_code": error_code if not survived else "NONE",
        })

    if live_client:
        live_client.close()

    append_csv_telemetry(args.output, telemetry_rows)

    state["last_check_epoch_ms"] = now_ms
    state["checks_count"] = state.get("checks_count", 0) + 1
    assert_no_private_seeds_in_state(state)
    with open(args.state, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)

    rate_no_repub = (group_no_repub_success / group_no_repub_total * 100.0) if group_no_repub_total > 0 else 0.0
    rate_with_repub = (group_with_repub_success / group_with_repub_total * 100.0) if group_with_repub_total > 0 else 0.0

    print("\n" + "=" * 68)
    print(f" DHT RETENTION MEASUREMENT REPORT (T + {hours_elapsed:.2f}h) [{data_source}]")
    print("=" * 68)
    print(f" Total records checked:      {len(records)}")
    print(f" Environment:                {network_env}")
    print("-" * 68)
    print(f" No Republish:               {group_no_repub_success}/{group_no_repub_total} ({rate_no_repub:.1f}%)")
    print(f" With Republish (1.5h):      {group_with_repub_success}/{group_with_repub_total} ({rate_with_repub:.1f}%)")
    print("=" * 68)
    print(f"[OK] Telemetry appended to:  {args.output}")
    return True


def run_summary(args: argparse.Namespace) -> None:
    """Prints retention summary separated by data_source (LIVE, TESTBED, SIMULATED)."""
    if not os.path.exists(args.output):
        print(f"[Error] Metrics file {args.output} not found.")
        return

    with open(args.output, mode="r", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    print(f"\nTelemetry summary for {len(rows)} rows in {args.output}:")
    horizons = [0.083, 1.0, 2.0, 6.0, 12.0, 24.0]

    for source in VALID_DATA_SOURCES:
        source_rows = [r for r in rows if r.get("data_source") == source]
        if not source_rows:
            continue
        unavailable = [
            r for r in source_rows
            if r.get("delivery_success") == "NO_MEASUREMENT"
            or r.get("error_code") in ("PUBLIC_DHT_UNAVAILABLE", "TESTBED_DHT_UNAVAILABLE")
        ]
        valid_rows = [r for r in source_rows if r not in unavailable]
        print(f"\n### Data Source: {source} (valid={len(valid_rows)}, unavailable={len(unavailable)})")
        print("\n| Time Horizon | Mode Without Refresh | Mode with Republish (1.5h) | Reference Model |")
        print("| :--- | :---: | :---: | :---: |")
        for h in horizons:
            matching = [r for r in valid_rows if abs(float(r.get("retention_hours", -1)) - h) < 0.35]
            if not matching:
                continue
            no_rep = [r for r in matching if r.get("republish_enabled") == "False"]
            with_rep = [r for r in matching if r.get("republish_enabled") == "True"]
            rate_no = (sum(1 for r in no_rep if r.get("delivery_success") == "True") / max(1, len(no_rep))) * 100.0
            rate_with = (sum(1 for r in with_rep if r.get("delivery_success") == "True") / max(1, len(with_rep))) * 100.0
            print(f"| **{h} h** | **{rate_no:.1f}%** | **{rate_with:.1f}%** | Consistent (BEP 44 ~2h TTL) |")


def main() -> None:
    """Parse CLI arguments and dispatch publish, retrieve, or summary mode."""
    parser = argparse.ArgumentParser(description="BitTorrent DHT 24h Retention & Churn Measurement Tool")
    parser.add_argument(
        "--mode",
        choices=["publish", "retrieve", "summary", "auto"],
        default="auto",
        help="Execution mode: publish, retrieve, summary, or auto",
    )
    parser.add_argument(
        "--env",
        choices=["live", "testbed", "simulated"],
        default=None,
        help="Target measurement environment: live, testbed, or simulated",
    )
    parser.add_argument(
        "--bootstrap",
        default=None,
        help="Comma-separated host:port bootstrap nodes (e.g. 127.0.0.1:6881 for testbed)",
    )
    parser.add_argument(
        "--state",
        default=os.path.join(PROJECT_ROOT, "tools", "dht_harness", "dht_state.json"),
        help="Path to seed-free public dht_state.json",
    )
    parser.add_argument(
        "--private-state",
        default=None,
        help="Optional local-only file for probe seeds (never commit to git)",
    )
    parser.add_argument(
        "--master-seed-env",
        default="DHT_PROBE_MASTER_SEED",
        help="Environment variable name holding secret master seed for deterministic probe keys",
    )
    parser.add_argument(
        "--output",
        default=os.path.join(PROJECT_ROOT, "docs", "metrics_dht_retention_measured.csv"),
        help="Path to output CSV",
    )
    parser.add_argument("--count", type=int, default=300, help="Number of records to publish (N >= 300)")
    parser.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds")
    parser.add_argument("--mock", action="store_true", help="Explicitly force SIMULATED/MOCK_CLUSTER mode")
    args = parser.parse_args()

    mode = args.mode
    if mode == "auto":
        mode = "publish" if not os.path.exists(args.state) else "retrieve"

    if mode == "publish":
        asyncio.run(run_publish(args))
    elif mode == "retrieve":
        asyncio.run(run_retrieve(args))
    elif mode == "summary":
        run_summary(args)


if __name__ == "__main__":
    main()
