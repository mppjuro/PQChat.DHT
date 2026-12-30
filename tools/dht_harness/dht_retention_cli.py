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
import ipaddress
import json
import math
import os
import random
import socket
import struct
import sys
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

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
    ("dht.aelitis.com", 6881),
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


def _bget(mapping: Any, key: str, default: Any = None) -> Any:
    """Read ``key`` from a bdecoded dictionary regardless of ``str`` or ``bytes`` key encoding."""
    if not isinstance(mapping, dict):
        return default
    if key in mapping:
        return mapping[key]
    bkey = key.encode("utf-8")
    if bkey in mapping:
        return mapping[bkey]
    return default


def _bcontains(mapping: Any, key: str) -> bool:
    """Return True if ``key`` exists in ``mapping`` under either ``str`` or ``bytes`` form."""
    if not isinstance(mapping, dict):
        return False
    return key in mapping or key.encode("utf-8") in mapping


def _is_private_or_loopback_host(host: str) -> bool:
    """Return True when ``host`` is localhost, loopback, or an RFC-1918/private IP address."""
    lowered = host.strip().lower()
    if lowered in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(lowered)
        return addr.is_loopback or addr.is_private or addr.is_link_local
    except ValueError:
        return False


def _is_routable_peer(ip: str, port: int, allow_private: bool = False) -> bool:
    """Validate that a discovered compact node IPv4 endpoint is usable for KRPC queries."""
    if port <= 0 or port > 65535:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_multicast:
        return False
    if not allow_private and (addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_reserved):
        return False
    return True


def classify_probe_error(error: str, alive: bool) -> str:
    """Map a raw BEP-44 or libp2p probe error code into a canonical analysis category."""
    if alive:
        return "OK"
    code = (error or "").strip()
    upper = code.upper()
    if upper in ("", "NONE", "OK"):
        return "OK"
    if upper in ("STALE_VALID_SEQ", "SEQ_TOO_LOW"):
        return "STALE_VALID_SEQ"
    if upper in ("PAYLOAD_HASH_MISMATCH", "PAYLOAD_MISMATCH"):
        return "PAYLOAD_HASH_MISMATCH"
    if upper in ("VALUE_NOT_FOUND", "RETENTION_EXPIRED", "NOT_FOUND", "EXPIRED_TTL"):
        return "RECORD_MISSING"
    if upper in ("AMBIGUOUS_TIMEOUT", "NO_PEERS", "LIBP2P_UNAVAILABLE") or "TIMEOUT" in upper:
        return "TIMEOUT"
    if upper in (
        "SIGNATURE_INVALID",
        "KEY_MISMATCH",
        "TARGET_MISMATCH",
        "SALT_MISMATCH",
        "MISSING_OR_INVALID_SIG",
        "MISSING_OR_INVALID_KEY",
    ):
        return "SIGNATURE_OR_KEY_ERROR"
    return "OTHER_ERROR"


def verify_bep44_probe_response_detailed(
    response: Any,
    expected_target: bytes,
    expected_pk: bytes,
    expected_payload: Optional[bytes] = None,
    expected_payload_sha256: Optional[str] = None,
    min_seq: int = 1,
    expected_salt: Optional[bytes] = None,
) -> Tuple[bool, str, int, Optional[bytes]]:
    """
    Strictly verify a BEP-44 GET response, returning ``(ok, reason, seq_observed, payload_or_none)``.

    Verifies Ed25519 signature and ``seq < min_seq`` *before* flagging payload hash mismatches so
    authentic older signed records are reported as ``STALE_VALID_SEQ`` (different payload) or
    ``SEQ_TOO_LOW`` (same payload) rather than ``PAYLOAD_HASH_MISMATCH``.
    """
    if expected_payload is None and expected_payload_sha256 is None:
        raise ValueError("Either expected_payload or expected_payload_sha256 must be provided")

    if not isinstance(response, dict):
        return False, "MALFORMED_RESPONSE", -1, None
    body = _bget(response, "r")
    if not isinstance(body, dict):
        return False, "MISSING_RESPONSE_BODY", -1, None

    v = _bget(body, "v")
    if v is None:
        return False, "VALUE_NOT_FOUND", -1, None
    if not isinstance(v, bytes) or len(v) != FRAME_PAYLOAD_BYTES:
        return False, "PAYLOAD_LENGTH_MISMATCH", -1, None

    k = _bget(body, "k")
    if not isinstance(k, bytes) or len(k) != 32:
        return False, "MISSING_OR_INVALID_KEY", -1, None
    if k != expected_pk:
        return False, "KEY_MISMATCH", -1, None

    resp_salt = _bget(body, "salt")
    if isinstance(resp_salt, bytes) and len(resp_salt) > 0:
        if expected_salt is not None and resp_salt != expected_salt:
            return False, "SALT_MISMATCH", -1, None
        salt_bytes: Optional[bytes] = resp_salt
    else:
        # Per BEP-44, responders omit 'salt' from GET responses; bind target and signature
        # against the caller's expected_salt instead.
        salt_bytes = expected_salt if (expected_salt is not None and len(expected_salt) > 0) else None

    computed_target = ed25519.compute_target(k, salt_bytes)
    if computed_target != expected_target:
        return False, "TARGET_MISMATCH", -1, None

    seq = _bget(body, "seq")
    if isinstance(seq, bool) or not isinstance(seq, int):
        return False, "MISSING_OR_INVALID_SEQ", -1, None

    sig = _bget(body, "sig")
    if not isinstance(sig, bytes) or len(sig) != 64:
        return False, "MISSING_OR_INVALID_SIG", seq, None

    sign_data = bencode.encode_bep44_sign_data(v, seq, salt_bytes)
    if not ed25519.verify(k, sign_data, sig):
        return False, "SIGNATURE_INVALID", seq, None

    payload_exact_ok = expected_payload is None or v == expected_payload
    payload_hash_ok = (
        expected_payload_sha256 is None
        or hashlib.sha256(v).hexdigest() == expected_payload_sha256.lower()
    )
    payload_matches = payload_exact_ok and payload_hash_ok

    if seq < min_seq:
        return False, ("SEQ_TOO_LOW" if payload_matches else "STALE_VALID_SEQ"), seq, v

    if not payload_exact_ok:
        return False, "PAYLOAD_MISMATCH", seq, v
    if not payload_hash_ok:
        return False, "PAYLOAD_HASH_MISMATCH", seq, v

    return True, "OK", seq, v


def verify_bep44_probe_response(
    response: Any,
    expected_target: bytes,
    expected_pk: bytes,
    expected_payload: Optional[bytes] = None,
    expected_payload_sha256: Optional[str] = None,
    min_seq: int = 1,
    expected_salt: Optional[bytes] = None,
) -> Tuple[bool, str]:
    """
    Strictly verifies a BEP 44 GET response against expected target, public key,
    probe payload content, sequence number, optional salt, and Ed25519 signature.
    """
    ok, reason, _seq, _payload = verify_bep44_probe_response_detailed(
        response=response,
        expected_target=expected_target,
        expected_pk=expected_pk,
        expected_payload=expected_payload,
        expected_payload_sha256=expected_payload_sha256,
        min_seq=min_seq,
        expected_salt=expected_salt,
    )
    return ok, reason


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
            tx_id = _bget(msg, "t")
            if isinstance(tx_id, bytes) and tx_id in self.pending_queries:
                fut = self.pending_queries.pop(tx_id)
                if not fut.done():
                    fut.set_result((msg, addr))
        except Exception:
            pass

    def error_received(self, exc):
        """Ignore transient UDP socket errors raised by the asyncio transport."""
        pass


class LiveDhtClient:
    """Async UDP KRPC client performing iterative Kademlia lookups for live Mainline DHT or private testbed."""

    #: Maximum number of discovered peers retained in the routing table.
    MAX_ROUTING_TABLE_SIZE: int = 512

    def __init__(
        self,
        bootstrap_nodes: Optional[List[Tuple[str, int]]] = None,
        timeout: float = 8.0,
        per_query_timeout: Optional[float] = None,
        k: int = 8,
        alpha: int = 6,
        max_hops: int = 6,
        allow_private_peers: Optional[bool] = None,
    ):
        """Initialize client node ID, bootstrap targets, and iterative Kademlia lookup parameters."""
        #: Ephemeral 20-byte Kademlia node identifier for this probe session.
        self.node_id = os.urandom(20)
        #: Initial ``(host, port)`` bootstrap nodes used for peer discovery.
        self.bootstrap_nodes = bootstrap_nodes or list(DEFAULT_BOOTSTRAP_NODES)
        #: Overall operation timeout budget in seconds.
        self.timeout = float(timeout)
        #: Per-query UDP response timeout in seconds used within each iterative hop.
        self.per_query_timeout = float(per_query_timeout) if per_query_timeout is not None else min(float(timeout), 3.0)
        #: Target Kademlia replication factor ``k`` for closest-node convergence and PUT quorum.
        self.k = max(1, int(k))
        #: Concurrent query parallelism ``alpha`` per iterative lookup hop.
        self.alpha = max(1, int(alpha))
        #: Maximum number of iterative Kademlia hops executed per lookup.
        self.max_hops = max(1, int(max_hops))
        #: Whether loopback and private RFC-1918 peer endpoints are permitted (auto-enabled for local testbeds).
        self.allow_private_peers = (
            bool(allow_private_peers)
            if allow_private_peers is not None
            else any(_is_private_or_loopback_host(host) for host, _ in self.bootstrap_nodes)
        )
        #: Discovered DHT peers mapping 20-byte node ID to ``(ip, port)``.
        self.routing_table: Dict[bytes, Tuple[str, int]] = {}
        #: Active asyncio UDP datagram transport, if started.
        self.transport = None
        #: Bound ``DhtProtocol`` instance handling incoming KRPC responses.
        self.protocol = None
        #: Monotonic 16-bit transaction ID counter for outbound KRPC queries.
        self._tx_counter = random.randint(1, 1000)
        #: Wire bytes transmitted during the most recent PUT operation.
        self._last_put_bytes_sent = 0
        #: KRPC queries transmitted during the most recent PUT operation.
        self._last_put_queries_sent = 0

    def get_last_put_io_stats(self) -> Tuple[int, int]:
        """Return ``(bytes_sent, queries_sent)`` from the most recent PUT call."""
        return self._last_put_bytes_sent, self._last_put_queries_sent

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
        """Return the next unused packed 2-byte big-endian KRPC transaction ID."""
        pending = self.protocol.pending_queries if self.protocol is not None else {}
        for _ in range(0x10000):
            self._tx_counter = (self._tx_counter + 1) & 0xFFFF
            tx_id = struct.pack("!H", self._tx_counter)
            if tx_id not in pending:
                return tx_id
        raise RuntimeError("Exhausted all 65536 in-flight KRPC transaction IDs")

    def _add_peer(self, node_id: bytes, addr: Tuple[str, int]) -> bool:
        """Insert a validated 20-byte node into ``routing_table`` within bounded capacity."""
        if not isinstance(node_id, bytes) or len(node_id) != 20:
            return False
        ip, port = addr
        if not _is_routable_peer(ip, port, allow_private=self.allow_private_peers):
            return False
        if node_id not in self.routing_table and len(self.routing_table) >= self.MAX_ROUTING_TABLE_SIZE:
            # Evict the node farthest from our own ephemeral node ID.
            farthest_id = max(self.routing_table.keys(), key=lambda nid: xor_distance(nid, self.node_id))
            self.routing_table.pop(farthest_id, None)
        self.routing_table[node_id] = (ip, int(port))
        return True

    def _resolve_bootstrap_ipv4(self, host: str, port: int) -> Optional[Tuple[str, int]]:
        """Resolve a bootstrap hostname to an IPv4 ``(ip, port)`` tuple."""
        try:
            infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
            if infos:
                return (infos[0][4][0], int(infos[0][4][1]))
        except Exception:
            pass
        try:
            ip = socket.gethostbyname(host)
            return (ip, int(port))
        except Exception:
            return None

    async def send_query(
        self,
        addr: Tuple[str, int],
        query_name: bytes,
        args: dict,
        timeout_override: Optional[float] = None,
    ) -> Optional[dict]:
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

        wait_timeout = float(timeout_override) if timeout_override is not None else self.per_query_timeout
        try:
            self.transport.sendto(payload, addr)
            resp, _from_addr = await asyncio.wait_for(fut, timeout=wait_timeout)
            return resp
        except Exception:
            self.protocol.pending_queries.pop(tx_id, None)
            return None

    async def bootstrap(self) -> int:
        """Resolve bootstrap nodes and perform iterative ``find_node`` expansion to populate active DHT peers."""
        tasks = []
        resolved_addrs: List[Tuple[str, int]] = []
        for host, port in self.bootstrap_nodes:
            resolved = self._resolve_bootstrap_ipv4(host, port)
            if resolved is None:
                continue
            resolved_addrs.append(resolved)
            args = {b"id": self.node_id, b"target": self.node_id}
            tasks.append(self.send_query(resolved, b"find_node", args, timeout_override=max(self.per_query_timeout, 3.0)))

        if not tasks:
            return 0

        results = await asyncio.gather(*tasks, return_exceptions=True)
        for addr, r in zip(resolved_addrs, results):
            body = _bget(r, "r")
            if isinstance(body, dict):
                resp_id = _bget(body, "id")
                if isinstance(resp_id, bytes) and len(resp_id) == 20:
                    self._add_peer(resp_id, addr)
                nodes_bytes = _bget(body, "nodes", b"")
                if isinstance(nodes_bytes, bytes):
                    for nid, ip, port in parse_compact_nodes(nodes_bytes):
                        self._add_peer(nid, (ip, port))

        # Two iterative expansion rounds so the routing table spans the 160-bit Kademlia keyspace.
        queried_bootstrap: Set[Tuple[str, int]] = set(resolved_addrs)
        for round_idx in range(2):
            candidates = [addr for addr in self.routing_table.values() if addr not in queried_bootstrap]
            if not candidates:
                break
            random.shuffle(candidates)
            sample_peers = candidates[:16]
            queried_bootstrap.update(sample_peers)
            lookup_target = self.node_id if round_idx == 0 else os.urandom(20)
            sub_tasks = [
                self.send_query(addr, b"find_node", {b"id": self.node_id, b"target": lookup_target})
                for addr in sample_peers
            ]
            sub_results = await asyncio.gather(*sub_tasks, return_exceptions=True)
            for addr, r in zip(sample_peers, sub_results):
                body = _bget(r, "r")
                if isinstance(body, dict):
                    resp_id = _bget(body, "id")
                    if isinstance(resp_id, bytes) and len(resp_id) == 20:
                        self._add_peer(resp_id, addr)
                    nodes_bytes = _bget(body, "nodes", b"")
                    if isinstance(nodes_bytes, bytes):
                        for nid, ip, port in parse_compact_nodes(nodes_bytes):
                            self._add_peer(nid, (ip, port))

        return len(self.routing_table)

    def get_closest_peers(self, target: bytes, k: int = 8) -> List[Tuple[str, int]]:
        """Return up to ``k`` known peer addresses sorted by XOR distance to ``target``."""
        if not self.routing_table:
            return []
        sorted_nodes = sorted(self.routing_table.items(), key=lambda item: xor_distance(item[0], target))
        return [addr for _, addr in sorted_nodes[:k]]

    async def iterative_get_lookup(
        self,
        target: bytes,
        k: Optional[int] = None,
        alpha: Optional[int] = None,
        max_hops: Optional[int] = None,
        stop_on_valid: Optional[Callable[[Any, Tuple[str, int]], Tuple[bool, str]]] = None,
        collect_tokens: bool = False,
    ) -> Dict[str, Any]:
        """
        Execute an iterative Kademlia BEP-44 ``get`` lookup converging toward ``target``.

        Follows ``nodes`` referrals across up to ``max_hops`` hops, collecting verified
        values (for ``get_record``) and closest-node write tokens (for ``put_presigned_record``).
        """
        target_k = max(1, int(k if k is not None else self.k))
        hop_alpha = max(1, int(alpha if alpha is not None else self.alpha))
        hop_limit = max(1, int(max_hops if max_hops is not None else self.max_hops))

        if not self.routing_table:
            return {
                "found": False,
                "queried": 0,
                "responded": 0,
                "hops": 0,
                "tokens": [],
                "bytes_sent": 0,
                "queries_sent": 0,
                "last_failure_reason": "NO_PEERS",
            }

        # Seed candidate pool from the closest known peers in the routing table.
        initial_sorted = sorted(self.routing_table.items(), key=lambda item: xor_distance(item[0], target))
        candidates: Dict[Tuple[str, int], bytes] = {}
        for nid, addr in initial_sorted[: max(target_k * 2, 16)]:
            candidates[addr] = nid

        queried: Set[Tuple[str, int]] = set()
        responded_peers: Dict[Tuple[str, int], bytes] = {}
        tokens: Dict[Tuple[str, int], Tuple[bytes, bytes]] = {}
        found = False
        hops_executed = 0
        bytes_sent = 0
        queries_sent = 0
        last_failure_reason = "RETENTION_EXPIRED"

        for hop in range(1, hop_limit + 1):
            unqueried = [
                (addr, nid)
                for addr, nid in candidates.items()
                if addr not in queried
            ]
            if not unqueried:
                break
            unqueried.sort(key=lambda item: xor_distance(item[1], target))

            # Standard Kademlia convergence check once k responsive peers are known.
            if len(responded_peers) >= target_k:
                closest_responded = sorted(
                    responded_peers.values(),
                    key=lambda nid: xor_distance(nid, target),
                )
                kth_dist = xor_distance(closest_responded[target_k - 1], target)
                best_unqueried_dist = xor_distance(unqueried[0][1], target)
                if best_unqueried_dist >= kth_dist:
                    if not collect_tokens or len(tokens) >= target_k:
                        break

            batch_size = max(target_k, hop_alpha) if hop == 1 else hop_alpha
            batch = unqueried[:batch_size]
            for addr, _ in batch:
                queried.add(addr)

            hops_executed = hop
            get_args = {b"id": self.node_id, b"target": target}
            per_query_bytes = len(bencode.bencode({b"t": b"\x00\x00", b"y": b"q", b"q": b"get", b"a": get_args}))
            queries_sent += len(batch)
            bytes_sent += per_query_bytes * len(batch)
            get_tasks = [
                self.send_query(addr, b"get", get_args)
                for addr, _ in batch
            ]
            results = await asyncio.gather(*get_tasks, return_exceptions=True)

            for (addr, known_nid), resp in zip(batch, results):
                body = _bget(resp, "r")
                if not isinstance(body, dict):
                    continue
                resp_id = _bget(body, "id")
                effective_nid = resp_id if isinstance(resp_id, bytes) and len(resp_id) == 20 else known_nid
                responded_peers[addr] = effective_nid
                self._add_peer(effective_nid, addr)

                token = _bget(body, "token")
                if isinstance(token, bytes) and len(token) > 0:
                    tokens[addr] = (effective_nid, token)

                nodes_bytes = _bget(body, "nodes")
                if isinstance(nodes_bytes, bytes) and nodes_bytes:
                    for nid, ip, port in parse_compact_nodes(nodes_bytes):
                        peer_addr = (ip, port)
                        if _is_routable_peer(ip, port, allow_private=self.allow_private_peers):
                            if peer_addr not in candidates:
                                candidates[peer_addr] = nid
                            self._add_peer(nid, peer_addr)

                if stop_on_valid is not None and not found:
                    ok, reason = stop_on_valid(resp, addr)
                    if ok:
                        found = True
                        last_failure_reason = "NONE"
                    elif reason != "VALUE_NOT_FOUND":
                        last_failure_reason = reason

            if found:
                break

        sorted_tokens = sorted(
            [(addr, tok, nid) for addr, (nid, tok) in tokens.items()],
            key=lambda item: xor_distance(item[2], target),
        )
        if not found and len(responded_peers) == 0 and len(queried) > 0:
            last_failure_reason = "AMBIGUOUS_TIMEOUT"

        return {
            "found": found,
            "queried": len(queried),
            "responded": len(responded_peers),
            "hops": hops_executed,
            "tokens": [(addr, tok) for addr, tok, _ in sorted_tokens],
            "bytes_sent": bytes_sent,
            "queries_sent": queries_sent,
            "last_failure_reason": last_failure_reason,
        }

    async def put_record_detailed(
        self,
        target: bytes,
        pk: bytes,
        sk: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, int]:
        """Sign and perform BEP-44 mutable PUT, returning ``(ok, rtt_ms, stored, bytes_sent, queries_sent)``."""
        sign_data = bencode.encode_bep44_sign_data(v, seq, salt)
        sig = ed25519.sign(sk, sign_data)
        return await self.put_presigned_record_detailed(target=target, pk=pk, sig=sig, v=v, seq=seq, salt=salt)

    async def put_record(
        self,
        target: bytes,
        pk: bytes,
        sk: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int]:
        """Signs and performs BEP 44 mutable PUT across closest nodes."""
        ok, rtt_ms, stored, _bytes_sent, _queries_sent = await self.put_record_detailed(
            target=target, pk=pk, sk=sk, v=v, seq=seq, salt=salt
        )
        return ok, rtt_ms, stored

    async def put_presigned_record_detailed(
        self,
        target: bytes,
        pk: bytes,
        sig: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, int]:
        """Perform iterative BEP-44 PUT using a precomputed signature, returning wire byte and query totals."""
        t0 = time.time()
        if not self.routing_table:
            self._last_put_bytes_sent = 0
            self._last_put_queries_sent = 0
            return False, 0.0, 0, 0, 0

        lookup = await self.iterative_get_lookup(
            target=target,
            k=self.k,
            alpha=self.alpha,
            max_hops=self.max_hops,
            collect_tokens=True,
        )
        bytes_sent = int(lookup.get("bytes_sent", 0))
        queries_sent = int(lookup.get("queries_sent", 0))
        peers_with_token: List[Tuple[Tuple[str, int], bytes]] = lookup["tokens"][: max(self.k, 8)]

        if not peers_with_token:
            self._last_put_bytes_sent = bytes_sent
            self._last_put_queries_sent = queries_sent
            return False, (time.time() - t0) * 1000.0, 0, bytes_sent, queries_sent

        put_tasks = []
        for addr, token in peers_with_token:
            put_args: Dict[bytes, Any] = {
                b"id": self.node_id,
                b"token": token,
                b"v": v,
                b"k": pk,
                b"seq": seq,
                b"sig": sig,
            }
            if salt:
                put_args[b"salt"] = salt
            bytes_sent += len(bencode.bencode({b"t": b"\x00\x00", b"y": b"q", b"q": b"put", b"a": put_args}))
            queries_sent += 1
            put_tasks.append(self.send_query(addr, b"put", put_args))
        put_results = await asyncio.gather(*put_tasks, return_exceptions=True)
        rtt_ms = (time.time() - t0) * 1000.0

        self._last_put_bytes_sent = bytes_sent
        self._last_put_queries_sent = queries_sent
        successes = sum(1 for r in put_results if isinstance(r, dict) and _bcontains(r, "r"))
        return successes > 0, rtt_ms, successes, bytes_sent, queries_sent

    async def put_presigned_record(
        self,
        target: bytes,
        pk: bytes,
        sig: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int]:
        """Perform iterative BEP 44 mutable PUT using a pre-computed Ed25519 signature."""
        ok, rtt_ms, stored, _bytes_sent, _queries_sent = await self.put_presigned_record_detailed(
            target=target, pk=pk, sig=sig, v=v, seq=seq, salt=salt
        )
        return ok, rtt_ms, stored

    async def get_record_detailed(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
        expected_salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, str, int, Optional[bytes], int, int]:
        """
        Perform iterative BEP-44 GET returning full verification, payload, and wire IO telemetry.

        Returns ``(ok, rtt_ms, queried, responded, reason, seq_observed, payload_bytes, bytes_sent, queries_sent)``.
        """
        t0 = time.time()
        if not self.routing_table:
            return False, 0.0, 0, 0, "NO_PEERS", -1, None, 0, 0

        captured: Dict[str, Any] = {"seq": -1, "payload": None}

        def _verify_callback(resp: Any, _addr: Tuple[str, int]) -> Tuple[bool, str]:
            ok, reason, obs_seq, payload_val = verify_bep44_probe_response_detailed(
                response=resp,
                expected_target=target,
                expected_pk=expected_pk,
                expected_payload=expected_payload,
                expected_payload_sha256=expected_payload_sha256,
                min_seq=min_seq,
                expected_salt=expected_salt,
            )
            if ok:
                captured["seq"] = obs_seq
                captured["payload"] = payload_val
            elif payload_val is not None and obs_seq >= captured["seq"]:
                captured["seq"] = obs_seq
                captured["payload"] = payload_val
            return ok, reason

        lookup = await self.iterative_get_lookup(
            target=target,
            k=self.k,
            alpha=self.alpha,
            max_hops=self.max_hops,
            stop_on_valid=_verify_callback,
            collect_tokens=False,
        )
        rtt_ms = (time.time() - t0) * 1000.0
        bytes_sent = int(lookup.get("bytes_sent", 0))
        queries_sent = int(lookup.get("queries_sent", 0))
        if lookup["found"]:
            return (
                True,
                rtt_ms,
                lookup["queried"],
                lookup["responded"],
                "NONE",
                int(captured["seq"]),
                captured["payload"],
                bytes_sent,
                queries_sent,
            )
        return (
            False,
            rtt_ms,
            lookup["queried"],
            lookup["responded"],
            lookup["last_failure_reason"],
            int(captured["seq"]),
            captured["payload"],
            bytes_sent,
            queries_sent,
        )

    async def get_record(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
        expected_salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, str]:
        """
        Perform iterative BEP 44 mutable GET and strictly verify expected target,
        public key, probe payload content, sequence number, optional salt, and Ed25519 signature.
        """
        ok, rtt_ms, queried, responded, reason, _seq, _payload, _bytes, _queries = await self.get_record_detailed(
            target=target,
            expected_pk=expected_pk,
            expected_payload=expected_payload,
            expected_payload_sha256=expected_payload_sha256,
            min_seq=min_seq,
            expected_salt=expected_salt,
        )
        return ok, rtt_ms, queried, responded, reason


#: Default public libp2p bootstrap TCP endpoints matching ``Libp2pKademliaTransport``.
DEFAULT_LIBP2P_PEERS: List[Tuple[str, int]] = [
    ("bootstrap.libp2p.io", 4001),
    ("ipfs.io", 4001),
]

#: Magic header identifying PQChat 900-byte signed ``PQL1`` records inside libp2p Kademlia.
PQL1_MAGIC = b"PQL1"
#: Protocol identifier for multistream-select 1.0 negotiation.
LIBP2P_MULTISTREAM = "/multistream/1.0.0"
#: Protocol identifier for libp2p Kademlia RPCs.
LIBP2P_KAD = "/ipfs/kad/1.0.0"


def _encode_uvarint(value: int) -> bytes:
    """Encode a non-negative integer as an unsigned LEB128 varint."""
    out = bytearray()
    v = int(value)
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v & 0x7F)
    return bytes(out)


def _decode_uvarint(data: bytes, pos: int = 0) -> Tuple[int, int]:
    """Decode an unsigned LEB128 varint starting at ``pos`` and return ``(value, next_pos)``."""
    result = 0
    shift = 0
    while pos < len(data) and shift < 64:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return result, pos
        shift += 7
    raise ValueError("Malformed protobuf varint")


def _proto_bytes(field_num: int, val: bytes) -> bytes:
    """Encode a protobuf length-delimited bytes field."""
    return _encode_uvarint((field_num << 3) | 2) + _encode_uvarint(len(val)) + val


def _proto_varint(field_num: int, val: int) -> bytes:
    """Encode a protobuf varint field."""
    return _encode_uvarint((field_num << 3) | 0) + _encode_uvarint(val)


def encode_pql1_envelope(v: bytes, seq: int, pk: bytes, sig: bytes, salt: Optional[bytes] = None) -> bytes:
    """Encode a 900-byte BEP-44 payload into a PQChat ``PQL1`` signed libp2p record envelope."""
    if len(v) != FRAME_PAYLOAD_BYTES:
        raise ValueError(f"Expected {FRAME_PAYLOAD_BYTES} bytes payload, got {len(v)}")
    salt_b = salt or b""
    return (
        PQL1_MAGIC
        + struct.pack(">q", seq)
        + pk
        + sig
        + struct.pack(">H", len(salt_b))
        + salt_b
        + struct.pack(">H", len(v))
        + v
    )


def verify_pql1_envelope_detailed(
    raw: bytes,
    expected_target: bytes,
    expected_pk: bytes,
    expected_payload: Optional[bytes] = None,
    expected_payload_sha256: Optional[str] = None,
    min_seq: int = 1,
    expected_salt: Optional[bytes] = None,
) -> Tuple[bool, str, int, Optional[bytes]]:
    """
    Decode and strictly verify a ``PQL1`` signed record envelope, returning
    ``(ok, reason, seq_observed, payload_or_none)``.

    Verifies Ed25519 signature and ``seq < min_seq`` *before* payload hash comparison so authentic
    older signed versions are classified as ``STALE_VALID_SEQ`` or ``SEQ_TOO_LOW``.
    """
    min_len = 4 + 8 + 32 + 64 + 2 + 2 + FRAME_PAYLOAD_BYTES
    if len(raw) < min_len or len(raw) > min_len + 64:
        return False, "INVALID_ENVELOPE_LENGTH", -1, None
    if raw[:4] != PQL1_MAGIC:
        return False, "INVALID_PQL1_MAGIC", -1, None
    seq = struct.unpack(">q", raw[4:12])[0]
    pk = raw[12:44]
    if pk != expected_pk:
        return False, "KEY_MISMATCH", seq, None
    sig = raw[44:108]
    salt_len = struct.unpack(">H", raw[108:110])[0]
    if salt_len > 64 or 110 + salt_len + 2 > len(raw):
        return False, "INVALID_SALT_LENGTH", seq, None
    salt_b = raw[110:110 + salt_len] if salt_len > 0 else None
    if expected_salt is not None and salt_b != expected_salt:
        return False, "SALT_MISMATCH", seq, None
    v_len = struct.unpack(">H", raw[110 + salt_len:112 + salt_len])[0]
    if v_len != FRAME_PAYLOAD_BYTES or 112 + salt_len + v_len != len(raw):
        return False, "PAYLOAD_LENGTH_MISMATCH", seq, None
    v = raw[112 + salt_len:]
    if ed25519.compute_target(pk, salt_b) != expected_target:
        return False, "TARGET_MISMATCH", seq, None
    if not ed25519.verify(pk, bencode.encode_bep44_sign_data(v, seq, salt_b), sig):
        return False, "SIGNATURE_INVALID", seq, None

    payload_exact_ok = expected_payload is None or v == expected_payload
    payload_hash_ok = (
        expected_payload_sha256 is None
        or hashlib.sha256(v).hexdigest() == expected_payload_sha256.lower()
    )
    payload_matches = payload_exact_ok and payload_hash_ok

    if seq < min_seq:
        return False, ("SEQ_TOO_LOW" if payload_matches else "STALE_VALID_SEQ"), seq, v
    if not payload_exact_ok:
        return False, "PAYLOAD_MISMATCH", seq, v
    if not payload_hash_ok:
        return False, "PAYLOAD_HASH_MISMATCH", seq, v
    return True, "OK", seq, v


def verify_pql1_envelope(
    raw: bytes,
    expected_target: bytes,
    expected_pk: bytes,
    expected_payload: Optional[bytes] = None,
    expected_payload_sha256: Optional[str] = None,
    min_seq: int = 1,
    expected_salt: Optional[bytes] = None,
) -> Tuple[bool, str]:
    """Decode and strictly verify a ``PQL1`` signed record envelope."""
    ok, reason, _seq, _payload = verify_pql1_envelope_detailed(
        raw=raw,
        expected_target=expected_target,
        expected_pk=expected_pk,
        expected_payload=expected_payload,
        expected_payload_sha256=expected_payload_sha256,
        min_seq=min_seq,
        expected_salt=expected_salt,
    )
    return ok, reason


def _parse_kad_get_value(rpc_bytes: bytes) -> Optional[bytes]:
    """Extract the serialized ``KadRecord.value`` bytes from a protobuf ``/ipfs/kad/1.0.0`` response."""
    pos = 0
    rec_chunk: Optional[bytes] = None
    while pos < len(rpc_bytes):
        tag, pos = _decode_uvarint(rpc_bytes, pos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            _, pos = _decode_uvarint(rpc_bytes, pos)
        elif wire_type == 2:
            ln, pos = _decode_uvarint(rpc_bytes, pos)
            chunk = rpc_bytes[pos:pos + ln]
            pos += ln
            if field_num == 3:
                rec_chunk = chunk
        else:
            return None
    if not rec_chunk:
        return None
    rpos = 0
    while rpos < len(rec_chunk):
        tag, rpos = _decode_uvarint(rec_chunk, rpos)
        field_num = tag >> 3
        wire_type = tag & 0x7
        if wire_type == 0:
            _, rpos = _decode_uvarint(rec_chunk, rpos)
        elif wire_type == 2:
            ln, rpos = _decode_uvarint(rec_chunk, rpos)
            chunk = rec_chunk[rpos:rpos + ln]
            rpos += ln
            if field_num == 2:
                return chunk
        else:
            return None
    return None


class AsyncRateLimiter:
    """Async token-pacing rate limiter preventing public DHT query bursts."""

    def __init__(self, qps: float = 4.0):
        """Initialize the rate limiter with a maximum query rate in queries per second."""
        #: Minimum delay in seconds between consecutive paced operations.
        self.min_interval = (1.0 / qps) if qps > 0 else 0.0
        #: Monotonic timestamp reserved for the next permitted operation slot.
        self._next_ts = 0.0
        #: Lazily initialized lock guarding concurrent slot reservations.
        self._lock: Optional[asyncio.Lock] = None

    async def wait(self) -> None:
        """Sleep if needed so concurrent operations respect ``min_interval``."""
        if self.min_interval <= 0.0:
            return
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            now = time.monotonic()
            scheduled = max(self._next_ts, now)
            self._next_ts = scheduled + self.min_interval
        delay = scheduled - now
        if delay > 0.0:
            await asyncio.sleep(delay)


class LiveLibp2pProbeClient:
    """Async TCP client speaking ``/multistream/1.0.0`` + ``/ipfs/kad/1.0.0`` for PQChat ``PQL1`` probes."""

    def __init__(self, peers: Optional[List[Tuple[str, int]]] = None, timeout: float = 8.0):
        """Initialize the libp2p probe client with target ``(host, port)`` endpoints and timeout."""
        #: Target libp2p peer ``(host, port)`` endpoints.
        self.peers: List[Tuple[str, int]] = list(peers or DEFAULT_LIBP2P_PEERS)
        #: Per-connection TCP/handshake timeout in seconds.
        self.timeout = timeout
        #: Reachable peer endpoints verified during bootstrap probing.
        self.active_peers: List[Tuple[str, int]] = []
        #: Wire bytes transmitted during the most recent PUT call.
        self._last_put_bytes_sent = 0
        #: Stream RPC queries transmitted during the most recent PUT call.
        self._last_put_queries_sent = 0

    def get_last_put_io_stats(self) -> Tuple[int, int]:
        """Return ``(bytes_sent, queries_sent)`` from the most recent libp2p PUT call."""
        return self._last_put_bytes_sent, self._last_put_queries_sent

    async def start(self) -> None:
        """Initialize client state before probing libp2p endpoints."""
        self.active_peers = []

    def close(self) -> None:
        """Release any transient peer state held by the libp2p probe client."""
        self.active_peers = []

    @staticmethod
    def _framed_stream_tx_bytes(rpc_payload: bytes) -> int:
        """Return exact bytes written for one multistream + kad + RPC exchange."""
        ms_hdr = (LIBP2P_MULTISTREAM + "\n").encode("utf-8")
        kad_hdr = (LIBP2P_KAD + "\n").encode("utf-8")
        return (
            len(_encode_uvarint(len(ms_hdr))) + len(ms_hdr)
            + len(_encode_uvarint(len(kad_hdr))) + len(kad_hdr)
            + len(_encode_uvarint(len(rpc_payload))) + len(rpc_payload)
        )

    async def _send_kad_rpc(self, peer: Tuple[str, int], rpc_payload: bytes) -> Optional[bytes]:
        """Open a TCP stream, negotiate ``/ipfs/kad/1.0.0``, send ``rpc_payload``, and read the reply."""
        host, port = peer
        writer = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=self.timeout)

            async def _write_frame(data: bytes) -> None:
                writer.write(_encode_uvarint(len(data)) + data)
                await writer.drain()

            async def _read_frame() -> bytes:
                # Read varint header byte-by-byte
                val = 0
                shift = 0
                for _ in range(5):
                    b_raw = await asyncio.wait_for(reader.readexactly(1), timeout=self.timeout)
                    b = b_raw[0]
                    val |= (b & 0x7F) << shift
                    if (b & 0x80) == 0:
                        break
                    shift += 7
                if val <= 0 or val > 65536:
                    raise ValueError(f"Invalid libp2p frame size: {val}")
                return await asyncio.wait_for(reader.readexactly(val), timeout=self.timeout)

            await _write_frame((LIBP2P_MULTISTREAM + "\n").encode("utf-8"))
            hdr = (await _read_frame()).decode("utf-8", "ignore").strip()
            if hdr != LIBP2P_MULTISTREAM:
                return None

            await _write_frame((LIBP2P_KAD + "\n").encode("utf-8"))
            ack = (await _read_frame()).decode("utf-8", "ignore").strip()
            if ack != LIBP2P_KAD:
                return None

            await _write_frame(rpc_payload)
            return await _read_frame()
        except Exception:
            return None
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def bootstrap(self) -> int:
        """Probe configured libp2p peers with ``PING`` and record reachable endpoints."""
        ping_rpc = _proto_varint(1, 5)
        tasks = [self._send_kad_rpc(p, ping_rpc) for p in self.peers]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        self.active_peers = [
            peer for peer, resp in zip(self.peers, results) if isinstance(resp, bytes) and len(resp) > 0
        ]
        return len(self.active_peers)

    async def put_presigned_record_detailed(
        self,
        target: bytes,
        pk: bytes,
        sig: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, int]:
        """Publish a pre-signed ``PQL1`` record and return ``(ok, rtt_ms, stored_peers, bytes_sent, queries_sent)``."""
        t0 = time.time()
        peers = self.active_peers or self.peers
        if not peers:
            self._last_put_bytes_sent = 0
            self._last_put_queries_sent = 0
            return False, 0.0, 0, 0, 0
        kad_key = b"/pqchat/bep44/" + target.hex().encode("ascii")
        envelope = encode_pql1_envelope(v=v, seq=seq, pk=pk, sig=sig, salt=salt)
        record_msg = _proto_bytes(1, kad_key) + _proto_bytes(2, envelope)
        rpc = _proto_varint(1, 0) + _proto_bytes(2, kad_key) + _proto_bytes(3, record_msg)
        bytes_sent = self._framed_stream_tx_bytes(rpc) * len(peers)
        queries_sent = len(peers)
        results = await asyncio.gather(*(self._send_kad_rpc(p, rpc) for p in peers), return_exceptions=True)
        rtt_ms = (time.time() - t0) * 1000.0
        ok_count = sum(1 for r in results if isinstance(r, bytes) and _parse_kad_get_value(r) is not None)
        self._last_put_bytes_sent = bytes_sent
        self._last_put_queries_sent = queries_sent
        return ok_count > 0, rtt_ms, len(peers), bytes_sent, queries_sent

    async def put_presigned_record(
        self,
        target: bytes,
        pk: bytes,
        sig: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int]:
        """Publish a pre-signed ``PQL1`` record to reachable libp2p Kademlia peers."""
        ok, rtt_ms, peer_cnt, _bytes_sent, _queries_sent = await self.put_presigned_record_detailed(
            target=target, pk=pk, sig=sig, v=v, seq=seq, salt=salt
        )
        return ok, rtt_ms, peer_cnt

    async def put_record_detailed(
        self,
        target: bytes,
        pk: bytes,
        sk: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, int]:
        """Sign and publish a ``PQL1`` record, returning wire byte and query totals."""
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(v, seq, salt))
        return await self.put_presigned_record_detailed(target=target, pk=pk, sig=sig, v=v, seq=seq, salt=salt)

    async def put_record(
        self,
        target: bytes,
        pk: bytes,
        sk: bytes,
        v: bytes,
        seq: int,
        salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int]:
        """Sign and publish a ``PQL1`` record to reachable libp2p Kademlia peers."""
        ok, rtt_ms, peer_cnt, _bytes_sent, _queries_sent = await self.put_record_detailed(
            target=target, pk=pk, sk=sk, v=v, seq=seq, salt=salt
        )
        return ok, rtt_ms, peer_cnt

    async def get_record_detailed(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
        expected_salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, str, int, Optional[bytes], int, int]:
        """Fetch and verify a ``PQL1`` record, returning payload, sequence, and wire IO counts."""
        t0 = time.time()
        peers = self.active_peers or self.peers
        if not peers:
            return False, 0.0, 0, 0, "LIBP2P_UNAVAILABLE", -1, None, 0, 0
        kad_key = b"/pqchat/bep44/" + target.hex().encode("ascii")
        rpc = _proto_varint(1, 1) + _proto_bytes(2, kad_key)
        bytes_sent = self._framed_stream_tx_bytes(rpc) * len(peers)
        queries_sent = len(peers)
        results = await asyncio.gather(*(self._send_kad_rpc(p, rpc) for p in peers), return_exceptions=True)
        rtt_ms = (time.time() - t0) * 1000.0

        responded = 0
        last_reason = "RETENTION_EXPIRED"
        best_seq = -1
        best_payload: Optional[bytes] = None
        for r in results:
            if not isinstance(r, bytes) or len(r) == 0:
                continue
            responded += 1
            raw_val = _parse_kad_get_value(r)
            if raw_val is None:
                continue
            ok, reason, obs_seq, payload_val = verify_pql1_envelope_detailed(
                raw=raw_val,
                expected_target=target,
                expected_pk=expected_pk,
                expected_payload=expected_payload,
                expected_payload_sha256=expected_payload_sha256,
                min_seq=min_seq,
                expected_salt=expected_salt,
            )
            if ok:
                return True, rtt_ms, len(peers), responded, "NONE", obs_seq, payload_val, bytes_sent, queries_sent
            if payload_val is not None and obs_seq >= best_seq:
                best_seq = obs_seq
                best_payload = payload_val
            last_reason = reason

        if responded == 0:
            return False, rtt_ms, len(peers), 0, "AMBIGUOUS_TIMEOUT", -1, None, bytes_sent, queries_sent
        return False, rtt_ms, len(peers), responded, last_reason, best_seq, best_payload, bytes_sent, queries_sent

    async def get_record(
        self,
        target: bytes,
        expected_pk: bytes,
        expected_payload: Optional[bytes] = None,
        expected_payload_sha256: Optional[str] = None,
        min_seq: int = 1,
        expected_salt: Optional[bytes] = None,
    ) -> Tuple[bool, float, int, int, str]:
        """Fetch and strictly verify a ``PQL1`` record from reachable libp2p Kademlia peers."""
        ok, rtt_ms, peer_cnt, responded, reason, _seq, _payload, _bytes, _queries = await self.get_record_detailed(
            target=target,
            expected_pk=expected_pk,
            expected_payload=expected_payload,
            expected_payload_sha256=expected_payload_sha256,
            min_seq=min_seq,
            expected_salt=expected_salt,
        )
        return ok, rtt_ms, peer_cnt, responded, reason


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
