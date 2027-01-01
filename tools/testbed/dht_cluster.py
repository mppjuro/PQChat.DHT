"""
Isolated DHT Cluster orchestrating 100-300 BEP 5 / BEP 44 compliant nodes.
No connection to public DHT. Fully local Kademlia routing and configurable
adversary/Sybil node fraction with malicious observer logging.
"""

import os
import sys
import json
from ipaddress import IPv4Address
import time
import random
import socket
import asyncio
import hashlib
from collections import deque
from typing import List, Dict, Optional, Tuple, Any

if __package__ is None or __package__ == "":
    sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
    from tools.testbed.dht_node import DhtNode, TelemetryLogger, QueryLogEntry
    from tools.testbed import ed25519
else:
    from .dht_node import DhtNode, TelemetryLogger, QueryLogEntry
    from . import ed25519


#: Supported Byzantine cluster profiles for adversarial DHT emulation.
BYZANTINE_PROFILES: Dict[str, List[str]] = {
    "none": [],
    "lying_storage": ["ack_and_drop", "ack_and_evict_on_get"],
    "tampering_stale": ["data_tampering", "stale_replay", "mitm_flip_sig", "suppress_tombstone"],
    "sybil_eclipse_blackhole": ["sybil_eclipse", "blackhole_routing"],
    "combined_byzantine": [
        "ack_and_drop",
        "ack_and_evict_on_get",
        "data_tampering",
        "stale_replay",
        "blackhole_routing",
        "sybil_eclipse",
    ],
}


class DhtCluster:
    """
    Manages a local network of 10-500 Kademlia DHT nodes.
    Supports configurable size, Sybil/Byzantine fraction, packet loss, NAT expiry,
    churn restarts, and deterministic random seeding.
    """

    def __init__(
        self,
        num_nodes: int = 150,
        sybil_fraction: float = 0.0,
        base_port: int = 30000,
        host: str = "127.0.0.1",
        seed: int = 42,
        byzantine_profile: str = "none",
        byzantine_fraction: float = 0.0,
        packet_loss_rate: float = 0.0,
        restrictive_nat_ttl_ms: Optional[int] = None,
    ):
        """Initializes an isolated DHT cluster and populates Kademlia routing tables."""
        if num_nodes < 10 or num_nodes > 500:
            raise ValueError(f"num_nodes should be between 10 and 500, got {num_nodes}")
        if byzantine_profile not in BYZANTINE_PROFILES:
            raise ValueError(f"Unsupported byzantine_profile: {byzantine_profile}")

        #: Total number of virtual DHT nodes in the cluster.
        self.num_nodes = num_nodes
        #: Fraction of cluster nodes flagged as malicious Sybil observers.
        self.sybil_fraction = sybil_fraction
        #: Starting UDP port assigned to Node 0.
        self.base_port = base_port
        #: Host IPv4 address advertised by cluster nodes.
        self.host = host
        #: Deterministic RNG seed used for node IDs and Sybil/Byzantine selection.
        self.seed = seed
        #: Named Byzantine behavior profile applied across selected non-bootstrap nodes.
        self.byzantine_profile = byzantine_profile
        #: Fraction [0.0, 0.45] of non-bootstrap nodes exhibiting active Byzantine faults.
        self.byzantine_fraction = max(0.0, min(0.45, float(byzantine_fraction)))
        #: Per-packet inbound drop probability [0.0, 0.9] applied on non-bootstrap nodes.
        self.packet_loss_rate = max(0.0, min(0.9, float(packet_loss_rate)))
        #: Optional restrictive NAT pinhole timeout in milliseconds on cluster nodes.
        self.restrictive_nat_ttl_ms = restrictive_nat_ttl_ms
        #: Seeded random number generator for cluster topology setup.
        self.rng = random.Random(seed)

        #: Shared telemetry logger capturing KRPC queries across nodes.
        self.logger = TelemetryLogger()
        #: Ordered list of virtual DhtNode instances in the cluster.
        self.nodes: List[DhtNode] = []
        #: Lookup map from UDP port number to DhtNode instance.
        self.node_by_port: Dict[int, DhtNode] = {}
        #: Lookup map from 20-byte Node ID to DhtNode instance.
        self.node_by_id: Dict[bytes, DhtNode] = {}

        self._build_cluster()

    def _build_cluster(self):
        """Constructs the nodes with uniform Node ID distribution and Sybil/Byzantine assignment."""
        num_sybils = int(self.num_nodes * self.sybil_fraction)
        sybil_indices = set(self.rng.sample(range(1, self.num_nodes), min(num_sybils, self.num_nodes - 1))) if num_sybils > 0 else set()

        behaviors = BYZANTINE_PROFILES.get(self.byzantine_profile, [])
        byzantine_map: Dict[int, str] = {}
        if behaviors and self.byzantine_fraction > 0.0:
            eligible = [idx for idx in range(1, self.num_nodes)]
            num_byz = min(len(eligible), max(1, int(round(self.num_nodes * self.byzantine_fraction))))
            chosen = self.rng.sample(eligible, num_byz)
            for pos, idx in enumerate(chosen):
                byzantine_map[idx] = behaviors[pos % len(behaviors)]

        for i in range(self.num_nodes):
            port = self.base_port + i
            # Generate deterministic 20-byte Node ID
            node_id_seed = f"node_seed_{self.seed}_{i}".encode("utf-8")
            node_id = ed25519.compute_target(node_id_seed)

            behavior = byzantine_map.get(i)
            is_malicious = (i in sybil_indices) or (behavior is not None)
            node_loss = self.packet_loss_rate if i != 0 else 0.0
            node_nat = self.restrictive_nat_ttl_ms if i != 0 else None
            node = DhtNode(
                node_id=node_id,
                ip=self.host,
                port=port,
                is_malicious=is_malicious,
                logger=self.logger,
                byzantine_behavior=behavior,
                packet_loss_rate=node_loss,
                restrictive_nat_ttl_ms=node_nat,
                seed=self.seed + i + 1,
            )
            self.nodes.append(node)
            self.node_by_port[port] = node
            self.node_by_id[node_id] = node

        # Form Kademlia routing tables
        self._bootstrap_routing_tables()

    def _bootstrap_routing_tables(self):
        """Populates routing tables across all nodes using Kademlia XOR metric."""
        for i, node in enumerate(self.nodes):
            # Bootstrap into Node 0 and random sample of other nodes
            sample_candidates = [other for j, other in enumerate(self.nodes) if j != i]
            # Ensure Node 0 is known
            if i != 0:
                node.add_peer(self.nodes[0].node_id, self.nodes[0].ip, self.nodes[0].port)

            # Add sample of other peers to populate buckets
            sample_size = min(len(sample_candidates), 24)
            for other in self.rng.sample(sample_candidates, sample_size):
                node.add_peer(other.node_id, other.ip, other.port)

    def get_bootstrap_node(self) -> Tuple[str, int]:
        """Returns the primary bootstrap address (Node 0)."""
        return (self.nodes[0].ip, self.nodes[0].port)

    def get_closest_storage_nodes(self, target: bytes, count: int = 8) -> List[DhtNode]:
        """Returns the count closest nodes in the cluster to target."""
        from .dht_node import xor_distance
        sorted_nodes = sorted(
            self.nodes,
            key=lambda n: xor_distance(n.node_id, target)
        )
        return sorted_nodes[:count]

    def is_target_intercepted_by_sybil(self, target: bytes, k: int = 8) -> Tuple[bool, int]:
        """
        Checks whether at least one malicious Sybil node is among the K closest
        storage nodes for the given target in the cluster.
        Returns (is_intercepted, count_of_sybils_in_k).
        """
        closest = self.get_closest_storage_nodes(target, count=k)
        sybils = [n for n in closest if n.is_malicious]
        return (len(sybils) > 0, len(sybils))

    def process_packet(
        self,
        raw_bytes: bytes,
        dest_port: int,
        sender_ip: str,
        sender_port: int,
        timestamp_ms: int
    ) -> Optional[bytes]:
        """Direct in-process packet dispatch to the target virtual node."""
        node = self.node_by_port.get(dest_port)
        if node is None:
            return None
        return node.handle_krpc_message(
            raw_bytes=raw_bytes,
            sender_ip=sender_ip,
            sender_port=sender_port,
            current_time_ms=timestamp_ms
        )

    def evict_all(self) -> int:
        """Evicts all stored BEP-44 mutable records across every node in the cluster."""
        evicted = 0
        for node in self.nodes:
            evicted += len(node.storage)
            node.storage.clear()
        return evicted

    def churn_restart_nodes(self, fraction: float = 0.2, rng: Optional[random.Random] = None) -> Dict[str, int]:
        """Simulates churn by restarting a random subset of non-bootstrap nodes and clearing their storage."""
        bounded = max(0.0, min(0.9, float(fraction)))
        candidates = self.nodes[1:]
        if not candidates or bounded <= 0.0:
            return {"restarted_nodes": 0, "evicted_records": 0}
        picker = rng or self.rng
        count = max(1, int(round(len(candidates) * bounded)))
        selected = picker.sample(candidates, min(count, len(candidates)))
        evicted = 0
        for node in selected:
            evicted += node.restart(clear_storage=True)
        return {"restarted_nodes": len(selected), "evicted_records": evicted}

    def get_byzantine_stats(self) -> Dict[str, int]:
        """Aggregates Byzantine and fault-simulation counters across all cluster nodes."""
        totals: Dict[str, int] = {
            "byzantine_nodes": sum(1 for n in self.nodes if n.byzantine_behavior is not None),
            "dropped_puts": 0,
            "lying_storage_acks": 0,
            "suppressed_tombstones": 0,
            "stale_replays": 0,
            "tampered_gets": 0,
            "blackhole_responses": 0,
            "sybil_eclipse_responses": 0,
            "packet_loss_drops": 0,
            "nat_expired_drops": 0,
            "restarts": 0,
        }
        for node in self.nodes:
            stats = node.get_fault_stats()
            for key, val in stats.items():
                totals[key] = totals.get(key, 0) + val
        return totals

    def snapshot_storage(self) -> Dict[str, Dict[str, Any]]:
        """Returns a redacted snapshot of currently stored BEP-44 target hashes across cluster nodes."""
        snapshot: Dict[str, Dict[str, Any]] = {}
        for node in self.nodes:
            for target_hex, rec in node.storage.items():
                entry = snapshot.get(target_hex)
                if entry is None:
                    snapshot[target_hex] = {
                        "replicas": 1,
                        "seq": rec.seq,
                        "v_size": len(rec.v),
                        "v_sha256": hashlib.sha256(rec.v).hexdigest(),
                        "k_sha256": hashlib.sha256(rec.k).hexdigest(),
                        "sig_sha256": hashlib.sha256(rec.sig).hexdigest(),
                        "updated_at_ms": rec.updated_at_ms,
                    }
                else:
                    entry["replicas"] += 1
                    if rec.seq > entry["seq"]:
                        entry["seq"] = rec.seq
                        entry["v_size"] = len(rec.v)
                        entry["v_sha256"] = hashlib.sha256(rec.v).hexdigest()
                        entry["k_sha256"] = hashlib.sha256(rec.k).hexdigest()
                        entry["sig_sha256"] = hashlib.sha256(rec.sig).hexdigest()
                    if rec.updated_at_ms > entry["updated_at_ms"]:
                        entry["updated_at_ms"] = rec.updated_at_ms
        return snapshot


class UdpClusterServerProtocol(asyncio.DatagramProtocol):
    """Asyncio UDP protocol for running the DHT cluster as a real network service."""
    def __init__(self, cluster: DhtCluster, port: int, min_delay_ms: float = 0.0, max_delay_ms: float = 0.0):
        """Binds the UDP protocol handler to a cluster instance, listening port, and optional latency bounds."""
        #: Backing DhtCluster that processes incoming KRPC packets.
        self.cluster = cluster
        #: Local UDP port represented by this virtual DHT node socket.
        self.port = port
        #: Minimum simulated reply delay in milliseconds.
        self.min_delay_ms = max(0.0, float(min_delay_ms))
        #: Maximum simulated reply delay in milliseconds.
        self.max_delay_ms = max(self.min_delay_ms, float(max_delay_ms))
        #: Active asyncio datagram transport assigned upon connection_made.
        self.transport = None

    def connection_made(self, transport):
        """Stores the asyncio datagram transport when the UDP endpoint opens."""
        self.transport = transport

    def datagram_received(self, data, addr):
        """Routes incoming KRPC datagrams to the target cluster node and sends any reply."""
        now_ms = int(time.time() * 1000)
        sender_ip, sender_port = addr
        resp_bytes = self.cluster.process_packet(
            raw_bytes=data,
            dest_port=self.port,
            sender_ip=sender_ip,
            sender_port=sender_port,
            timestamp_ms=now_ms
        )
        if resp_bytes and self.transport:
            if self.max_delay_ms > 0.0:
                delay_sec = random.uniform(self.min_delay_ms, self.max_delay_ms) / 1000.0
                loop = asyncio.get_running_loop()
                loop.call_later(delay_sec, lambda b=resp_bytes, a=addr: self.transport and self.transport.sendto(b, a))
            else:
                self.transport.sendto(resp_bytes, addr)


async def _handle_control_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cluster: DhtCluster,
    put_events: deque,
    get_events: deque,
    default_churn_fraction: float = 0.2,
) -> None:
    """Handles loopback HTTP/1.1 control requests for cluster inspection, churn, and eviction."""
    try:
        request_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
        if not request_line:
            return
        parts = request_line.decode("ascii", "ignore").strip().split()
        method = parts[0].upper() if len(parts) >= 1 else ""
        path = parts[1].split("?", 1)[0] if len(parts) >= 2 else ""
        while True:
            header_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            if not header_line or header_line in (b"\r\n", b"\n"):
                break

        now_ms = int(time.time() * 1000)
        if method == "GET" and path == "/status":
            status_code = "200 OK"
            payload = {
                "now_ms": now_ms,
                "stored_targets": cluster.snapshot_storage(),
                "put_events": list(put_events),
                "get_events": list(get_events),
                "byzantine_stats": cluster.get_byzantine_stats(),
            }
        elif method == "POST" and path == "/evict":
            status_code = "200 OK"
            evicted = cluster.evict_all()
            payload = {
                "evicted_records": evicted,
                "evicted_at_ms": now_ms,
            }
        elif method == "POST" and path == "/churn":
            status_code = "200 OK"
            churn_res = cluster.churn_restart_nodes(fraction=default_churn_fraction)
            payload = {
                "restarted_nodes": churn_res["restarted_nodes"],
                "evicted_records": churn_res["evicted_records"],
                "churned_at_ms": now_ms,
            }
        else:
            status_code = "404 Not Found"
            payload = {"error": "not_found"}

        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = (
            f"HTTP/1.1 {status_code}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(headers + body)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


#: Loopback interface addressed by the emulator through its host alias.
DEFAULT_BIND_HOST = "127.0.0.1"


def _bind_address(host: str) -> str:
    """Require one literal IPv4 address so DNS and wildcard aliases cannot widen the bind."""
    if not isinstance(host, str):
        raise ValueError("Expected an IPv4 address")
    address = IPv4Address(host)
    if address.is_unspecified or address.is_multicast or address == IPv4Address("255.255.255.255"):
        raise ValueError("Select one local unicast IPv4 address")
    return str(address)


async def run_cluster_server(
    host: str = DEFAULT_BIND_HOST,
    base_port: int = 30000,
    num_nodes: int = 50,
    advertised_ip: str = "10.0.2.2",
    control_port: int = 0,
    record_ttl_seconds: float = 0.0,
    byzantine_profile: str = "none",
    byzantine_fraction: float = 0.0,
    packet_loss_rate: float = 0.0,
    min_delay_ms: float = 0.0,
    max_delay_ms: float = 0.0,
    churn_interval_seconds: float = 0.0,
    churn_fraction: float = 0.0,
    restrictive_nat_ttl_seconds: float = 0.0,
):
    """Starts an asyncio UDP server exposing all virtual DHT cluster nodes on consecutive ports."""
    host = _bind_address(host)
    nat_ttl_ms = int(restrictive_nat_ttl_seconds * 1000) if restrictive_nat_ttl_seconds > 0 else None
    cluster = DhtCluster(
        num_nodes=num_nodes,
        base_port=base_port,
        host=advertised_ip,
        byzantine_profile=byzantine_profile,
        byzantine_fraction=byzantine_fraction,
        packet_loss_rate=packet_loss_rate,
        restrictive_nat_ttl_ms=nat_ttl_ms,
    )
    # Disable unbounded in-memory query logging in long-running standalone daemon mode
    # and keep cluster routing tables pinned to advertised cluster endpoints (ignore NATed leaf ports)
    cluster.logger = None
    put_events: deque = deque(maxlen=4000)
    get_events: deque = deque(maxlen=4000)
    ttl_ms = int(record_ttl_seconds * 1000) if record_ttl_seconds > 0 else None

    def _on_bep44_event(evt: Dict[str, Any]) -> None:
        kind = evt.get("event")
        if kind == "put":
            put_events.append(evt)
        elif kind == "get_hit":
            get_events.append(evt)

    for node in cluster.nodes:
        node.logger = None
        node.allow_dynamic_peers = False
        if ttl_ms is not None:
            node.record_ttl_ms = ttl_ms
        if control_port > 0:
            node.on_bep44_event = _on_bep44_event

    loop = asyncio.get_running_loop()
    transports = []
    control_server = None
    churn_task = None
    print(
        f"[DHT Cluster] Starting UDP cluster with {num_nodes} nodes on {host}:{base_port}..{base_port+num_nodes-1} "
        f"(advertised: {advertised_ip}, byzantine={byzantine_profile}@{byzantine_fraction:.2f}, loss={packet_loss_rate:.2f})",
        flush=True,
    )
    for node in cluster.nodes:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        except Exception:
            pass
        sock.bind((host, node.port))
        sock.setblocking(False)
        transport, _ = await loop.create_datagram_endpoint(
            lambda p=node.port: UdpClusterServerProtocol(cluster, p, min_delay_ms=min_delay_ms, max_delay_ms=max_delay_ms),
            sock=sock
        )
        transports.append(transport)

    if control_port > 0:
        control_server = await asyncio.start_server(
            lambda r, w: _handle_control_request(r, w, cluster, put_events, get_events, default_churn_fraction=churn_fraction or 0.2),
            host="127.0.0.1",
            port=control_port,
        )
        print(f"[DHT Cluster] Loopback control endpoint listening on 127.0.0.1:{control_port}.", flush=True)

    async def _churn_loop():
        while True:
            await asyncio.sleep(churn_interval_seconds)
            res = cluster.churn_restart_nodes(fraction=churn_fraction)
            print(
                f"[DHT Cluster] Churn cycle restarted {res['restarted_nodes']} nodes, evicted {res['evicted_records']} records.",
                flush=True,
            )

    if churn_interval_seconds > 0 and churn_fraction > 0:
        churn_task = asyncio.create_task(_churn_loop())

    print(f"[DHT Cluster] Primary bootstrap node: {advertised_ip}:{base_port}. Cluster fully operational.", flush=True)
    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        if churn_task is not None:
            churn_task.cancel()
        if control_server is not None:
            control_server.close()
            await control_server.wait_closed()
        for t in transports:
            t.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="BEP 5 / BEP 44 Local DHT Cluster Server")
    parser.add_argument("--host", type=_bind_address, default=DEFAULT_BIND_HOST,
                        help="Local IPv4 interface to bind (default: %(default)s)")
    parser.add_argument("--advertised-ip", default="10.0.2.2", help="Advertised IP in compact node info for emulators")
    parser.add_argument("--base-port", type=int, default=30000, help="Base UDP port")
    parser.add_argument("--nodes", type=int, default=50, help="Number of virtual DHT nodes")
    parser.add_argument("--control-port", type=int, default=0, help="Optional loopback HTTP control port (0 disables)")
    parser.add_argument("--record-ttl-seconds", type=float, default=0.0, help="Optional BEP-44 record TTL in seconds (0 disables)")
    parser.add_argument("--byzantine-profile", default="none", choices=sorted(BYZANTINE_PROFILES.keys()), help="Byzantine node behavior profile")
    parser.add_argument("--byzantine-fraction", type=float, default=0.0, help="Fraction of Byzantine nodes (0.0..0.45)")
    parser.add_argument("--packet-loss", type=float, default=0.0, help="Per-packet inbound drop rate (0.0..0.9)")
    parser.add_argument("--min-delay-ms", type=float, default=0.0, help="Minimum simulated UDP reply delay in ms")
    parser.add_argument("--max-delay-ms", type=float, default=0.0, help="Maximum simulated UDP reply delay in ms")
    parser.add_argument("--churn-interval-seconds", type=float, default=0.0, help="Interval between automated node restart churn cycles")
    parser.add_argument("--churn-fraction", type=float, default=0.0, help="Fraction of nodes restarted per churn cycle")
    parser.add_argument("--restrictive-nat-ttl-seconds", type=float, default=0.0, help="Optional restrictive NAT pinhole timeout in seconds")
    args = parser.parse_args()
    asyncio.run(run_cluster_server(
        args.host,
        args.base_port,
        args.nodes,
        args.advertised_ip,
        control_port=args.control_port,
        record_ttl_seconds=args.record_ttl_seconds,
        byzantine_profile=args.byzantine_profile,
        byzantine_fraction=args.byzantine_fraction,
        packet_loss_rate=args.packet_loss,
        min_delay_ms=args.min_delay_ms,
        max_delay_ms=args.max_delay_ms,
        churn_interval_seconds=args.churn_interval_seconds,
        churn_fraction=args.churn_fraction,
        restrictive_nat_ttl_seconds=args.restrictive_nat_ttl_seconds,
    ))

