"""
Isolated DHT Cluster orchestrating 100-300 BEP 5 / BEP 44 compliant nodes.
No connection to public DHT. Fully local Kademlia routing and configurable
adversary/Sybil node fraction with malicious observer logging.
"""

import os
import sys
import json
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


class DhtCluster:
    """
    Manages a local network of 100-300 Kademlia DHT nodes.
    Supports configurable size, Sybil fraction, and deterministic random seeding.
    """

    def __init__(
        self,
        num_nodes: int = 150,
        sybil_fraction: float = 0.0,
        base_port: int = 30000,
        host: str = "127.0.0.1",
        seed: int = 42
    ):
        """Initializes an isolated DHT cluster and populates Kademlia routing tables."""
        if num_nodes < 10 or num_nodes > 500:
            raise ValueError(f"num_nodes should be between 10 and 500, got {num_nodes}")

        #: Total number of virtual DHT nodes in the cluster.
        self.num_nodes = num_nodes
        #: Fraction of cluster nodes flagged as malicious Sybil observers.
        self.sybil_fraction = sybil_fraction
        #: Starting UDP port assigned to Node 0.
        self.base_port = base_port
        #: Host IPv4 address advertised by cluster nodes.
        self.host = host
        #: Deterministic RNG seed used for node IDs and Sybil selection.
        self.seed = seed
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
        """Constructs the nodes with uniform Node ID distribution and Sybil assignment."""
        num_sybils = int(self.num_nodes * self.sybil_fraction)
        sybil_indices = set(self.rng.sample(range(self.num_nodes), num_sybils)) if num_sybils > 0 else set()

        for i in range(self.num_nodes):
            port = self.base_port + i
            # Generate deterministic 20-byte Node ID
            node_id_seed = f"node_seed_{self.seed}_{i}".encode("utf-8")
            node_id = ed25519.compute_target(node_id_seed)

            is_malicious = (i in sybil_indices)
            node = DhtNode(
                node_id=node_id,
                ip=self.host,
                port=port,
                is_malicious=is_malicious,
                logger=self.logger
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
    def __init__(self, cluster: DhtCluster, port: int):
        """Binds the UDP protocol handler to a cluster instance and listening port."""
        #: Backing DhtCluster that processes incoming KRPC packets.
        self.cluster = cluster
        #: Local UDP port represented by this virtual DHT node socket.
        self.port = port
        #: Active asyncio datagram transport assigned upon connection_made.
        self.transport = None

    def connection_made(self, transport):
        """Stores the asyncio datagram transport when the UDP endpoint opens."""
        self.transport = transport

    def datagram_received(self, data, addr):
        """Routes incoming KRPC datagrams to the target cluster node and sends any reply."""
        import time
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
            self.transport.sendto(resp_bytes, addr)


async def _handle_control_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    cluster: DhtCluster,
    put_events: deque,
    get_events: deque,
) -> None:
    """Handles loopback HTTP/1.1 control requests for cluster inspection and eviction."""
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
            }
        elif method == "POST" and path == "/evict":
            status_code = "200 OK"
            evicted = cluster.evict_all()
            payload = {
                "evicted_records": evicted,
                "evicted_at_ms": now_ms,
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


async def run_cluster_server(
    host: str = "0.0.0.0",
    base_port: int = 30000,
    num_nodes: int = 50,
    advertised_ip: str = "10.0.2.2",
    control_port: int = 0,
    record_ttl_seconds: float = 0.0,
):
    """Starts an asyncio UDP server exposing all virtual DHT cluster nodes on consecutive ports."""
    cluster = DhtCluster(num_nodes=num_nodes, base_port=base_port, host=advertised_ip)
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
    print(f"[DHT Cluster] Starting UDP cluster with {num_nodes} nodes on {host}:{base_port}..{base_port+num_nodes-1} (advertised: {advertised_ip})", flush=True)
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
            lambda p=node.port: UdpClusterServerProtocol(cluster, p),
            sock=sock
        )
        transports.append(transport)

    if control_port > 0:
        control_server = await asyncio.start_server(
            lambda r, w: _handle_control_request(r, w, cluster, put_events, get_events),
            host="127.0.0.1",
            port=control_port,
        )
        print(f"[DHT Cluster] Loopback control endpoint listening on 127.0.0.1:{control_port}.", flush=True)

    print(f"[DHT Cluster] Primary bootstrap node: {advertised_ip}:{base_port}. Cluster fully operational.", flush=True)
    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        if control_server is not None:
            control_server.close()
            await control_server.wait_closed()
        for t in transports:
            t.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="BEP 5 / BEP 44 Local DHT Cluster Server")
    parser.add_argument("--host", default="0.0.0.0", help="Binding host")
    parser.add_argument("--advertised-ip", default="10.0.2.2", help="Advertised IP in compact node info for emulators")
    parser.add_argument("--base-port", type=int, default=30000, help="Base UDP port")
    parser.add_argument("--nodes", type=int, default=50, help="Number of virtual DHT nodes")
    parser.add_argument("--control-port", type=int, default=0, help="Optional loopback HTTP control port (0 disables)")
    parser.add_argument("--record-ttl-seconds", type=float, default=0.0, help="Optional BEP-44 record TTL in seconds (0 disables)")
    args = parser.parse_args()
    asyncio.run(run_cluster_server(
        args.host,
        args.base_port,
        args.nodes,
        args.advertised_ip,
        control_port=args.control_port,
        record_ttl_seconds=args.record_ttl_seconds,
    ))

