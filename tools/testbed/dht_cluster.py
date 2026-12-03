"""
Isolated DHT Cluster orchestrating 100-300 BEP 5 / BEP 44 compliant nodes.
No connection to public DHT. Fully local Kademlia routing and configurable
adversary/Sybil node fraction with malicious observer logging.
"""

import os
import sys
import random
import socket
import asyncio
from typing import List, Dict, Optional, Tuple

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


async def run_cluster_server(host: str = "0.0.0.0", base_port: int = 30000, num_nodes: int = 50, advertised_ip: str = "10.0.2.2"):
    """Starts an asyncio UDP server exposing all virtual DHT cluster nodes on consecutive ports."""
    cluster = DhtCluster(num_nodes=num_nodes, base_port=base_port, host=advertised_ip)
    # Disable unbounded in-memory query logging in long-running standalone daemon mode
    # and keep cluster routing tables pinned to advertised cluster endpoints (ignore NATed leaf ports)
    cluster.logger = None
    for node in cluster.nodes:
        node.logger = None
        node.allow_dynamic_peers = False
    loop = asyncio.get_running_loop()
    transports = []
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
    print(f"[DHT Cluster] Primary bootstrap node: {advertised_ip}:{base_port}. Cluster fully operational.", flush=True)
    try:
        while True:
            await asyncio.sleep(3600)
    finally:
        for t in transports:
            t.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="BEP 5 / BEP 44 Local DHT Cluster Server")
    parser.add_argument("--host", default="0.0.0.0", help="Binding host")
    parser.add_argument("--advertised-ip", default="10.0.2.2", help="Advertised IP in compact node info for emulators")
    parser.add_argument("--base-port", type=int, default=30000, help="Base UDP port")
    parser.add_argument("--nodes", type=int, default=50, help="Number of virtual DHT nodes")
    args = parser.parse_args()
    asyncio.run(run_cluster_server(args.host, args.base_port, args.nodes, args.advertised_ip))

