"""
BEP 5 and BEP 44 compliant Kademlia DHT Node implementation for isolated testbed.
Supports mutable records storage (put/get), token authentication, Ed25519 verification,
Kademlia XOR routing, and malicious observer telemetry logging.
"""

import os
import random
import time
import socket
import hashlib
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple, Any, Set, Callable

from . import bencode
from . import ed25519


def xor_distance(a: bytes, b: bytes) -> bytes:
    """Computes XOR distance between two 20-byte Node IDs / target hashes."""
    if len(a) == len(b):
        return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(len(a), "big")
    return bytes(x ^ y for x, y in zip(a, b))


def compare_distances(d1: bytes, d2: bytes) -> int:
    """Compares two distances: returns -1 if d1 < d2, 1 if d1 > d2, 0 if equal."""
    for b1, b2 in zip(d1, d2):
        if b1 < b2:
            return -1
        elif b1 > b2:
            return 1
    return 0


@dataclass
class DhtPeer:
    """Compact representation of a Kademlia DHT peer endpoint."""

    #: 20-byte Kademlia node identifier.
    node_id: bytes
    #: IPv4 address string of the peer.
    ip: str
    #: UDP port number of the peer.
    port: int
    #: Unix timestamp in seconds when the peer was last observed.
    last_seen: float = 0.0

    def to_compact(self) -> bytes:
        """Serializes to standard BEP 5 compact node info (26 bytes: 20B id + 4B IPv4 + 2B port)."""
        import socket
        ip_bytes = socket.inet_aton(self.ip)
        port_bytes = self.port.to_bytes(2, "big")
        return self.node_id + ip_bytes + port_bytes

    @staticmethod
    def from_compact(data: bytes) -> "DhtPeer":
        """Deserializes a 26-byte BEP 5 compact node entry into a DhtPeer."""
        import socket
        node_id = data[:20]
        ip = socket.inet_ntoa(data[20:24])
        port = int.from_bytes(data[24:26], "big")
        return DhtPeer(node_id=node_id, ip=ip, port=port)


@dataclass
class MutableRecord:
    """BEP 44 mutable item stored by a virtual DHT node."""

    #: Bencoded/raw mutable record value bytes (900 bytes for PQChat frames).
    v: bytes
    #: Monotonic BEP 44 sequence number.
    seq: int
    #: 32-byte Ed25519 public key controlling this slot.
    k: bytes
    #: 64-byte Ed25519 signature over the BEP 44 sign payload.
    sig: bytes
    #: Optional BEP 44 salt bytes used in target derivation.
    salt: Optional[bytes]
    #: Virtual or wall-clock millisecond timestamp when the record was stored.
    updated_at_ms: int


@dataclass
class QueryLogEntry:
    """Structured telemetry record for a KRPC query received by a DHT node."""

    #: Observation timestamp in milliseconds.
    timestamp_ms: int
    #: Source IPv4 address of the querying client.
    client_ip: str
    #: Source UDP port of the querying client.
    client_port: int
    #: Hex-encoded 20-byte node ID of the receiving DHT node.
    node_id_hex: str
    #: UDP port of the receiving DHT node.
    node_port: int
    #: KRPC query method name (ping, find_node, get, or put).
    query_type: str  # "ping", "find_node", "get", "put"
    #: Hex-encoded 20-byte target hash for get/put queries, or empty string.
    target_hex: str  # hex of target if get/put or info_hash, else ""
    #: Raw incoming KRPC UDP packet length in bytes.
    payload_size: int
    #: BEP 44 sequence number for put/get queries, or -1 if inapplicable.
    seq: int
    #: Whether the logging DHT node is flagged as a malicious observer.
    is_malicious: bool
    #: Provenance label for the logged event (MEASURED or SIMULATED).
    data_source: str = "MEASURED"
    #: Hex-encoded 20-byte sender node ID from KRPC args (used only to exclude self token-acquisition GETs).
    client_id: str = ""


class TelemetryLogger:
    """Thread-safe collector for testbed telemetry logs."""
    def __init__(self):
        """Initializes an empty list of logged KRPC query entries."""
        #: Chronological list of captured QueryLogEntry records.
        self.entries: List[QueryLogEntry] = []

    def log(self, entry: QueryLogEntry):
        """Appends a single QueryLogEntry to the telemetry log."""
        self.entries.append(entry)

    def clear(self):
        """Removes all recorded entries from the telemetry log."""
        self.entries.clear()

    def get_entries(self) -> List[QueryLogEntry]:
        """Returns a shallow copy of all recorded QueryLogEntry items."""
        return list(self.entries)


class DhtNode:
    """
    Virtual BEP 5 / BEP 44 DHT node.
    """
    #: Number of closest peers returned and consulted per Kademlia lookup.
    K = 8  # Closest nodes factor per Kademlia specification

    def __init__(
        self,
        node_id: bytes,
        ip: str,
        port: int,
        is_malicious: bool = False,
        logger: Optional[TelemetryLogger] = None,
        byzantine_behavior: Optional[str] = None,
        allow_dynamic_peers: bool = True,
        record_ttl_ms: Optional[int] = None,
        on_bep44_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        packet_loss_rate: float = 0.0,
        restrictive_nat_ttl_ms: Optional[int] = None,
        seed: int = 0
    ):
        """Initializes a virtual BEP 5/BEP 44 DHT node with routing table and mutable storage."""
        #: 20-byte Kademlia identifier of this node.
        self.node_id = node_id
        #: IPv4 address bound to this node.
        self.ip = ip
        #: UDP port number bound to this node.
        self.port = port
        #: Whether this node acts as a malicious/Byzantine observer.
        self.is_malicious = is_malicious
        #: Optional shared TelemetryLogger receiving KRPC query records.
        self.logger = logger
        #: Optional Byzantine attack mode identifier (e.g., ack_and_drop, mitm_flip_v, drop_put).
        self.byzantine_behavior = byzantine_behavior
        #: Whether non-read-only senders are automatically added to the routing table.
        self.allow_dynamic_peers = allow_dynamic_peers
        #: Optional retention TTL in milliseconds before stored mutable records expire.
        self.record_ttl_ms = record_ttl_ms
        #: Optional callback invoked with redacted event dicts for verified BEP-44 get hits and puts.
        self.on_bep44_event = on_bep44_event
        #: Probability [0.0, 1.0] of dropping an incoming KRPC packet to simulate network loss.
        self.packet_loss_rate = max(0.0, min(1.0, float(packet_loss_rate)))
        #: Optional restrictive NAT binding TTL in milliseconds before sender pinholes expire.
        self.restrictive_nat_ttl_ms = restrictive_nat_ttl_ms
        #: Deterministic PRNG used for simulated packet loss decisions.
        self._fault_rng = random.Random(seed or port)

        # Routing table: list of known DhtPeers
        #: Routing table mapping 20-byte peer IDs to DhtPeer records.
        self.peers: Dict[bytes, DhtPeer] = {}

        # BEP 44 Mutable item storage: target_hex -> MutableRecord
        #: BEP 44 mutable item store keyed by hex-encoded target hash.
        self.storage: Dict[str, MutableRecord] = {}

        # Optional set of target hex strings targeted by selective dropping / rekey blocking
        #: Target hex strings selectively dropped when byzantine_behavior is selective_drop_put.
        self.selective_drop_targets: Set[str] = set()
        #: Count of higher-seq tombstone PUTs suppressed by this node.
        self.suppressed_tombstone_count: int = 0
        #: Count of incoming PUT requests dropped by this node.
        self.dropped_put_count: int = 0
        #: Count of lying-storage ACKs or immediate post-PUT evictions performed by this node.
        self.lying_storage_ack_count: int = 0
        #: Count of stale-sequence records served on GET by this node.
        self.stale_replay_served_count: int = 0
        #: Count of tampered payloads served on GET by this node.
        self.tampered_get_served_count: int = 0
        #: Count of blackhole compact node responses returned by this node.
        self.blackhole_routing_responses: int = 0
        #: Count of Sybil/eclipse poisoned routing responses returned by this node.
        self.sybil_eclipse_responses: int = 0
        #: Count of incoming KRPC packets dropped due to simulated packet loss.
        self.packet_loss_drops: int = 0
        #: Count of incoming KRPC packets dropped due to expired restrictive NAT pinhole bindings.
        self.nat_expired_drops: int = 0
        #: Number of simulated node restarts executed on this node.
        self.restart_count: int = 0
        #: When True, this node drops all incoming KRPC packets as temporarily offline.
        self.is_offline: bool = False
        #: Per-sender NAT pinhole last-seen timestamps in milliseconds.
        self.nat_bindings: Dict[Tuple[str, int], int] = {}

    def restart(self, clear_storage: bool = True) -> int:
        """Simulates a node restart/churn event, optionally wiping volatile storage."""
        evicted = len(self.storage) if clear_storage else 0
        if clear_storage:
            self.storage.clear()
        self.nat_bindings.clear()
        self.restart_count += 1
        return evicted

    def get_fault_stats(self) -> Dict[str, int]:
        """Returns accumulated Byzantine and fault-simulation counters for this node."""
        return {
            "dropped_puts": self.dropped_put_count,
            "lying_storage_acks": self.lying_storage_ack_count,
            "suppressed_tombstones": self.suppressed_tombstone_count,
            "stale_replays": self.stale_replay_served_count,
            "tampered_gets": self.tampered_get_served_count,
            "blackhole_responses": self.blackhole_routing_responses,
            "sybil_eclipse_responses": self.sybil_eclipse_responses,
            "packet_loss_drops": self.packet_loss_drops,
            "nat_expired_drops": self.nat_expired_drops,
            "restarts": self.restart_count,
        }

    @staticmethod
    def is_valid_peer_endpoint(
        peer: DhtPeer,
        self_node_id: Optional[bytes] = None
    ) -> bool:
        """Validates peer node_id and IPv4 endpoint against bogon/self/port-0 poisoning."""
        if len(peer.node_id) != 20 or peer.node_id == b"\x00" * 20:
            return False
        if self_node_id is not None and peer.node_id == self_node_id:
            return False
        if not (1 <= peer.port <= 65535):
            return False
        try:
            octets = [int(part) for part in peer.ip.split(".")]
        except ValueError:
            return False
        if len(octets) != 4 or any(o < 0 or o > 255 for o in octets):
            return False
        # Reject 0.0.0.0/8 (unspecified), 169.254.0.0/16 (link-local), 224.0.0.0/4 (multicast)
        if octets[0] == 0:
            return False
        if octets[0] == 169 and octets[1] == 254:
            return False
        if octets[0] >= 224:
            return False
        return True

    @classmethod
    def sanitize_compact_nodes(
        cls,
        compact_bytes: bytes,
        max_per_subnet: int = 2,
        self_node_id: Optional[bytes] = None
    ) -> List[DhtPeer]:
        """Parses compact BEP 5 nodes while stripping bogons and enforcing /24 subnet caps."""
        clean_peers: List[DhtPeer] = []
        subnet_counts: Dict[str, int] = {}
        usable_len = (len(compact_bytes) // 26) * 26
        for offset in range(0, usable_len, 26):
            peer = DhtPeer.from_compact(compact_bytes[offset:offset + 26])
            if not cls.is_valid_peer_endpoint(peer, self_node_id=self_node_id):
                continue
            parts = peer.ip.split(".")
            subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
            cnt = subnet_counts.get(subnet, 0)
            if cnt >= max_per_subnet:
                continue
            subnet_counts[subnet] = cnt + 1
            clean_peers.append(peer)
        return clean_peers

    def _build_poisoned_compact_nodes(self, target: bytes) -> bytes:
        """Builds fabricated XOR-close /24 Sybil + bogon compact node entries."""
        entries: List[bytes] = []
        # Bogon / invalid endpoints designed to corrupt naive routing tables
        entries.append(DhtPeer(b"\x00" * 20, "0.0.0.0", 0).to_compact())
        entries.append(DhtPeer(target, "224.0.0.1", 6881).to_compact())
        entries.append(DhtPeer(target[:19] + b"\x02", "169.254.1.10", 6882).to_compact())
        # Concentrated single-/24 Sybil subtree extremely close in XOR distance
        for idx in range(1, 13):
            poison_id = bytearray(target)
            poison_id[19] ^= idx
            entries.append(DhtPeer(bytes(poison_id), f"185.220.101.{10 + idx}", 7000 + idx).to_compact())
        return b"".join(entries)

    def _build_blackhole_compact_nodes(self, target: bytes) -> bytes:
        """Builds unreachable RFC 5737 blackhole endpoints with XOR-close node IDs."""
        entries: List[bytes] = []
        for idx in range(1, 9):
            bh_id = bytearray(target)
            bh_id[19] ^= (idx + 32)
            entries.append(DhtPeer(bytes(bh_id), f"203.0.113.{10 + idx}", 59100 + idx).to_compact())
        return b"".join(entries)

    def add_peer(self, peer_id: bytes, ip: str, port: int):
        """Inserts or refreshes a peer in the node's routing table."""
        if peer_id == self.node_id:
            return
        self.peers[peer_id] = DhtPeer(node_id=peer_id, ip=ip, port=port, last_seen=time.time())

    def find_closest_nodes(self, target: bytes, count: int = 8) -> List[DhtPeer]:
        """Finds closest known peers sorted by XOR distance to target."""
        sorted_peers = sorted(
            self.peers.values(),
            key=lambda p: xor_distance(p.node_id, target)
        )
        return sorted_peers[:count]

    def _generate_token(self, sender_ip: str) -> bytes:
        """Generates an 8-byte write token bound to sender IP and local Node ID."""
        h = hashlib.sha1(sender_ip.encode("ascii") + self.node_id).digest()
        return h[:8]

    def _validate_token(self, token: bytes, sender_ip: str) -> bool:
        """Checks whether a BEP 44 write token matches the expected token for sender_ip."""
        expected = self._generate_token(sender_ip)
        return token == expected

    def _prune_expired(self, current_time_ms: int) -> int:
        """Evicts stored BEP-44 mutable records whose age exceeds record_ttl_ms."""
        if self.record_ttl_ms is None:
            return 0
        expired_keys = [
            key
            for key, rec in self.storage.items()
            if (current_time_ms - rec.updated_at_ms) > self.record_ttl_ms
        ]
        for key in expired_keys:
            del self.storage[key]
        return len(expired_keys)

    def handle_krpc_message(
        self,
        raw_bytes: bytes,
        sender_ip: str,
        sender_port: int,
        current_time_ms: int
    ) -> Optional[bytes]:
        """
        Parses incoming KRPC UDP packet, updates routing table, processes query,
        logs event if malicious observer, and returns response bencoded bytes.
        """
        if self.is_offline:
            return None
        if self.packet_loss_rate > 0.0 and self._fault_rng.random() < self.packet_loss_rate:
            self.packet_loss_drops += 1
            return None

        try:
            msg = bencode.bdecode(raw_bytes)
        except Exception:
            return None

        if not isinstance(msg, dict):
            return None

        tx_id = msg.get("t")
        msg_type = msg.get("y")

        if msg_type == b"q" or msg_type == "q":
            q_method = msg.get("q")
            if isinstance(q_method, bytes):
                q_method = q_method.decode("utf-8", "ignore")

            if self.restrictive_nat_ttl_ms is not None:
                binding_key = (sender_ip, sender_port)
                last_bound = self.nat_bindings.get(binding_key)
                if q_method == "ping" or last_bound is None:
                    self.nat_bindings[binding_key] = current_time_ms
                elif (current_time_ms - last_bound) > self.restrictive_nat_ttl_ms:
                    del self.nat_bindings[binding_key]
                    self.nat_expired_drops += 1
                    return None
                else:
                    self.nat_bindings[binding_key] = current_time_ms

            args = msg.get("a", {})
            if not isinstance(args, dict):
                args = {}

            # Update routing table with sender's announced node ID (BEP 43: never add read-only leaf nodes)
            is_read_only = msg.get("ro") == 1
            sender_node_id = args.get("id")
            if (
                self.allow_dynamic_peers
                and not is_read_only
                and isinstance(sender_node_id, bytes)
                and len(sender_node_id) == 20
            ):
                self.add_peer(sender_node_id, sender_ip, sender_port)

            target_hex = ""
            payload_size = len(raw_bytes)
            seq_val = -1

            resp_data: Dict[str, Any] = {"id": self.node_id}

            if q_method == "ping":
                # BEP 5 ping response: {"id": node_id}
                pass

            elif q_method == "find_node":
                # BEP 5 find_node response: {"id": node_id, "nodes": compact_nodes}
                target = args.get("target")
                if isinstance(target, bytes) and len(target) == 20:
                    target_hex = target.hex()
                    if self.byzantine_behavior in ("poison_routing_table", "sybil_eclipse"):
                        self.sybil_eclipse_responses += 1
                        resp_data["nodes"] = self._build_poisoned_compact_nodes(target)
                    elif self.byzantine_behavior == "blackhole_routing":
                        self.blackhole_routing_responses += 1
                        resp_data["nodes"] = self._build_blackhole_compact_nodes(target)
                    else:
                        closest = self.find_closest_nodes(target, count=self.K)
                        compact_nodes = b"".join(p.to_compact() for p in closest)
                        resp_data["nodes"] = compact_nodes

            elif q_method == "get_peers":
                # BEP 5 / BEP 44 token-harvesting fallback query: {"id": node_id, "token": token, "nodes": compact_nodes}
                info_hash = args.get("info_hash")
                if isinstance(info_hash, bytes) and len(info_hash) == 20:
                    target_hex = info_hash.hex()
                    if self.byzantine_behavior in ("poison_token_and_mitm", "poison_token_oversized"):
                        token = b"\xaa" * 256
                    elif self.byzantine_behavior == "poison_token_empty":
                        token = b""
                    else:
                        token = self._generate_token(sender_ip)
                    resp_data["token"] = token
                    if self.byzantine_behavior in ("poison_routing_table", "sybil_eclipse"):
                        self.sybil_eclipse_responses += 1
                        resp_data["nodes"] = self._build_poisoned_compact_nodes(info_hash)
                    elif self.byzantine_behavior == "blackhole_routing":
                        self.blackhole_routing_responses += 1
                        resp_data["nodes"] = self._build_blackhole_compact_nodes(info_hash)
                    else:
                        closest = self.find_closest_nodes(info_hash, count=self.K)
                        resp_data["nodes"] = b"".join(p.to_compact() for p in closest)

            elif q_method == "sample_infohashes":
                # BEP 51 sample_infohashes query returning stored 20-byte target hashes
                self._prune_expired(current_time_ms)
                target = args.get("target")
                if isinstance(target, bytes) and len(target) == 20:
                    target_hex = target.hex()
                    closest = self.find_closest_nodes(target, count=self.K)
                else:
                    closest = list(self.peers.values())[:self.K]
                resp_data["nodes"] = b"".join(p.to_compact() for p in closest)
                stored_targets = [
                    bytes.fromhex(h)
                    for h in self.storage.keys()
                    if len(h) == 40
                ]
                resp_data["interval"] = 60
                resp_data["num"] = len(stored_targets)
                resp_data["samples"] = b"".join(stored_targets[:20])

            elif q_method == "get":
                # BEP 44 get query
                self._prune_expired(current_time_ms)
                target = args.get("target")
                if isinstance(target, bytes) and len(target) == 20:
                    target_hex = target.hex()
                    if self.byzantine_behavior in ("poison_token_and_mitm", "poison_token_oversized"):
                        token = b"\xaa" * 256
                    elif self.byzantine_behavior == "poison_token_empty":
                        token = b""
                    else:
                        token = self._generate_token(sender_ip)
                    resp_data["token"] = token

                    if self.byzantine_behavior == "withhold_get":
                        # Byzantine Withholding Attack: do not return record
                        resp_data["nodes"] = b""
                    elif self.byzantine_behavior in ("poison_routing_table", "sybil_eclipse"):
                        self.sybil_eclipse_responses += 1
                        resp_data["nodes"] = self._build_poisoned_compact_nodes(target)
                    elif self.byzantine_behavior == "blackhole_routing":
                        self.blackhole_routing_responses += 1
                        resp_data["nodes"] = self._build_blackhole_compact_nodes(target)
                    elif self.byzantine_behavior == "ack_and_evict_on_get" and target_hex in self.storage:
                        # Lying Storage: accepted PUT earlier, now evicts on GET and reports missing
                        del self.storage[target_hex]
                        self.lying_storage_ack_count += 1
                        closest = self.find_closest_nodes(target, count=self.K)
                        resp_data["nodes"] = b"".join(p.to_compact() for p in closest)
                    elif target_hex in self.storage:
                        rec = self.storage[target_hex]
                        v_out = rec.v
                        sig_out: Optional[bytes] = rec.sig
                        k_out = rec.k
                        seq_out = rec.seq
                        salt_out = rec.salt

                        if self.byzantine_behavior in ("mutate_bit_flip", "mitm_flip_v", "poison_token_and_mitm", "data_tampering") and len(v_out) > 0:
                            v_arr = bytearray(v_out)
                            v_arr[0] ^= 0x01
                            v_out = bytes(v_arr)
                            self.tampered_get_served_count += 1
                        elif self.byzantine_behavior == "stale_replay":
                            self.stale_replay_served_count += 1
                        elif self.byzantine_behavior in ("mutate_bad_signature", "mitm_flip_sig") and sig_out and len(sig_out) > 0:
                            sig_arr = bytearray(sig_out)
                            sig_arr[0] ^= 0xFF
                            sig_out = bytes(sig_arr)
                        elif self.byzantine_behavior == "mutate_bad_key" and len(k_out) > 0:
                            k_arr = bytearray(k_out)
                            k_arr[0] ^= 0xFF
                            k_out = bytes(k_arr)
                        elif self.byzantine_behavior == "mitm_flip_seq":
                            seq_out = rec.seq + 1
                        elif self.byzantine_behavior == "mitm_flip_salt":
                            if salt_out and len(salt_out) > 0:
                                s_arr = bytearray(salt_out)
                                s_arr[0] ^= 0x55
                                salt_out = bytes(s_arr)
                            else:
                                salt_out = b"forged_salt"
                        elif self.byzantine_behavior == "mitm_strip_sig":
                            sig_out = None
                        elif self.byzantine_behavior == "mitm_strip_salt":
                            salt_out = None
                        elif self.byzantine_behavior == "mitm_poison_seq_overflow":
                            seq_out = (1 << 63) - 1
                        elif self.byzantine_behavior == "inject_bad_size_0b":
                            v_out = b""
                        elif self.byzantine_behavior == "inject_bad_size_899b":
                            v_out = rec.v[:899]
                        elif self.byzantine_behavior == "inject_bad_size_1000b":
                            v_out = rec.v + b"\x00" * 100

                        resp_data["v"] = v_out
                        resp_data["k"] = k_out
                        if sig_out is not None:
                            resp_data["sig"] = sig_out
                        resp_data["seq"] = seq_out
                        seq_val = seq_out
                        if salt_out:
                            resp_data["salt"] = salt_out
                        if self.on_bep44_event is not None and self.byzantine_behavior is None:
                            self.on_bep44_event({
                                "event": "get_hit",
                                "timestamp_ms": current_time_ms,
                                "node_port": self.port,
                                "sender_node_id": sender_node_id.hex() if isinstance(sender_node_id, bytes) else "",
                                "target_hex": target_hex,
                                "seq": seq_out,
                                "v_size": len(v_out),
                            })
                    else:
                        closest = self.find_closest_nodes(target, count=self.K)
                        compact_nodes = b"".join(p.to_compact() for p in closest)
                        resp_data["nodes"] = compact_nodes

            elif q_method == "put":
                # BEP 44 put query
                self._prune_expired(current_time_ms)
                v = args.get("v")
                k = args.get("k")
                sig = args.get("sig")
                seq = args.get("seq", 0)
                salt = args.get("salt")
                token = args.get("token")

                if (
                    isinstance(v, bytes)
                    and isinstance(k, bytes)
                    and isinstance(sig, bytes)
                    and isinstance(token, bytes)
                    and len(v) <= 1000
                    and len(k) == 32
                    and len(sig) == 64
                ):
                    seq_val = int(seq)
                    salt_bytes = salt if isinstance(salt, bytes) else None
                    target_bytes = ed25519.compute_target(k, salt_bytes)
                    target_hex = target_bytes.hex()

                    is_selective_drop = (
                        self.byzantine_behavior == "selective_drop_put"
                        and (not self.selective_drop_targets or target_hex in self.selective_drop_targets)
                    )
                    # Byzantine Silent Drop / Lying Storage / Rekey Blocking Attack: ACK RPC without storing
                    if self.byzantine_behavior in ("drop_put", "rekey_blocking", "ack_and_drop") or is_selective_drop:
                        self.dropped_put_count += 1
                        if self.byzantine_behavior == "ack_and_drop":
                            self.lying_storage_ack_count += 1
                    # Verify write token (must also be bounded 1..64 bytes)
                    elif 1 <= len(token) <= 64 and self._validate_token(token, sender_ip):
                        # Verify Ed25519 signature
                        sign_data = bencode.encode_bep44_sign_data(v, seq_val, salt_bytes)
                        if ed25519.verify(k, sign_data, sig):
                            # Check seq freshness
                            existing = self.storage.get(target_hex)
                            # Byzantine Tombstone Suppression / Stale Sequence Replay: ignore seq + 1 updates
                            if self.byzantine_behavior in ("suppress_tombstone", "stale_replay") and existing is not None and seq_val > existing.seq:
                                self.suppressed_tombstone_count += 1
                            elif existing is None or seq_val >= existing.seq:
                                self.storage[target_hex] = MutableRecord(
                                    v=v,
                                    seq=seq_val,
                                    k=k,
                                    sig=sig,
                                    salt=salt_bytes,
                                    updated_at_ms=current_time_ms
                                )
                                if self.on_bep44_event is not None:
                                    self.on_bep44_event({
                                        "event": "put",
                                        "timestamp_ms": current_time_ms,
                                        "node_port": self.port,
                                        "sender_node_id": sender_node_id.hex() if isinstance(sender_node_id, bytes) else "",
                                        "target_hex": target_hex,
                                        "seq": seq_val,
                                        "v_size": len(v),
                                        "v_sha256": hashlib.sha256(v).hexdigest(),
                                        "k_sha256": hashlib.sha256(k).hexdigest(),
                                        "sig_sha256": hashlib.sha256(sig).hexdigest(),
                                    })

            # Log event if malicious or observer logging enabled
            if (self.is_malicious or (self.logger is not None)) and self.logger is not None:
                entry = QueryLogEntry(
                    timestamp_ms=current_time_ms,
                    client_ip=sender_ip,
                    client_port=sender_port,
                    node_id_hex=self.node_id.hex(),
                    node_port=self.port,
                    query_type=q_method or "unknown",
                    target_hex=target_hex,
                    payload_size=payload_size,
                    seq=seq_val,
                    is_malicious=self.is_malicious,
                    data_source="SIMULATED" if ed25519.is_fast_mode() else "MEASURED",
                    client_id=sender_node_id.hex() if isinstance(sender_node_id, bytes) else ""
                )
                self.logger.log(entry)

            if self.byzantine_behavior == "corrupt_bencode":
                # Return corrupted/truncated bencode dictionary
                return b"d1:t2:aa1:y1:r1:rd2:id20:MALFORMED_BENCODE_BROKEN"

            resp_packet = {
                "t": tx_id if tx_id is not None else b"aa",
                "y": "r",
                "r": resp_data
            }
            return bencode.bencode(resp_packet)

        return None
