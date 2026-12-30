#!/usr/bin/env python3
"""Regression tests for tools/dht_harness/dht_retention_cli.py."""

import argparse
import asyncio
import csv
import hashlib
import json
import os
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from tools.dht_harness import dht_retention_cli as cli
from tools.testbed import bencode, ed25519


class TestDhtRetentionCli(unittest.TestCase):
    """Covers data_source preservation, unavailability handling, probe verification, and seed hygiene."""

    def test_regression_simulated_mock_cluster_row_preserves_data_source(self):
        """Regression: append_csv_telemetry must write SIMULATED,MOCK_CLUSTER, never MEASURED,MOCK_CLUSTER."""
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "retention.csv")
            cli.append_csv_telemetry(
                csv_path,
                [
                    {
                        "measurement_id": 1,
                        "timestamp_epoch_ms": 1796099435858,
                        "data_source": "SIMULATED",
                        "network_environment": "MOCK_CLUSTER",
                        "operation": "INITIAL_PUT",
                        "rtt_put_ms": 82.5,
                        "rtt_get_ms": 0.0,
                        "rtt_total_ms": 82.5,
                        "delivery_success": True,
                        "retransmissions": 0,
                        "retention_hours": 0.0,
                        "republish_enabled": False,
                        "nodes_queried": 8,
                        "nodes_responded": 8,
                        "error_code": "NONE",
                    }
                ],
            )
            with open(csv_path, "r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["data_source"], "SIMULATED")
            self.assertEqual(rows[0]["network_environment"], "MOCK_CLUSTER")

    def test_inconsistent_mock_cluster_data_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = os.path.join(tmpdir, "retention.csv")
            with self.assertRaises(ValueError):
                cli.append_csv_telemetry(
                    csv_path,
                    [
                        {
                            "measurement_id": 1,
                            "data_source": "LIVE",
                            "network_environment": "MOCK_CLUSTER",
                        }
                    ],
                )
            with self.assertRaises(ValueError):
                cli.append_csv_telemetry(
                    csv_path,
                    [
                        {
                            "measurement_id": 2,
                            "data_source": "MEASURED",
                            "network_environment": "MOCK_CLUSTER",
                        }
                    ],
                )

    def test_resolve_execution_env_separates_live_testbed_simulated(self):
        live_args = argparse.Namespace(env="live", mock=False, bootstrap=None)
        self.assertEqual(cli.resolve_execution_env(live_args)[:2], ("LIVE", "LIVE_DHT"))

        tb_args = argparse.Namespace(env=None, mock=False, bootstrap="127.0.0.1:7001")
        self.assertEqual(cli.resolve_execution_env(tb_args)[:2], ("TESTBED", "PRIVATE_TESTBED"))

        sim_args = argparse.Namespace(env=None, mock=True, bootstrap=None)
        self.assertEqual(cli.resolve_execution_env(sim_args)[:2], ("SIMULATED", "MOCK_CLUSTER"))

    def test_public_dht_unavailability_records_no_measurement_without_mock_fallback(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = os.path.join(tmpdir, "dht_state.json")
            csv_path = os.path.join(tmpdir, "retention.csv")
            args = argparse.Namespace(
                mode="publish",
                env="live",
                mock=False,
                bootstrap=None,
                state=state_path,
                private_state=None,
                master_seed_env="DHT_PROBE_MASTER_SEED",
                output=csv_path,
                count=10,
                timeout=1.0,
            )

            with patch.object(cli.LiveDhtClient, "start", new=AsyncMock(return_value=None)), \
                 patch.object(cli.LiveDhtClient, "bootstrap", new=AsyncMock(return_value=0)), \
                 patch.object(cli.LiveDhtClient, "close", return_value=None):
                ok = asyncio.run(cli.run_publish(args))

            self.assertFalse(ok)
            self.assertFalse(os.path.exists(state_path))
            with open(csv_path, "r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["data_source"], "LIVE")
            self.assertEqual(rows[0]["network_environment"], "LIVE_DHT")
            self.assertEqual(rows[0]["delivery_success"], "NO_MEASUREMENT")
            self.assertEqual(rows[0]["error_code"], "PUBLIC_DHT_UNAVAILABLE")

    def test_verify_bep44_probe_response_strict_checks(self):
        seed = os.urandom(32)
        pk, sk = ed25519.generate_keypair(seed)
        target = ed25519.compute_target(pk)
        payload = os.urandom(cli.FRAME_PAYLOAD_BYTES)
        payload_sha = hashlib.sha256(payload).hexdigest()
        seq = 2
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(payload, seq))

        valid_resp = {b"r": {b"v": payload, b"k": pk, b"seq": seq, b"sig": sig}}
        ok, reason = cli.verify_bep44_probe_response(
            valid_resp, target, pk, expected_payload=payload, expected_payload_sha256=payload_sha, min_seq=2
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")

        # Wrong target
        wrong_target = bytes([target[0] ^ 0xFF]) + target[1:]
        ok, reason = cli.verify_bep44_probe_response(
            valid_resp, wrong_target, pk, expected_payload_sha256=payload_sha, min_seq=1
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "TARGET_MISMATCH")

        # Wrong key (even if validly signed by attacker's own key)
        other_pk, other_sk = ed25519.generate_keypair(os.urandom(32))
        other_sig = ed25519.sign(other_sk, bencode.encode_bep44_sign_data(payload, seq))
        wrong_key_resp = {b"r": {b"v": payload, b"k": other_pk, b"seq": seq, b"sig": other_sig}}
        ok, reason = cli.verify_bep44_probe_response(
            wrong_key_resp, target, pk, expected_payload_sha256=payload_sha, min_seq=1
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "KEY_MISMATCH")

        # Tampered payload (even if signed with the right key)
        tampered = bytes([payload[0] ^ 0x01]) + payload[1:]
        tampered_sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(tampered, seq))
        tampered_resp = {b"r": {b"v": tampered, b"k": pk, b"seq": seq, b"sig": tampered_sig}}
        ok, reason = cli.verify_bep44_probe_response(
            tampered_resp, target, pk, expected_payload_sha256=payload_sha, min_seq=1
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "PAYLOAD_HASH_MISMATCH")

        # Downgraded sequence number
        ok, reason = cli.verify_bep44_probe_response(
            valid_resp, target, pk, expected_payload_sha256=payload_sha, min_seq=3
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "SEQ_TOO_LOW")

        # Invalid signature
        bad_sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
        bad_sig_resp = {b"r": {b"v": payload, b"k": pk, b"seq": seq, b"sig": bad_sig}}
        ok, reason = cli.verify_bep44_probe_response(
            bad_sig_resp, target, pk, expected_payload_sha256=payload_sha, min_seq=1
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "SIGNATURE_INVALID")

    def test_simulated_publish_and_retrieve_writes_no_private_seeds_in_public_state(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = os.path.join(tmpdir, "dht_state.json")
            csv_path = os.path.join(tmpdir, "retention.csv")
            args = argparse.Namespace(
                mode="publish",
                env="simulated",
                mock=True,
                bootstrap=None,
                state=state_path,
                private_state=None,
                master_seed_env="TEST_DHT_MASTER_SEED",
                output=csv_path,
                count=6,
                timeout=1.0,
            )
            with patch.dict(os.environ, {"TEST_DHT_MASTER_SEED": "unit-test-secret-seed"}):
                ok = asyncio.run(cli.run_publish(args))
                self.assertTrue(ok)
                with open(state_path, "r", encoding="utf-8") as f:
                    raw_state = f.read()
                self.assertNotIn("seed_hex", raw_state)
                self.assertNotIn("sk_hex", raw_state)
                self.assertNotIn("payload_b64", raw_state)
                state = json.loads(raw_state)
                self.assertEqual(state["data_source"], "SIMULATED")
                self.assertEqual(state["network_environment"], "MOCK_CLUSTER")

                # Retrieve using the same deterministic master seed
                ok_ret = asyncio.run(cli.run_retrieve(args))
                self.assertTrue(ok_ret)

            with open(csv_path, "r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 12)
            for row in rows:
                self.assertEqual(row["data_source"], "SIMULATED")
                self.assertEqual(row["network_environment"], "MOCK_CLUSTER")

    def test_bencode_decoded_str_keys_resolve_protocol_and_verify_probe_response(self):
        """Regression: bencode.bdecode() returns str dict keys; DhtProtocol and verifier must accept them."""
        seed = os.urandom(32)
        pk, sk = ed25519.generate_keypair(seed)
        salt = b"pq-salt-1"
        target_unsalted = ed25519.compute_target(pk)
        target_salted = ed25519.compute_target(pk, salt)
        payload = os.urandom(cli.FRAME_PAYLOAD_BYTES)
        payload_sha = hashlib.sha256(payload).hexdigest()

        sig_unsalted = ed25519.sign(sk, bencode.encode_bep44_sign_data(payload, 1))
        raw_unsalted = bencode.bencode(
            {"t": b"ab", "y": "r", "r": {"id": b"\x11" * 20, "v": payload, "k": pk, "seq": 1, "sig": sig_unsalted}}
        )
        decoded_unsalted = bencode.bdecode(raw_unsalted)
        self.assertIn("r", decoded_unsalted)  # Confirm str keys from bdecode

        # Verify DhtProtocol.datagram_received resolves future on real bencoded KRPC response.
        async def _check_protocol():
            proto = cli.DhtProtocol()
            fut = asyncio.get_running_loop().create_future()
            proto.pending_queries[b"ab"] = fut
            proto.datagram_received(raw_unsalted, ("93.184.216.10", 6881))
            self.assertTrue(fut.done())
            msg, _addr = fut.result()
            return msg

        resolved = asyncio.run(_check_protocol())
        ok, reason = cli.verify_bep44_probe_response(
            resolved, target_unsalted, pk, expected_payload=payload, expected_payload_sha256=payload_sha, min_seq=1
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "OK")

        # Salted BEP-44 response decoded via bencode.bdecode() (str keys)
        sig_salted = ed25519.sign(sk, bencode.encode_bep44_sign_data(payload, 2, salt))
        raw_salted = bencode.bencode(
            {"t": b"cd", "y": "r", "r": {"id": b"\x22" * 20, "v": payload, "k": pk, "seq": 2, "sig": sig_salted}}
        )
        decoded_salted = bencode.bdecode(raw_salted)
        ok_s, reason_s = cli.verify_bep44_probe_response(
            decoded_salted, target_salted, pk, expected_payload_sha256=payload_sha, min_seq=2, expected_salt=salt
        )
        self.assertTrue(ok_s)
        self.assertEqual(reason_s, "OK")

    def test_iterative_get_lookup_follows_multi_hop_referrals_and_harvests_tokens(self):
        """LiveDhtClient must follow compact `nodes` referrals across hops for both PUT and GET."""
        import socket
        import struct

        seed = os.urandom(32)
        pk, sk = ed25519.generate_keypair(seed)
        target = ed25519.compute_target(pk)
        payload = os.urandom(cli.FRAME_PAYLOAD_BYTES)
        sig = ed25519.sign(sk, bencode.encode_bep44_sign_data(payload, 1))

        # Construct hop-1 peer (far from target) and hop-2 peer (1 bit away from target)
        hop1_id = bytes([target[0] ^ 0x80]) + target[1:]
        hop2_id = target[:-1] + bytes([target[-1] ^ 0x01])
        hop1_addr = ("93.184.216.10", 6881)
        hop2_addr = ("93.184.216.20", 6882)
        compact_hop2 = hop2_id + socket.inet_aton(hop2_addr[0]) + struct.pack(">H", hop2_addr[1])

        stored_on_hop2 = {}
        put_tokens_received = []

        async def _fake_send_query(addr, q_type, args):
            if q_type == b"get":
                if addr == hop1_addr:
                    # Hop 1 refers to closer Hop 2 via compact nodes (decoded with str keys via bdecode!)
                    return bencode.bdecode(
                        bencode.bencode({"t": b"01", "y": "r", "r": {"id": hop1_id, "nodes": compact_hop2}})
                    )
                if addr == hop2_addr:
                    body = {"id": hop2_id, "token": b"tok-hop2"}
                    if target in stored_on_hop2:
                        body.update(stored_on_hop2[target])
                    return bencode.bdecode(bencode.bencode({"t": b"02", "y": "r", "r": body}))
            elif q_type == b"put":
                if addr == hop2_addr and args.get(b"token") == b"tok-hop2":
                    put_tokens_received.append(args[b"token"])
                    stored_on_hop2[target] = {
                        "v": args[b"v"],
                        "k": args[b"k"],
                        "seq": args[b"seq"],
                        "sig": args[b"sig"],
                    }
                    return bencode.bdecode(bencode.bencode({"t": b"03", "y": "r", "r": {"id": hop2_id}}))
            return None

        async def _run():
            client = cli.LiveDhtClient(timeout=1.0, k=4, alpha=2, max_hops=4)
            client.routing_table[hop1_id] = hop1_addr
            with patch.object(client, "send_query", side_effect=_fake_send_query):
                put_ok, _, nodes_stored = await client.put_presigned_record(target, pk, sig, payload, seq=1)
                self.assertTrue(put_ok)
                self.assertEqual(nodes_stored, 1)
                self.assertEqual(put_tokens_received, [b"tok-hop2"])
                self.assertIn(hop2_id, client.routing_table)

                # Reset routing table to only hop1 so GET must re-discover hop2 via iterative lookup
                client.routing_table = {hop1_id: hop1_addr}
                found, _, queried_get, responded_get, reason = await client.get_record(
                    target, pk, expected_payload=payload, min_seq=1
                )
                self.assertTrue(found)
                self.assertEqual(reason, "NONE")
                self.assertGreaterEqual(queried_get, 2)
                self.assertGreaterEqual(responded_get, 2)

            # Verify AMBIGUOUS_TIMEOUT when zero peers respond
            client.routing_table = {hop1_id: hop1_addr}
            with patch.object(client, "send_query", new=AsyncMock(return_value=None)):
                found2, _, q2, r2, reason2 = await client.get_record(target, pk, min_seq=1)
                self.assertFalse(found2)
                self.assertEqual(q2, 1)
                self.assertEqual(r2, 0)
                self.assertEqual(reason2, "AMBIGUOUS_TIMEOUT")

        asyncio.run(_run())

    def test_detailed_bep44_and_pql1_verifiers_and_error_classification(self):
        """Detailed verifiers must report STALE_VALID_SEQ/SEQ_TOO_LOW before payload hash mismatches."""
        seed = os.urandom(32)
        pk, sk = ed25519.generate_keypair(seed)
        target = ed25519.compute_target(pk)
        old_payload = os.urandom(cli.FRAME_PAYLOAD_BYTES)
        new_payload = os.urandom(cli.FRAME_PAYLOAD_BYTES)
        old_sha = hashlib.sha256(old_payload).hexdigest()
        new_sha = hashlib.sha256(new_payload).hexdigest()

        sig_old_s1 = ed25519.sign(sk, bencode.encode_bep44_sign_data(old_payload, 1))
        sig_new_s1 = ed25519.sign(sk, bencode.encode_bep44_sign_data(new_payload, 1))
        sig_new_s2 = ed25519.sign(sk, bencode.encode_bep44_sign_data(new_payload, 2))
        sig_old_s2 = ed25519.sign(sk, bencode.encode_bep44_sign_data(old_payload, 2))
        bad_sig = bytes([sig_new_s2[0] ^ 0xFF]) + sig_new_s2[1:]

        # BEP-44 detailed checks
        ok, reason, seq, body = cli.verify_bep44_probe_response_detailed(
            {b"r": {b"v": new_payload, b"k": pk, b"seq": 2, b"sig": sig_new_s2}},
            target, pk, expected_payload_sha256=new_sha, min_seq=2,
        )
        self.assertTrue(ok)
        self.assertEqual((reason, seq, body), ("OK", 2, new_payload))

        ok, reason, seq, body = cli.verify_bep44_probe_response_detailed(
            {b"r": {b"v": old_payload, b"k": pk, b"seq": 1, b"sig": sig_old_s1}},
            target, pk, expected_payload_sha256=new_sha, min_seq=2,
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq, body), ("STALE_VALID_SEQ", 1, old_payload))

        ok, reason, seq, body = cli.verify_bep44_probe_response_detailed(
            {b"r": {b"v": new_payload, b"k": pk, b"seq": 1, b"sig": sig_new_s1}},
            target, pk, expected_payload_sha256=new_sha, min_seq=2,
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq, body), ("SEQ_TOO_LOW", 1, new_payload))

        ok, reason, seq, body = cli.verify_bep44_probe_response_detailed(
            {b"r": {b"v": old_payload, b"k": pk, b"seq": 2, b"sig": sig_old_s2}},
            target, pk, expected_payload_sha256=new_sha, min_seq=2,
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq), ("PAYLOAD_HASH_MISMATCH", 2))
        self.assertEqual(body, old_payload)

        ok, reason, seq, body = cli.verify_bep44_probe_response_detailed(
            {b"r": {b"v": new_payload, b"k": pk, b"seq": 2, b"sig": bad_sig}},
            target, pk, expected_payload_sha256=new_sha, min_seq=2,
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq, body), ("SIGNATURE_INVALID", 2, None))

        # PQL1 detailed checks
        pql_ok = cli.encode_pql1_envelope(new_payload, 2, pk, sig_new_s2)
        ok, reason, seq, body = cli.verify_pql1_envelope_detailed(
            pql_ok, target, pk, expected_payload_sha256=new_sha, min_seq=2
        )
        self.assertTrue(ok)
        self.assertEqual((reason, seq, body), ("OK", 2, new_payload))

        pql_stale = cli.encode_pql1_envelope(old_payload, 1, pk, sig_old_s1)
        ok, reason, seq, body = cli.verify_pql1_envelope_detailed(
            pql_stale, target, pk, expected_payload_sha256=new_sha, min_seq=2
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq, body), ("STALE_VALID_SEQ", 1, old_payload))

        pql_low = cli.encode_pql1_envelope(new_payload, 1, pk, sig_new_s1)
        ok, reason, seq, body = cli.verify_pql1_envelope_detailed(
            pql_low, target, pk, expected_payload_sha256=new_sha, min_seq=2
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq, body), ("SEQ_TOO_LOW", 1, new_payload))

        pql_mismatch = cli.encode_pql1_envelope(old_payload, 2, pk, sig_old_s2)
        ok, reason, seq, body = cli.verify_pql1_envelope_detailed(
            pql_mismatch, target, pk, expected_payload=new_payload, expected_payload_sha256=new_sha, min_seq=2
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq), ("PAYLOAD_MISMATCH", 2))
        self.assertEqual(body, old_payload)

        ok, reason, seq, body = cli.verify_pql1_envelope_detailed(
            pql_mismatch, target, pk, expected_payload_sha256=new_sha, min_seq=2
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq), ("PAYLOAD_HASH_MISMATCH", 2))

        pql_forged = cli.encode_pql1_envelope(new_payload, 2, pk, bad_sig)
        ok, reason, seq, body = cli.verify_pql1_envelope_detailed(
            pql_forged, target, pk, expected_payload_sha256=old_sha, min_seq=2
        )
        self.assertFalse(ok)
        self.assertEqual((reason, seq, body), ("SIGNATURE_INVALID", 2, None))

        # All 7 canonical error categories
        self.assertEqual(cli.classify_probe_error("", True), "OK")
        self.assertEqual(cli.classify_probe_error("STALE_VALID_SEQ", False), "STALE_VALID_SEQ")
        self.assertEqual(cli.classify_probe_error("SEQ_TOO_LOW", False), "STALE_VALID_SEQ")
        self.assertEqual(cli.classify_probe_error("PAYLOAD_HASH_MISMATCH", False), "PAYLOAD_HASH_MISMATCH")
        self.assertEqual(cli.classify_probe_error("VALUE_NOT_FOUND", False), "RECORD_MISSING")
        self.assertEqual(cli.classify_probe_error("AMBIGUOUS_TIMEOUT", False), "TIMEOUT")
        self.assertEqual(cli.classify_probe_error("SIGNATURE_INVALID", False), "SIGNATURE_OR_KEY_ERROR")
        self.assertEqual(cli.classify_probe_error("UNEXPECTED_CODE", False), "OTHER_ERROR")


if __name__ == "__main__":
    unittest.main()
