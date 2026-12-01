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


if __name__ == "__main__":
    unittest.main()
