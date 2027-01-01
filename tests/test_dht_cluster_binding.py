"""Regression tests for the standalone emulator cluster's UDP listeners."""

import asyncio
from contextlib import redirect_stdout
import io
import unittest
from unittest.mock import patch

from tools.testbed import dht_cluster


class ClusterBindingTest(unittest.IsolatedAsyncioTestCase):
    async def test_default_binds_only_loopback_and_advertises_emulator_alias(self):
        loop = asyncio.get_running_loop()
        with (
            patch.object(dht_cluster.socket, "socket") as socket_factory,
            patch.object(loop, "create_datagram_endpoint", side_effect=asyncio.CancelledError) as create,
            redirect_stdout(io.StringIO()),
            self.assertRaises(asyncio.CancelledError),
        ):
            await dht_cluster.run_cluster_server(num_nodes=10)
        socket_factory.return_value.bind.assert_called_once_with(("127.0.0.1", 30000))
        protocol = create.call_args.args[0]()
        self.assertEqual(protocol.cluster.host, "10.0.2.2")

    async def test_wildcards_and_ambiguous_names_fail_before_socket_creation(self):
        with patch.object(dht_cluster.socket, "socket") as socket_factory:
            for host in ("", "0.0.0.0", "0", "0.0", "::", "localhost", "224.0.0.1", "255.255.255.255"):
                with self.subTest(host=host), self.assertRaises(ValueError):
                    await dht_cluster.run_cluster_server(host=host)
            socket_factory.assert_not_called()

    def test_explicit_dedicated_interface(self):
        self.assertEqual(dht_cluster._bind_address("192.0.2.10"), "192.0.2.10")
