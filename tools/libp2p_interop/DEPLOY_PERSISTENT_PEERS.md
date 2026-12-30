# Deploying Persistent `go-libp2p` Kad-DHT Peers for Tier 4 Campaigns

Comparative 7-day Tier 4 campaigns (`transports=both`, `environment=live`, `protocol_version=2`) require **2–3 persistent external `go-libp2p` peers** so Kademlia records survive across GitHub Actions cron ticks. Never point a `live` campaign at an ephemeral localhost runner bridge.

## 1. Docker Compose (3-node cluster)

Check that `main.go` and `kad_wire.go` are present in `tools/libp2p_interop/`, then start `peer1` first so it generates its persistent Ed25519 identity file inside the `peer1_data` volume:

```bash
cd tools/libp2p_interop
export PEER1_ANNOUNCE_ADDR="/ip4/<HOST_PUBLIC_IP>/tcp/4001"
export PEER2_ANNOUNCE_ADDR="/ip4/<HOST_PUBLIC_IP>/tcp/4002"
export PEER3_ANNOUNCE_ADDR="/ip4/<HOST_PUBLIC_IP>/tcp/4003"
docker compose up -d --build peer1
docker compose logs peer1 | grep READY
```

Copy the printed `libp2p=/ip4/.../tcp/4001/p2p/<PEER1_ID>` multiaddr (replacing the listen IP with your reachable host IP if needed) and bring up `peer2` and `peer3`:

```bash
export PEER2_BOOTSTRAP="/ip4/<HOST_PUBLIC_IP>/tcp/4001/p2p/<PEER1_ID>"
export PEER3_BOOTSTRAP="/ip4/<HOST_PUBLIC_IP>/tcp/4001/p2p/<PEER1_ID>"
docker compose up -d peer2 peer3
docker compose logs peer2 peer3 | grep READY
```

In production across separate VPS hosts, deploy one peer per host and pass a comma-separated `--bootstrap` list pointing to the other peers' public multiaddrs.

## 2. Systemd Deployment (per VPS host)

Build the static binary and install the unit template:

```bash
cd tools/libp2p_interop
CGO_ENABLED=0 go build -trimpath -o /usr/local/bin/pqchat-libp2p-peer .
sudo install -m 0644 systemd/pqchat-libp2p-peer@.service /etc/systemd/system/
sudo mkdir -p /etc/pqchat-libp2p
sudo tee /etc/pqchat-libp2p/node1.env >/dev/null <<'EOF'
LISTEN_HOST=0.0.0.0
LIBP2P_PORT=4001
BRIDGE_PORT=41001
ANNOUNCE_ADDR=/ip4/<NODE1_PUBLIC_IP>/tcp/4001
BOOTSTRAP_ADDRS=
BOOTSTRAP_RETRIES=10
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now pqchat-libp2p-peer@node1
journalctl -u pqchat-libp2p-peer@node1 -n 20 | grep READY
```

On `node2` and `node3`, populate `BOOTSTRAP_ADDRS` with comma-separated `/ip4/.../tcp/4001/p2p/<PEER_ID>` addresses from the previously started nodes.

## 3. Firewall Rules

Open TCP ports for:

- **libp2p Kademlia mesh (Noise/TLS):** `4001/tcp` (and `4002/tcp`, `4003/tcp` if co-located).
- **PQChat wire bridge (`LiveLibp2pProbeClient`):** `41001/tcp` (and `41002/tcp`, `41003/tcp` if co-located). Restrict ingress via firewall rules or VPN if you only want authorized CI runners / test devices reaching the bridge port.

## 4. Configure GitHub Actions & Launch Tier 4 v2

1. In GitHub repository settings (**Settings → Secrets and variables → Actions**), create secret `LIBP2P_PERSISTENT_PEERS` with the comma-separated bridge endpoints:
   ```text
   <NODE1_IP_OR_HOST>:41001,<NODE2_IP_OR_HOST>:41002,<NODE3_IP_OR_HOST>:41003
   ```
2. Verify `DHT_PROBE_MASTER_SEED` is set so `owner_refresh_same_seq`, `owner`, and staggered wave cohorts can derive signing and AEAD keys consistently across ticks.
3. Dispatch **Tier 4: Research DHT Campaign Control** (`research_dht_study.yml`) with:
   - `action`: `start`
   - `transports`: `both`
   - `environment`: `live`
   - `protocol_version`: `2`
   - `launch_waves`: `4`
   - `wave_spacing_hours`: `6`
