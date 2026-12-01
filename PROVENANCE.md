# DHT Retention Telemetry Provenance

## Fresh Series (2026-12-01 onward)

- metrics_dht_retention_measured.csv starts a fresh measurement series with strict separation of LIVE, TESTBED, and SIMULATED data sources.
- Unavailability of public BitTorrent Mainline DHT is recorded explicitly as delivery_success=NO_MEASUREMENT with error_code=PUBLIC_DHT_UNAVAILABLE (no silent fallback to MOCK_CLUSTER).
- Private Ed25519 probe seeds (seed_hex) have been removed from this public branch; future dht_state.json files store only public verification metadata (	arget_hex, pk_hex, payload_sha256).

## Legacy Data Provenance

- legacy_simulated_mock_cluster_retention.csv archives 50700 legacy rows collected prior to 2026-12-01.
- All archived rows originated from MockDhtCluster fallback when CI runners could not reach public UDP Mainline DHT, and were previously mislabeled as data_source=MEASURED due to a bug in ppend_csv_telemetry().
- Their data_source has been corrected to SIMULATED and tagged with provenance_note=LEGACY_MISLABELED_AS_MEASURED_MOCK_FALLBACK.
