# Research and measurements

[Overview](../README.md) · [Architecture](architecture.md) · [Protocol](PROTOCOL.md) · [Message flows](message_flows.md) · [Development](development.md) · [Verification](verification.md) · **Research** · [License](../LICENSE)

## Results and methodology

| Document | Scope |
| --- | --- |
| [Mainline DHT retention and latency](dht_retention_report.md) | Loopback measurements, retention horizons, and a separate simulated churn model. |
| [Measurement methodology](measurements/README.md) | Testbed profiles, repeatability and CSV fields. |
| [Threat model and simulation results](threat_model.md) | Observer capabilities, timing and correlation, mitigation limits, and testbed comparisons. |
| [Blinded private-DHT experiment](measurements/blinded_private_dht_experiment.md) | Classifier results for the normal and Doze regimes. |
| [Erasure-coding calibration](erasure_coding_calibration.md) | Equal-budget simulated replica loss and attachment recovery. |

Preserve the **MEASURED** and **SIMULATED** labels when comparing results. A measured loopback PUT/GET and a simulated loss trial establish different outcomes.

## Telemetry and exports

Passive local measurements, active probes, closed-group experiments and optional remote uploads have separate controls. The privacy-preserving export reports aggregate latency buckets and resource metrics. The encrypted offline experiment bundle can also include more detailed packet and transport CSVs with pseudonymous target prefixes. Message plaintext, private keys and seeds are excluded from these exports.

The [exact lab telemetry](exact_research_metrics.md) is available in dedicated builds. It records fallback timing, backend write outcomes, libp2p acknowledgments, explicitly supplied calibration outcomes and Poisson queue delay without artificial noise. Exact aggregates can be included in a manual Firebase upload when the required consents are enabled.

## Analysis tooling

- [Research analyzer](../tools/research_analyzer.py) reads exported bundles, checks integrity data and produces aggregate results and LaTeX tables.
- [Exact transport LaTeX exporter](../tools/exact_transport_latex.py) reads the lab CSVs or plain JSON snapshots of exact Firestore aggregates.
- [Threat simulator](../tools/threat_sim/threat_simulator.py) evaluates statistical attacks under controlled model assumptions.
- [DHT testbed runner](../tools/testbed/testbed_runner.py) runs experiments against a controlled Kademlia cluster.
