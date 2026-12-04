# Exact transport measurements

[Overview](../README.md) · [Research](research.md) · [Verification](verification.md)

Build a dedicated test APK with `./gradlew assembleDebug -PpqchatExactResearchMetrics=true`. Enable local research measurements on the test device. Run the measurement workload with remote upload disabled to avoid competing network traffic.

The encrypted offline experiment export contains `research_exact_transport_v1.csv` and any rotated segments. Extract those files and run:

```sh
python tools/exact_transport_latex.py research_exact_transport_v1.csv
```

In the lab build, manual Firebase sync includes session totals under `metrics.exactTransportMetricsV1` when local and remote research consent are both enabled. Export the document as plain JSON and pass it to the same script. Use one snapshot per session to avoid counting the same observations twice. Automatic sync excludes these totals.

| Series | Measurement |
| --- | --- |
| `FALLBACK` | Routing start to the start of the alternate backend attempt. Handoff is the interval from the primary failure to the alternate attempt. |
| `CIRCUIT_BYPASS` | Routing to the alternate backend when no primary attempt ran. |
| `PACKET_WRITE` | Successful backend writes divided by attempted writes, grouped by protocol and packet type. |
| `DIRECT_ACK` | Successful peer acknowledgments divided by attempted libp2p direct operations. A stream acknowledgment can cover multiple frames. |
| `DELIVERY_OUTCOME` | Explicit end-to-end outcomes with a known backend supplied by a calibration run. |
| `COVER_QUEUE` | Time from queue insertion to the Poisson scheduler selecting a user frame. Direct unshaped sends and canceled claims are excluded. |

Durations share a nanosecond unit. Backend RTTs and explicit end-to-end outcomes retain millisecond resolution. Compare the same workload with strict shaping enabled and disabled to measure its total latency impact. A successful DHT write confirms storage by the backend. Recipient delivery requires an acknowledgment or an independently observed calibration result. Persisted media handoff timings require the direct failure and the first DHT chunk attempt to happen in the same process.
