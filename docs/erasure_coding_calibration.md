# Erasure coding under correlated DHT loss

[Overview](../README.md) · [Research](research.md) · [Attachments and voice](message_flows.md#attachments-and-voice)

## Equal-budget comparison

The calibration is **SIMULATED**. Each of 30,000 paired trials draws 150 uniformly distributed node IDs and independent record targets. Every coded shard is placed at its eight nearest XOR neighbors. Independently failing nodes model churn. A second failure process takes down an entire neighborhood defined by the leading four bits of the node ID. Both policies see the same topology and failed nodes, including across all stripes of an attachment.

Ordinary replication requires a surviving copy of every original record. The matched baseline spreads exactly the same number of attempted replica PUTs as the coded transfer across the original records, using the next closest distinct nodes at each target. This is stronger than repeating writes to the same eight neighbors. A coded transfer requires any $K$ surviving shards in each stripe. An ordinary eight-replica run is included as a lower-cost reference in the simulator output.

The model measures recovery after a single publication. It assumes attempted placements create copies before the selected nodes fail. It does not estimate lookup time, BEP 44 expiry, replenishment after a republish, common failures at the sender or receiver, or adversarial failure rates. Extra republish attempts always consume budget, regardless of whether a copy is created.

### Single full stripe

| Data/total shards | Initial replica PUTs | RS / matched at 35% mortality and 15% neighborhood outages | RS / matched at 60% mortality and 25% neighborhood outages |
| :--- | ---: | ---: | ---: |
| 2/3 | 24 | 94.33% / 88.85% | 84.26% / 74.45% |
| 3/4 | 32 | 90.40% / 79.17% | 75.08% / 59.16% |
| 3/5 | 40 | 96.69% / 88.39% | 88.25% / 71.27% |
| 4/6 | 48 | 94.71% / 80.55% | 81.96% / 58.20% |
| 6/9 | 72 | 95.26% / 74.09% | 81.40% / 47.26% |
| 8/12 | 96 | 95.71% / 68.70% | 81.42% / 39.33% |

### Complete attachment requiring 64 uncoded records

Sixty-four 800-byte payloads hold 50 KiB before accounting for shard metadata. The last coded stripe is padded to the selected dimensions. Recovery requires every stripe to complete.

| Data/total shards | Coded records | Initial replica PUTs | RS / matched at 35% mortality and 15% neighborhood outages | RS / matched at 60% mortality and 25% neighborhood outages |
| :--- | ---: | ---: | ---: | ---: |
| 2/3 | 96 | 768 | 40.09% / 37.10% | 11.12% / 7.87% |
| 3/4 | 88 | 704 | 35.23% / 28.11% | 8.56% / 4.72% |
| 3/5 | 110 | 880 | 66.07% / 53.04% | 29.28% / 16.50% |
| 4/6 | 96 | 768 | 61.50% / 37.24% | 24.89% / 7.82% |
| 6/9 | 99 | 792 | 72.84% / 39.17% | 34.95% / 8.98% |
| 8/12 | 96 | 768 | 79.90% / 37.11% | 43.66% / 7.85% |

The 3/5 option recovered more single stripes than the other tested shapes under moderate and high loss. The 8/12 option recovered the most complete 64-record attachments at those loss levels and needed 14 fewer first-publish records. At 85% independent mortality and 40% neighborhood outages, even 8/12 recovered only 0.58% of those attachments. The enabled preset uses 3/5 to keep each stripe's discovery and reconstruction within five shard slots. The 2/3 and 3/4 options reduce first-publish cost.

## Attempt accounting

The production budget allows up to 256 logical record PUT attempts per attachment and 512 per recipient over 24 hours. An attachment reserves capacity for an initial publication and one refresh after 90 minutes. Both rounds count every data and parity shard. A 64-record attachment using 3/5 needs 110 logical PUT attempts for the initial publication and can use 110 more for its refresh. The same 256-attempt bound caps the size the receiver accepts from a manifest.

The simulator expresses initial cost as replica PUT attempts. Multiply the logical count by eight for standard Kademlia replication or by sixteen when adaptive replication selects sixteen. For the 3/5 example, that is 880 initial replica attempts at eight copies per record, or 1,760 when both publication rounds run. Actual network activity also includes lookups and transport overhead.

## Reproduce the calibration

```bash
python tools/threat_sim/erasure_recovery.py --trials 30000
python tools/threat_sim/erasure_recovery.py --trials 30000 --payload-records 64
```

Use `--output path.csv` to save the model outputs and paired 95% confidence intervals.
