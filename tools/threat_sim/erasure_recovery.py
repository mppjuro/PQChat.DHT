#!/usr/bin/env python3
"""Compare erasure-coded DHT records with ordinary replication under correlated node loss."""

import argparse
import csv
import math
from dataclasses import asdict, dataclass
from pathlib import Path

import numpy as np


#: Total number of virtual DHT nodes per simulated topology.
NODE_COUNT = 150
#: Number of closest DHT replicas storing each record.
REPLICAS_PER_RECORD = 8
#: Number of shared-fate XOR neighborhoods partitioning the node ID space.
NEIGHBORHOOD_COUNT = 16
#: Reed-Solomon (data_shards, total_shards) coding profiles evaluated.
CODING_OPTIONS = ((2, 3), (3, 4), (3, 5), (4, 6), (6, 9), (8, 12))
#: Correlated loss scenarios as (independent_mortality, neighborhood_outage) pairs.
LOSS_SCENARIOS = ((0.10, 0.05), (0.35, 0.15), (0.60, 0.25), (0.85, 0.40))


@dataclass(frozen=True)
class RecoveryMetrics:
    """Paired Monte Carlo outcomes for one coding option and loss scenario."""

    #: Provenance label indicating simulated model output.
    data_source: str
    #: Number of paired Monte Carlo trials executed.
    trials: int
    #: Per-node independent failure probability in the scenario.
    independent_mortality: float
    #: Shared XOR-neighborhood correlated outage probability in the scenario.
    neighborhood_outage: float
    #: Effective marginal per-node loss probability combining both failure modes.
    marginal_node_loss: float
    #: Number of uncoded data shards k required for Reed-Solomon recovery.
    data_shards: int
    #: Total coded shards n emitted per Reed-Solomon stripe.
    total_shards: int
    #: Number of uncoded payload records evaluated per trial.
    payload_records: int
    #: Total coded records stored across all stripes per trial.
    coded_records: int
    #: Total initial replica PUT budget matched across erasure coding and replication.
    replica_put_budget: int
    #: Empirical recovery rate achieved by Reed-Solomon erasure coding.
    erasure_recovery_rate: float
    #: Empirical recovery rate of replication matched to the same PUT budget.
    same_budget_replication_rate: float
    #: Empirical recovery rate of ordinary K-replica replication without budget matching.
    standard_replication_rate: float
    #: Paired recovery advantage of erasure coding minus same-budget replication.
    paired_gain: float
    #: Half-width of the 95% confidence interval for paired_gain.
    paired_gain_ci95_half: float


def compare_recovery(
    trials: int = 30_000,
    seed: int = 20261201,
    payload_records: int | None = None,
) -> list[RecoveryMetrics]:
    """Evaluate one stripe, or one complete payload, against identical initial replica PUT counts.

    Each trial uses the same XOR topology and failed nodes for all treatments. The stronger
    replication baseline spends the coded attempt budget on more distinct neighbors of each
    data target, without requiring the same node to accept two copies of one record.
    """
    if trials < 2 or (payload_records is not None and not 1 <= payload_records <= 128):
        raise ValueError("Use at least two trials and 1 to 128 uncoded records per payload")

    placements = {}
    for data_shards, total_shards in CODING_OPTIONS:
        records = data_shards if payload_records is None else payload_records
        stripes = (records + data_shards - 1) // data_shards
        data_indexes = [index // data_shards * total_shards + index % data_shards for index in range(records)]
        coded_records = stripes * total_shards
        replica_put_budget = coded_records * REPLICAS_PER_RECORD
        copies, extra = divmod(replica_put_budget, records)
        copy_counts = copies + (np.arange(records) < extra)
        placements[data_shards, total_shards] = (stripes, data_indexes, coded_records, copy_counts)

    max_targets = max(placement[2] for placement in placements.values())
    max_copies = max(int(placement[3].max()) for placement in placements.values())
    copy_indexes = np.arange(max_copies)
    rng = np.random.default_rng(seed)
    totals = np.zeros((len(LOSS_SCENARIOS), len(CODING_OPTIONS), 5), dtype=np.int64)
    batch_size = min(1000, max(1, 1_800_000 // (max_targets * NODE_COUNT)))

    for offset in range(0, trials, batch_size):
        size = min(batch_size, trials - offset)
        node_ids = rng.integers(0, 1 << 32, (size, NODE_COUNT), dtype=np.uint32)
        target_ids = rng.integers(0, 1 << 32, (size, max_targets), dtype=np.uint32)
        distances = node_ids[:, None, :] ^ target_ids[:, :, None]
        neighbors = np.argsort(distances, axis=2)[:, :, :max_copies].copy()
        neighborhoods = node_ids >> np.uint32(28)

        for scenario_index, (mortality, outage) in enumerate(LOSS_SCENARIOS):
            failed_neighborhoods = rng.random((size, NEIGHBORHOOD_COUNT)) < outage
            independent_survival = rng.random((size, NODE_COUNT)) >= mortality
            alive = independent_survival & ~np.take_along_axis(failed_neighborhoods, neighborhoods, axis=1)
            alive_by_distance = np.take_along_axis(alive[:, None, :], neighbors, axis=2)
            available_records = alive_by_distance[:, :, :REPLICAS_PER_RECORD].any(axis=2)

            for option_index, (data_shards, total_shards) in enumerate(CODING_OPTIONS):
                stripes, data_indexes, coded_records, copy_counts = placements[data_shards, total_shards]
                available_per_stripe = available_records[:, :coded_records].reshape(size, stripes, total_shards)
                erasure_recovered = (available_per_stripe.sum(axis=2) >= data_shards).all(axis=1)
                standard_recovered = available_records[:, data_indexes].all(axis=1)
                copies_to_check = copy_indexes[None, :] < copy_counts[:, None]
                same_budget_recovered = (alive_by_distance[:, data_indexes, :] & copies_to_check).any(axis=2).all(axis=1)
                totals[scenario_index, option_index] += (
                    erasure_recovered.sum(),
                    same_budget_recovered.sum(),
                    standard_recovered.sum(),
                    (erasure_recovered & ~same_budget_recovered).sum(),
                    (~erasure_recovered & same_budget_recovered).sum(),
                )

    results = []
    for scenario_index, (mortality, outage) in enumerate(LOSS_SCENARIOS):
        for option_index, (data_shards, total_shards) in enumerate(CODING_OPTIONS):
            erasure, same_budget, standard, wins, losses = totals[scenario_index, option_index]
            _, data_indexes, coded_records, _ = placements[data_shards, total_shards]
            gain = float(wins - losses) / trials
            gain_variance = max(0.0, float(wins + losses) / trials - gain**2)
            results.append(RecoveryMetrics(
                "SIMULATED", trials, mortality, outage, 1 - (1 - mortality) * (1 - outage),
                data_shards, total_shards, len(data_indexes), coded_records, coded_records * REPLICAS_PER_RECORD,
                float(erasure) / trials, float(same_budget) / trials, float(standard) / trials,
                gain, 1.96 * math.sqrt(gain_variance / (trials - 1)),
            ))
    return results


def main() -> None:
    """Print simulated recovery rates and optionally write the model outcomes as CSV."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trials", type=int, default=30_000)
    parser.add_argument("--seed", type=int, default=20261201)
    parser.add_argument("--payload-records", type=int, help="Uncoded records per payload. Default compares one stripe.")
    parser.add_argument("--output", type=Path, help="Optional path for the SIMULATED results CSV")
    args = parser.parse_args()
    results = compare_recovery(args.trials, args.seed, args.payload_records)
    print("SIMULATED recovery under independent node mortality and shared XOR neighborhood outages")
    print("Mortality | Outage | K/N  | Data/Coded | PUTs | RS Recovery | Matched Replication | Ordinary | Paired Gain (95% CI)")
    for row in results:
        print(
            f"{row.independent_mortality:8.0%} | {row.neighborhood_outage:6.0%} | "
            f"{row.data_shards:2d}/{row.total_shards:<2d} | {row.payload_records:4d}/{row.coded_records:<5d} | "
            f"{row.replica_put_budget:4d} | {row.erasure_recovery_rate:11.2%} | "
            f"{row.same_budget_replication_rate:19.2%} | {row.standard_replication_rate:8.2%} | "
            f"{row.paired_gain:+.2%} +/- {row.paired_gain_ci95_half:.2%}"
        )
    if args.output is not None:
        rows = [asdict(result) for result in results]
        with args.output.open("w", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    main()
