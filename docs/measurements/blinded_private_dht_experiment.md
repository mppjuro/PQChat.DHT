# Blinded Private-DHT Traffic Analysis Experiment Report

> **Provenance Notice:** These measurements come exclusively from **synthetic Python headless clients**
> executing authentic BEP-44 KRPC operations on an **isolated private DHT cluster** (`TESTBED`).
> They are **not** Android APK or public Mainline DHT measurements.

- **Data Source**: `TESTBED` (`ISOLATED_PRIVATE_BEP44_DHT_CLUSTER`)
- **Client Implementation**: `SYNTHETIC_PYTHON_HEADLESS_NOT_APK`
- **Blinding**: Sealed ground truth, opaque client/session IDs, `8` strictly held-out sessions (disjoint from `2` calibration sessions).
- **Topology**: `40` private BEP-5/BEP-44 Kademlia nodes (10% observer nodes), `20` clients, `4`-hour timeline, groups `[2, 4, 6, 8, 10]`.
- **Regimes**: `NORMAL, DOZE`

## Positive & Negative BEP-44 Storage Control

| Check | Result |
| :--- | :---: |
| Overall control passed | `True` |
| Positive salted PUT stored replicas | `4` |
| Positive cross-IP GET signature verified | `True` |
| Negative fixed bogus token `b"tok"` rejected | `True` |
| Negative stale un-salted signature rejected | `True` |

## 1. Working-DHT Transport, Delivery, Latency & Bandwidth Overhead

| Regime | Policy | Logical PUTs (Real/Cover) | Node PUT Reqs | Stored Replicas | Unique Targets | Verified GET Hits | Delivered / Sent | Delivery Rate (95% CI) | p50 / p95 (s) | KB / Delivered Msg |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `NORMAL` | `SILENCE` | 0 (0/0) | 0 | 0 | 0 | 0 | 0/0 | 0.0% [0.0%, 0.0%] | 0.0 / 0.0 | 0.0 |
| `NORMAL` | `VANILLA_DHT` | 0 (0/0) | 0 | 0 | 0 | 0 | 0/0 | 0.0% [0.0%, 0.0%] | 0.0 / 0.0 | 0.0 |
| `NORMAL` | `NO_MASKING` | 468 (468/0) | 1872 | 1872 | 468 | 468 | 468/468 | 100.0% [100.0%, 100.0%] | 4.2 / 7.5 | 5.0 |
| `NORMAL` | `DECOY_POLLING` | 480 (480/0) | 1920 | 1920 | 480 | 38400 | 480/480 | 100.0% [100.0%, 100.0%] | 95.0 / 168.9 | 32.0 |
| `NORMAL` | `CONSTANT_POISSON` | 19307 (460/18847) | 77228 | 77228 | 19307 | 38397 | 460/460 | 100.0% [100.0%, 100.0%] | 272.5 / 1028.4 | 225.4 |
| `NORMAL` | `STRICT_POISSON_RS` | 19265 (1452/17813) | 77060 | 77060 | 19265 | 38394 | 484/484 | 100.0% [100.0%, 100.0%] | 619.9 / 2568.7 | 214.9 |
| `NORMAL` | `TOR_STRICT_POISSON` | 19116 (472/18644) | 76464 | 76464 | 19116 | 38400 | 472/472 | 100.0% [100.0%, 100.0%] | 266.4 / 952.1 | 219.5 |
| `NORMAL` | `EPOCH_POLICY` | 11256 (468/10788) | 45024 | 45024 | 11256 | 33258 | 468/468 | 100.0% [100.0%, 100.0%] | 310.4 / 1210.3 | 137.6 |
| `DOZE` | `SILENCE` | 0 (0/0) | 0 | 0 | 0 | 0 | 0/0 | 0.0% [0.0%, 0.0%] | 0.0 / 0.0 | 0.0 |
| `DOZE` | `VANILLA_DHT` | 0 (0/0) | 0 | 0 | 0 | 0 | 0/0 | 0.0% [0.0%, 0.0%] | 0.0 / 0.0 | 0.0 |
| `DOZE` | `NO_MASKING` | 464 (464/0) | 1856 | 1856 | 464 | 464 | 464/464 | 100.0% [100.0%, 100.0%] | 0.0 / 0.0 | 5.0 |
| `DOZE` | `DECOY_POLLING` | 472 (472/0) | 1888 | 1888 | 472 | 38400 | 472/472 | 100.0% [100.0%, 100.0%] | 0.0 / 0.0 | 32.3 |
| `DOZE` | `CONSTANT_POISSON` | 19163 (488/18675) | 76652 | 76652 | 19163 | 38400 | 488/488 | 100.0% [100.0%, 100.0%] | 1.4 / 729.3 | 211.2 |
| `DOZE` | `STRICT_POISSON_RS` | 19212 (1440/17772) | 76848 | 76848 | 19212 | 38394 | 480/480 | 100.0% [100.0%, 100.0%] | 260.6 / 2352.2 | 215.8 |
| `DOZE` | `TOR_STRICT_POISSON` | 18946 (488/18458) | 75784 | 75784 | 18946 | 38397 | 488/488 | 100.0% [100.0%, 100.0%] | 0.0 / 621.1 | 211.6 |
| `DOZE` | `EPOCH_POLICY` | 11117 (496/10621) | 44468 | 44468 | 11117 | 33552 | 496/496 | 100.0% [100.0%, 100.0%] | 91.6 / 1154.3 | 128.0 |

## 2. Adversary Traffic-Analysis Results (H1, H2, H3a, H3b)

### Regime: NORMAL

#### H1 — Activity Frequency Detection (`activity_frequency_detection`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.594 [0.531, 0.677] | 1.000 | 0.600 | 0.99x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.625 [0.562, 0.688] | 1.000 | 0.600 | 1.04x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.604 [0.562, 0.656] | 1.000 | 0.600 | 1.01x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.507 [0.421, 0.594] | 0.615 [0.552, 0.656] | 0.997 | 0.600 | 1.02x |
| `VANILLA_DHT` | `DHT_NODE` | 0.507 [0.443, 0.577] | 0.625 [0.573, 0.688] | 0.993 | 0.600 | 1.04x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.507 [0.421, 0.594] | 0.615 [0.552, 0.656] | 0.997 | 0.600 | 1.02x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.887 | 0.600 | 1.67x |
| `NO_MASKING` | `DHT_NODE` | 0.945 [0.911, 0.977] | 0.896 [0.833, 0.948] | 0.843 | 0.600 | 1.49x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.887 | 0.600 | 1.67x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.994 [0.984, 1.000] | 0.979 [0.948, 1.000] | 1.000 | 0.600 | 1.63x |
| `DECOY_POLLING` | `DHT_NODE` | 0.672 [0.603, 0.761] | 0.708 [0.635, 0.792] | 0.999 | 0.600 | 1.18x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.994 [0.984, 1.000] | 0.979 [0.948, 1.000] | 1.000 | 0.600 | 1.63x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.515 [0.457, 0.583] | 0.625 [0.583, 0.677] | 1.000 | 0.600 | 1.04x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.473 [0.352, 0.581] | 0.615 [0.542, 0.677] | 0.999 | 0.600 | 1.02x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.515 [0.457, 0.583] | 0.615 [0.583, 0.656] | 1.000 | 0.600 | 1.02x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.540 [0.434, 0.660] | 0.625 [0.562, 0.698] | 1.000 | 0.600 | 1.04x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.560 [0.465, 0.648] | 0.656 [0.604, 0.708] | 0.999 | 0.600 | 1.09x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.540 [0.434, 0.660] | 0.625 [0.562, 0.698] | 1.000 | 0.600 | 1.04x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.525 [0.428, 0.617] | 0.635 [0.573, 0.698] | 1.000 | 0.600 | 1.06x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.615 [0.531, 0.688] | 1.000 | 0.600 | 1.02x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.594 [0.510, 0.667] | 1.000 | 0.600 | 0.99x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.805 [0.734, 0.882] | 0.802 [0.750, 0.854] | 0.992 | 0.600 | 1.34x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.803 [0.740, 0.870] | 0.771 [0.729, 0.812] | 0.991 | 0.600 | 1.28x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.805 [0.734, 0.882] | 0.792 [0.740, 0.844] | 0.992 | 0.600 | 1.32x |

#### H2 — Active-Hour Detection (`active_hour_detection`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.488 [0.444, 0.544] | 1.000 | 0.472 | 1.03x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.463 [0.394, 0.537] | 1.000 | 0.472 | 0.98x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.456 [0.406, 0.506] | 1.000 | 0.472 | 0.97x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.448, 0.549] | 0.519 [0.444, 0.594] | 0.671 | 0.491 | 1.06x |
| `VANILLA_DHT` | `DHT_NODE` | 0.515 [0.477, 0.555] | 0.494 [0.438, 0.550] | 0.659 | 0.491 | 1.01x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.448, 0.549] | 0.531 [0.438, 0.613] | 0.671 | 0.491 | 1.08x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.656 [0.598, 0.706] | 0.644 [0.600, 0.688] | 0.302 | 0.463 | 1.39x |
| `NO_MASKING` | `DHT_NODE` | 0.631 [0.583, 0.676] | 0.606 [0.544, 0.662] | 0.380 | 0.463 | 1.31x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.656 [0.598, 0.706] | 0.656 [0.594, 0.719] | 0.302 | 0.463 | 1.42x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.682 [0.652, 0.710] | 0.694 [0.631, 0.762] | 0.522 | 0.486 | 1.43x |
| `DECOY_POLLING` | `DHT_NODE` | 0.557 [0.499, 0.628] | 0.531 [0.456, 0.619] | 0.667 | 0.486 | 1.08x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.682 [0.652, 0.710] | 0.688 [0.650, 0.725] | 0.522 | 0.486 | 1.42x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.512 [0.456, 0.562] | 0.444 [0.381, 0.494] | 0.677 | 0.458 | 0.97x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.541 [0.480, 0.591] | 0.506 [0.456, 0.550] | 0.669 | 0.458 | 1.11x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.512 [0.456, 0.562] | 0.438 [0.381, 0.481] | 0.677 | 0.458 | 0.96x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.516 [0.484, 0.551] | 0.481 [0.406, 0.556] | 0.680 | 0.480 | 1.00x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.509 [0.449, 0.558] | 0.519 [0.413, 0.606] | 0.664 | 0.480 | 1.08x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.516 [0.484, 0.551] | 0.494 [0.406, 0.569] | 0.680 | 0.480 | 1.03x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.466 [0.424, 0.513] | 0.388 [0.300, 0.463] | 0.675 | 0.455 | 0.85x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.456 [0.406, 0.500] | 1.000 | 0.455 | 1.00x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.494 [0.425, 0.556] | 1.000 | 0.455 | 1.09x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.480 | 0.472 | 2.13x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.999 [0.999, 1.000] | 1.000 [1.000, 1.000] | 0.562 | 0.472 | 2.13x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.480 | 0.472 | 2.13x |

#### H3a — 1-on-1 Pair Identification (`pair_identification`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-1 (95% CI) | Top-3 | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.052 [0.010, 0.115] | 0.167 | 1.000 | 0.053 | 0.99x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.073 [0.042, 0.104] | 0.156 | 1.000 | 0.053 | 1.39x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.052 [0.010, 0.094] | 0.177 | 1.000 | 0.053 | 0.99x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.031 [0.000, 0.083] | 0.135 | 1.000 | 0.053 | 0.59x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.052 [0.021, 0.073] | 0.177 | 1.000 | 0.053 | 0.99x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.052 [0.000, 0.115] | 0.188 | 1.000 | 0.053 | 0.99x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.889 [0.860, 0.914] | 0.354 [0.240, 0.500] | 0.844 | 0.532 | 0.053 | 6.73x |
| `NO_MASKING` | `DHT_NODE` | 0.935 [0.876, 0.992] | 0.823 [0.719, 0.927] | 0.906 | 0.240 | 0.053 | 15.64x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 | 0.426 | 0.053 | 19.00x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.537 [0.479, 0.589] | 0.062 [0.021, 0.104] | 0.135 | 0.799 | 0.053 | 1.19x |
| `DECOY_POLLING` | `DHT_NODE` | 0.882 [0.832, 0.941] | 0.562 [0.417, 0.729] | 0.865 | 0.649 | 0.053 | 10.69x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.969 [0.949, 0.985] | 0.750 [0.625, 0.865] | 0.938 | 0.831 | 0.053 | 14.25x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.489 [0.407, 0.572] | 0.021 [0.000, 0.042] | 0.125 | 0.997 | 0.053 | 0.40x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.747 [0.661, 0.822] | 0.292 [0.156, 0.417] | 0.521 | 0.972 | 0.053 | 5.54x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.844 [0.792, 0.889] | 0.417 [0.323, 0.500] | 0.719 | 0.996 | 0.053 | 7.92x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.554 [0.454, 0.658] | 0.073 [0.021, 0.135] | 0.240 | 0.997 | 0.053 | 1.39x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.953 [0.923, 0.980] | 0.802 [0.740, 0.865] | 0.875 | 0.964 | 0.053 | 15.24x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.994 [0.986, 0.999] | 0.938 [0.875, 0.990] | 0.990 | 0.992 | 0.053 | 17.81x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.530 [0.476, 0.580] | 0.073 [0.042, 0.104] | 0.250 | 0.997 | 0.053 | 1.39x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.073 [0.042, 0.104] | 0.219 | 1.000 | 0.053 | 1.39x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.083 [0.062, 0.115] | 0.135 | 1.000 | 0.053 | 1.58x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.669 [0.615, 0.717] | 0.104 [0.062, 0.156] | 0.333 | 0.977 | 0.053 | 1.98x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.806 [0.720, 0.877] | 0.312 [0.156, 0.458] | 0.531 | 0.932 | 0.053 | 5.94x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.874 [0.830, 0.915] | 0.448 [0.344, 0.562] | 0.667 | 0.973 | 0.053 | 8.51x |

#### H3b — Group Membership 2..10 (`group_membership_2_10`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.236 [0.209, 0.259] | 1.000 | 0.263 | 0.90x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.269 [0.231, 0.304] | 1.000 | 0.263 | 1.02x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.287 [0.240, 0.337] | 1.000 | 0.263 | 1.09x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.281 [0.235, 0.327] | 1.000 | 0.263 | 1.07x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.257 [0.198, 0.309] | 1.000 | 0.263 | 0.98x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.304 [0.255, 0.356] | 1.000 | 0.263 | 1.15x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.603 [0.567, 0.639] | 0.358 [0.333, 0.383] | 0.473 | 0.263 | 1.36x |
| `NO_MASKING` | `DHT_NODE` | 0.545 [0.525, 0.564] | 0.343 [0.275, 0.418] | 0.432 | 0.263 | 1.30x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.620 [0.576, 0.672] | 0.377 [0.325, 0.430] | 0.412 | 0.263 | 1.43x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.544 [0.482, 0.601] | 0.273 [0.226, 0.318] | 0.706 | 0.263 | 1.04x |
| `DECOY_POLLING` | `DHT_NODE` | 0.514 [0.457, 0.572] | 0.328 [0.260, 0.408] | 0.558 | 0.263 | 1.24x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.565 [0.527, 0.606] | 0.367 [0.318, 0.424] | 0.767 | 0.263 | 1.39x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.495 [0.455, 0.536] | 0.252 [0.205, 0.305] | 0.997 | 0.263 | 0.96x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.495 [0.464, 0.515] | 0.268 [0.229, 0.322] | 0.968 | 0.263 | 1.02x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.521 [0.486, 0.559] | 0.302 [0.240, 0.363] | 0.996 | 0.263 | 1.15x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.467 [0.423, 0.510] | 0.266 [0.222, 0.303] | 0.997 | 0.263 | 1.01x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.503 [0.460, 0.537] | 0.311 [0.243, 0.388] | 0.971 | 0.263 | 1.18x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.512 [0.473, 0.546] | 0.293 [0.256, 0.334] | 0.994 | 0.263 | 1.11x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.470 [0.424, 0.504] | 0.270 [0.230, 0.312] | 0.997 | 0.263 | 1.03x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.241 [0.198, 0.283] | 1.000 | 0.263 | 0.91x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.277 [0.229, 0.325] | 1.000 | 0.263 | 1.05x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.519 [0.481, 0.558] | 0.253 [0.215, 0.289] | 0.974 | 0.263 | 0.96x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.521 [0.485, 0.556] | 0.298 [0.257, 0.352] | 0.932 | 0.263 | 1.13x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.525 [0.483, 0.561] | 0.259 [0.195, 0.336] | 0.971 | 0.263 | 0.98x |

### Regime: DOZE

#### H1 — Activity Frequency Detection (`activity_frequency_detection`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.583 [0.521, 0.635] | 1.000 | 0.600 | 0.97x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.562 [0.458, 0.656] | 1.000 | 0.600 | 0.94x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.562 [0.500, 0.625] | 1.000 | 0.600 | 0.94x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.516 [0.441, 0.595] | 0.625 [0.562, 0.688] | 0.997 | 0.600 | 1.04x |
| `VANILLA_DHT` | `DHT_NODE` | 0.516 [0.427, 0.602] | 0.594 [0.521, 0.656] | 0.992 | 0.600 | 0.99x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.516 [0.441, 0.595] | 0.615 [0.562, 0.667] | 0.997 | 0.600 | 1.02x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.999 [0.998, 1.000] | 1.000 [1.000, 1.000] | 0.888 | 0.600 | 1.67x |
| `NO_MASKING` | `DHT_NODE` | 0.924 [0.877, 0.967] | 0.885 [0.833, 0.938] | 0.835 | 0.600 | 1.48x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.999 [0.998, 1.000] | 1.000 [1.000, 1.000] | 0.888 | 0.600 | 1.67x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 | 0.600 | 1.67x |
| `DECOY_POLLING` | `DHT_NODE` | 0.569 [0.484, 0.650] | 0.646 [0.594, 0.698] | 0.999 | 0.600 | 1.08x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 1.000 | 0.600 | 1.67x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.559 [0.486, 0.650] | 0.646 [0.594, 0.708] | 1.000 | 0.600 | 1.08x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.587 [0.484, 0.676] | 0.656 [0.573, 0.719] | 0.999 | 0.600 | 1.09x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.559 [0.486, 0.650] | 0.635 [0.594, 0.698] | 1.000 | 0.600 | 1.06x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.505 [0.403, 0.604] | 0.615 [0.562, 0.656] | 1.000 | 0.600 | 1.02x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.469 [0.385, 0.550] | 0.573 [0.510, 0.625] | 0.999 | 0.600 | 0.95x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.505 [0.403, 0.604] | 0.604 [0.562, 0.646] | 1.000 | 0.600 | 1.01x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.533 [0.455, 0.622] | 0.594 [0.531, 0.656] | 1.000 | 0.600 | 0.99x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.573 [0.531, 0.625] | 1.000 | 0.600 | 0.95x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.573 [0.531, 0.625] | 1.000 | 0.600 | 0.95x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.773 [0.715, 0.842] | 0.760 [0.698, 0.823] | 0.992 | 0.600 | 1.27x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.788 [0.721, 0.868] | 0.802 [0.760, 0.844] | 0.991 | 0.600 | 1.34x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.773 [0.715, 0.842] | 0.760 [0.688, 0.833] | 0.992 | 0.600 | 1.27x |

#### H2 — Active-Hour Detection (`active_hour_detection`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.519 [0.481, 0.550] | 1.000 | 0.477 | 1.09x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.487 [0.431, 0.537] | 1.000 | 0.477 | 1.02x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.400 [0.325, 0.494] | 1.000 | 0.477 | 0.84x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.528 [0.483, 0.570] | 0.475 [0.394, 0.581] | 0.654 | 0.481 | 0.98x |
| `VANILLA_DHT` | `DHT_NODE` | 0.512 [0.456, 0.570] | 0.469 [0.400, 0.531] | 0.640 | 0.481 | 0.97x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.528 [0.483, 0.570] | 0.481 [0.419, 0.556] | 0.654 | 0.481 | 1.00x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.650 [0.601, 0.696] | 0.650 [0.562, 0.731] | 0.303 | 0.470 | 1.38x |
| `NO_MASKING` | `DHT_NODE` | 0.631 [0.588, 0.676] | 0.656 [0.544, 0.769] | 0.399 | 0.470 | 1.39x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.650 [0.601, 0.696] | 0.644 [0.575, 0.706] | 0.303 | 0.470 | 1.37x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.675 [0.647, 0.704] | 0.700 [0.631, 0.762] | 0.502 | 0.480 | 1.47x |
| `DECOY_POLLING` | `DHT_NODE` | 0.578 [0.536, 0.619] | 0.569 [0.512, 0.637] | 0.639 | 0.480 | 1.19x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.675 [0.647, 0.704] | 0.719 [0.681, 0.762] | 0.502 | 0.480 | 1.50x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.489 [0.441, 0.539] | 0.456 [0.412, 0.506] | 0.677 | 0.494 | 0.93x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.511 [0.482, 0.542] | 0.494 [0.431, 0.556] | 0.666 | 0.494 | 1.00x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.489 [0.441, 0.539] | 0.450 [0.406, 0.494] | 0.677 | 0.494 | 0.91x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.478 [0.456, 0.496] | 0.438 [0.375, 0.494] | 0.665 | 0.483 | 0.91x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.478 [0.442, 0.513] | 0.356 [0.306, 0.412] | 0.690 | 0.483 | 0.74x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.478 [0.456, 0.496] | 0.456 [0.400, 0.513] | 0.665 | 0.483 | 0.94x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.490 [0.452, 0.529] | 0.494 [0.450, 0.537] | 0.678 | 0.480 | 1.03x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.500 [0.450, 0.562] | 1.000 | 0.480 | 1.04x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.525 [0.450, 0.594] | 1.000 | 0.480 | 1.10x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.490 | 0.478 | 2.10x |
| `EPOCH_POLICY` | `DHT_NODE` | 1.000 [0.999, 1.000] | 1.000 [1.000, 1.000] | 0.554 | 0.478 | 2.10x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.490 | 0.478 | 2.10x |

#### H3a — 1-on-1 Pair Identification (`pair_identification`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-1 (95% CI) | Top-3 | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.073 [0.021, 0.146] | 0.219 | 1.000 | 0.053 | 1.39x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.042 [0.010, 0.073] | 0.135 | 1.000 | 0.053 | 0.79x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.031 [0.010, 0.062] | 0.135 | 1.000 | 0.053 | 0.59x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.062 [0.031, 0.094] | 0.260 | 1.000 | 0.053 | 1.19x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.073 [0.042, 0.104] | 0.167 | 1.000 | 0.053 | 1.39x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.062 [0.021, 0.104] | 0.167 | 1.000 | 0.053 | 1.19x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.827 [0.789, 0.866] | 0.302 [0.240, 0.354] | 0.625 | 0.692 | 0.053 | 5.74x |
| `NO_MASKING` | `DHT_NODE` | 0.857 [0.793, 0.909] | 0.625 [0.531, 0.708] | 0.760 | 0.363 | 0.053 | 11.88x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.973 [0.947, 0.991] | 0.885 [0.802, 0.958] | 0.969 | 0.541 | 0.053 | 16.82x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.647 [0.631, 0.668] | 0.094 [0.062, 0.125] | 0.271 | 0.952 | 0.053 | 1.78x |
| `DECOY_POLLING` | `DHT_NODE` | 0.807 [0.748, 0.875] | 0.344 [0.219, 0.510] | 0.635 | 0.854 | 0.053 | 6.53x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.799 [0.754, 0.838] | 0.250 [0.188, 0.333] | 0.604 | 0.942 | 0.053 | 4.75x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.516 [0.476, 0.556] | 0.073 [0.031, 0.115] | 0.167 | 1.000 | 0.053 | 1.39x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.636 [0.573, 0.695] | 0.177 [0.104, 0.240] | 0.333 | 0.997 | 0.053 | 3.36x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.608 [0.556, 0.658] | 0.104 [0.052, 0.167] | 0.344 | 0.999 | 0.053 | 1.98x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.520 [0.457, 0.584] | 0.062 [0.021, 0.094] | 0.208 | 1.000 | 0.053 | 1.19x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.753 [0.662, 0.832] | 0.344 [0.240, 0.458] | 0.531 | 0.996 | 0.053 | 6.53x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.747 [0.692, 0.802] | 0.333 [0.198, 0.469] | 0.521 | 0.999 | 0.053 | 6.33x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.501 [0.464, 0.540] | 0.052 [0.021, 0.073] | 0.125 | 0.999 | 0.053 | 0.99x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.083 [0.042, 0.125] | 0.177 | 1.000 | 0.053 | 1.58x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.021 [0.000, 0.052] | 0.083 | 1.000 | 0.053 | 0.40x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.684 [0.664, 0.701] | 0.094 [0.031, 0.177] | 0.333 | 0.981 | 0.053 | 1.78x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.713 [0.689, 0.736] | 0.188 [0.146, 0.219] | 0.375 | 0.973 | 0.053 | 3.56x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.709 [0.685, 0.733] | 0.188 [0.104, 0.281] | 0.365 | 0.981 | 0.053 | 3.56x |

#### H3b — Group Membership 2..10 (`group_membership_2_10`)

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Entropy | Random | Lift |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.304 [0.263, 0.357] | 1.000 | 0.263 | 1.15x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.264 [0.225, 0.298] | 1.000 | 0.263 | 1.00x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.307 [0.250, 0.368] | 1.000 | 0.263 | 1.17x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.288 [0.246, 0.337] | 1.000 | 0.263 | 1.10x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.249 [0.202, 0.286] | 1.000 | 0.263 | 0.95x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.200 [0.172, 0.227] | 1.000 | 0.263 | 0.76x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.558 [0.506, 0.622] | 0.327 [0.269, 0.386] | 0.596 | 0.263 | 1.24x |
| `NO_MASKING` | `DHT_NODE` | 0.541 [0.521, 0.558] | 0.322 [0.259, 0.402] | 0.350 | 0.263 | 1.22x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.565 [0.523, 0.621] | 0.337 [0.292, 0.379] | 0.471 | 0.263 | 1.28x |
| `DECOY_POLLING` | `ACCESS_OPERATOR` | 0.476 [0.413, 0.539] | 0.257 [0.218, 0.301] | 0.878 | 0.263 | 0.98x |
| `DECOY_POLLING` | `DHT_NODE` | 0.466 [0.403, 0.537] | 0.236 [0.205, 0.264] | 0.796 | 0.263 | 0.90x |
| `DECOY_POLLING` | `GLOBAL_TESTBED_OBSERVER` | 0.484 [0.414, 0.560] | 0.250 [0.208, 0.295] | 0.869 | 0.263 | 0.95x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.490 [0.444, 0.540] | 0.269 [0.212, 0.333] | 1.000 | 0.263 | 1.02x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.547 [0.506, 0.588] | 0.279 [0.225, 0.332] | 0.997 | 0.263 | 1.06x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.489 [0.444, 0.532] | 0.246 [0.186, 0.309] | 0.999 | 0.263 | 0.93x |
| `STRICT_POISSON_RS` | `ACCESS_OPERATOR` | 0.518 [0.478, 0.557] | 0.273 [0.216, 0.321] | 1.000 | 0.263 | 1.04x |
| `STRICT_POISSON_RS` | `DHT_NODE` | 0.504 [0.479, 0.528] | 0.230 [0.206, 0.256] | 0.997 | 0.263 | 0.87x |
| `STRICT_POISSON_RS` | `GLOBAL_TESTBED_OBSERVER` | 0.530 [0.493, 0.565] | 0.282 [0.243, 0.318] | 1.000 | 0.263 | 1.07x |
| `TOR_STRICT_POISSON` | `ACCESS_OPERATOR` | 0.478 [0.440, 0.517] | 0.234 [0.182, 0.286] | 0.999 | 0.263 | 0.89x |
| `TOR_STRICT_POISSON` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.287 [0.206, 0.364] | 1.000 | 0.263 | 1.09x |
| `TOR_STRICT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.232 [0.186, 0.271] | 1.000 | 0.263 | 0.88x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.481 [0.411, 0.544] | 0.247 [0.214, 0.279] | 0.979 | 0.263 | 0.94x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.478 [0.412, 0.536] | 0.270 [0.225, 0.317] | 0.971 | 0.263 | 1.02x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.484 [0.417, 0.544] | 0.245 [0.216, 0.273] | 0.979 | 0.263 | 0.93x |

