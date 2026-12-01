# Blinded Private-DHT Traffic Analysis Experiment Report

- **Data Source**: `TESTBED` (`PRIVATE_DHT_CLUSTER`)
- **Blinding**: Sealed ground truth, opaque client/session IDs, evaluated on `8` strictly held-out sessions (disjoint from `2` calibration sessions).
- **Topology**: `40` private BEP-5/BEP-44 Kademlia nodes, `20` clients, `4`-hour timeline, groups of size `[2, 4, 6, 8, 10]`.
- **Regimes**: `NORMAL, DOZE`

## Regime: NORMAL

### Task: `active_hour_detection`

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.469 [0.425, 0.513] | 0.472 | 1.00x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.425 [0.350, 0.506] | 0.472 | 0.90x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.463 [0.369, 0.544] | 0.472 | 0.97x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.482 [0.447, 0.519] | 0.481 [0.450, 0.531] | 0.491 | 0.98x |
| `VANILLA_DHT` | `DHT_NODE` | 0.447 [0.404, 0.491] | 0.450 [0.362, 0.531] | 0.491 | 0.91x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.482 [0.447, 0.519] | 0.469 [0.431, 0.519] | 0.491 | 0.96x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.708 [0.680, 0.734] | 0.644 [0.613, 0.675] | 0.463 | 1.40x |
| `NO_MASKING` | `DHT_NODE` | 0.679 [0.644, 0.710] | 0.675 [0.613, 0.738] | 0.463 | 1.46x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.708 [0.680, 0.734] | 0.669 [0.613, 0.719] | 0.463 | 1.45x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.480 [0.419, 0.545] | 0.456 [0.369, 0.538] | 0.486 | 0.94x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.465 [0.429, 0.504] | 0.419 [0.344, 0.500] | 0.486 | 0.86x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.480 [0.419, 0.545] | 0.469 [0.394, 0.556] | 0.486 | 0.96x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.458 | 2.19x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.998 [0.996, 0.999] | 1.000 [1.000, 1.000] | 0.458 | 2.19x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.458 | 2.19x |

### Task: `pair_identification`

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.073 [0.021, 0.135] | 0.053 | 1.39x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.042 [0.021, 0.073] | 0.053 | 0.79x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.031 [0.000, 0.073] | 0.053 | 0.59x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.073 [0.031, 0.115] | 0.053 | 1.39x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.031 [0.000, 0.062] | 0.053 | 0.59x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.083 [0.031, 0.135] | 0.053 | 1.58x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.872 [0.855, 0.885] | 0.302 [0.219, 0.375] | 0.053 | 5.74x |
| `NO_MASKING` | `DHT_NODE` | 0.965 [0.932, 0.992] | 0.865 [0.771, 0.948] | 0.053 | 16.43x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [0.999, 1.000] | 1.000 [1.000, 1.000] | 0.053 | 19.00x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.500 [0.419, 0.570] | 0.010 [0.000, 0.031] | 0.053 | 0.20x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.511 [0.402, 0.620] | 0.042 [0.000, 0.083] | 0.053 | 0.79x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.525 [0.444, 0.608] | 0.010 [0.000, 0.031] | 0.053 | 0.20x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.563 [0.501, 0.645] | 0.083 [0.021, 0.156] | 0.053 | 1.58x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.618 [0.540, 0.691] | 0.208 [0.156, 0.281] | 0.053 | 3.96x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.652 [0.599, 0.726] | 0.208 [0.135, 0.292] | 0.053 | 3.96x |

### Task: `group_membership_2_10`

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.275 [0.222, 0.332] | 0.263 | 1.04x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.247 [0.203, 0.289] | 0.263 | 0.94x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.250 [0.214, 0.292] | 0.263 | 0.95x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.263 [0.223, 0.310] | 0.263 | 1.00x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.253 [0.199, 0.306] | 0.263 | 0.96x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.277 [0.229, 0.323] | 0.263 | 1.05x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.644 [0.596, 0.691] | 0.389 [0.343, 0.435] | 0.263 | 1.48x |
| `NO_MASKING` | `DHT_NODE` | 0.563 [0.535, 0.589] | 0.420 [0.361, 0.497] | 0.263 | 1.60x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.647 [0.600, 0.694] | 0.457 [0.374, 0.536] | 0.263 | 1.74x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.510 [0.452, 0.570] | 0.307 [0.248, 0.368] | 0.263 | 1.17x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.485 [0.458, 0.518] | 0.272 [0.227, 0.318] | 0.263 | 1.03x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.510 [0.453, 0.571] | 0.310 [0.256, 0.368] | 0.263 | 1.18x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.553 [0.516, 0.588] | 0.232 [0.187, 0.283] | 0.263 | 0.88x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.527 [0.488, 0.566] | 0.268 [0.229, 0.306] | 0.263 | 1.02x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.558 [0.519, 0.595] | 0.235 [0.193, 0.286] | 0.263 | 0.89x |

## Regime: DOZE

### Task: `active_hour_detection`

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.519 [0.469, 0.569] | 0.477 | 1.09x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.456 [0.394, 0.519] | 0.477 | 0.96x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.475 [0.406, 0.544] | 0.477 | 1.00x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.496 [0.485, 0.507] | 0.494 [0.456, 0.537] | 0.481 | 1.02x |
| `VANILLA_DHT` | `DHT_NODE` | 0.468 [0.435, 0.505] | 0.419 [0.369, 0.481] | 0.481 | 0.87x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.496 [0.485, 0.507] | 0.481 [0.444, 0.519] | 0.481 | 1.00x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.730 [0.688, 0.770] | 0.688 [0.631, 0.738] | 0.470 | 1.47x |
| `NO_MASKING` | `DHT_NODE` | 0.719 [0.694, 0.748] | 0.731 [0.694, 0.762] | 0.470 | 1.56x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.730 [0.688, 0.770] | 0.706 [0.631, 0.769] | 0.470 | 1.50x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.465 [0.420, 0.511] | 0.419 [0.356, 0.475] | 0.480 | 0.88x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.485 [0.470, 0.503] | 0.463 [0.400, 0.537] | 0.480 | 0.96x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.465 [0.420, 0.511] | 0.425 [0.331, 0.500] | 0.480 | 0.89x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.494 | 2.03x |
| `EPOCH_POLICY` | `DHT_NODE` | 1.000 [0.999, 1.000] | 1.000 [1.000, 1.000] | 0.494 | 2.03x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 1.000 [1.000, 1.000] | 1.000 [1.000, 1.000] | 0.494 | 2.03x |

### Task: `pair_identification`

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.062 [0.021, 0.115] | 0.053 | 1.19x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.062 [0.010, 0.115] | 0.053 | 1.19x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.073 [0.031, 0.115] | 0.053 | 1.39x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.042 [0.010, 0.083] | 0.053 | 0.79x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.021 [0.000, 0.052] | 0.053 | 0.40x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.031 [0.010, 0.062] | 0.053 | 0.59x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.843 [0.822, 0.867] | 0.312 [0.219, 0.406] | 0.053 | 5.94x |
| `NO_MASKING` | `DHT_NODE` | 0.906 [0.866, 0.947] | 0.802 [0.740, 0.875] | 0.053 | 15.24x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.991 [0.985, 0.997] | 0.948 [0.927, 0.979] | 0.053 | 18.01x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.525 [0.497, 0.556] | 0.052 [0.021, 0.104] | 0.053 | 0.99x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.548 [0.503, 0.599] | 0.083 [0.042, 0.146] | 0.053 | 1.58x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.554 [0.528, 0.585] | 0.062 [0.021, 0.115] | 0.053 | 1.19x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.665 [0.623, 0.720] | 0.135 [0.073, 0.208] | 0.053 | 2.57x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.660 [0.606, 0.724] | 0.125 [0.042, 0.229] | 0.053 | 2.38x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.683 [0.636, 0.740] | 0.167 [0.115, 0.229] | 0.053 | 3.17x |

### Task: `group_membership_2_10`

| Policy | Perspective | ROC-AUC (95% CI) | Top-k (95% CI) | Random | Lift vs Random |
| :--- | :--- | :---: | :---: | :---: | :---: |
| `SILENCE` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.209 [0.167, 0.247] | 0.263 | 0.79x |
| `SILENCE` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.256 [0.198, 0.319] | 0.263 | 0.97x |
| `SILENCE` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.212 [0.184, 0.246] | 0.263 | 0.81x |
| `VANILLA_DHT` | `ACCESS_OPERATOR` | 0.500 [0.500, 0.500] | 0.271 [0.244, 0.306] | 0.263 | 1.03x |
| `VANILLA_DHT` | `DHT_NODE` | 0.500 [0.500, 0.500] | 0.289 [0.244, 0.340] | 0.263 | 1.10x |
| `VANILLA_DHT` | `GLOBAL_TESTBED_OBSERVER` | 0.500 [0.500, 0.500] | 0.292 [0.238, 0.349] | 0.263 | 1.11x |
| `NO_MASKING` | `ACCESS_OPERATOR` | 0.641 [0.561, 0.715] | 0.385 [0.339, 0.426] | 0.263 | 1.46x |
| `NO_MASKING` | `DHT_NODE` | 0.543 [0.495, 0.578] | 0.331 [0.264, 0.408] | 0.263 | 1.26x |
| `NO_MASKING` | `GLOBAL_TESTBED_OBSERVER` | 0.650 [0.578, 0.717] | 0.430 [0.358, 0.505] | 0.263 | 1.63x |
| `CONSTANT_POISSON` | `ACCESS_OPERATOR` | 0.513 [0.445, 0.572] | 0.258 [0.213, 0.302] | 0.263 | 0.98x |
| `CONSTANT_POISSON` | `DHT_NODE` | 0.523 [0.477, 0.564] | 0.257 [0.223, 0.281] | 0.263 | 0.98x |
| `CONSTANT_POISSON` | `GLOBAL_TESTBED_OBSERVER` | 0.516 [0.448, 0.575] | 0.258 [0.213, 0.302] | 0.263 | 0.98x |
| `EPOCH_POLICY` | `ACCESS_OPERATOR` | 0.481 [0.422, 0.536] | 0.223 [0.163, 0.274] | 0.263 | 0.85x |
| `EPOCH_POLICY` | `DHT_NODE` | 0.477 [0.414, 0.539] | 0.267 [0.219, 0.313] | 0.263 | 1.01x |
| `EPOCH_POLICY` | `GLOBAL_TESTBED_OBSERVER` | 0.486 [0.425, 0.540] | 0.223 [0.163, 0.274] | 0.263 | 0.85x |

