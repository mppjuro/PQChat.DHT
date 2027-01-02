# Longitudinal DHT Study Report: `dht-study-20261226T025729Z-2bca93`

- **Protocol Version:** `v1` (`launch_waves=1`)
- **Environment:** `live`
- **Data Sources:** `{"bep44": "LIVE_MAINLINE_BEP44"}`
- **Window:** `2026-12-26T02:57:29Z` -> `2027-01-02T03:02:17Z` (`168.08 h` observed)
- **Observations:** `210625` rows (`ignored_other_campaigns=27500`, `sha256:56e873ac75a4...`)
- **Republish Events:** `36800` rows (`ignored_other_campaigns=12575`, `sha256:f89e526fc4d0...`)

## Control Cohorts (No Republishing)

| Cohort | Transport | RMST (h) | Median TTL (h) | $t_{5\%\text{ loss}}$ (h) | $t_{95\%\text{ loss}}$ (h) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `control_rs_2of3` | `bep44` | 25.26 | 11.51 | 0.00 | 151.94 |
| `control_rs_3of5` | `bep44` | 24.12 | 11.01 | 0.00 | 72.77 |
| `control_single` | `bep44` | 54.20 | 14.01 | 0.18 | --- |

## Four-Metric Separation & Error Breakdown

| Cohort | Transport | Slot Avail. | k/n Thr. | RS+AEAD | E2E Deliv. | Block 95% CI | p95 RS Lat. (ms) | Stale Seq | Hash Mis. |
| :--- | :--- | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: |
| `blind_pool_1h` | `bep44` | 99.60% | 99.60% | N/A | N/A | [99.4%, 99.8%] | 12222.1 | 0 | 0 |
| `blind_pool_2h` | `bep44` | 99.55% | 99.55% | N/A | N/A | [99.2%, 99.8%] | 12291.5 | 0 | 0 |
| `blind_pool_2h_rs_2of3` | `bep44` | 99.71% | 100.00% | N/A | N/A | [100.0%, 100.0%] | 12037.3 | 0 | 0 |
| `blind_pool_6h` | `bep44` | 97.19% | 97.19% | N/A | N/A | [96.0%, 98.2%] | 15037.8 | 0 | 0 |
| `control_rs_2of3` | `bep44` | 68.40% | 72.73% | N/A | N/A | [64.1%, 81.3%] | 15062.5 | 0 | 0 |
| `control_rs_3of5` | `bep44` | 66.88% | 78.23% | N/A | N/A | [70.7%, 85.2%] | 15268.3 | 0 | 0 |
| `control_single` | `bep44` | 68.67% | 68.67% | N/A | N/A | [57.6%, 79.4%] | 15050.0 | 0 | 0 |
| `owner_12h` | `bep44` | 87.07% | 87.07% | N/A | N/A | [82.0%, 91.4%] | 15073.1 | 371 | 358 |
| `owner_1h` | `bep44` | 96.83% | 96.83% | N/A | N/A | [96.0%, 97.6%] | 15053.0 | 115 | 136 |
| `owner_24h` | `bep44` | 85.73% | 85.73% | N/A | N/A | [81.0%, 90.3%] | 15224.6 | 380 | 333 |
| `owner_2h` | `bep44` | 96.39% | 96.39% | N/A | N/A | [95.1%, 97.5%] | 15055.6 | 114 | 159 |
| `owner_2h_rs_2of3` | `bep44` | 95.19% | 99.46% | N/A | N/A | [99.1%, 99.7%] | 15042.4 | 431 | 652 |
| `owner_30m` | `bep44` | 96.43% | 96.43% | N/A | N/A | [95.3%, 97.4%] | 15179.0 | 133 | 151 |
| `owner_4h` | `bep44` | 95.19% | 95.19% | N/A | N/A | [93.9%, 96.3%] | 15062.9 | 135 | 224 |
| `owner_6h` | `bep44` | 93.18% | 93.18% | N/A | N/A | [89.9%, 95.6%] | 15062.7 | 215 | 226 |

## Actual vs Estimated Cost & Transient Drops

| Cohort | Transport | Actual KB/d | Est. KB/d | Actual Q/d | Est. Q/d | Msg Drops | Recovered | Transient 1-Miss |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `blind_pool_1h` | `bep44` | N/A | 29.99 | N/A | 182.6 | 31 | 31 | 29 |
| `blind_pool_2h` | `bep44` | N/A | 14.99 | N/A | 89.9 | 37 | 37 | 36 |
| `blind_pool_2h_rs_2of3` | `bep44` | N/A | 44.98 | N/A | 272.0 | 0 | 0 | 0 |
| `blind_pool_6h` | `bep44` | N/A | 5.00 | N/A | 30.3 | 209 | 208 | 185 |
| `control_rs_2of3` | `bep44` | N/A | 0.54 | N/A | 3.3 | 882 | 864 | 0 |
| `control_rs_3of5` | `bep44` | N/A | 0.89 | N/A | 5.6 | 810 | 797 | 0 |
| `control_single` | `bep44` | N/A | 0.18 | N/A | 1.1 | 756 | 736 | 433 |
| `owner_12h` | `bep44` | N/A | 2.50 | N/A | 14.8 | 476 | 471 | 308 |
| `owner_1h` | `bep44` | N/A | 29.99 | N/A | 181.1 | 197 | 197 | 147 |
| `owner_24h` | `bep44` | N/A | 1.25 | N/A | 7.7 | 641 | 631 | 415 |
| `owner_2h` | `bep44` | N/A | 14.99 | N/A | 90.6 | 213 | 211 | 168 |
| `owner_2h_rs_2of3` | `bep44` | N/A | 44.98 | N/A | 270.8 | 39 | 39 | 0 |
| `owner_30m` | `bep44` | N/A | 59.97 | N/A | 359.3 | 270 | 268 | 244 |
| `owner_4h` | `bep44` | N/A | 7.50 | N/A | 45.6 | 280 | 277 | 212 |
| `owner_6h` | `bep44` | N/A | 5.00 | N/A | 30.2 | 310 | 306 | 218 |

## Equal-Budget Comparisons

| Transport | Cohort A | Cohort B | Basis | KB/d (A) | KB/d (B) | Avail. A | Delta (A-B) |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: |
| `bep44` | `blind_pool_1h` | `owner_1h` | `estimated` | 29.99 | 29.99 | 99.60% | +2.76 pp |
| `bep44` | `blind_pool_2h` | `owner_2h` | `estimated` | 14.99 | 14.99 | 99.55% | +3.15 pp |
| `bep44` | `blind_pool_2h_rs_2of3` | `owner_2h_rs_2of3` | `estimated` | 44.98 | 44.98 | 100.00% | +0.54 pp |
| `bep44` | `blind_pool_6h` | `owner_6h` | `estimated` | 5.00 | 5.00 | 97.19% | +4.01 pp |

## Minimum Republishing Thresholds

| Transport / Strategy | RS | Target SLO | Max Interval (h) | Emp. Avail. | KB/day | Queries/day | Status |
| :--- | :---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `bep44` / `blind_pool` | `1/1` | 95.0% | 6.0 | 97.19% | 20.15 | 85.1 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `blind_pool` | `1/1` | 99.0% | 2.0 | 99.55% | 63.58 | 265.9 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `blind_pool` | `1/1` | 99.9% | 1.0 | 99.60% | 127.16 | 533.9 | `BEST_EFFORT_BELOW_SLO` |
| `bep44` / `blind_pool` | `2/3` | 95.0% | 2.0 | 100.00% | 190.80 | 799.7 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `blind_pool` | `2/3` | 99.0% | 2.0 | 100.00% | 190.80 | 799.7 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `blind_pool` | `2/3` | 99.9% | 2.0 | 100.00% | 190.80 | 799.7 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `owner` | `1/1` | 95.0% | 4.0 | 95.19% | 31.69 | 133.1 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `owner` | `1/1` | 99.0% | 1.0 | 96.83% | 126.95 | 531.9 | `BEST_EFFORT_BELOW_SLO` |
| `bep44` / `owner` | `1/1` | 99.9% | 1.0 | 96.83% | 126.95 | 531.9 | `BEST_EFFORT_BELOW_SLO` |
| `bep44` / `owner` | `2/3` | 95.0% | 2.0 | 99.46% | 190.39 | 797.3 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `owner` | `2/3` | 99.0% | 2.0 | 99.46% | 190.39 | 797.3 | `EMPIRICAL_ACHIEVED` |
| `bep44` / `owner` | `2/3` | 99.9% | 2.0 | 99.46% | 190.39 | 797.3 | `BEST_EFFORT_BELOW_SLO` |
