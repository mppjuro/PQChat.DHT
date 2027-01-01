# Tier 5 Android measurements

[performance.yml](../.github/workflows/performance.yml) runs on Mondays at 09:15 UTC and via
manual dispatch. Each coding profile gets a fresh API 35 emulator. The Android instrumentation
runs inside the isolated `org.pqchat.dht.tier5` debug package, with an empty Application
instead of the normal boot sequence. It never needs actual contacts, app settings, a signing
secret, Firebase, a Tor proxy or public DHT access. The production variant does not include
the benchmark sources.

## Workload

One process hosts a sender, three independent receiving endpoints and one storage endpoint
on loopback UDP. One receiver handles direct messages. The other two are the recipients of
a three-member group. Independent ephemeral keys and synthetic texts exercise production
ratchet slot derivation, direct and group AEAD, whole-record coding, queue scheduling,
BEP-44 storage, lookup, reconstruction and authenticated decoding. An authenticated text
match is required. A group message completes at the later of the two receipts. This is a
record delivery benchmark. It excludes pairing, UI, Room, ACK propagation, internet path
delay, real network loss, cellular radio energy and anonymity measurements.

The matrix has 24 cells with three paired scheduling seeds per cell. Each trial offers three
direct and three group messages as a burst and lasts 120 seconds. It keeps polling and
emitting cover traffic after delivery so the time budget is independent of success.

| Factor | Values |
|---|---|
| Strict Poisson rate | 0.25 or 1.0 per second, with the production one-second minimum delay |
| Record coding | OFF, 2/3, 3/5 |
| Polling | Adaptive jitter around 2 s in the first minute and 8 s in the second, or independent exponential intervals with a 4 s mean before a 1 s floor |
| Republishing | No refresh or one refresh of the same encrypted records at 60 s without an ACK source |

The sender signs each encoded value once before it enters the weighted queue. It erases the
signing seed and retains the signed bytes for replay, including the original BEP-44 sequence.
A refresh uses its own payload buffer, so clearing an earlier queue entry cannot change it.
Compare trials within the same revision because signing time moves from the send tick to
initial record preparation. A scheduled refresh might remain queued at the
deadline. The report counts successful refresh writes separately. Polls rotate over message
targets, with remaining constant-batch GET capacity used for decoys. The intervals are
accelerated laboratory settings. Production defaults are unchanged.

## Measurements and interpretation

- `*_ok` and `*_sent` include deadline misses in the denominator. The p50, p95 and p99
  latency columns use nearest ranks on successes only. With at most nine samples per cell
  high percentiles usually equal the maximum. These are exploratory measurements.
- `bytes` counts KRPC application bytes sent and received by the client endpoints. The storage
  node is excluded to avoid counting the same traffic twice. Transfer overhead is the
  percentage change in the median relative to OFF for the same rate and policies.
- CPU is process CPU time in milliseconds. Peak proportional set size (KiB) is sampled
  every second. Queue depth is reported at the peak and end. Counters include the workload
  and instrumentation in the same process.
- `timer_resumes` counts workload timer callbacks, including the refresh timer. BatteryStats
  `alarm_wakeups` counts APK wakeup alarms since the previous snapshot when the service
  reports a comparable package count. Neither measures all kernel wakeups. Missing fields
  stay empty in CSV and appear as dashes in the summary tables.
- Physical measurements require an unplugged device. The power source is checked at the start, every second and at the end. The energy and charge deltas are
  whole-phone BatteryManager readings in nWh and µAh. A missing, non-decreasing or
  insufficiently precise counter is unavailable. No battery value is inferred from emulator
  statistics. No simulated observations or model estimates are combined with measured rows.

Every report includes JSONL trials, CSV observations and summaries, Markdown and LaTeX
tables (packages `graphicx` and `booktabs`). Regenerate from the three downloaded JSONL files
with `python3 scripts/tier5.py emulator --output build/tier5` or substitute `physical`.
The aggregator rejects incomplete matrices, mixed revisions or Android API levels and mislabeled sources.

## Optional physical runner

Use a dedicated Linux runner labelled `pqchat-android-lab`, with Python 3.11+, ADB,
`ANDROID_SERIAL` pointing to an authorized lab phone over wireless debugging, and no
preexisting Tier 5 packages. Use an isolated lab network and a battery with sufficient
charge for about three hours. The runner installs the same two debug APKs as the emulator
and removes them on exit. Select the manual physical option on main or set repository
variable `TIER5_PHONE=true` to opt into weekly measurements. A run without usable
physical counters fails the physical measurement job, retaining diagnostic rows.
