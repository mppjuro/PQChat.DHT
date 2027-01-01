# Where an Android message waits

The key difference for offline delivery is which component must retain a message
after the sender disconnects. That choice determines what must be trusted, which
identifiers can be observed and when Android can discover an incoming message.

**Scope.** This comparison covers private text and private groups on Android,
reviewed 2 January 2027. The PQChat.DHT source snapshot is
[233b9914](https://github.com/mppjuro/PQChat.DHT/tree/233b991420bcb66e33e2a3994d4891e3f0940e4d).
The other columns describe project documentation or published source, including
explicitly identified beta features. The references column applies to the whole
row. Client licenses exclude bundled dependencies, server software and trademarks.

## Topology, registration and retention

| Android client | Routing and required infrastructure | How peers are named | Where a message waits | Evidence |
| --- | --- | --- | --- | --- |
| PQChat.DHT | A leaf client uses public Mainline DHT nodes or a libp2p backend. A chat service account is unnecessary. | A local contact is paired by invitation and verified using a short code. | An encrypted slot can survive on peers. Retrieval depends on retention, refresh and polling. No guaranteed offline window. | [Architecture](architecture.md), [flows](message_flows.md), [BEP 44](https://www.bittorrent.org/beps/bep_0044.html) |
| Signal | A service routes messages to registered devices. | The usual flow verifies a phone number. An optional [Android beta](https://support.signal.org/hc/en-us/articles/11197884108826-Phone-Numberless-Registration-for-Android-beta) also documents a paid, key-based signup. | Devices have separate temporary queues, so a linked device can catch up independently. | [Registration](https://support.signal.org/hc/en-us/articles/360007318691-Register-a-phone-number), [device queues](https://support.signal.org/hc/en-us/articles/5532268300186-Disappearing-Messages-with-a-Linked-Device) |
| Briar | Contacts synchronize directly over Tor, local Wi-Fi or Bluetooth. | The nickname and password protect an account on the device. | Local synchronization requires overlapping availability or a relay opportunity. Briar Mailbox can bridge different online times. | [Network](https://briarproject.org/how-it-works/), [manual](https://briarproject.org/manual/) |
| SimpleX Chat | Users can select independent message relays. | Local profiles and connection-specific addresses avoid a global user identifier. | Relays temporarily hold encrypted messages for disconnected recipients. | [Network and storage](https://simplex.chat/en/messaging/), [FAQ](https://simplex.chat/faq/index.html) |
| Session | The network assigns storage nodes to an account. Onion requests reach the recipient's swarm. | An Account ID can be created without email or phone registration. | Members of the destination swarm replicate the queued ciphertext for later retrieval. | [Identity](https://sessionapp.zendesk.com/hc/en-us/articles/4439026470169-How-does-Session-protect-my-identity), [routing](https://github.com/session-foundation/session-docs/blob/main/session-network/session-protocol/onion-requests-and-message-routing.md) |

## Protocols, metadata and groups

| Android client | Scope of post-quantum support | Metadata boundary and private groups | Client license and sources |
| --- | --- | --- | --- |
| PQChat.DHT | ML-KEM-512 and X25519 contribute to pairing and rekeying. This scope does not extend to every signature. | Fixed-size records, decoys and optional Tor address distinct observations. Public slot access can still be correlated. Groups use sender epochs and per-recipient slots. | [GPL v3](../LICENSE), [protocol](PROTOCOL.md), [evaluation](threat_model.md), [group flow](message_flows.md) |
| Signal | PQXDH contributes to session establishment. Triple Ratchet combines the classical Double Ratchet with the Sparse Post-Quantum Ratchet. Compatible peer support matters. | Sealed Sender reduces sender information at the service. Routing still needs a destination. Signal describes private group membership. | [Signal-Android, AGPL v3](https://github.com/signalapp/Signal-Android), [ratchets](https://signal.org/blog/spqr/), [sealed sender](https://signal.org/blog/sealed-sender/), [groups](https://support.signal.org/hc/en-us/articles/360007319331-Group-chats) |
| Briar | The cited product guides do not establish deployment of a PQ ratchet. | Tor protects internet routing. Nearby links have a different observer model. Private groups offer threaded replies. | [GPL v3 or later](https://f-droid.org/en/packages/org.briarproject.briar.android/), [manual](https://briarproject.org/manual/), [network](https://briarproject.org/how-it-works/) |
| SimpleX Chat | The project documents a quantum-resistant ratchet for direct conversations. Coverage is not inferred for every group or call. | Connection-specific queues reduce cross-contact linkage by ID. Group state resides with members and messages fan out individually. | [AGPL v3](https://github.com/simplex-chat/simplex-chat), [PQ support](https://simplex.chat/faq/index.html), [direct chats](https://simplex.chat/blog/20240314-simplex-chat-v5-6-quantum-resistance-signal-double-ratchet-algorithm.html), [groups](https://simplex.chat/docs/guide/secret-groups.html) |
| Session | The cited specification describes PQ support as planned for Protocol V2. This is insufficient to credit a deployed Android feature. | Onion routing separates request hops. Swarm placement depends on an Account ID. The protocol also defines encrypted groups. | [GPL v3](https://github.com/session-foundation/session-android), [protocol status](https://github.com/session-foundation/session-docs/blob/main/session-network/session-protocol/README.md), [routing](https://github.com/session-foundation/session-docs/blob/main/session-network/session-protocol/onion-requests-and-message-routing.md) |

## Energy, delay and strength of evidence

| Client | Evidence for energy and latency | What can be concluded |
| --- | --- | --- |
| PQChat.DHT | [Tier 5 design](PERFORMANCE.md) and [completed emulator run](https://github.com/mppjuro/PQChat.DHT/actions/runs/53164881171) on [41f15da8](https://github.com/mppjuro/PQChat.DHT/commit/41f15da812672a721188139c3bff30977d6ca110) | Instrumentation covers application work and loopback delivery. The optional phone job was skipped. Battery drain and public-network end-to-end delay remain unmeasured by this run. A [public DHT self-read](dht_retention_report.md) measures a different endpoint. |
| Signal | [Android delivery guidance](https://support.signal.org/hc/en-us/articles/360027913252-Troubleshoot-receiving-messages) | Background restrictions can delay receipt. The guidance supplies no matched energy or percentile benchmark. |
| Briar | [Internet use on battery](https://briarproject.org/manual/) and [Android limitations](https://www.briarproject.org/news/2026-maintenance-mode/) | Disabling internet on battery limits synchronization opportunities. Local connectivity and Mailbox availability change the delay distribution. |
| SimpleX Chat | [Android notification modes](https://simplex.chat/docs/guide/notifications.html) | Always-on reception costs more battery according to the guide. Periodic checks add waiting time. The documented interval is not a measured delivery percentile. |
| Session | [Android notification options](https://sessionapp.zendesk.com/hc/en-us/articles/4439028541849-How-do-push-notifications-work-on-mobile-platforms) | Periodic checks and FCM have different wake-up paths. The latter introduces a push provider. No common energy or latency trace was collected here. |

**Experimental boundary.** Only PQChat.DHT has repository test evidence in this
comparison. No ranking by speed, anonymity or battery life follows from these
sources. A matched study would randomize client order on the same unplugged
phones, report versions and default notification settings, hold connectivity and
message sizes fixed, and repeat foreground, locked-screen and offline trials.
Measure time to authenticated display, failures by a common deadline and net
energy above idle per delivered message. Include failed sends in denominators
and state the censoring rule for latency percentiles.

## LaTeX and source index

Include [the table](comparative_analysis.tex) with the packages listed in its header.
[BibTeX entries](thesis_sources.bib) use the following source keys.

- [PQChat.DHT, Android and research tooling](https://github.com/mppjuro/PQChat.DHT/tree/233b991420bcb66e33e2a3994d4891e3f0940e4d) · PQChat.DHT contributors · `pqSource`
- [Android performance measurements, run 53164881171](https://github.com/mppjuro/PQChat.DHT/actions/runs/53164881171) · PQChat.DHT contributors · `pqEvidence`
- [Signal-Android source code and license](https://github.com/signalapp/Signal-Android) · Signal · `signalAndroid`
- [Register a phone number](https://support.signal.org/hc/en-us/articles/360007318691-Register-a-phone-number) · Signal · `signalRegistration`
- [Phone Numberless Registration for Android beta](https://support.signal.org/hc/en-us/articles/11197884108826-Phone-Numberless-Registration-for-Android-beta) · Signal · `signalBeta`
- [Signal Protocol and Post-Quantum Ratchets](https://signal.org/blog/spqr/) · Signal · `signalPQ`
- [Technology preview: Sealed sender for Signal](https://signal.org/blog/sealed-sender/) · Signal · `signalSender`
- [Group chats](https://support.signal.org/hc/en-us/articles/360007319331-Group-chats) · Signal · `signalGroups`
- [Disappearing Messages with a Linked Device](https://support.signal.org/hc/en-us/articles/5532268300186-Disappearing-Messages-with-a-Linked-Device) · Signal · `signalDelivery`
- [Troubleshoot receiving messages](https://support.signal.org/hc/en-us/articles/360027913252-Troubleshoot-receiving-messages) · Signal · `signalPower`
- [How it works](https://briarproject.org/how-it-works/) · Briar Project · `briarNetwork`
- [Briar User Manual](https://briarproject.org/manual/) · Briar Project · `briarUser`
- [Briar for Android, licensing information](https://f-droid.org/en/packages/org.briarproject.briar.android/) · F-Droid · `briarLicense`
- [Briar is in maintenance mode](https://www.briarproject.org/news/2026-maintenance-mode/) · Briar Project · `briarPower`
- [SimpleX Chat source code and license](https://github.com/simplex-chat/simplex-chat) · SimpleX Chat · `simplexSource`
- [Messaging network and temporary storage](https://simplex.chat/en/messaging/) · SimpleX Chat · `simplexRelay`
- [Frequently asked questions, post-quantum cryptography](https://simplex.chat/faq/index.html) · SimpleX Chat · `simplexPQ`
- [Adding quantum resistance to the double ratchet algorithm](https://simplex.chat/blog/20240314-simplex-chat-v5-6-quantum-resistance-signal-double-ratchet-algorithm.html) · SimpleX Chat · `simplexKEM`
- [Groups](https://simplex.chat/docs/guide/secret-groups.html) · SimpleX Chat · `simplexGroups`
- [Notifications](https://simplex.chat/docs/guide/notifications.html) · SimpleX Chat · `simplexPower`
- [Session Android source code and license](https://github.com/session-foundation/session-android) · Session Technology Foundation · `sessionSource`
- [Onion requests and message routing](https://github.com/session-foundation/session-docs/blob/main/session-network/session-protocol/onion-requests-and-message-routing.md) · Session Technology Foundation · `sessionNetwork`
- [Session protocol](https://github.com/session-foundation/session-docs/blob/main/session-network/session-protocol/README.md) · Session Technology Foundation · `sessionProtocol`
- [How does Session protect my identity?](https://sessionapp.zendesk.com/hc/en-us/articles/4439026470169-How-does-Session-protect-my-identity) · Session Technology Foundation · `sessionId`
- [How do push notifications work on mobile platforms?](https://sessionapp.zendesk.com/hc/en-us/articles/4439028541849-How-do-push-notifications-work-on-mobile-platforms) · Session Technology Foundation · `sessionPower`
