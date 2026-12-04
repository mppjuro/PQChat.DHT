# Message flows

[Overview](../README.md) · [Architecture](architecture.md) · [Protocol](PROTOCOL.md) · **Message flows** · [Development](development.md) · [Verification](verification.md) · [Research](research.md) · [License](../LICENSE)

These diagrams follow the logical application operations. Storage, delivery, and reading are separate events. The [wire specification](PROTOCOL.md) defines the exact formats and limits.

## Pairing and authenticated text

```mermaid
sequenceDiagram
    participant Alice
    participant QR as Out-of-band QR or PNG
    participant Net as Selected transport
    participant Bob
    Alice->>QR: Present the 832-byte hybrid public key and 32-byte seed
    Bob->>QR: Read the 864-byte pairing payload
    Bob->>Bob: Encapsulate and derive confirmation and SAS values
    Bob->>Net: Publish type 0x01 in a 900-byte rendezvous record
    Alice->>Net: Retrieve the record from the rendezvous slot
    Alice->>Alice: Decapsulate, authenticate and derive ratchet chains
    Note over Alice,Bob: Compare and confirm the eight-digit SAS out of band
    Alice->>Net: Publish type 0x02 using a fresh ratchet slot
    Bob->>Net: Obtain the record within the logical poll budget
    Bob->>Bob: Verify the AEAD, ratchet state and optional SQIsign signature
```

```mermaid
flowchart LR
    Text["Direct text and optional reply or TTL"]
    Text --> Signed{"SQIsign enabled for this send?"}
    Signed -->|Yes| Trailer["Append PQSQIS01, 97-byte public key, and 224-byte signature"]
    Signed -->|No| Encrypt
    Trailer --> Encrypt["Pad and encrypt the 900-byte frame"]
    Encrypt --> Verify["Authenticate the ciphertext and verify any signature"]
    Verify --> Match{"SAS verified and key matches, or first key to pin?"}
    Match -->|Yes| Badge["Show Verified signature"]
```

A valid signature on a contact that has yet to confirm SAS can be delivered without the badge. A signed frame with an invalid signature or a conflicting pinned key is rejected. Signing is optional, uses space inside the ciphertext, and leaves the outer BEP-44 Ed25519 signature unchanged.

## Routing and fallback

```mermaid
flowchart LR
    Out["Outgoing packet"] --> Policy{"Configured policy and packet type"}
    Policy -->|DHT preferred| Mainline["Attempt Mainline BEP-44"]
    Mainline -->|Eligible failure| Stream["Try libp2p and its configured alternate path"]
    Policy -->|Direct media preferred| Direct["Attempt a direct libp2p stream"]
    Direct -->|Eligible failure| Chunks["Publish DHT chunks"]
    Policy -->|Tor required| Proxy{"Is the SOCKS route available?"}
    Proxy -->|Yes| Tor["Send through configured Tor first hop"]
    Proxy -->|No| Wait["Block network writes until routing is available"]
```

The Tor availability check applies to both the preferred backend and fallback. An accepted Kademlia write establishes publication, whereas a direct-stream acknowledgment confirms peer acceptance at the stream layer. The [test procedure](verification.md#emulator-fault-injection) observes receiver delivery separately.

## Receipts and slot cleanup

```mermaid
flowchart LR
    RX["Authenticate and accept the incoming frame"] --> Queue["Queue a PQAC cover acknowledgment"]
    Read["User reads messages"] --> Bitmap["Optional PQRR read window"]
    Bitmap --> Queue
    Queue --> Ack["Write the 900-byte acknowledgment at its derived target"]
    RX --> Tomb["Schedule eligible consumed-slot tombstones at seq + 1"]
```

The optional read window includes a base sequence and a 64-bit bitmap. A tombstone contains 900 bytes of random noise. Observers can still see access time and the mutable sequence change.

## Attachments and voice

```mermaid
flowchart LR
    Image["PNG-8 photo"] --> Pref{"Direct media route eligible?"}
    Pref -->|Yes| Direct["Encrypted direct libp2p media"]
    Direct -->|Fallback| Split
    Pref -->|No| Split["Split into type 0x05 records"]
    Split --> Legacy["Legacy 800-byte data chunks"]
    Split --> Coded["Optional Reed–Solomon stripes"]
    Legacy --> Assemble["Resume and assemble the image"]
    Coded --> Assemble
    PCM["8 kHz mono PCM"] --> Voice["LPC-10 encode and segment into type 0x09 frames"]
    Voice --> Reassemble["Authenticate segments and reassemble before playback"]
```

The [calibration](erasure_coding_calibration.md) explains the logical PUT budget, replica attempts, and recovery trade-offs of the `2/3`, `3/4`, and `3/5` presets. Small vector sketches can instead use the `pqsketch:v1:` text-frame representation.

## Groups, polls and rekeying

```mermaid
flowchart LR
    Invite["Send a group or sealed invite"] --> Slot["Derive recipient-specific slots"]
    Slot --> Frame["Authenticate the target, group ID and sender member ID"]
    Frame --> Fan["Queue distinct records for recipients"]
    Fan --> Update["Receive chat, poll or control operation"]
    Fan --> Rotate["Rotate sender keys when rekeying is due or a member leaves"]
    Rotate --> Fan
```

Group polls use three type `0x0A` subtypes for creation, voting and closing. The [specification](PROTOCOL.md#74-complete-bit-and-byte-specification-for-types-0x01-to-0x0f) also covers reactions, location pins, ephemeral timers, safety canaries, trusted introducers, resynchronization and key revocation.

## Polling and cover traffic

```mermaid
flowchart TB
    Inputs["Screen, process, and active chat state"] --> State{"Resolve polling state"}
    State --> Fore["Foreground chat: 10 s"]
    State --> Active["Other foreground screen: 1 min"]
    State --> Back["Background interactive: 5 min"]
    State --> Doze["Screen off or Doze policy: 15 min"]
    Fore --> Budget["Schedule up to eight logical targets per polling cycle"]
    Active --> Budget
    Back --> Budget
    Doze --> Budget
    Budget --> Decoys["Allocate real lookups and fill unused slots with decoys"]
    Tick["Poisson send opportunity"] --> WFQ["Select urgent traffic or the next weighted queue slot"]
```

The intervals are defaults. WorkManager, alarm scheduling and operating-system throttling affect observed timing. See [Android background execution](android_lifecycle_background_execution.md).
