"""Shared checkpoint names for the emulator driver and nightly JUnit checks."""

#: Scenario checkpoint names required in the 3-emulator blind cooperative republish report.
BLIND_REPUBLISH_ASSERTIONS = [
    "SAS 8-Digit Match (alice_bob)",
    "Charlie Zero-Contact Isolation",
    "Alice -> DHT Offline Message Stored",
    "Charlie Blindly Harvested Foreign Packet",
    "Alice Offline & DHT Storage Evicted",
    "Charlie Blindly Republished Foreign Packet",
    "Bob Decrypted Charlie-Republished Message",
]

#: Additional deliveries that distinguish the four-node scenario from the three-node run.
FOURTH_MEMBER_ASSERTIONS = [
    "SAS 8-Digit Match (alice_dave)", "Group Received on Dave",
    "Dave Received Msg 1", "Dave Received Msg 2", "Dave Received Msg 3",
    "Alice Received Msg 4", "Bob Received Msg 4", "Charlie Received Msg 4",
    "Dave Received & Played Voice Note (0x09)", "Dave Post-Rekey Delivery (Epoch 2)",
]
