"""Mandatory signed-APK checks shared by the device driver and publication gate."""

#: Device count required in each signed application phase.
PHASE_NODES = {"core": 2, "groups_media_privacy": 3, "background_audit": 2}
#: Device evidence required in addition to the common pairing check.
PHASE_STEPS = {
    "core": (
        "Alice -> Bob Direct Message", "Sender Cover-ACK State", "Bob -> Alice Direct ACK",
        "ML-KEM-512 Rekey",
    ),
    "groups_media_privacy": (
        "SAS 8-Digit Match (alice_charlie)", "Group Created by Alice", "Group Received on Bob", "Group Received on Charlie",
        "Bob Received Msg 1", "Charlie Received Msg 1", "Alice Received Msg 2",
        "Charlie Received Msg 2", "Alice Received Msg 3", "Bob Received Msg 3",
        "Group Multi-Turn Complete", "Group Emoji Reaction (0x07)", "Group Location Pin (0x08)",
        "Group Ephemeral Message (MAGIC_EPHEMERAL)", "Group Poll Votes Tallied (0x0A)",
        "Bob Received & Played Voice Note (0x09)", "Charlie Received & Played Voice Note (0x09)",
        "50-Message Auto-Rekey Triggered", "Bob Post-Rekey Delivery (Epoch 2)",
        "Charlie Post-Rekey Delivery (Epoch 2)", "Duress PIN & DecoyNotesScreen",
    ),
    "background_audit": ("Deep idle confirmed", "Post-Doze Delivery"),
}


def release_steps(phase: str) -> list[str]:
    """Return each required device assertion, including the pairing prerequisite."""
    return ["SAS 8-Digit Match (alice_bob)", *PHASE_STEPS[phase]]
