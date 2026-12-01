"""Check synthetic pairing material in the files selected for E2E publication."""

import base64
import hashlib
import hmac
import re
from pathlib import Path
from typing import Iterable, List, Set

if __package__:
    from .testbed.ed25519 import compute_target, generate_keypair
else:
    from testbed.ed25519 import compute_target, generate_keypair


QR_PAYLOAD_SIZE = 864
PAIRING_SEED_SIZE = 32
AUDIT_MARKER = ".pairing-audit-passed"
PAIRING_FIELD = re.compile(
    rb'\b(?:qr_payload_b64|seed_?init|target_?0)["\']?\s*[:=]\s*["\']?[A-Za-z0-9+_/=-]{20,}',
    re.IGNORECASE,
)


def pairing_payloads(image_path: Path) -> List[bytes]:
    """Find pairing QR payloads in an image without displaying their values."""
    import zxingcpp
    from PIL import Image

    payloads = []
    with Image.open(image_path) as image:
        barcodes = zxingcpp.read_barcodes(image, formats=zxingcpp.BarcodeFormat.QRCode)
    for barcode in barcodes:
        try:
            payload = base64.b64decode(barcode.bytes, validate=True)
        except ValueError:
            continue
        if len(payload) == QR_PAYLOAD_SIZE:
            payloads.append(payload)
    return payloads


class PairingAudit:
    """Track synthetic invitations in memory and find their representations in artifacts."""

    def __init__(self):
        self.expected_invitations = 0
        self.registered_invitations = 0
        self._values: Set[bytes] = set()

    def register_invitation(self, payload: bytes) -> None:
        """Register a synthetic invitation decoded from the private handoff image."""
        if len(payload) != QR_PAYLOAD_SIZE:
            raise ValueError("Invalid E2E pairing QR size")
        seed = payload[-PAIRING_SEED_SIZE:]
        # Match HandshakeManager.computeTarget0 and the app's HKDF-SHA512 parameters.
        prk = hmac.digest(bytes(hashlib.sha512().digest_size), seed, "sha512")
        signing_seed = hmac.digest(prk, b"hs_ed25519\x01", "sha512")[:PAIRING_SEED_SIZE]
        public_key, _ = generate_keypair(signing_seed)
        target = compute_target(public_key)
        for value in (payload, seed, target):
            hex_value = value.hex().encode("ascii")
            self._values.update((value, hex_value, hex_value.upper()))
            self._values.add(base64.b64encode(value).rstrip(b"="))
            self._values.add(base64.urlsafe_b64encode(value).rstrip(b"="))
        self.registered_invitations += 1

    def find_leaks(self, artifacts: Iterable[Path]) -> List[Path]:
        """Return only paths of files containing a pairing representation or QR image."""
        leaks = []
        for path in artifacts:
            raw = path.read_bytes()
            if PAIRING_FIELD.search(raw) or any(value in raw for value in self._values):
                leaks.append(path)
            elif raw.startswith(b"\x89PNG\r\n\x1a\n") and pairing_payloads(path):
                leaks.append(path)
        return leaks
