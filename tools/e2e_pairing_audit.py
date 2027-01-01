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


#: Size in bytes of the synthetic E2E pairing QR payload.
QR_PAYLOAD_SIZE = 864

#: Size in bytes of the trailing ``seed_init`` inside the pairing payload.
PAIRING_SEED_SIZE = 32

#: Marker file written in the artifact output directory after a clean pairing audit.
AUDIT_MARKER = ".pairing-audit-passed"

#: Regular expression matching serialized pairing field names and values in logs/artifacts.
PAIRING_FIELD = re.compile(
    rb'\b(?:qr_payload_b64|seed_?init|target_?0)["\']?\s*[:=]\s*["\']?[A-Za-z0-9+_/=-]{20,}',
    re.IGNORECASE,
)


def pairing_payloads(image_path: Path) -> List[bytes]:
    """Find pairing QR payloads in an image without displaying their values."""
    import zxingcpp
    from PIL import Image

    payloads = []
    with Image.open(image_path, formats=("PNG",)) as image:
        # Png8Compressor stores PQST in the low bits of palette indices, MSB first.
        if image.mode == "P":
            import zlib

            size = QR_PAYLOAD_SIZE + 10
            pixels = image.tobytes()[:size * 8]
            if len(pixels) == size * 8:
                envelope = bytes(
                    sum((pixels[i + j] & 1) << (7 - j) for j in range(8))
                    for i in range(0, len(pixels), 8)
                )
                if envelope[:6] == b"PQST" + QR_PAYLOAD_SIZE.to_bytes(2, "big"):
                    if zlib.crc32(envelope[:-4]) != int.from_bytes(envelope[-4:], "big"):
                        return []
                    payloads.append(envelope[6:-4])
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
        """Initialize an empty pairing audit tracker with no registered invitations."""
        #: Number of pairing invitations expected during the E2E run.
        self.expected_invitations = 0
        #: Number of synthetic invitations registered with the audit tracker.
        self.registered_invitations = 0
        #: Set of raw, hex, and base64-encoded secret/target byte patterns to detect.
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
