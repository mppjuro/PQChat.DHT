"""Regression tests for the emulator transport fault assertions and touch geometry."""

import unittest
from unittest.mock import patch

from tools.e2e_emulator_orchestrator import (
    AdbDevice,
    MultiEmulatorOrchestrator,
    TransportAttempt,
    composer_points,
    has_slot_fallback,
    image_fallback_chunks,
)


class TransportFaultAssertionsTest(unittest.TestCase):
    """Checks that transport evidence and screen geometry reject false positives."""

    def test_text_fallback_requires_the_same_slot_and_sequence_after_failure(self):
        """Reject a successful send unless it follows a failure for the same record."""
        primary, fallback = TransportAttempt.parse(
            "I/TransportE2E: attempt PUT SMALL_TEXT MAINLINE_BEP44 0123456789abcdef 1 900 false false false\n"
            "I/TransportE2E: attempt DIRECT_PUT SMALL_TEXT LIBP2P_KADEMLIA 0123456789abcdef 1 900 true true true"
        )
        self.assertTrue(has_slot_fallback([primary, fallback], "SMALL_TEXT", to_libp2p=True))
        for attempts in ([fallback, primary], [primary, fallback._replace(sequence=2)],
                         [primary, fallback._replace(slot="1111222233334444")],
                         [primary, fallback._replace(direct=False)]):
            self.assertFalse(has_slot_fallback(attempts, "SMALL_TEXT", to_libp2p=True))

    def test_image_requires_a_direct_failure_before_distinct_chunk_writes(self):
        """Require a direct media failure before accepted writes for distinct DHT chunks."""
        primary = TransportAttempt("DIRECT_MEDIA_PUT", "VECTOR_GRAPHIC", "LIBP2P_KADEMLIA",
                                   "aaaaaaaaaaaaaaaa", 1, 2000, False, False, False)
        chunk = TransportAttempt("FRAGMENTED_DHT_PUT", "VECTOR_GRAPHIC", "MAINLINE_BEP44",
                                 "bbbbbbbbbbbbbbbb", 1, 900, True, True, False)
        other = chunk._replace(slot="cccccccccccccccc")
        self.assertEqual(image_fallback_chunks([chunk, primary, chunk, chunk, other]), {chunk.slot, other.slot})
        self.assertEqual(image_fallback_chunks([chunk, other, primary]), set())
        self.assertEqual(image_fallback_chunks([primary, chunk._replace(direct=True)]), set())

    def test_transport_checkpoint_can_match_chunks_logged_after_the_first_read(self):
        """Check later snapshots even when the first one contains only the failed direct send."""
        device = AdbDevice.__new__(AdbDevice)
        orchestrator = MultiEmulatorOrchestrator.__new__(MultiEmulatorOrchestrator)
        stamp = "2026-12-05 05:02:59.124"
        failure = "I/TransportE2E: attempt DIRECT_MEDIA_PUT VECTOR_GRAPHIC LIBP2P_KADEMLIA aaaaaaaaaaaaaaaa 1 2000 false false false"
        complete = failure + (
            "\nI/TransportE2E: attempt FRAGMENTED_DHT_PUT VECTOR_GRAPHIC MAINLINE_BEP44 bbbbbbbbbbbbbbbb 1 900 true true false"
            "\nI/TransportE2E: attempt FRAGMENTED_DHT_PUT VECTOR_GRAPHIC MAINLINE_BEP44 cccccccccccccccc 1 900 true true false"
        )
        with (
            patch.object(device, "checked", side_effect=[stamp + "\n", failure, complete]) as checked,
            patch.object(orchestrator, "sleep"),
        ):
            attempts = orchestrator.wait_for_transport_attempts(
                device, device.transport_checkpoint(),
                lambda snapshot: len(image_fallback_chunks(snapshot)) == 2, "Missing chunks",
            )
        self.assertEqual(image_fallback_chunks(attempts), {"bbbbbbbbbbbbbbbb", "cccccccccccccccc"})
        for log_call in checked.call_args_list[1:]:
            self.assertEqual(log_call.args[:4], ("logcat", "-d", "-T", stamp))

    def test_voice_requires_every_segment_from_the_failed_batch(self):
        """Reject fallback evidence missing a segment from the failed voice batch."""
        primary = TransportAttempt("DIRECT_PUT", "VOICE_NOTE_LPC10", "LIBP2P_KADEMLIA",
                                   "aaaaaaaaaaaaaaaa", 1, 1800, False, False, False)
        first = TransportAttempt("FRAGMENTED_DHT_PUT", "VOICE_NOTE_LPC10", "MAINLINE_BEP44",
                                 primary.slot, 1, 900, True, True, False)
        second = first._replace(slot="bbbbbbbbbbbbbbbb")
        self.assertTrue(has_slot_fallback([primary, first, second], "VOICE_NOTE_LPC10", to_libp2p=False))
        for attempts in ([primary, first], [primary, first, first], [primary, second, first]):
            self.assertFalse(has_slot_fallback(attempts, "VOICE_NOTE_LPC10", to_libp2p=False))

    def test_composer_coordinates_follow_density_and_navigation_insets(self):
        """Check that the touch coordinates scale with density and system bar insets."""
        expected = composer_points(1080, 2400, 420, 2337)
        self.assertEqual(expected["action"], (1001, 2242))
        self.assertLess(expected["draft"][0], expected["action"][0])
        self.assertEqual(composer_points(1080, 2400, 420, 2300)["action"][1], 2206)
        with self.assertRaises(RuntimeError):
            composer_points(2400, 1080, 420, 1017)

    def test_closed_keyboard_overrides_a_stale_ime_view(self):
        """Ignore stale keyboard bounds after Android reports the IME hidden."""
        device = AdbDevice.__new__(AdbDevice)
        with patch.object(device, "shell", return_value=(0, "mInputShown=false mIsInputViewShown=true", "")):
            self.assertFalse(device.is_keyboard_open())
        with patch.object(device, "shell", return_value=(
            0, "InsetsSource id=3 type=ime frame=[0,0][0,0] visible=false mInputShown=true", ""
        )):
            self.assertFalse(device.is_keyboard_open())
        with patch.object(device, "shell", return_value=(
            0, "InsetsSource type=ITYPE_IME frame=[0,0][0,0] visible=true", ""
        )):
            self.assertFalse(device.is_keyboard_open())
        with patch.object(device, "shell", return_value=(
            0, "InsetsSource type=ITYPE_IME frame=[0,1520][1080,2400] visible=true", ""
        )):
            self.assertTrue(device.is_keyboard_open())
        with patch.object(device, "shell", return_value=(
            0, "InsetsSource id=3 type=ime frame=[0,1520][1080,2400] visible=true", ""
        )):
            self.assertTrue(device.is_keyboard_open())
        with patch.object(device, "shell", return_value=(0, "mInputShown=true mIsInputViewShown=false", "")):
            self.assertFalse(device.is_keyboard_open())
        with patch.object(device, "shell", return_value=(0, "mInputShown=true mIsInputViewShown=true", "")):
            self.assertTrue(device.is_keyboard_open())
