"""Check that the thesis gate catches edits, missing evidence and unsafe inputs."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest

from scripts.check_thesis_artifacts import verify_outputs
from scripts.generate_docs_tables import generate_threat_model_tables


class ThesisTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.docs = self.root / "docs"
        self.docs.mkdir()

    def test_numeric_and_table_drift_do_not_rewrite_the_checkout(self):
        output = self.root / "results.tex"
        checked = self.docs / output.name
        output.write_text("12 & 95.1\n")
        for changed in ("12 & 95.2\n", "95.1 & 12\n", ""):
            checked.write_text(changed)
            with self.assertRaises(ValueError), redirect_stdout(io.StringIO()):
                verify_outputs(self.docs, [output])
            self.assertEqual(checked.read_text(), changed)
        verify_outputs(self.docs, [output], refresh=True)
        verify_outputs(self.docs, [output])
        output.write_text("")
        with self.assertRaises(ValueError):
            verify_outputs(self.docs, [output], refresh=True)

    def test_mismatched_threat_table_heading_cannot_silently_skip_refresh(self):
        (self.docs / "metrics_testbed_correlation.csv").write_text(
            "posture,top1_accuracy,entropy_ratio,candidates\nFULL_DEFENSE,0.94,0.1,2\n"
        )
        page = self.docs / "threat_model.md"
        header = "#### B. Result Comparison: Probabilistic Simulator vs Real-Traffic Testbed\n\n"
        page.write_text(header + "| stale |\n")
        measured = generate_threat_model_tables(str(self.root))
        self.assertIn("Diverged (Simulator Optimistic)", measured)
        self.assertIn(measured, page.read_text())
        for broken in ("", page.read_text() * 2):
            page.write_text(broken)
            with self.assertRaises(ValueError):
                generate_threat_model_tables(str(self.root))
