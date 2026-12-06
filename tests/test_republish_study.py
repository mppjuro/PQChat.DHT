#!/usr/bin/env python3
"""Unit tests for tools/republish_study.py randomized republishing study & LaTeX generator."""

import json
import os
import tempfile
import unittest

from tools import republish_study as rs


class TestRepublishStudy(unittest.TestCase):
    """Validates block randomization, 4-stage funnel, AMBIGUOUS_TIMEOUT, censoring, and LaTeX output."""

    def test_randomized_assignment_balances_profiles_including_control(self):
        design = rs.assign_randomized_profiles(n_blocks=5, seed=123)
        self.assertEqual(len(design), 5 * len(rs.OFFLINE_BUCKETS_HOURS) * len(rs.PROFILES))
        counts = {p: sum(1 for d in design if d["profile"] == p) for p in rs.PROFILES}
        self.assertEqual(len(set(counts.values())), 1)
        self.assertIn("CONTROL_NO_REPUBLISH", counts)

    def test_campaign_manifest_analysis_and_latex_generation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest_path, csv_path = rs.generate_reference_campaign(tmpdir, n_blocks=10, seed=42)
            summary = rs.analyze_campaign_from_manifest(manifest_path)

            ctrl = summary["profiles"]["CONTROL_NO_REPUBLISH"]
            hybrid = summary["profiles"]["ADAPTIVE_HYBRID"]

            # All 4 milestones + ambiguous timeouts + censoring are tracked distinctly
            self.assertGreater(ctrl["put_valid_count"], 0)
            self.assertGreater(ctrl["ambiguous_timeout_count"], 0)
            self.assertGreater(ctrl["censored_count"], 0)

            # Adaptive hybrid must outperform control at 24h offline duration
            p24_ctrl = ctrl["p_delivery_given_offline"]["24h"]["km_p_delivery"]
            p24_hybrid = hybrid["p_delivery_given_offline"]["24h"]["km_p_delivery"]
            self.assertGreater(p24_hybrid, p24_ctrl)

            # p95 latency and cost per delivered message must be positive & finite
            self.assertGreater(hybrid["latency_p95_ms"], 0.0)
            self.assertGreater(hybrid["cost_uah_per_delivered_msg"], 0.0)
            self.assertGreater(hybrid["cost_bytes_per_delivered_msg"], 0.0)

            out = rs.generate_latex_report(summary, tmpdir, compile_pdf=False)
            self.assertTrue(os.path.isfile(out["tables_tex"]))
            self.assertTrue(os.path.isfile(out["report_tex"]))
            with open(out["report_tex"], "r", encoding="utf-8") as report:
                tex = report.read()
            self.assertIn("\\documentclass[11pt,a4paper]{article}", tex)
            self.assertIn("\\begin{document}", tex)
            self.assertIn("\\end{document}", tex)
            self.assertIn("AMBIGUOUS\\_TIMEOUT", tex)
            self.assertIn("CONTROL\\_NO\\_REPUBLISH", tex)

            # Verify SHA-256 manifest tamper detection
            with open(csv_path, "a", encoding="utf-8") as f:
                f.write("tampered\n")
            with self.assertRaises(ValueError):
                rs.analyze_campaign_from_manifest(manifest_path)


if __name__ == "__main__":
    unittest.main()
