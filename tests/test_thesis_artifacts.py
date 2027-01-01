"""Check that the thesis gate catches edits, missing evidence and unsafe inputs."""

from contextlib import redirect_stdout
import hashlib
import io
import json
import os
import re
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from scripts import thesis_bundle as bundle, thesis_report as report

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

    def test_only_successful_runs_on_the_expected_revision_are_eligible(self):
        run = dict(path=".github/workflows/commit_tests.yml", head_branch="main", status="completed",
                   conclusion="success", event="push", head_sha="A", head_repository={"full_name": "org/repo"},
                   repository={"full_name": "org/repo"})
        bundle.validate_run("tier1", run, "A")
        for change in ({"head_sha": "B"}, {"conclusion": "cancelled"}, {"head_branch": "fork"},
                       {"path": ".github/workflows/nightly.yml"}, {"event": "pull_request"},
                       {"head_repository": {"full_name": "other/repo"}}):
            with self.assertRaises(ValueError):
                bundle.validate_run("tier1", {**run, **change}, "A")
        bundle.validate_run("campaign", {**run, "path": ".github/workflows/research_dht_ticker.yml"}, "B")

    def test_immutable_artifact_digest_and_expiration(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr("safe.json", "{}")
            archive.writestr("../escape.log", "rejected")
        raw = stream.getvalue()
        artifact = dict(name="test", expired=False, id=1, size_in_bytes=len(raw),
                        digest="sha256:" + hashlib.sha256(raw).hexdigest())
        evidence = bundle.Evidence.__new__(bundle.Evidence)
        evidence.artifacts = [artifact]
        evidence.source = {"artifacts": {}}
        with patch.object(bundle, "api", return_value=raw):
            self.assertEqual(evidence.read("test", r"safe\.json"), {"safe.json": b"{}"})
            for change in ({"digest": "bad"}, {"expired": True}, {"name": "other"}):
                evidence.artifacts = [{**artifact, **change}]
                with self.assertRaises(ValueError):
                    evidence.read("test", r"safe\.json")

    def test_junit_summary_excludes_logs_and_rejects_simulation(self):
        xml = b'<testsuite tests="1"><testcase name="case"><system-out>private</system-out></testcase></testsuite>'
        self.assertEqual(bundle.junit_counts({"one": xml}), {"reports": 1, "passed": 1, "skipped_or_advisory": 0})
        for invalid in (xml.replace(b"case\"", b'case" simulation="true"'), xml.replace(b'1', b'2'),
                        xml.replace(b"</testcase>", b"<failure/></testcase>")):
            with self.assertRaises(ValueError):
                bundle.junit_counts({"one": invalid})

    def test_apk_must_match_release_hash_and_pass_signature_verification(self):
        run = Mock()
        name = "PQChat.DHT-1.0.0.apk"
        checksum = (hashlib.sha256(b"example").hexdigest() + "  " + name + "\n").encode()
        with patch.dict(os.environ, {"ANDROID_HOME": "/test", "PATH": "/bin", "GH_TOKEN": "fixture"}, clear=True), patch.object(bundle.subprocess, "run") as verify:
            run.read.side_effect = [{name: b"other"}, {"SHA256SUMS.txt": checksum}]
            with self.assertRaises(ValueError):
                bundle.collect_apk(run, self.root)
            verify.assert_not_called()
            run.read.side_effect = [{name: b"example"}, {"SHA256SUMS.txt": checksum}]
            self.assertEqual(bundle.collect_apk(run, self.root), name)
            verify.assert_called_once_with([Path("/test/build-tools/36.0.0/apksigner"), "verify", self.root / name],
                                           check=True, env={"PATH": "/bin"})

    def test_mask_must_cover_the_complete_qr_and_target_area(self):
        from PIL import Image, ImageDraw

        run = Mock()
        files = {}
        for name in bundle.SHOTS:
            base = "e2e-four_party_group/thesis_screenshots/" + name
            image = Image.new("RGB", (480, 720), "white")
            if name in bundle.MASKS:
                box = [0, 100, 480, 720]
                ImageDraw.Draw(image).rectangle(box, fill=(18, 24, 34))
                files[base + ".mask.json"] = json.dumps({"box": box, "tag": bundle.MASKS[name]})
            buf = io.BytesIO()
            image.save(buf, "PNG")
            files[base + ".png"] = buf.getvalue()
        run.read.return_value = files
        bundle.collect_shots(run, self.root / "good")
        self.assertEqual(len(list((self.root / "good").glob("*.png"))), 7)
        prefix = "e2e-four_party_group/thesis_screenshots/"
        files[prefix + "01_handshake_qr.png"] = files[prefix + "00_onboarding.png"]
        with self.assertRaises(ValueError):
            bundle.collect_shots(run, self.root / "bad")

    @staticmethod
    def cohort():
        return dict(data_source="LIVE_MAINLINE_BEP44", strategy="owner", transport="bep44", rs_k=2,
                    rs_n=3, republish_interval_hours=2.0, n_messages=20, n_probes=100, availability_rate=.76,
                    availability_ci95_low=.65, availability_ci95_high=.84, e2e_delivery_rate=None,
                    peer="unapproved", target_hex="unapproved", extra={"record": "unapproved"})

    def test_only_completed_campaign_aggregates_can_leave_the_collector(self):
        state = dict(active=False, status="completed", campaign_id="example", protocol_version=2,
                     duration_days=14, sample_interval_minutes=30, cohort_size=20, launch_waves=2,
                     notes="unapproved")
        summary = dict(campaign_id="example", cohorts=[self.cohort()])
        run = Mock()
        with patch.object(bundle, "render"):
            for change in ({"active": True}, {"status": "aborted"}, {"campaign_id": "wrong"}, {}):
                run.read.return_value = {"campaign_state.json": json.dumps({**state, **change}),
                                         "results/example/campaign_analysis_summary.json": json.dumps(summary)}
                if change:
                    with self.assertRaises(ValueError):
                        bundle.collect_campaign(run, self.root)
                else:
                    bundle.collect_campaign(run, self.root)
        text = (self.root / "tier4.json").read_text()
        self.assertNotIn("unapproved", text)
        self.assertNotIn("example", text)
        self.assertIn("LIVE_MAINLINE_BEP44", text)
        for override in ({"availability_rate": float("nan")}, {"availability_ci95_low": .99},
                         {"n_messages": 0}, {"e2e_delivery_rate": 2}, {"rs_k": 4}, {"strategy": "custom"},
                         {"transport": "libp2p"}, {"data_source": "anecdotal"}):
            with self.assertRaises(ValueError):
                report.aggregate({"cohorts": [{**self.cohort(), **override}]})

    def test_offline_reproduction_rejects_changed_inputs(self):
        data = self.root / "tier4.json"
        bundle.write_json(data, report.aggregate({"cohorts": [self.cohort()]}))
        bundle.write_json(self.root / "manifest.json", {"files": {data.name: {"sha256": report.digest(data)}}})
        data.write_text("{}")
        with self.assertRaises(ValueError):
            report.reproduce(self.root)

    def test_analysis_rebuilds_without_source_traces(self):
        try:
            import matplotlib
        except ImportError:
            self.skipTest("The thesis workflow installs the plotting stack")
        self.assertTrue(matplotlib.__version__)
        bundle.write_json(self.root / "tier4.json", report.aggregate({"cohorts": [self.cohort()]}))
        report.render(self.root)
        hashes = {p.relative_to(self.root).as_posix(): {"sha256": report.digest(p)}
                  for p in self.root.rglob("*") if p.is_file()}
        bundle.write_json(self.root / "manifest.json", {"files": hashes})
        report.reproduce(self.root)
        for name, metadata in hashes.items():
            self.assertEqual(report.digest(self.root / name), metadata["sha256"])
        path = self.root / "analysis" / "live_mainline_bep44-bep44-1"
        self.assertIn(r"\toprule", path.with_suffix(".tex").read_text())
        self.assertTrue(path.with_suffix(".pdf").read_bytes().startswith(b"%PDF-"))
        self.assertTrue(path.with_suffix(".png").read_bytes().startswith(b"\x89PNG"))

    def test_comparison_cites_existing_bibliography_entries(self):
        docs = Path("docs")
        tex = (docs / "comparative_analysis.tex").read_text(encoding="utf-8")
        bib = (docs / "thesis_sources.bib").read_text(encoding="utf-8")
        keys = re.findall(r"^@\w+\{(\w+),", bib, re.MULTILINE)
        self.assertEqual(len(keys), len(set(keys)))
        self.assertTrue({"nist203", "nist204", "bep5", "bep44", "trilemma", "loopix", "umkRules"} <= set(keys))
        cited = {key for group in re.findall(r"\\cite\{([^}]+)\}", tex) for key in group.split(",")}
        self.assertFalse(cited - set(keys))
        self.assertTrue({"pqSource", "signalAndroid", "briarNetwork", "simplexSource", "sessionSource"} <= cited)
