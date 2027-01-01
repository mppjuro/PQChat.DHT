"""Collect allowlisted evidence from successful main runs into a new release directory."""

import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
import zipfile

from scripts import check_ci_junit as junit
from scripts.thesis_report import aggregate, digest, render, reproduce

#: Allowed workflow filenames for each source of evidence.
WORKFLOWS = {
    "tier1": {"commit_tests.yml"},
    "tier2": {"nightly.yml", "commit_tests.yml"},
    "formal": {"formal_verification.yml"},
    "release": {"live_dht_release.yml"},
    "campaign": {"research_dht_ticker.yml", "research_dht_study.yml"},
}
#: Approved synthetic screen captures in display order.
SHOTS = ("00_onboarding", "01_handshake_qr", "02_sas_verification", "03_pqc_chat",
         "04_poll_and_voice", "06_decoy_notes", "07_research_export")
#: Required redaction targets for protected pairing screens.
MASKS = {"01_handshake_qr": "handshake_qr_code_card", "02_sas_verification": "handshake_sas_code"}


def api(endpoint: str) -> bytes:
    """Use only the current repository and the read-only job token."""
    route = f'repos/{os.environ["GITHUB_REPOSITORY"]}/actions/{endpoint}'
    return subprocess.check_output(["gh", "api", route], timeout=180)


def validate_run(kind: str, run: dict, revision: str) -> None:
    """Permit older measurement commits only for a separately attributed final campaign."""
    allowed = {".github/workflows/" + name for name in WORKFLOWS[kind]}
    if (run["path"] not in allowed or run["head_branch"] != "main" or run["status"] != "completed"
            or run["conclusion"] != "success" or run["event"] not in {"push", "workflow_dispatch", "schedule"}
            or run["head_repository"]["full_name"] != run["repository"]["full_name"]
            or (kind != "campaign" and run["head_sha"] != revision)):
        raise ValueError(f"{kind}: expected a successful trusted run for the selected revision")


class Evidence:
    """Read verified Actions archives without extracting trees, logs or participant files."""

    def __init__(self, kind: str, revision: str):
        """Look up one approved source run and require a complete artifact index."""
        run_id = int(os.environ[kind.upper() + "_RUN"])
        run = json.loads(api(f"runs/{run_id}"))
        validate_run(kind, run, revision)
        #: Run provenance and verified artifact digests for the manifest.
        self.source = {key: run[key] for key in ("id", "run_attempt", "head_sha", "path", "html_url")}
        self.source["artifacts"] = {}
        index = json.loads(api(f"runs/{run_id}/artifacts?per_page=100"))
        if index["total_count"] != len(index["artifacts"]):
            raise ValueError("Incomplete artifact index")
        #: Untrusted artifact index filtered by read().
        self.artifacts = index["artifacts"]

    def read(self, name_pattern: str, file_pattern: str) -> dict[str, bytes]:
        """Select exactly one archive. Reject ambiguous paths, expired data and digest failures."""
        candidates = [a for a in self.artifacts if re.fullmatch(name_pattern, a["name"])]
        if len(candidates) != 1 or candidates[0]["expired"]:
            raise ValueError(f"Missing, expired or ambiguous artifact: {name_pattern}")
        entry = candidates[0]
        if not 0 < entry["size_in_bytes"] <= 512 * 1024**2:
            raise ValueError("Unsupported archive size")
        raw = api(f'artifacts/{int(entry["id"])}/zip')
        if "sha256:" + hashlib.sha256(raw).hexdigest() != entry["digest"]:
            raise ValueError("Artifact digest mismatch")
        self.source["artifacts"][entry["name"]] = {k: entry[k] for k in ("id", "digest")}
        data = {}
        total = 0
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for info in archive.infolist():
                if not re.fullmatch(file_pattern, info.filename):
                    continue
                total += info.file_size
                if total > 512 * 1024**2 or info.filename in data:
                    raise ValueError("Excessive or duplicate evidence")
                data[info.filename] = archive.read(info)
        if not data:
            raise ValueError(f"No matching files in {name_pattern}")
        return data


def write_json(path: Path, payload: dict) -> None:
    """Serialize deterministic metadata and reject non-finite numeric fields."""
    path.write_text(json.dumps(payload, indent=2, allow_nan=False, sort_keys=True) + "\n", encoding="utf-8")


def junit_counts(files: dict[str, bytes]) -> dict:
    """Export only test counts. Gradle can include unrelated stdout, skipped tests and properties."""
    total = skipped = 0
    for raw in files.values():
        suite = ET.fromstring(raw)
        cases = suite.findall(".//testcase")
        if (suite.tag not in {"testsuite", "testsuites"} or int(suite.get("tests", "-1")) != len(cases)
                or any(int(suite.get(k, 0)) for k in ("failures", "errors"))
                or any(c.get("simulation") or c.find("failure") is not None or c.find("error") is not None
                       for c in cases)):
            raise ValueError("Invalid JUnit report")
        total += len(cases)
        skipped += sum(c.find("skipped") is not None or c.findtext("system-out") == "Advisory warning" for c in cases)
    if total <= skipped:
        raise ValueError("No executed tests")
    return {"passed": total - skipped, "skipped_or_advisory": skipped, "reports": len(files)}


def collect_tests(runs: dict, out: Path) -> None:
    """Reuse the actual smoke and nightly completeness gates before summarizing."""
    qa = runs["tier1"].read("tier1-kotlin-qa-and-coverage",
                            r"app/build/test-results/testDebugUnitTest/TEST-[^/]+\.xml|build/jacoco-summary\.json")
    coverage = json.loads(qa.pop("build/jacoco-summary.json"))["overall"]
    counters = {}
    for key in ("INSTRUCTION", "LINE", "BRANCH", "METHOD", "CLASS"):
        metrics = coverage[key]
        covered, missed = int(metrics["covered"]), int(metrics["missed"])
        if min(covered, missed) < 0 or covered + missed != metrics["total"]:
            raise ValueError("Invalid JaCoCo counts")
        counters[key] = {"covered": covered, "missed": missed}
    if not counters["LINE"]["covered"]:
        raise ValueError("Missing line coverage")
    write_json(out / "jacoco.json", counters)
    write_json(out / "jvm.json", junit_counts(qa))
    with tempfile.TemporaryDirectory() as temp:
        evidence = Path(temp)
        smoke = runs["tier1"].read("tier1-junit-smoke", r"TEST-[\w.]+\.JazzerFuzzTest\.xml")
        for filename, raw in smoke.items():
            (evidence / filename).write_bytes(raw)
        junit.require(evidence, "TEST-*.JazzerFuzzTest.xml", {"JazzerFuzzTest": junit.SMOKE})
        write_json(out / "jazzer.json", {"targets": sorted(junit.SMOKE), **junit_counts(smoke)})
        counts = {}
        for shard in ("jvm", "four_party_group", "blind_republish", "byzantine_lying_storage",
                      "eclipse_blackhole", "api-26", "api-29", "api-33", "api-35", "api-36"):
            name = "tier2-junit-" + shard
            xml = runs["tier2"].read(name, r"(?:[^/]+/)*(?:TEST-[^/]+|junit-e2e)\.xml")
            folder = evidence / name
            folder.mkdir()
            for filename, raw in xml.items():
                target = folder / Path(filename).name
                with target.open("xb") as stream:
                    stream.write(raw)
            counts[shard] = junit_counts(xml)
        junit.check_nightly(evidence)
        write_json(out / "nightly.json", counts)


def collect_shots(run: Evidence, out: Path) -> None:
    """Reject missing masks, dry-run images and unexpected metadata before re-encoding."""
    from PIL import Image

    prefix = "e2e-four_party_group/thesis_screenshots/"
    data = run.read("tier2-four_party_group-artifacts", prefix + r"(?:\w+)\.(?:png|mask\.json)")
    out.mkdir()
    for name in SHOTS:
        with Image.open(io.BytesIO(data[prefix + name + ".png"]), formats=("PNG",)) as image:
            if (image.width < 320 or image.height < 480 or image.width * image.height > 16_000_000
                    or image.mode != "RGB" or image.is_animated):
                raise ValueError("Invalid emulator capture")
            if name in MASKS:
                mask = json.loads(data[prefix + name + ".mask.json"])
                x, y, right, bottom = mask["box"]
                if (mask["tag"] != MASKS[name] or not 0 <= x < right <= image.width
                        or not 0 <= y < bottom <= image.height or right - x < 60 or bottom - y < 24
                        or (name == "01_handshake_qr" and (x, right, bottom) != (0, image.width, image.height))
                        or image.crop((x, y, right, bottom)).getextrema() != ((18, 18), (24, 24), (34, 34))):
                    raise ValueError("Unverified pairing redaction")
            image.info.clear()
            image.save(out / (name + ".png"), format="PNG")


def collect_apk(run: Evidence, out: Path) -> str:
    """Bind the attested candidate to the successful release and recheck its signature."""
    files = run.read("phase-1-apks", r"PQChat\.DHT-\d+\.\d+\.\d+(?:-[\w.-]+)?\.apk")
    (name,) = files
    checks = run.read("phase-4-release-bundle", r"SHA256SUMS\.txt")["SHA256SUMS.txt"]
    path = out / name
    path.write_bytes(files[name])
    if checks != f"{digest(path)}  {name}\n".encode("ascii"):
        raise ValueError("Release SHA-256 mismatch")
    signer = Path(os.environ["ANDROID_HOME"]) / "build-tools" / "36.0.0" / "apksigner"
    subprocess.run([signer, "verify", path], check=True,
                   env={key: os.environ[key] for key in ("PATH", "JAVA_HOME", "HOME", "LANG") if key in os.environ})
    (out / "SHA256SUMS.txt").write_bytes(checks)
    return name


def collect_campaign(run: Evidence, out: Path) -> None:
    """Never copy campaign state, participant traces, arbitrary labels or peer addresses."""
    files = run.read(r"research-campaign-[\w.-]+", r"campaign_state\.json|results/[^/]+/campaign_analysis_summary\.json")
    state = json.loads(files.pop("campaign_state.json"))
    (key,) = files
    summary = json.loads(files[key])
    if (state["active"] is not False or state["status"] != "completed"
            or summary["campaign_id"] != state["campaign_id"] or key.split("/")[1] != state["campaign_id"]):
        raise ValueError("Only completed and matching research can be used")
    data = aggregate(summary)
    for field in ("protocol_version", "duration_days", "sample_interval_minutes", "cohort_size", "launch_waves"):
        value = state[field]
        if type(value) not in (int, float) or not 0 < value <= 1_000_000:
            raise ValueError("Invalid study configuration")
        data[field] = value
    write_json(out / "tier4.json", data)
    render(out)


def tool_versions(run: Evidence, root: Path) -> dict:
    """Combine producer runtime versions with exact, versioned project dependencies."""
    import matplotlib
    import numpy
    import PIL

    recorded = run.read("tier1-toolchain", r"toolchain\.json")
    tools = json.loads(recorded["toolchain.json"])
    if set(tools) != {"jdk", "gradle", "python"} or any(
            not re.fullmatch(r"[0-9][0-9A-Za-z.+_-]{0,80}", value) for value in tools.values()):
        raise ValueError("Invalid producer tool versions")
    formal = (root / ".github/workflows/formal_verification.yml").read_text()
    android = (root / "app/build.gradle.kts").read_text()
    tools["proverif"] = re.search(r'PROVERIF_CACHE_BIN="[^"]+/proverif-([\d.]+)/proverif"', formal)[1]
    tools["tor_android"] = re.search(r'org.briarproject:tor-android:([\d.]+)"', android)[1]
    return {"build": tools, "analysis": {"python": platform.python_version(), "matplotlib": matplotlib.__version__,
                                         "numpy": numpy.__version__, "Pillow": PIL.__version__}}


def collect(root: Path, out: Path) -> None:
    """Assemble from verified CI evidence only. A partial build must never be published."""
    revision = os.environ["GITHUB_SHA"]
    if not re.fullmatch("[0-9a-f]{40}", revision) or os.environ["GITHUB_REF"] != "refs/heads/main":
        raise ValueError("Expected the main revision")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip() != revision:
        raise ValueError("Wrong checkout")
    out.mkdir(parents=True, exist_ok=False)
    runs = {kind: Evidence(kind, revision) for kind in WORKFLOWS}
    versions = tool_versions(runs["tier1"], root)
    collect_tests(runs, out)
    collect_shots(runs["tier2"], out / "screens")
    apk = collect_apk(runs["release"], out)
    formal = runs["formal"].read("proverif-verification-report", r"verification_summary\.json")
    report = json.loads(formal["verification_summary.json"])
    if (report != json.loads((root / "docs/formal/verification_summary.json").read_text())
            or report["overall_status"] != "PASS" or not report["total_lemmas"]
            or report["passed_lemmas"] != report["total_lemmas"] or report["failed_lemmas"]):
        raise ValueError("Missing or stale formal verification")
    write_json(out / "proverif.json", report)
    collect_campaign(runs["campaign"], out)

    for name in ("architecture.md", "message_flows.md", "thesis_statistical_results.tex", "thesis_sources.bib",
                 "comparative_analysis.tex", "COMPARATIVE_ANALYSIS.md", "THESIS_CONTRIBUTIONS.md"):
        shutil.copyfile(root / "docs" / name, out / name)
    shutil.copyfile(root / "scripts/thesis_report.py", out / "reproduce.py")
    (out / "requirements.txt").write_text("".join(
        f"{name}=={version}\n" for name, version in versions["analysis"].items() if name != "python"
    ), encoding="utf-8")
    (out / "README.md").write_text(
        "# PQChat.DHT reproducibility bundle\n\n"
        "Use the analysis Python version in manifest.json. From this directory run "
        "\x60python -m pip install -r requirements.txt && python reproduce.py\x60. "
        "This verifies the inputs and regenerates the Tier 4 figures and tables. "
        "Availability is the fraction of probes meeting the coding threshold. "
        "Wilson intervals describe probes and do not account for within-message correlation. "
        "A dash denotes unavailable end-to-end measurements. "
        "The separate historical LaTeX chapter is checked from the source checkout with "
        "\x60python scripts/check_thesis_artifacts.py\x60. "
        "The workflow links and source revisions for each input are in manifest.json.\n",
        encoding="utf-8",
    )
    origins = {apk: "release", "SHA256SUMS.txt": "release", "proverif.json": "formal",
               "tier4.json": "campaign", "nightly.json": "tier2", "screens": "tier2", "analysis": "campaign",
               "jvm.json": "tier1", "jazzer.json": "tier1", "jacoco.json": "tier1"}
    files = {}
    for path in sorted(out.rglob("*")):
        if path.is_file():
            rel = path.relative_to(out)
            files[rel.as_posix()] = {"sha256": digest(path), "source": origins.get(rel.parts[0], "checkout")}
    write_json(out / "manifest.json", {
        "schema": 1, "revision": revision, "repository": os.environ["GITHUB_REPOSITORY"],
        "bundle_run": int(os.environ["GITHUB_RUN_ID"]), "apk": apk, "tools": versions,
        "runs": {k: v.source for k, v in runs.items()}, "files": files,
    })
    reproduce(out)
    if any(digest(out / name) != spec["sha256"] for name, spec in files.items()):
        raise ValueError("Non-reproducible output")
