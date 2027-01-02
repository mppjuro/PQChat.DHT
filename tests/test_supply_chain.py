"""Static checks for immutable automation, PR isolation and verified release artifacts."""

import hashlib
from pathlib import Path
import re
from xml.etree import ElementTree

import yaml


WORKFLOWS = Path(".github/workflows")


def test_all_external_steps_pinned_with_version_comments():
    files = [*WORKFLOWS.glob("*.y*ml"), *Path(".github/actions").rglob("action.y*ml")]
    for path in files:
        text = path.read_text()
        data = yaml.safe_load(text)
        blocks = list(data["jobs"].values()) if "jobs" in data else [data["runs"]]
        for block in blocks:
            for step in [block, *block.get("steps", [])]:
                ref = step.get("uses", "./")
                if not ref.startswith("./"):
                    assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), (path, ref)
                    assert re.search(r"uses: " + re.escape(ref) + r" +# v[0-9.]+ *$", text, re.M), path


def test_explicit_job_privileges_and_pr_isolation():
    for path in WORKFLOWS.glob("*.y*ml"):
        data = yaml.safe_load(path.read_text())
        events = data.get("on", data.get(True))
        assert data["permissions"] == {}
        assert "pull_request_target" not in events
        for name, job in data["jobs"].items():
            permissions = job["permissions"]
            assert isinstance(permissions, dict)
            if name in {"manage-campaign", "execute-tick"}:
                assert permissions == {"actions": "write", "contents": "write", "pull-requests": "write"}
            elif name == "publish-release":
                assert permissions == {"contents": "write"}
            elif name == "attest-release":
                assert permissions == {"id-token": "write", "attestations": "write"}
            elif name == "thesis-bundle":
                assert path.name == "thesis_artifacts.yml"
                assert permissions == {"contents": "read", "actions": "read"}
                assert job["if"] == "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main'"
            elif name == "codeql":
                assert "github.event_name != 'pull_request'" in job["if"]
                assert permissions == {"contents": "read", "security-events": "write"}
            else:
                assert permissions in ({}, {"contents": "read"})
            if "pull_request" in events:
                assert "secrets." not in path.read_text()
                assert "self-hosted" not in str(job)
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@") and name not in {"manage-campaign", "execute-tick"}:
                    assert step["with"]["persist-credentials"] is False


def test_release_signing_and_attestation_boundaries():
    jobs = yaml.safe_load((WORKFLOWS / "live_dht_release.yml").read_text())["jobs"]
    signing = jobs["sign-release"]
    assert signing["permissions"] == {} and "refs/heads/main" in signing["if"]
    for job, spec in jobs.items():
        if job != "sign-release":
            assert "secrets.PQCHAT_RELEASE_KEY" not in str(spec)
            assert "secrets.PQCHAT_RELEASE_STORE" not in str(spec)
    assert "checkout@" not in str(signing) and "gradlew" not in str(signing)
    assert "apksigner\" sign" in str(signing)
    assert "sign-release" in jobs["phase-1-build-and-verify"]["needs"]
    assert "--cert-sha256" in str(jobs["phase-1-build-and-verify"])
    assert "attest-release" in jobs["publish-release"]["needs"]
    steps = jobs["attest-release"]["steps"]
    attest = [s["with"] for s in steps if s.get("uses", "").startswith("actions/attest@")]
    assert len(attest) == 2 and attest[0]["subject-path"] == attest[1]["subject-path"]
    assert attest[1]["sbom-path"] == "release.cdx.json"
    assert "sha256sum --check" in str(steps)


def test_gradle_verification_and_wrapper():
    wrapper = Path("gradle/wrapper")
    assert re.search(r"^distributionSha256Sum=[a-f0-9]{64}$", (wrapper / "gradle-wrapper.properties").read_text(), re.M)
    assert hashlib.sha256((wrapper / "gradle-wrapper.jar").read_bytes()).hexdigest() == (
        "621008afc4f5d59357fcf06ffa644dd5aade5e091bdc363742710445f73cdaf8"
    )
    root = ElementTree.parse("gradle/verification-metadata.xml")
    assert root.findtext(".//{*}verify-metadata") == "true"
    assert not root.findall(".//{*}trusted-artifacts/{*}trust")
    artifacts = root.findall(".//{*}component/{*}artifact")
    assert artifacts
    for artifact in artifacts:
        checksums = artifact.findall("{*}sha256")
        assert checksums and all(re.fullmatch(r"[0-9a-f]{64}", item.attrib["value"]) for item in checksums)


def test_bom_poms_and_codeql_compiler_are_verified():
    root = ElementTree.parse("gradle/verification-metadata.xml")
    for component in root.findall(".//{*}component"):
        name = component.get("name")
        version = component.get("version")
        files = {item.get("name") for item in component.findall("{*}artifact")}
        if name.endswith("-bom") and f"{name}-{version}.module" in files:
            assert f"{name}-{version}.pom" in files, (name, version)

    workflow = (WORKFLOWS / "supply_chain.yml").read_text()
    assert "-I scripts/codeql.gradle" in workflow
    assert "CODEQL_EXTRACTOR_JAVA_AGENT_DISABLE_KOTLIN" not in workflow
    compiler = re.search(r"def version = '([0-9.]+)'", Path("scripts/codeql.gradle").read_text()).group(1)
    for name in ("kotlin-compiler-embeddable", "kotlin-compose-compiler-plugin-embeddable"):
        for ext in ("pom", "jar"):
            artifact = f"{name}-{compiler}.{ext}"
            assert root.find(f".//{{*}}artifact[@name='{artifact}']/{{*}}sha256") is not None, artifact


def test_tool_advisory_boundaries():
    root = ElementTree.parse("gradle/verification-metadata.xml")
    libraries = set()
    for component in root.findall(".//{*}component[@group='ch.qos.logback']"):
        name = component.get("name")
        if name in {"logback-classic", "logback-core"}:
            libraries.add(name)
            assert tuple(map(int, component.get("version").split("."))) >= (1, 5, 34)
    assert libraries == {"logback-classic", "logback-core"}
    for path in Path("tools").glob("e2e*.py"):
        assert "ImageMath" not in path.read_text()


def test_dependabot_scans_python_manifests_once():
    config = yaml.safe_load(Path(".github/dependabot.yml").read_text())
    entries = [item for item in config["updates"] if item["package-ecosystem"] == "pip"]
    assert len(entries) == 1
    directories = entries[0]["directories"]
    assert len(directories) == len(set(directories))
    for base in (Path("tools"), Path("scripts")):
        for path in base.rglob("requirements*.txt"):
            assert "/" + path.parent.as_posix() in directories


def test_release_sbom_emits_required_cyclonedx_fields():
    sbom_script = Path("scripts/release_sbom.gradle").read_text(encoding="utf-8")
    assert "bomFormat: 'CycloneDX'" in sbom_script
    assert "specVersion: '1.6'" in sbom_script
    assert "serialNumber: serialNumber" in sbom_script
    assert "urn:uuid:" in sbom_script
    release_wf = (WORKFLOWS / "live_dht_release.yml").read_text(encoding="utf-8")
    assert 'serial.startswith("urn:uuid:")' in release_wf
