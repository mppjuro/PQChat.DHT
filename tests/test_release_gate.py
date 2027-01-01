"""Regression cases for mandatory release evidence and the invitation handoff."""

import hashlib
import json
import xml.etree.ElementTree as ET
import zlib

import pytest
from PIL import Image, UnidentifiedImageError

from scripts.generate_live_release_report import build_live_release_report
from tools.e2e_pairing_audit import pairing_payloads
from tools.release_checks import PHASE_NODES, release_steps


def test_pairing_decoder_rejects_non_png_even_with_png_extension(tmp_path):
    path = tmp_path / "fake.png"
    Image.new("RGB", (4, 4)).save(path, format="TIFF")
    with pytest.raises(UnidentifiedImageError):
        pairing_payloads(path)


def test_private_png_invitation(tmp_path):
    payload = bytes(range(216)) * 4
    body = b"PQST" + len(payload).to_bytes(2, "big") + payload
    raw = body + zlib.crc32(body).to_bytes(4, "big")
    pixels = bytearray((v >> b) & 1 for v in raw for b in reversed(range(8)))
    path = tmp_path / "share.png"
    for expected in ([payload], []):
        image = Image.frombytes("P", (8, len(raw)), bytes(pixels))
        image.putpalette([255, 255, 255, 0, 0, 0])
        image.save(path)
        assert pairing_payloads(path) == expected
        pixels[-1] ^= 1


def write_suite(path, name, cases, output=""):
    suite = ET.Element("testsuite", name=name, tests=str(len(cases)))
    for case in cases:
        ET.SubElement(suite, "testcase", name=case)
    ET.SubElement(suite, "system-out").text = output
    ET.ElementTree(suite).write(path)


@pytest.fixture
def evidence(tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"fixture")
    for phase, nodes in PHASE_NODES.items():
        folder = tmp_path / phase
        folder.mkdir()
        steps = release_steps(phase)
        write_suite(folder / "junit-e2e.xml", phase, steps)
        (folder / "e2e_summary.json").write_text(json.dumps(dict(
            live_phase=phase, nodes=nodes, real_dht=True, fast_mode=False, commit="revision",
            installed_sha256={str(i): hashlib.sha256(apk.read_bytes()).hexdigest() for i in range(nodes)},
            overall_passed=True, failed=0, missing_required=[], passed_steps=steps,
            total_steps=len(steps), passed=len(steps),
        )))
    for name, method in [
        ("StrictPoissonEnforcementTest", "ack receipt and tombstone emit zero writes between two Poisson ticks"),
        ("TorFailClosedTest", "when Tor is enabled and proxy is unreachable, fail-closed strictly blocks clearnet UDP packets"),
        ("DhtClientTorIntegrationTest", "Fail-closed behavior when Tor is enabled strictly blocks clearnet UDP leaks"),
        ("ReedSolomonDeliveryLatencyTest", "pacedDeliveryAcrossProfilesOnPublicDht"),
    ]:
        output = "\n".join(f"RS_ROUND | {p} | 1 | refresh=true | record found |\nRS_LATENCY | {p} | Public DHT | 1/1 | 25 |"
                           for p in ("Off (1:1)", "2 of 3", "3 of 4", "3 of 5"))
        write_suite(tmp_path / f"TEST-demo.{name}.xml", "demo." + name, [method + "()"], output)
    return lambda: build_live_release_report(tmp_path, "1", "1", apk, "revision")


def test_complete_evidence(evidence):
    assert "Deep idle confirmed" in evidence()


@pytest.mark.parametrize("problem", ["phase", "digest", "rekey", "empty", "skip", "fail", "rs", "missing_round", "tor"])
def test_blocks_incomplete_release(tmp_path, evidence, problem):
    summary = tmp_path / "core/e2e_summary.json"
    junit = tmp_path / "core/junit-e2e.xml"
    if problem == "phase":
        summary.unlink()
    elif problem == "digest":
        (tmp_path / "app.apk").write_bytes(b"other")
    elif problem == "rekey":
        summary.write_text(summary.read_text().replace("ML-KEM-512 Rekey", "Unrelated"))
    elif problem == "empty":
        write_suite(junit, "core", [])
    elif problem in ("skip", "fail"):
        tree = ET.parse(junit)
        ET.SubElement(tree.find("testcase"), "skipped" if problem == "skip" else "failure")
        tree.write(junit)
    elif problem == "missing_round":
        path = tmp_path / "TEST-demo.ReedSolomonDeliveryLatencyTest.xml"
        path.write_text(path.read_text().replace("RS_ROUND | 2 of 3 | 1", "RS_ROUND | 2 of 3 | 2"))
    elif problem == "rs":
        path = tmp_path / "TEST-demo.ReedSolomonDeliveryLatencyTest.xml"
        path.write_text(path.read_text().replace("3 of 5 | Public DHT | 1/1", "3 of 5 | Public DHT | 0/1"))
    else:
        (tmp_path / "TEST-demo.TorFailClosedTest.xml").unlink()
    with pytest.raises((ValueError, AssertionError)):
        evidence()


def test_report_counts_lookup_misses_in_delivery_time(tmp_path, evidence):
    path = tmp_path / "TEST-demo.ReedSolomonDeliveryLatencyTest.xml"
    path.write_text(path.read_text().replace(
        "RS_ROUND | 3 of 5 | 1 | refresh=true | record found |",
        "RS_ROUND | 3 of 5 | 1 | refresh=true | lookup miss |\nRS_ROUND | 3 of 5 | 2 | refresh=false | record found |",
    ))
    assert "Record delivery (3 of 5), 2 round(s), 25 ms" in evidence()
