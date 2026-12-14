import json
from pathlib import Path

import verify as V
from shield import device, pipeline
from shield.config import PEOPLE, SERVER, DEVICE
from shield.face import get_backend


def test_end_to_end_and_privacy():
    backend = get_backend()
    imgs = sorted((PEOPLE / "Person_00").glob("*.jpg"))
    m = device.enroll("c1", "Person 00", ["person_00"], imgs[:2], backend, authorized_reuse=["brandx_official"])
    assert device.verify_manifest(m)
    notes = "pay scam.one@okicici call +91 98765 43210"
    s = pipeline.run_case("c1", m, imgs[3], "Pers0n 00", "person_00_official", "https://x.test/u", notes, backend,
                          case_id="X-1")
    assert s["result"]["flag"]
    checks, v = V.verify_path(s["bundle_zip"])
    assert v.startswith("VERIFIED")
    # privacy: the device's template and key never appear on the server side
    server_files = [p.name for p in SERVER.rglob("*") if p.is_file()]
    assert "template.npz" not in server_files and "private_key.pem" not in server_files
    # no raw identifiers in the link store, bundles or result files
    scan = [p for p in SERVER.rglob("*") if p.is_file() and "drafts" not in p.parts and p.suffix != ".zip"]
    for p in scan:
        data = p.read_bytes().lower()
        for raw in (b"9876543210", b"98765 43210", b"scam.one"):
            assert raw not in data, f"raw identifier found in {p}"
