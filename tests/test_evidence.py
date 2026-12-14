import shutil
import tempfile
from pathlib import Path

import verify as V
from shield import crypto_util as cu, evidence, tamper


def make(tmp, cid="T"):
    key = cu.new_key()
    files = {"a.bin": b"abc" * 100, "analysis.json": b'{"x": 1}'}
    events = [("case_opened", {}), ("scored", {"s": 1}), ("evidence_built", {})]
    b, z, info = evidence.build_bundle(tmp, cid, files, events, key, timestamp_mode="simulated")
    return b, z


def test_untouched_bundle_verifies(tmp_path):
    b, z = make(tmp_path)
    checks, v = V.verify_path(z)
    assert v.startswith("VERIFIED"), checks
    assert all(c["status"] == "PASS" for c in checks)


def test_every_tamper_is_rejected(tmp_path):
    b1, _ = make(tmp_path, "T1")
    b2, _ = make(tmp_path, "T2")
    res = tamper.run_suite(b1, other_bundle_dir=b2)
    s = tamper.summarize(res)
    missed = [r["name"] for r in res if r["kind"] == "tamper" and r["outcome"] != "rejected"]
    assert s["detection_rate"] == 1.0, missed
    assert s["false_rejects"] == 0
    assert s["tampered_total"] >= 25
