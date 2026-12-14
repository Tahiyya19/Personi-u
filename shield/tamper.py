"""Automated tamper test for evidence bundles."""
import copy
import json
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "verifier"))
import verify as V  # noqa: E402
from . import crypto_util as cu  # noqa: E402


def _flip(path, pos):
    b = bytearray(path.read_bytes())
    pos = min(pos, len(b) - 1)
    b[pos] ^= 0x01
    path.write_bytes(bytes(b))


def _rewrite_manifest(d, mutate, key):
    m = json.loads((d / "manifest.json").read_bytes())
    mutate(m)
    (d / "manifest.json").write_bytes(cu.canon(m))
    (d / "manifest.sig").write_text(cu.sign(key, (d / "manifest.json").read_bytes()))
    (d / "signer_public_key.pem").write_bytes(cu.pub_to_pem(key))


def run_suite(bundle_dir, other_bundle_dir=None):
    """Return list of dicts {name, kind, outcome}. kind: 'tamper' | 'control' | 'downgrade'.
    outcome: 'rejected' (FAIL), 'warned', or 'accepted'."""
    bundle_dir = Path(bundle_dir)
    pub_pem = (bundle_dir / "signer_public_key.pem").read_bytes()
    trusted = cu.fingerprint(pub_pem)
    results = []

    def run(name, mutate, kind="tamper"):
        tmp = Path(tempfile.mkdtemp(prefix="tamper_"))
        d = tmp / "b"
        shutil.copytree(bundle_dir, d)
        try:
            mutate(d)
            checks = V.check_bundle(d, trusted)
            v = V.verdict(checks)
        except Exception as e:  # a crash while verifying counts as rejection
            v = "FAILED"
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        outcome = "rejected" if v == "FAILED" else "warned" if "warnings" in v else "accepted"
        results.append({"name": name, "kind": kind, "outcome": outcome})

    manifest = json.loads((bundle_dir / "manifest.json").read_bytes())
    paths = [it["path"] for it in manifest["items"]]
    attacker = cu.new_key()

    for _ in range(3):
        run("untouched bundle verifies", lambda d: None, "control")
    for p in paths:
        size = (bundle_dir / p).stat().st_size
        for label, pos in (("first", 0), ("middle", size // 2), ("last", size - 1)):
            run(f"flip one byte ({label}) in {p}", lambda d, p=p, pos=pos: _flip(d / p, pos))
        run(f"delete {p}", lambda d, p=p: (d / p).unlink())
    fl = [p for p in paths if p.startswith("files/")]
    if len(fl) >= 2:
        run(f"swap content of {fl[0]} and {fl[1]}",
            lambda d: ((d / fl[0]).write_bytes((bundle_dir / fl[1]).read_bytes())))
    run("add an unlisted file", lambda d: (d / "files" / "extra.txt").write_text("planted"))
    lines = (bundle_dir / "log.jsonl").read_text().splitlines()
    for i in range(len(lines)):
        def rm(d, i=i):
            ls = (d / "log.jsonl").read_text().splitlines()
            del ls[i]
            (d / "log.jsonl").write_text("\n".join(ls) + "\n")
        run(f"remove log entry {i}", rm)
    def edit_log(d):
        ls = (d / "log.jsonl").read_text().splitlines()
        e = json.loads(ls[0]); e["data"] = {"edited": True}; ls[0] = json.dumps(e, sort_keys=True)
        (d / "log.jsonl").write_text("\n".join(ls) + "\n")
    run("edit log entry 0", edit_log)
    run("edit manifest field (case_id)", lambda d: _flip(d / "manifest.json", 20))
    run("corrupt signature", lambda d: (d / "manifest.sig").write_text(
        "A" + (d / "manifest.sig").read_text()[1:]))
    run("re-sign manifest with attacker key", lambda d: _rewrite_manifest(d, lambda m: None, attacker))
    run("forge: edit manifest and re-sign with attacker key",
        lambda d: _rewrite_manifest(d, lambda m: m.update(case_id="FORGED"), attacker))
    ts = json.loads((bundle_dir / "timestamp.json").read_text())
    if ts.get("type") == "simulated":
        def change_time(d):
            t = json.loads((d / "timestamp.json").read_text())
            t["token"]["time"] = "2020-01-01T00:00:00+00:00"
            (d / "timestamp.json").write_text(json.dumps(t))
        run("change the time in the time-stamp", change_time)
    if other_bundle_dir:
        run("swap in another bundle's time-stamp",
            lambda d: shutil.copyfile(Path(other_bundle_dir) / "timestamp.json", d / "timestamp.json"))
    run("remove the time-stamp", lambda d: (d / "timestamp.json").unlink())
    def downgrade(d):
        t = json.loads((d / "timestamp.json").read_text()); t["status"] = "pending"
        (d / "timestamp.json").write_text(json.dumps(t))
    run("downgrade time-stamp to 'pending'", downgrade, "downgrade")
    return results


def summarize(results):
    tam = [r for r in results if r["kind"] == "tamper"]
    ctl = [r for r in results if r["kind"] == "control"]
    dg = [r for r in results if r["kind"] == "downgrade"]
    rej = sum(r["outcome"] == "rejected" for r in tam)
    false_rej = sum(r["outcome"] == "rejected" for r in ctl)
    return {"tampered_total": len(tam), "tampered_rejected": rej,
            "detection_rate": rej / len(tam) if tam else 0.0,
            "controls_total": len(ctl), "false_rejects": false_rej,
            "downgrade_cases": len(dg), "downgrade_flagged": sum(r["outcome"] == "warned" for r in dg)}
