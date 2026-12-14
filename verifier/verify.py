#!/usr/bin/env python3
"""Standalone evidence verifier. Needs only Python 3 and the 'cryptography' package.
It does NOT import any other part of the prototype, so it can be run by anyone.

Usage:  python verify.py bundle.zip [--html report.html] [--trusted-fingerprint HEX]
Exit code 0 = VERIFIED, 1 = FAILED.
"""
import argparse
import base64
import hashlib
import html
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives import serialization

GENESIS = "0" * 64


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _verify_sig(pub_pem, sig_b64, data):
    try:
        pub = serialization.load_pem_public_key(pub_pem)
        pub.verify(base64.b64decode(sig_b64), data)
        return True
    except Exception:
        return False


def _der_status(resp):
    def rd(pos):
        tag, ln = resp[pos], resp[pos + 1]
        pos += 2
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(resp[pos:pos + k], "big")
            pos += k
        return tag, pos, ln
    t, p, _ = rd(0)
    t2, p, _ = rd(p)
    t3, p, ln = rd(p)
    if (t, t2, t3) != (0x30, 0x30, 0x02):
        raise ValueError("not a TimeStampResp")
    return int.from_bytes(resp[p:p + ln], "big")


def check_bundle(root, trusted_fp=None):
    root = Path(root)
    checks = []

    def add(name, status, detail=""):
        checks.append({"name": name, "status": status, "detail": detail})

    # --- structure
    try:
        mbytes = (root / "manifest.json").read_bytes()
        manifest = json.loads(mbytes)
        sig = (root / "manifest.sig").read_text().strip()
        pub_pem = (root / "signer_public_key.pem").read_bytes()
    except Exception as e:
        add("Bundle structure", "FAIL", f"missing or unreadable core file: {e}")
        return checks
    # --- 1 hashes
    bad, listed = [], set()
    for it in manifest.get("items", []):
        listed.add(it["path"])
        p = root / it["path"]
        if not p.is_file():
            bad.append(f"{it['path']} missing")
        elif sha256_file(p) != it["sha256"]:
            bad.append(f"{it['path']} hash differs")
    actual = {p.relative_to(root).as_posix() for p in (root / "files").rglob("*") if p.is_file()} \
        if (root / "files").exists() else set()
    actual.add("log.jsonl") if (root / "log.jsonl").exists() else None
    extra = sorted(actual - listed)
    if extra:
        bad.append("unlisted file(s): " + ", ".join(extra))
    add("SHA-256 hashes match", "FAIL" if bad else "PASS",
        "; ".join(bad) if bad else f"{len(listed)} items match the manifest")
    # --- 2 signature
    ok = _verify_sig(pub_pem, sig, mbytes)
    fp = hashlib.sha256(pub_pem).hexdigest()[:16]
    detail = f"signer key fingerprint {fp}"
    if ok and trusted_fp:
        if fp != trusted_fp:
            ok, detail = False, f"signed by {fp}, expected {trusted_fp}"
        else:
            detail += " (matches the trusted fingerprint)"
    elif ok:
        detail += " (compare it with the creator's enrolled key)"
    add("Ed25519 signature valid", "PASS" if ok else "FAIL", detail if ok or trusted_fp else "signature does not match")
    # --- 3 log chain
    try:
        prev, n = GENESIS, 0
        for i, line in enumerate((root / "log.jsonl").read_text().splitlines()):
            e = json.loads(line)
            body = {k: e[k] for k in ("i", "time", "event", "data", "prev")}
            if e["i"] != i or e["prev"] != prev or hashlib.sha256(canon(body)).hexdigest() != e["hash"]:
                raise ValueError(f"entry {i} breaks the chain")
            prev, n = e["hash"], n + 1
        if prev != manifest.get("log_head"):
            raise ValueError("log head differs from the manifest (entries removed or added at the end)")
        add("Log chain intact", "PASS", f"{n} entries chained")
    except Exception as e:
        add("Log chain intact", "FAIL", str(e))
    # --- 4 time-stamp
    mhash = hashlib.sha256(mbytes).hexdigest()
    try:
        ts = json.loads((root / "timestamp.json").read_text())
    except Exception:
        add("Time-stamp valid", "FAIL", "timestamp.json missing")
        return checks
    if ts.get("bundle_hash") != mhash:
        add("Time-stamp valid", "FAIL", "time-stamp was made for a different manifest")
    elif ts.get("status") == "pending":
        add("Time-stamp valid", "WARN", "PENDING: the authority was not reachable when the bundle was built")
    elif ts.get("type") == "none":
        add("Time-stamp valid", "WARN", "no time-stamp requested")
    elif ts.get("type") == "simulated":
        tok = ts.get("token", {})
        good = (tok.get("hash") == mhash and _verify_sig(
            tok.get("tsa_public_key_pem", "").encode(), tok.get("signature", ""),
            f"{tok.get('time')}|{tok.get('hash')}".encode()))
        add("Time-stamp valid", "PASS" if good else "FAIL",
            "SIMULATED authority (signature checks out, but this is not a real time-stamp)" if good
            else "simulated token does not verify")
    else:  # rfc3161
        try:
            resp = (root / "timestamp.tsr").read_bytes()
            status = _der_status(resp)
            bound = bytes.fromhex(mhash) in resp
            cafile = os.environ.get("VERIFY_TSA_CAFILE")
            if status not in (0, 1):
                add("Time-stamp valid", "FAIL", f"authority status {status}")
            elif not bound:
                add("Time-stamp valid", "FAIL", "token does not contain this manifest's hash")
            elif cafile and shutil.which("openssl"):
                cmd = ["openssl", "ts", "-verify", "-digest", mhash, "-sha256", "-in", str(root / "timestamp.tsr"),
                       "-CAfile", cafile]
                if os.environ.get("VERIFY_TSA_UNTRUSTED"):
                    cmd += ["-untrusted", os.environ["VERIFY_TSA_UNTRUSTED"]]
                r = subprocess.run(cmd, capture_output=True, text=True)
                add("Time-stamp valid", "PASS" if r.returncode == 0 else "FAIL",
                    "RFC 3161 token verified with openssl against the authority's certificates"
                    if r.returncode == 0 else (r.stderr or r.stdout).strip()[:200])
            else:
                add("Time-stamp valid", "PASS",
                    "RFC 3161 token is granted and bound to this manifest "
                    "(certificate chain NOT checked: set VERIFY_TSA_CAFILE to check it with openssl)")
        except Exception as e:
            add("Time-stamp valid", "FAIL", f"token unreadable: {type(e).__name__}")
    return checks


def verdict(checks):
    if any(c["status"] == "FAIL" for c in checks):
        return "FAILED"
    return "VERIFIED" if all(c["status"] == "PASS" for c in checks) else "VERIFIED (with warnings)"


def open_bundle(path):
    path = Path(path)
    if path.is_dir():
        return path, None
    tmp = tempfile.mkdtemp(prefix="verify_")
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():                   # refuse path tricks
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError("unsafe path in zip")
        z.extractall(tmp)
    return Path(tmp), tmp


def verify_path(path, trusted_fp=None):
    try:
        root, tmp = open_bundle(path)
    except Exception as e:
        return [{"name": "Open bundle", "status": "FAIL", "detail": str(e)}], "FAILED"
    try:
        checks = check_bundle(root, trusted_fp)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return checks, verdict(checks)


def to_html(checks, v):
    rows = "".join(
        f"<tr><td class='{c['status'].lower()}'>{c['status']}</td><td><b>{html.escape(c['name'])}</b>"
        f"<br><small>{html.escape(c['detail'])}</small></td></tr>" for c in checks)
    colour = "#2e7d32" if v.startswith("VERIFIED") else "#c62828"
    return (f"<!doctype html><meta charset=utf-8><title>Evidence verifier</title><style>"
            f"body{{font-family:sans-serif;max-width:720px;margin:2em auto}}td{{padding:8px;border-bottom:1px solid #ddd}}"
            f".pass{{background:#2e7d32;color:#fff;font-weight:bold}}.fail{{background:#c62828;color:#fff;font-weight:bold}}"
            f".warn{{background:#ef6c00;color:#fff;font-weight:bold}}</style><h2>Evidence verifier</h2><table>{rows}</table>"
            f"<h1 style='color:{colour}'>{v}</h1>")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle")
    ap.add_argument("--html")
    ap.add_argument("--trusted-fingerprint")
    a = ap.parse_args()
    checks, v = verify_path(a.bundle, a.trusted_fingerprint)
    for c in checks:
        print(f"[{c['status']:4}] {c['name']}: {c['detail']}")
    print("RESULT:", v)
    if a.html:
        Path(a.html).write_text(to_html(checks, v), encoding="utf-8")
    sys.exit(0 if v.startswith("VERIFIED") else 1)


if __name__ == "__main__":
    main()
