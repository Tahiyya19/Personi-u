"""RFC 3161 time-stamping (real, via a public authority) plus a clearly labelled simulated authority.

Real:      request = DER TimeStampReq over SHA-256 of the manifest; response saved as timestamp.tsr
Simulated: an Ed25519-signed (time, hash) token from a local key. Useful offline. NOT legally meaningful.
"""
import base64
import datetime
import json
import os
import urllib.request

from . import crypto_util as cu
from .config import KEYS

SHA256_ALGID = bytes.fromhex("300d06096086480165030402010500")   # AlgorithmIdentifier(sha256, NULL)
FREETSA_URL = "https://freetsa.org/tsr"


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def _int(n):
    b = n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big")
    return _tlv(0x02, b)


def build_request(digest, nonce=None, cert_req=True):
    """DER TimeStampReq (RFC 3161 section 2.4.1)."""
    imprint = _tlv(0x30, SHA256_ALGID + _tlv(0x04, digest))
    body = _int(1) + imprint
    if nonce is not None:
        body += _int(nonce)
    if cert_req:
        body += bytes.fromhex("0101ff")
    return _tlv(0x30, body)


def _read(buf, pos):
    tag = buf[pos]
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + k], "big")
        pos += k
    return tag, pos, ln


def response_status(resp):
    """Return the PKIStatus integer from a TimeStampResp (0 granted, 1 granted with mods)."""
    tag, pos, ln = _read(resp, 0)
    assert tag == 0x30
    tag, pos, ln = _read(resp, pos)       # PKIStatusInfo
    assert tag == 0x30
    tag, pos, ln = _read(resp, pos)       # status INTEGER
    assert tag == 0x02
    return int.from_bytes(resp[pos:pos + ln], "big")


def request_real(digest_hex, url=FREETSA_URL, timeout=20):
    digest = bytes.fromhex(digest_hex)
    req = build_request(digest, nonce=int.from_bytes(os.urandom(8), "big") >> 1)
    r = urllib.request.Request(url, data=req, headers={"Content-Type": "application/timestamp-query"})
    with urllib.request.urlopen(r, timeout=timeout) as f:
        resp = f.read()
    if response_status(resp) not in (0, 1):
        raise RuntimeError("time-stamp authority did not grant the request")
    return resp


def _sim_key():
    p = KEYS / "sim_tsa.pem"
    if p.exists():
        return cu.load_priv(p.read_bytes())
    k = cu.new_key()
    p.write_bytes(cu.priv_to_pem(k))
    return k


def simulated_token(digest_hex):
    k = _sim_key()
    t = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    msg = f"{t}|{digest_hex}".encode()
    return {"type": "simulated", "tsa": "SIMULATED-TSA (not a real authority)", "time": t,
            "hash": digest_hex, "signature": cu.sign(k, msg),
            "tsa_public_key_pem": cu.pub_to_pem(k).decode()}


def stamp(bundle_dir, mode="freetsa"):
    """Write timestamp.json (and timestamp.tsr) in bundle_dir for the manifest's hash.
    mode: freetsa | simulated | none.  If the real authority cannot be reached the bundle is
    marked 'pending' (never silently unstamped) and can be retried with scripts/retry_timestamp.py."""
    from pathlib import Path
    d = Path(bundle_dir)
    digest = cu.sha256_file(d / "manifest.json")
    info = {"bundle_hash": digest}
    if mode == "none":
        info.update(status="none", type="none")
    elif mode == "simulated":
        info.update(status="granted", type="simulated", token=simulated_token(digest))
    else:
        try:
            resp = request_real(digest)
            (d / "timestamp.tsr").write_bytes(resp)
            info.update(status="granted", type="rfc3161", tsa=FREETSA_URL)
        except Exception as e:  # network down, rate limited, ...
            info.update(status="pending", type="rfc3161", tsa=FREETSA_URL, error=f"{type(e).__name__}: {e}")
    (d / "timestamp.json").write_text(json.dumps(info, indent=1))
    return info
