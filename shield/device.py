"""Runs on the CREATOR'S DEVICE. Nothing in device_store/ is ever sent to the server.

Cancellable template: a face embedding e (unit vector) is multiplied by a secret random
orthogonal matrix Q. Orthogonal matrices keep dot products, so cosine similarity still works:
  (Q a) . (Q b) = a . b
Without Q the stored template cannot be turned back into the face embedding; a new Q revokes it.
"""
import datetime
import json
from pathlib import Path
import numpy as np
import cv2

from . import crypto_util as cu
from .config import DEVICE

CONSENT_TEXT = ("I consent to this prototype storing my signed manifest (handles, image hashes) on the server. "
                "My face template and keys stay on my device. I can delete my data at any time.")


def phash(img_bgr):
    g = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
    g = cv2.resize(g, (32, 32), interpolation=cv2.INTER_AREA).astype(np.float32)
    d = cv2.dct(g)[:8, :8]
    bits = (d > np.median(d[1:, 1:])).flatten()
    return "".join("1" if b else "0" for b in bits)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def enroll(creator_id, name, handles, ref_paths, backend, authorized_reuse=(), device_dir=None):
    """Mock KYC + template + signed manifest. Returns the manifest (what the server receives)."""
    device_dir = Path(device_dir or DEVICE) / creator_id
    device_dir.mkdir(parents=True, exist_ok=True)
    embs, hashes = [], []
    for p in ref_paths:
        img = cv2.imread(str(p))
        e = backend.embed(img)
        if e is None:
            continue
        embs.append(e)
        hashes.append({"sha256": cu.sha256_file(p), "phash": phash(img)})
    if not embs:
        raise ValueError("No face found in any reference image")
    mean = np.mean(embs, axis=0)
    mean = mean / np.linalg.norm(mean)
    rng = np.random.default_rng()
    Q, _ = np.linalg.qr(rng.normal(size=(mean.size, mean.size)))
    template = Q @ mean
    key = cu.new_key()
    np.savez(device_dir / "template.npz", Q=Q, template=template)
    (device_dir / "private_key.pem").write_bytes(cu.priv_to_pem(key))
    pub_pem = cu.pub_to_pem(key)
    manifest = {
        "version": 1, "creator_id": creator_id, "name": name, "handles": list(handles),
        "authorized_reuse": list(authorized_reuse), "reference_images": hashes,
        "consent": {"text": CONSENT_TEXT, "time": _now()},
        "public_key_pem": pub_pem.decode(), "created": _now(),
        "kyc": "MOCKED - no real identity check was done",
    }
    signed = {"manifest": manifest, "signature": cu.sign(key, cu.canon(manifest))}
    return signed


def verify_manifest(signed):
    pub = cu.load_pub(signed["manifest"]["public_key_pem"].encode())
    return cu.verify(pub, signed["signature"], cu.canon(signed["manifest"]))


def similarity(creator_id, suspect_embedding, case_id, device_dir=None):
    """Compare a suspect embedding sent by the server with the local template.
    Only the score (signed) goes back."""
    device_dir = Path(device_dir or DEVICE) / creator_id
    d = np.load(device_dir / "template.npz")
    key = cu.load_priv((device_dir / "private_key.pem").read_bytes())
    score = float((d["Q"] @ np.asarray(suspect_embedding)) @ d["template"])
    payload = {"case_id": case_id, "cosine": round(score, 6), "time": _now()}
    return {"payload": payload, "signature": cu.sign(key, cu.canon(payload))}


def verify_score(signed_score, manifest_signed):
    pub = cu.load_pub(manifest_signed["manifest"]["public_key_pem"].encode())
    return cu.verify(pub, signed_score["signature"], cu.canon(signed_score["payload"]))
