"""Server-side case pipeline: intake -> analysis -> (device similarity) -> scoring -> linking -> evidence -> drafts."""
import datetime
import json
import platform
import shutil
import sys
from pathlib import Path

import cv2
import numpy as np
from PIL import Image
from cryptography.fernet import Fernet

from . import crypto_util as cu
from . import device as dev
from . import evidence, linking, scoring
from .complaints import make_drafts
from .config import KEYS, RESULTS, SERVER
from .quality import QualityEstimator

CASES = SERVER / "cases"
CASES.mkdir(parents=True, exist_ok=True)


def _server_key():
    p = KEYS / "case_signing.pem"
    if p.exists():
        return cu.load_priv(p.read_bytes())
    k = cu.new_key()
    p.write_bytes(cu.priv_to_pem(k))
    return k


def _fernet():
    p = KEYS / "case_fernet.key"
    if not p.exists():
        p.write_bytes(Fernet.generate_key())
    return Fernet(p.read_bytes())


def load_calibration():
    qp, tp = RESULTS / "quality.json", RESULTS / "thresholds.json"
    if not (qp.exists() and tp.exists()):
        raise FileNotFoundError("Run scripts/evaluate_matching.py first: it fits the quality estimator "
                                "and the per-level thresholds.")
    return QualityEstimator.load(qp), json.loads(tp.read_text())


def new_case_id():
    n = len([d for d in CASES.iterdir() if d.is_dir()]) + 1
    return f"A-{n:03d}"


def run_case(creator_id, manifest_signed, suspect_path, suspect_name, suspect_handle, link="",
             notes="", backend=None, case_id=None, ts_mode="simulated", platform_name="Platform"):
    from .face import get_backend
    backend = backend or get_backend()
    case_id = case_id or new_case_id()
    cdir = CASES / case_id
    if cdir.exists():
        shutil.rmtree(cdir)
    cdir.mkdir(parents=True)
    events = []
    m = manifest_signed["manifest"]

    # 1 intake: hash the original BEFORE any processing; the link is only stored, never fetched
    suspect_path = Path(suspect_path)
    orig = cdir / ("suspect_original" + suspect_path.suffix.lower())
    shutil.copyfile(suspect_path, orig)
    h = cu.sha256_file(orig)
    with Image.open(orig) as im:
        meta = {"format": im.format, "size": list(im.size), "bytes": orig.stat().st_size,
                "exif_present": bool(getattr(im, "_getexif", lambda: None)())}
    events.append(("case_opened", {"case_id": case_id, "original_sha256": h, "link_reference": link, "meta": meta}))
    events.append(("manifest_checked", {"signature_valid": dev.verify_manifest(manifest_signed),
                                        "manifest_version": m["version"]}))

    # 2 analysis (server): quality level + suspect embedding
    quality, thr = load_calibration()
    img = cv2.imread(str(orig))
    feats_level = quality.level(img)
    emb = backend.embed(img)
    events.append(("quality_estimated", {"level": feats_level}))
    if emb is None:
        result = {"error": "no face found in the suspect image"}
        events.append(("no_face_found", {}))
        cosine, signed = None, None
    else:
        # 3 device compares and returns only a signed score
        signed = dev.similarity(creator_id, emb, case_id)
        valid = dev.verify_score(signed, manifest_signed)
        events.append(("signed_score_received", {"cosine": signed["payload"]["cosine"], "signature_valid": valid}))
        cosine = signed["payload"]["cosine"]
        threshold = thr["levels"].get(str(feats_level), thr["fixed"])
        # 4 scoring
        result = scoring.score_case(m["name"], m["handles"], m["authorized_reuse"], suspect_name,
                                    suspect_handle, cosine, threshold)
        result["threshold"] = threshold
        events.append(("scored", {"score": result["score"], "band": result["band"],
                                  "authorized_reuse": result["authorized_reuse"]}))
    # 5 linking (keyed hashes only in the shared store); the victim's own copy is encrypted
    store = linking.LinkStore()
    hashes = store.add_case(case_id, notes + " " + link)
    seen = store.seen_elsewhere(case_id)
    (cdir / "case_private.enc").write_bytes(_fernet().encrypt(notes.encode()))
    events.append(("identifiers_hashed", {"count": len(hashes), "seen_in_other_cases": len(seen)}))

    analysis = {"case_id": case_id, "suspect": {"name": suspect_name, "handle": suspect_handle, "link": link},
                "quality_level": feats_level, "cosine": cosine, "result": result,
                "linked_cases": seen, "model": backend.name, "thresholds": thr,
                "versions": {"python": sys.version.split()[0], "numpy": np.__version__,
                             "opencv": cv2.__version__, "platform": platform.platform()},
                "seed_note": "no randomness in matching or scoring"}
    files = {"suspect_original" + orig.suffix: orig,
             "analysis.json": json.dumps(analysis, indent=1, sort_keys=True).encode(),
             "enrolment_manifest.json": json.dumps(manifest_signed, indent=1, sort_keys=True).encode()}
    if signed:
        files["signed_score.json"] = json.dumps(signed, indent=1).encode()
    events.append(("evidence_built", {"files": list(files)}))
    bdir, bzip, tsinfo = evidence.build_bundle(cdir, case_id, files, events, _server_key(),
                                               timestamp_mode=ts_mode, meta={"model": backend.name})
    bundle_hash = cu.sha256_file(bdir / "manifest.json")

    # 6 drafts
    ctx = {"platform": platform_name, "victim_name": m["name"], "handles": ", ".join(m["handles"]),
           "suspect_handle": suspect_handle, "link": link or "(link not supplied)",
           "lead": result.get("lead", "No result"), "score": result.get("score", "n/a"),
           "band": result.get("band", "n/a"), "bundle_hash": bundle_hash,
           "ts_status": f"{tsinfo['status']} ({tsinfo['type']})",
           "linked": ", ".join(sorted({c for v in seen.values() for c in v['seen_in_other_cases']})) or "none",
           "identifiers": notes or "none"}
    (cdir / "drafts").mkdir()
    for fn, txt in make_drafts(ctx).items():
        (cdir / "drafts" / fn).write_text(txt, encoding="utf-8")
    summary = {"case_id": case_id, "created": datetime.datetime.now().isoformat(timespec="seconds"),
               "suspect": analysis["suspect"], "cosine": cosine, "quality_level": feats_level,
               "result": result, "linked_cases": seen, "bundle_zip": str(bzip), "bundle_hash": bundle_hash,
               "timestamp": tsinfo["status"] + "/" + tsinfo["type"]}
    (cdir / "result.json").write_text(json.dumps(summary, indent=1))
    return summary
