"""Build a signed, time-stamped, hash-chained evidence bundle (a folder + a zip)."""
import datetime
import json
import shutil
import zipfile
from pathlib import Path

from . import crypto_util as cu
from . import tsa

GENESIS = "0" * 64


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def chain_entry(prev_hash, i, event, data):
    e = {"i": i, "time": _now(), "event": event, "data": data, "prev": prev_hash}
    e["hash"] = cu.sha256_bytes(cu.canon({k: e[k] for k in ("i", "time", "event", "data", "prev")}))
    return e


def build_bundle(out_dir, case_id, files, events, signing_key, timestamp_mode="freetsa", meta=None):
    """files: {name: bytes | Path}; events: [(event, data)]; returns (bundle_dir, zip_path, info)."""
    out = Path(out_dir) / f"bundle_{case_id}"
    if out.exists():
        shutil.rmtree(out)
    (out / "files").mkdir(parents=True)
    items = []
    for name, content in files.items():
        dest = out / "files" / name
        if isinstance(content, (bytes, bytearray)):
            dest.write_bytes(content)
        else:
            shutil.copyfile(content, dest)
        items.append({"path": f"files/{name}", "sha256": cu.sha256_file(dest), "size": dest.stat().st_size})

    prev, lines = GENESIS, []
    for i, (ev, data) in enumerate(events):
        e = chain_entry(prev, i, ev, data)
        lines.append(json.dumps(e, sort_keys=True))
        prev = e["hash"]
    (out / "log.jsonl").write_text("\n".join(lines) + "\n")
    items.append({"path": "log.jsonl", "sha256": cu.sha256_file(out / "log.jsonl"),
                  "size": (out / "log.jsonl").stat().st_size})

    manifest = {"bundle_version": 1, "case_id": case_id, "created": _now(),
                "items": sorted(items, key=lambda x: x["path"]), "log_head": prev, "meta": meta or {}}
    (out / "manifest.json").write_bytes(cu.canon(manifest))
    (out / "manifest.sig").write_text(cu.sign(signing_key, (out / "manifest.json").read_bytes()))
    (out / "signer_public_key.pem").write_bytes(cu.pub_to_pem(signing_key))
    info = tsa.stamp(out, timestamp_mode)

    zpath = Path(out_dir) / f"bundle_{case_id}.zip"
    if zpath.exists():
        zpath.unlink()
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(out.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(out).as_posix())
    return out, zpath, info
