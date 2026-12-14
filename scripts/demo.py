"""End-to-end story: enrol -> report suspects -> score -> link -> evidence -> drafts -> verify -> tamper -> dashboard."""
import _path  # noqa
import argparse
import json
import shutil
import sys
import tempfile
from pathlib import Path

import cv2

from shield import device, pipeline
from shield.config import PEOPLE, SERVER, ROOT
from shield.degrade import DEGRADATIONS
from shield.face import get_backend
from shield.dashboard import build
sys.path.insert(0, str(ROOT / "verifier"))
import verify as V

ap = argparse.ArgumentParser()
ap.add_argument("--victim", help="folder name under data/people (default: first with 4+ images)")
ap.add_argument("--ts", default="simulated", choices=["simulated", "freetsa", "none"],
                help="time-stamp mode (freetsa needs internet; falls back to 'pending')")
a = ap.parse_args()

for old in (SERVER / "cases", SERVER / "links.sqlite", SERVER / "dashboard"):   # fresh demo every run
    shutil.rmtree(old, ignore_errors=True) if old.is_dir() else (old.unlink() if old.exists() else None)
(SERVER / "cases").mkdir(exist_ok=True)
backend = get_backend()
people = {d.name: sorted(d.glob("*.jpg")) for d in sorted(PEOPLE.iterdir()) if d.is_dir()}
people = {k: v for k, v in people.items() if len(v) >= 4}
victim = a.victim or next(iter(people))
other = next(k for k in people if k != victim)
imgs = people[victim]
vname = victim.replace("_", " ")
inputs = SERVER / "demo_inputs"
inputs.mkdir(parents=True, exist_ok=True)


def save(img_path, deg, name):
    out = inputs / name
    cv2.imwrite(str(out), DEGRADATIONS[deg](cv2.imread(str(img_path))))
    return out


print(f"\n== 1. ENROL {vname} (on the creator's device; mock KYC) ==")
manifest = device.enroll("creator_001", vname, [vname.lower().replace(" ", "_")], imgs[:2], backend,
                         authorized_reuse=["brandx_official"])
(SERVER / "manifests").mkdir(exist_ok=True)
(SERVER / "manifests" / "creator_001.json").write_text(json.dumps(manifest, indent=1))
print("signed manifest valid:", device.verify_manifest(manifest), "| template + keys stay in device_store/")

scenarios = [
    ("Fake profile copying her face and name",
     save(imgs[3], "chain", "suspect_a.jpg"), vname.replace("o", "0", 1).replace("e", "3", 1),
     vname.lower().replace(" ", "_") + "_official", "https://example-social.test/u/fake1",
     "Send money to rohit.k@okicici or call +91 98765 43210 or t.me/scam_help1"),
    ("Another fake, different face, same phone number (linking)",
     save(people[other][3], "screenshot", "suspect_b.jpg"), vname.title() + " Fan", "real_" + vname.lower().replace(" ", "")[:8],
     "https://example-social.test/u/fake2", "WhatsApp 98765-43210 for investment tips"),
    ("Brand partner using her photo with permission",
     save(imgs[2], "jpeg60", "suspect_c.jpg"), vname + " x BrandX", "brandx_official",
     "https://example-social.test/u/brandx", ""),
]
last = None
for title, path, sname, shandle, link, notes in scenarios:
    print(f"\n== CASE: {title} ==")
    s = pipeline.run_case("creator_001", manifest, path, sname, shandle, link, notes, backend, ts_mode=a.ts)
    r = s["result"]
    print(f"{s['case_id']}: face cosine {s['cosine']}, quality level {s['quality_level']}")
    print("LEAD:", r.get("lead", r.get("error")), "| score", r.get("score"))
    for f in r.get("factors", []):
        print(f"   - {f['factor']} (weight {f['weight']}): {f['text']}")
    if s["linked_cases"]:
        print("   linked:", {k: v["seen_in_other_cases"] for k, v in s["linked_cases"].items()})
    print("   evidence:", s["bundle_zip"], "| time-stamp:", s["timestamp"])
    last = s
    if title.startswith("Fake profile"):
        first = s

print("\n== VERIFY the first bundle (standalone verifier) ==")
checks, v = V.verify_path(first["bundle_zip"])
for c in checks:
    print(f"  [{c['status']}] {c['name']}: {c['detail']}")
print("  RESULT:", v)

print("\n== TAMPER: flip one byte in a copy of the bundle ==")
tmp = Path(tempfile.mkdtemp())
shutil.unpack_archive(first["bundle_zip"], tmp / "b")
target = next((tmp / "b" / "files").glob("analysis.json"))
data = bytearray(target.read_bytes()); data[10] ^= 1; target.write_bytes(bytes(data))
checks, v2 = V.verify_path(tmp / "b")
for c in checks:
    print(f"  [{c['status']}] {c['name']}")
print("  RESULT:", v2)
print("\nDashboard:", build())
