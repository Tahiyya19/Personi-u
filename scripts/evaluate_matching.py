"""G2: degradation-aware matching vs a fixed threshold.

Protocol
  * identities are split in two halves: CALIBRATION and TEST (different people)
  * reference = image 0 of each person (clean). Probes = the other images, each degraded 9 ways
  * the quality estimator and all thresholds are fitted on the CALIBRATION half only
  * fixed baseline: ONE threshold at FAR=1% on clean calibration probes
  * adaptive: one threshold per estimated quality level at FAR=1% (calibration probes of that level)
  * everything is then measured on the TEST half. Faces the detector misses count as rejections.
"""
import _path  # noqa
import argparse
import datetime
import pickle
import random
import time

import numpy as np
import cv2

from shield.config import PEOPLE, RESULTS, FAR_TARGET
from shield.degrade import DEGRADATIONS
from shield.face import get_backend
from shield.quality import QualityEstimator, features

ap = argparse.ArgumentParser()
ap.add_argument("--max-ids", type=int, default=30)
ap.add_argument("--far", type=float, default=FAR_TARGET)
ap.add_argument("--recompute", action="store_true")
a = ap.parse_args()

backend = get_backend()
mock = "mock" in backend.name
tag = "MOCK_" if mock else ""
if mock:
    print("*** MOCK BACKEND: results are meaningless and written with a MOCK_ prefix ***")

people = {}
for d in sorted(PEOPLE.iterdir()):
    if d.is_dir():
        imgs = sorted(p for p in d.iterdir() if p.suffix.lower() in (".jpg", ".jpeg", ".png"))
        if len(imgs) >= 3:
            people[d.name] = imgs
names = sorted(people)
random.Random(0).shuffle(names)
names = names[:a.max_ids]
if len(names) < 6:
    raise SystemExit(f"Need at least 6 identities with 3+ images in {PEOPLE}; found {len(names)}.")
calib_ids, test_ids = names[::2], names[1::2]
print(f"{len(calib_ids)} calibration identities, {len(test_ids)} test identities, backend={backend.name}")

cache = RESULTS / f"{tag}embeddings_{len(names)}.pkl"
if cache.exists() and not a.recompute:
    refs, records = pickle.load(open(cache, "rb"))
    print("loaded cached embeddings", cache.name)
else:
    refs, records, t0 = {}, [], time.time()
    for n in names:
        im0 = cv2.imread(str(people[n][0]))
        e = backend.embed(im0)
        if e is None:
            print("  no face in reference of", n, "- identity skipped")
            continue
        refs[n] = e
        for pi, p in enumerate(people[n][1:]):
            img = cv2.imread(str(p))
            for dn, fn in DEGRADATIONS.items():
                di = fn(img)
                records.append({"id": n, "probe": pi, "deg": dn, "emb": backend.embed(di), "feats": features(di)})
        print(f"  {n}: done ({time.time() - t0:.0f}s)")
    pickle.dump((refs, records), open(cache, "wb"))
calib_ids = [n for n in calib_ids if n in refs]
test_ids = [n for n in test_ids if n in refs]

# --- fit quality estimator on calibration probes only
q = QualityEstimator().fit([r["feats"] for r in records if r["id"] in set(calib_ids)])
for r in records:
    r["level"] = q.level_from_features(r["feats"])
q.save(RESULTS / f"{tag}quality.json")


def trials(ids):
    """genuine / impostor cosine lists per record. Failures are kept as genuine misses."""
    out = []
    refset = {i: refs[i] for i in ids}
    for r in records:
        if r["id"] not in refset:
            continue
        if r["emb"] is None:
            out.append({"r": r, "genuine": None, "imp": []})
            continue
        g = float(r["emb"] @ refset[r["id"]])
        imp = [float(r["emb"] @ refset[i]) for i in ids if i != r["id"]]
        out.append({"r": r, "genuine": g, "imp": imp})
    return out


def thr_at(imps, far):
    imps = np.sort(np.asarray(imps))
    k = int(np.ceil(len(imps) * (1 - far))) - 1
    return float(imps[min(max(k, 0), len(imps) - 1)]) + 1e-9


calib = trials(calib_ids)
fixed_imp = [x for t in calib if t["r"]["deg"] == "clean" for x in t["imp"]]
fixed_thr = thr_at(fixed_imp, a.far)
levels, notes = {}, {}
for L in range(4):
    imp = [x for t in calib if t["r"]["level"] == L for x in t["imp"]]
    if len(imp) >= 100:
        levels[str(L)] = thr_at(imp, a.far)
    else:
        levels[str(L)] = fixed_thr
        notes[str(L)] = f"fewer than 100 impostor pairs ({len(imp)}); used the fixed threshold"
import json
json.dump({"fixed": fixed_thr, "levels": levels, "far_target": a.far, "notes": notes,
           "backend": backend.name, "calibration_identities": len(calib_ids)},
          open(RESULTS / f"{tag}thresholds.json", "w"), indent=1)

test = trials(test_ids)


def measure(rows, thr_fn):
    g = [t for t in rows]
    n_gen = len(g)
    hit = sum(1 for t in g if t["genuine"] is not None and t["genuine"] >= thr_fn(t["r"]))
    imp_n = sum(len(t["imp"]) for t in g)
    imp_hit = sum(1 for t in g for x in t["imp"] if x >= thr_fn(t["r"]))
    return n_gen, imp_n, hit / max(n_gen, 1), imp_hit / max(imp_n, 1)


fixed_fn = lambda r: fixed_thr
adapt_fn = lambda r: levels[str(r["level"])]
lines = []
P = lines.append
P(f"# Matching results (G2)\n")
P(f"- backend: {backend.name}{'  **(MOCK: not real results)**' if mock else ''}")
P(f"- date: {datetime.date.today()}   target FAR: {a.far:.0%}")
P(f"- calibration identities: {len(calib_ids)}, test identities: {len(test_ids)} (different people)")
P(f"- fixed threshold (from clean calibration probes): {fixed_thr:.3f}")
P(f"- per-level thresholds: " + ", ".join(f"L{k}={v:.3f}" for k, v in levels.items()))
for k, v in notes.items():
    P(f"- note level {k}: {v}")
P("\n## By estimated quality level (test identities)\n")
P("| Level | genuine probes | impostor pairs | fixed thr | fixed TAR | fixed FAR | adaptive thr | adaptive TAR | adaptive FAR |")
P("|---|---|---|---|---|---|---|---|---|")
chart = []
for L in range(4):
    rows = [t for t in test if t["r"]["level"] == L]
    if not rows:
        continue
    n, ni, ta, fa = measure(rows, fixed_fn)
    n2, ni2, tb, fb = measure(rows, adapt_fn)
    P(f"| {L} | {n} | {ni} | {fixed_thr:.3f} | {ta:.1%} | {fa:.2%} | {levels[str(L)]:.3f} | {tb:.1%} | {fb:.2%} |")
    chart.append((L, ta, tb))
n, ni, ta, fa = measure(test, fixed_fn)
n2, ni2, tb, fb = measure(test, adapt_fn)
P(f"| all | {n} | {ni} | {fixed_thr:.3f} | {ta:.1%} | {fa:.2%} | per level | {tb:.1%} | {fb:.2%} |")
P("\nTAR = share of genuine probes accepted (missed faces count as rejected). FAR = share of impostor pairs accepted.")
P("A fair reading compares TAR where the FAR is similar; the fixed threshold's FAR drifts as images degrade.\n")
P("## By true degradation type (adaptive uses the ESTIMATED level, not the true one)\n")
P("| Degradation | genuine probes | face not found | fixed TAR | fixed FAR | adaptive TAR | adaptive FAR |")
P("|---|---|---|---|---|---|---|")
for dn in DEGRADATIONS:
    rows = [t for t in test if t["r"]["deg"] == dn]
    n, ni, ta, fa = measure(rows, fixed_fn)
    n2, ni2, tb, fb = measure(rows, adapt_fn)
    nf = sum(1 for t in rows if t["genuine"] is None)
    P(f"| {dn} | {n} | {nf} | {ta:.1%} | {fa:.2%} | {tb:.1%} | {fb:.2%} |")
P("\nLimits: small data set, one split, thresholds from limited impostor pairs. Report the numbers as they are.")
(RESULTS / f"{tag}matching_results.md").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
pickle.dump({"refs": refs, "records": records, "calib_ids": calib_ids, "test_ids": test_ids,
             "backend": backend.name}, open(RESULTS / f"{tag}eval_state.pkl", "wb"))
try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    x = np.arange(len(chart))
    plt.figure(figsize=(6, 3.5))
    plt.bar(x - 0.2, [c[1] for c in chart], 0.4, label="fixed threshold")
    plt.bar(x + 0.2, [c[2] for c in chart], 0.4, label="adaptive threshold")
    plt.xticks(x, [f"level {c[0]}" for c in chart]); plt.ylabel("true-accept rate"); plt.legend()
    plt.title("True-accept rate by image quality level"); plt.tight_layout()
    plt.savefig(RESULTS / f"{tag}matching_chart.png", dpi=150)
except Exception as e:
    print("chart skipped:", e)
if mock:
    # also write the un-prefixed calibration files so the demo can run in plumbing tests
    import shutil
    shutil.copy(RESULTS / "MOCK_quality.json", RESULTS / "quality.json")
    shutil.copy(RESULTS / "MOCK_thresholds.json", RESULTS / "thresholds.json")
