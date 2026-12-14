"""G3: impersonation scoring vs name-only baselines, on synthetic suspect cases.

Case types per test person (victim v):
  A impersonation : v's face (degraded) + look-alike name + look-alike handle      -> should flag
  B name only     : someone else's face + look-alike name + look-alike handle       -> should NOT flag
  C face only     : v's face + unrelated name and handle                            -> should flag (likeness misuse)
  D authorized    : v's face + 'Name x BrandX' + handle in v's authorized-reuse list -> should NOT flag
  E unrelated     : someone else's face + unrelated name and handle                 -> should NOT flag
These cases are generated, so this tests the scoring logic, not real-world accuracy.
"""
import _path  # noqa
import csv
import pickle
import random
import os
import sys

import numpy as np

from shield import scoring as S
from shield.config import RESULTS
from shield.quality import QualityEstimator
import json

tag = "MOCK_" if os.environ.get("SHIELD_BACKEND") == "mock" else ""
state = pickle.load(open(RESULTS / f"{tag}eval_state.pkl", "rb"))
thr = json.load(open(RESULTS / f"{tag}thresholds.json"))
refs, test_ids = state["refs"], state["test_ids"]
pool = [r for r in state["records"] if r["id"] in test_ids and r["emb"] is not None
        and r["deg"] in ("jpeg30", "resize50", "screenshot", "chain")]
rng = random.Random(1)
CYR = {"a": "а", "o": "о", "e": "е"}


def leet(s):
    m = {"o": "0", "e": "3", "a": "4"}
    out = [m.get(c, c) if rng.random() < 0.5 else c for c in s]
    return "".join(out)


def cyr(s):
    return "".join(CYR.get(c, c) if rng.random() < 0.6 else c for c in s)


def typo(s):
    if len(s) < 4:
        return s
    i = rng.randrange(len(s) - 1)
    return s[:i] + s[i + 1] + s[i] + s[i + 2:]


def name_variant(n):
    return rng.choice([leet, cyr, typo, lambda x: x + " Official"])(n.lower())


def handle_variant(n):
    slug = n.lower().replace(" ", "_")
    return rng.choice([lambda x: x + "_official", leet, lambda x: x.replace("_", ".") + "1", cyr])(slug)


def slug(n):
    return n.lower().replace(" ", "_")


cases = []
for v in test_ids:
    vname = v.replace("_", " ")
    mine = [r for r in pool if r["id"] == v]
    others = [r for r in pool if r["id"] != v]
    if not mine or not others:
        continue
    unrelated = rng.choice([x for x in test_ids if x != v]).replace("_", " ")
    registry = ["brandx_official"]

    def add(kind, r, name, handle, label):
        cos = float(r["emb"] @ refs[v])
        cases.append({"victim": v, "type": kind, "label": label, "cosine": cos,
                      "threshold": thr["levels"].get(str(r["level"]), thr["fixed"]),
                      "name": name, "handle": handle, "registry": registry, "vname": vname})
    add("A impersonation", rng.choice(mine), name_variant(vname), handle_variant(vname), 1)
    add("B name only", rng.choice(others), name_variant(vname), handle_variant(vname), 0)
    add("C face only", rng.choice(mine), unrelated, slug(unrelated) + "_fan", 1)
    add("D authorized reuse", rng.choice(mine), f"{vname} x BrandX", "brandx_official", 0)
    add("E unrelated", rng.choice(others), unrelated, slug(unrelated), 0)

methods = {}
for c in cases:
    handles = [slug(c["vname"])]
    ours = S.score_case(c["vname"], handles, c["registry"], c["name"], c["handle"], c["cosine"], c["threshold"], True)
    noreg = S.score_case(c["vname"], handles, c["registry"], c["name"], c["handle"], c["cosine"], c["threshold"], False)
    c["ours"] = ours["score"]
    c["ours_no_registry"] = noreg["score"]
    c["name_only"] = S.name_similarity(c["vname"], c["name"])
    c["name_only_edit"] = S.edit_distance_baseline(c["vname"], c["name"])
M = [("name-only, plain edit distance", "name_only_edit"), ("name-only, normalised name", "name_only"),
     ("ours without registry", "ours_no_registry"), ("ours (face + name + handle + registry)", "ours")]
n_pos = sum(c["label"] for c in cases)
lines = ["# Impersonation scoring results (G3)\n",
         f"- cases: {len(cases)} synthetic cases from {len(test_ids)} test people ({n_pos} should be flagged)",
         "- flag rule: score >= 0.5 for every method; weights face 0.60, name 0.25, handle 0.15\n",
         "| Method | precision | recall | F1 | R-precision (top-K, K=#positives) | authorized reuse wrongly flagged |",
         "|---|---|---|---|---|---|"]
for label, key in M:
    tp = sum(1 for c in cases if c[key] >= 0.5 and c["label"] == 1)
    fp = sum(1 for c in cases if c[key] >= 0.5 and c["label"] == 0)
    fn = sum(1 for c in cases if c[key] < 0.5 and c["label"] == 1)
    p = tp / max(tp + fp, 1); r = tp / max(tp + fn, 1); f1 = 2 * p * r / max(p + r, 1e-9)
    top = sorted(cases, key=lambda c: -c[key])[:n_pos]
    rp = sum(c["label"] for c in top) / max(n_pos, 1)
    d = [c for c in cases if c["type"] == "D authorized reuse"]
    dflag = sum(1 for c in d if c[key] >= 0.5)
    lines.append(f"| {label} | {p:.1%} | {r:.1%} | {f1:.2f} | {rp:.1%} | {dflag} of {len(d)} |")
lines.append("\nThe cases are generated from the same face model, so this checks the scoring logic. "
             "It is not a measure of accuracy on real fake profiles.")
(RESULTS / f"{tag}scoring_results.md").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
with open(RESULTS / f"{tag}scoring_cases.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["victim", "type", "label", "cosine", "threshold", "name", "handle", "ours", "ours_no_registry", "name_only", "name_only_edit"])
    for c in cases:
        w.writerow([c["victim"], c["type"], c["label"], round(c["cosine"], 3), round(c["threshold"], 3), c["name"],
                    c["handle"], c["ours"], c["ours_no_registry"], round(c["name_only"], 3), round(c["name_only_edit"], 3)])
