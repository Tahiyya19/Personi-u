"""G4: cross-case linking with keyed hashes. Seeded scammers reuse identifiers in different formats."""
import _path  # noqa
import itertools
import tempfile
from pathlib import Path

from shield import linking
from shield.config import RESULTS

tmp = Path(tempfile.mkdtemp())
store = linking.LinkStore(tmp / "links.sqlite", secret=b"evaluation-secret-not-for-production")
fmt_phone = ["+91 98765 4321{}", "9876543210".replace("0", "{}"), "98765-4321{}"]
cases, truth_group = {}, {}
raw_values = set()
for s in range(6):                       # 6 scammers, each appears in 3 cases with different formats
    upi = f"scam{s}.pay@okicici"
    ph = f"9{s}7654321{s}0"[:10]
    ph = f"98{s}6543210"[:10]
    tg = f"fake_help_{s}_x"
    variants = [f"pay {upi} call +91 {ph[:5]} {ph[5:]} t.me/{tg}",
                f"UPI {upi.upper()} phone {ph} https://t.me/{tg.upper()}",
                f"contact {ph[:5]}-{ph[5:]} or telegram.me/{tg}"]
    for k, t in enumerate(variants):
        cid = f"S{s}-{k}"
        cases[cid] = t
        truth_group[cid] = s
    raw_values |= {upi, ph, tg}
for k in range(4):                       # unrelated singletons, plus near-miss decoys (one digit off)
    cid = f"U-{k}"
    cases[cid] = f"pay lonely{k}@ybl call 97000000{k}{k} t.me/single_user_{k}"
    truth_group[cid] = 100 + k
    raw_values |= {f"lonely{k}@ybl", f"97000000{k}{k}", f"single_user_{k}"}
cases["D-0"] = "decoy phone 9806543211"      # one digit away from scammer 0's phone (9806543210)
truth_group["D-0"] = 200
raw_values.add("9806543211")

for cid, text in cases.items():
    store.add_case(cid, text)
groups = store.case_groups()
pred = {frozenset(p) for g in groups for p in itertools.combinations(g, 2)}
true = {frozenset(p) for p in itertools.combinations(cases, 2) if truth_group[p[0]] == truth_group[p[1]]}
tp = len(pred & true); fp = len(pred - true); fn = len(true - pred)
prec = tp / max(tp + fp, 1); rec = tp / max(tp + fn, 1)
db_bytes = Path(store.path).read_bytes()
leaks = [v for v in raw_values if v.encode() in db_bytes or v.lower().encode() in db_bytes]
lines = ["# Linking results (G4)\n",
         f"- cases: {len(cases)}; true linked pairs: {len(true)} (same scammer, different formatting)",
         f"- predicted linked pairs: {len(pred)}; correct: {tp}; false joins: {fp}; missed: {fn}",
         f"- link precision: {prec:.1%}; link recall: {rec:.1%}",
         f"- raw identifiers found in the link database file: {len(leaks)} {leaks if leaks else ''}",
         "\nThe link store holds HMAC-SHA-256 values of normalised identifiers, so different spellings of one number "
         "link, and a number that is one digit off does not."]
(RESULTS / "linking_results.md").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
