"""G6: build evidence bundles and try to tamper with them. Uses the SIMULATED time-stamp authority so
every time-stamp attack is detectable offline; with a real RFC 3161 token the verifier checks binding
(and the certificate chain if VERIFY_TSA_CAFILE is set)."""
import _path  # noqa
import tempfile
from pathlib import Path

from shield import crypto_util as cu, evidence, tamper
from shield.config import RESULTS

tmp = Path(tempfile.mkdtemp())
key = cu.new_key()
files = {"suspect_original.jpg": b"\xff\xd8 pretend image bytes " * 40,
         "analysis.json": b'{"score": 0.91, "band": "high"}',
         "signed_score.json": b'{"cosine": 0.71}',
         "enrolment_manifest.json": b'{"version": 1}'}
events = [("case_opened", {"case_id": "T-1"}), ("quality_estimated", {"level": 2}),
          ("signed_score_received", {"cosine": 0.71}), ("scored", {"score": 0.91}), ("evidence_built", {})]
b1, _, _ = evidence.build_bundle(tmp, "T-1", files, events, key, timestamp_mode="simulated")
b2, _, _ = evidence.build_bundle(tmp, "T-2", files, events, key, timestamp_mode="simulated")
res = tamper.run_suite(b1, other_bundle_dir=b2)
s = tamper.summarize(res)
lines = ["# Tamper test results (G6)\n",
         f"- altered bundles tried: {s['tampered_total']}; rejected: {s['tampered_rejected']} "
         f"(**detection rate {s['detection_rate']:.0%}**)",
         f"- untouched bundles tried: {s['controls_total']}; wrongly rejected: {s['false_rejects']}",
         f"- time-stamp downgrade to 'pending': {s['downgrade_cases']} case(s); flagged with a warning: {s['downgrade_flagged']} "
         "(a warning, not a failure, because 'pending' is a legitimate state)\n",
         "| Test | Outcome |", "|---|---|"]
lines += [f"| {r['name']} | {r['outcome']} |" for r in res]
lines.append("\nRun with the simulated time-stamp authority. Real RFC 3161 tokens are checked for status and binding to "
             "the manifest hash; the certificate chain is checked only when openssl and the authority's certificates are supplied.")
(RESULTS / "tamper_results.md").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines[:8]))
raise SystemExit(0 if s["detection_rate"] == 1.0 and s["false_rejects"] == 0 else 1)
