"""Static HTML dashboard generated from case results (open dashboard/index.html in a browser)."""
import html
import json
import shutil
import sys
from pathlib import Path

from .config import ROOT, SERVER

sys.path.insert(0, str(ROOT / "verifier"))
import verify as V  # noqa: E402

CSS = ("body{font-family:Segoe UI,Arial,sans-serif;max-width:980px;margin:1.5em auto;color:#222}"
       "table{border-collapse:collapse;width:100%}td,th{padding:8px;border-bottom:1px solid #ddd;text-align:left}"
       "th{background:#1f3864;color:#fff}.high{color:#c62828;font-weight:bold}.medium{color:#ef6c00;font-weight:bold}"
       ".low{color:#2e7d32}.pass{background:#2e7d32;color:#fff;font-weight:bold;padding:2px 8px}"
       ".fail{background:#c62828;color:#fff;padding:2px 8px}.warn{background:#ef6c00;color:#fff;padding:2px 8px}"
       "small{color:#666}.note{background:#fff8e1;border:1px solid #e6c200;padding:8px;margin:1em 0}")


def build(out_dir=None):
    out = Path(out_dir or SERVER / "dashboard")
    if out.exists():
        shutil.rmtree(out)
    (out / "bundles").mkdir(parents=True)
    cases = []
    for rj in sorted((SERVER / "cases").glob("*/result.json")):
        cases.append(json.loads(rj.read_text()))
    rows = []
    for c in cases:
        cid, res = c["case_id"], c["result"]
        zp = Path(c["bundle_zip"])
        shutil.copyfile(zp, out / "bundles" / zp.name)
        checks, verdict = V.verify_path(zp)
        shutil.copytree(zp.parent / "drafts", out / f"drafts_{cid}")
        band = res.get("band", "low")
        linked = sum(len(v["seen_in_other_cases"]) for v in c["linked_cases"].values())
        rows.append(f"<tr><td><a href='case_{cid}.html'>{cid}</a></td><td>{html.escape(c['suspect']['handle'])}</td>"
                    f"<td>{'' if c['cosine'] is None else format(c['cosine'], '.2f')}</td>"
                    f"<td class='{band}'>{html.escape(res.get('lead', res.get('error', '')))}</td>"
                    f"<td>{linked}</td><td>{html.escape(verdict)}</td></tr>")
        fac = "".join(f"<tr><td>{html.escape(f['factor'])}</td><td>{f['weight']:.2f}</td><td>{f['value']:.2f}</td>"
                      f"<td>{html.escape(f['text'])}</td></tr>" for f in res.get("factors", []))
        chk = "".join(f"<tr><td><span class='{k['status'].lower()}'>{k['status']}</span></td>"
                      f"<td><b>{html.escape(k['name'])}</b><br><small>{html.escape(k['detail'])}</small></td></tr>"
                      for k in checks)
        lk = "".join(f"<li>{html.escape(v['kind'])} hash {h}... also seen in cases: {', '.join(v['seen_in_other_cases'])}</li>"
                     for h, v in c["linked_cases"].items()) or "<li>none</li>"
        page = (f"<!doctype html><meta charset=utf-8><style>{CSS}</style><p><a href='index.html'>&larr; all cases</a></p>"
                f"<h2>Case {cid}</h2><p>Suspect: <b>{html.escape(c['suspect']['name'])}</b> / "
                f"{html.escape(c['suspect']['handle'])} {html.escape(c['suspect']['link'])}</p>"
                f"<h3 class='{band}'>{html.escape(res.get('lead', ''))}</h3>"
                f"<p>Score {res.get('score', 'n/a')} &middot; image quality level {c['quality_level']} (0 clean, 3 heavily degraded)</p>"
                f"<table><tr><th>Factor</th><th>Weight</th><th>Value</th><th>Why</th></tr>{fac}</table>"
                f"<h3>Linked cases (keyed hashes only)</h3><ul>{lk}</ul>"
                f"<h3>Evidence bundle</h3><p><a href='bundles/{zp.name}'>{zp.name}</a><br><small>manifest SHA-256 {c['bundle_hash']}</small></p>"
                f"<table>{chk}</table><h3>Verdict: {html.escape(verdict)}</h3>"
                f"<h3>Draft complaints (review before sending)</h3><ul>"
                f"<li><a href='drafts_{cid}/platform_report.txt'>platform report</a></li>"
                f"<li><a href='drafts_{cid}/cybercrime_portal.txt'>cybercrime portal complaint</a></li>"
                f"<li><a href='drafts_{cid}/legal_notice.txt'>legal notice</a></li></ul>"
                f"<p class='note'>Leads, not accusations. A person must review before any action.</p>")
        (out / f"case_{cid}.html").write_text(page, encoding="utf-8")
    index = (f"<!doctype html><meta charset=utf-8><style>{CSS}</style><h1>AI Impersonation Shield: dashboard</h1>"
             f"<p>{len(cases)} case(s)</p><table><tr><th>Case</th><th>Suspect handle</th><th>Face match</th><th>Lead</th>"
             f"<th>Linked cases</th><th>Evidence</th></tr>{''.join(rows)}</table>"
             f"<p class='note'>Prototype. Mock KYC. Results are leads for a person to review, not findings.</p>")
    (out / "index.html").write_text(index, encoding="utf-8")
    return out / "index.html"
