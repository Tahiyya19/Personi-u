# AI Impersonation Shield: prototype

A working course prototype of: enrol once -> report a suspect -> score it -> link related scam identifiers ->
build signed, time-stamped, tamper-evident evidence -> draft complaints -> verify anyone's bundle.

## What is built
| Part | File | Status |
|---|---|---|
| Degradation estimator (level 0-3) | `shield/quality.py` | built |
| Degradation-aware matcher vs fixed threshold | `scripts/evaluate_matching.py` | built, measured |
| Device-only cancellable template, signed manifest, signed score | `shield/device.py` | built (thin) |
| Impersonation score with reasons, bands, authorized-reuse registry | `shield/scoring.py`, `scripts/eval_scoring.py` | built, measured on synthetic cases |
| Hashed (HMAC) cross-case linking | `shield/linking.py`, `scripts/eval_linking.py` | built, measured |
| Evidence bundle: SHA-256, Ed25519, hash-chained log, time-stamp | `shield/evidence.py`, `shield/tsa.py` | built |
| Standalone verifier | `verifier/verify.py` | built |
| Tamper test | `shield/tamper.py`, `scripts/tamper_report.py` | built, measured |
| Draft complaints (3 types) | `shield/complaints.py` | built (templates) |
| Dashboard | `shield/dashboard.py` (static HTML) | built (thin) |
| Name matching | `shield/scoring.py` | rule-based (homoglyphs, typos, optional Devanagari) |

Not built (say so in your report): real KYC, a web server/API (the dashboard is generated HTML), the CLIP
synthetic-image detector, platform token API, OCR, Hindi interface, audio/video.

## Honest limits
* Mock KYC: anyone could enrol as anyone, so a manifest is not proof of identity.
* The "cancellable template" protects a stolen template file, not a stolen template + key file.
* RFC 3161: a real token is checked for status and binding to the manifest hash. The certificate chain is
  checked only if you set `VERIFY_TSA_CAFILE` (and have `openssl`). `--ts simulated` is a labelled local authority.
* Scoring cases are generated, so they test the logic, not real-world accuracy.
* Data set is small. Report numbers exactly as the scripts print them.

## Setup on Windows (step by step)
See the chat instructions. Short version:
```
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install onnxruntime insightface          (or the facenet option below)
python scripts/check_setup.py
python -m pytest -q                          (plumbing tests; uses a fake face model, 9 tests pass)
python scripts/prep_data.py --ids 30         (or put consented photos in data/people/<Name>/0.jpg ... 4.jpg)
python scripts/run_all.py
```
Face backend fallback (if insightface asks for "Microsoft Visual C++ 14.0"):
```
pip install torch torchvision --index-url https://download.pytorch.org/whl/cpu
pip install facenet-pytorch --no-deps
pip install requests tqdm
```
