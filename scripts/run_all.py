"""Runs every evaluation in order and prints where the result files are."""
import _path  # noqa
import subprocess
import sys
from pathlib import Path

S = Path(__file__).resolve().parent
steps = [("Matching evaluation (G2) - the slow one", ["evaluate_matching.py", "--max-ids", "30"]),
         ("Scoring evaluation (G3)", ["eval_scoring.py"]),
         ("Linking evaluation (G4)", ["eval_linking.py"]),
         ("Tamper test (G6)", ["tamper_report.py"]),
         ("End-to-end demo + dashboard", ["demo.py"])]
for title, cmd in steps:
    print("\n" + "=" * 70 + f"\n{title}\n" + "=" * 70, flush=True)
    r = subprocess.run([sys.executable, str(S / cmd[0])] + cmd[1:])
    if r.returncode != 0:
        print(f"STEP FAILED: {title} (exit {r.returncode}). Fix this before continuing.")
        sys.exit(r.returncode)
print("\nAll done. Results are in the results/ folder; open server_store/dashboard/index.html in your browser.")
