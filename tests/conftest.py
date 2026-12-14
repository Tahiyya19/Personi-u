import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(tempfile.mkdtemp(prefix="shield_tests_"))
os.environ["SHIELD_HOME"] = str(HOME)
os.environ["SHIELD_BACKEND"] = "mock"          # tests check the plumbing, never accuracy
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "verifier"))


def pytest_sessionstart(session):
    env = dict(os.environ)
    for cmd in (["scripts/make_synthetic_data.py"], ["scripts/evaluate_matching.py", "--max-ids", "14"]):
        subprocess.run([sys.executable, str(ROOT / cmd[0])] + cmd[1:], check=True, cwd=ROOT, env=env,
                       stdout=subprocess.DEVNULL)
