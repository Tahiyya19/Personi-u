import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path(os.environ.get("SHIELD_HOME", ROOT))   # tests point this at a temp folder
DATA = HOME / "data"
PEOPLE = DATA / "people"          # data/people/<Person_Name>/<n>.jpg
RESULTS = HOME / "results"
KEYS = HOME / "keys"              # never commit this folder
DEVICE = HOME / "device_store"    # simulates the creator's device (never uploaded)
SERVER = HOME / "server_store"    # simulates the server
for p in (DATA, PEOPLE, RESULTS, KEYS, DEVICE, SERVER):
    p.mkdir(parents=True, exist_ok=True)

FAR_TARGET = 0.01   # false-accept rate used to calibrate thresholds
