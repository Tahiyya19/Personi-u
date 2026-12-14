"""Export face images into data/people/<Name>/<n>.jpg.

Option A (recommended if you can): put photos of CONSENTING people yourself into data/people/<Name>/.
Option B (this script): export identities from the public LFW research dataset via scikit-learn.
LFW is real people's photos from a published benchmark, not consented for this project. If you use it,
say so in the report (see README, 'Data and ethics').
"""
import _path  # noqa
import argparse
import cv2
import numpy as np
from shield.config import PEOPLE

ap = argparse.ArgumentParser()
ap.add_argument("--ids", type=int, default=30, help="how many identities to export")
ap.add_argument("--per-id", type=int, default=5, help="images per identity (1 reference + the rest probes)")
a = ap.parse_args()

from sklearn.datasets import fetch_lfw_people
lfw = fetch_lfw_people(min_faces_per_person=a.per_id, color=True, resize=1.0,
                       slice_=(slice(0, 250), slice(0, 250)), download_if_missing=True)
imgs, targets, names = lfw.images, lfw.target, lfw.target_names
count = 0
for t in np.unique(targets):
    idx = np.where(targets == t)[0][:a.per_id]
    if len(idx) < a.per_id:
        continue
    d = PEOPLE / names[t].replace(" ", "_")
    d.mkdir(parents=True, exist_ok=True)
    for k, i in enumerate(idx):
        arr = imgs[i]
        if arr.max() <= 1.0:
            arr = arr * 255.0
        bgr = cv2.cvtColor(np.clip(arr, 0, 255).astype(np.uint8), cv2.COLOR_RGB2BGR)
        cv2.imwrite(str(d / f"{k}.jpg"), bgr, [cv2.IMWRITE_JPEG_QUALITY, 95])
    count += 1
    if count >= a.ids:
        break
print(f"Exported {count} identities x {a.per_id} images to {PEOPLE}")
