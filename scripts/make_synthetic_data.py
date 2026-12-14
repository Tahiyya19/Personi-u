"""TEST ONLY: makes fake 'faces' (random smooth patterns) so the plumbing can be tested without a face model.
Use together with SHIELD_BACKEND=mock. Results from this are meaningless."""
import _path  # noqa
import cv2
import numpy as np
from shield.config import PEOPLE

rng = np.random.default_rng(0)
for i in range(14):
    d = PEOPLE / f"Person_{i:02d}"
    d.mkdir(parents=True, exist_ok=True)
    base = cv2.resize(rng.integers(0, 255, (8, 8, 3), dtype=np.uint8), (250, 250), interpolation=cv2.INTER_CUBIC)
    for k in range(5):
        noise = rng.normal(0, 6, base.shape)
        im = np.clip(base.astype(np.float32) + noise, 0, 255).astype(np.uint8)
        cv2.imwrite(str(d / f"{k}.jpg"), im, [cv2.IMWRITE_JPEG_QUALITY, 95])
print("synthetic test data written")
