"""Step 3 check: can a face model load, and does it give an embedding?"""
import _path  # noqa
import sys
from shield.config import PEOPLE
from shield.face import get_backend, embed_path

print("Python", sys.version.split()[0])
try:
    b = get_backend()
except Exception as e:
    print("\nFAILED to load a face backend:\n", e)
    sys.exit(1)
print("Backend loaded:", b.name)
imgs = sorted(PEOPLE.glob("*/*.jpg"))
if not imgs:
    print("No photos yet in data/people. Backend loads fine; add photos (README step 5) and run again.")
    sys.exit(0)
e = embed_path(imgs[0], b)
print("Test image:", imgs[0])
print("Embedding:", "NO FACE FOUND in this image" if e is None else f"OK, {e.size} numbers, first 3 = {e[:3].round(3)}")
