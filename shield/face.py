"""Face embedding backends. Pretrained models only; no training.

Backends (chosen with env SHIELD_BACKEND or automatically):
  insightface : ArcFace (buffalo_l) on onnxruntime CPU
  facenet     : FaceNet (VGGFace2) via facenet-pytorch, used if insightface is unavailable
  mock        : toy pixel embedding, ONLY for testing the plumbing. Results made with it are not real.
"""
import os
import numpy as np
import cv2


def _unit(v):
    v = np.asarray(v, dtype=np.float64).ravel()
    n = np.linalg.norm(v)
    return v / n if n > 0 else v


class InsightBackend:
    name = "insightface-arcface"

    def __init__(self):
        from insightface.app import FaceAnalysis
        self.app = FaceAnalysis(name="buffalo_l", providers=["CPUExecutionProvider"],
                                allowed_modules=["detection", "recognition"])
        self.app.prepare(ctx_id=-1, det_size=(320, 320))

    def embed(self, img_bgr):
        faces = self.app.get(img_bgr)
        if not faces:
            return None
        f = max(faces, key=lambda f: (f.bbox[2] - f.bbox[0]) * (f.bbox[3] - f.bbox[1]))
        return _unit(f.normed_embedding)


class FacenetBackend:
    name = "facenet-vggface2"

    def __init__(self):
        import torch
        from facenet_pytorch import MTCNN, InceptionResnetV1
        self.torch = torch
        self.mtcnn = MTCNN(image_size=160, margin=10, post_process=True, device="cpu")
        self.net = InceptionResnetV1(pretrained="vggface2").eval()

    def embed(self, img_bgr):
        from PIL import Image
        rgb = Image.fromarray(cv2.cvtColor(img_bgr, cv2.COLOR_BGR2RGB))
        face = self.mtcnn(rgb)
        if face is None:
            return None
        with self.torch.no_grad():
            e = self.net(face.unsqueeze(0))[0].numpy()
        return _unit(e)


class MockBackend:
    name = "mock-DO-NOT-REPORT"

    def embed(self, img_bgr):
        g = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)
        g = cv2.resize(g, (32, 16), interpolation=cv2.INTER_AREA).astype(np.float64).ravel()
        g = g - g.mean()
        if g.std() < 1e-6:
            return None
        return _unit(np.pad(g, (0, 512 - g.size)))


_cache = {}


def get_backend(name=None):
    name = name or os.environ.get("SHIELD_BACKEND", "auto")
    if name in _cache:
        return _cache[name]
    errors = []
    order = {"auto": ["insightface", "facenet"], "insightface": ["insightface"],
             "facenet": ["facenet"], "mock": ["mock"]}[name]
    for n in order:
        try:
            b = {"insightface": InsightBackend, "facenet": FacenetBackend, "mock": MockBackend}[n]()
            _cache[name] = b
            return b
        except Exception as e:  # noqa
            errors.append(f"{n}: {type(e).__name__}: {e}")
    raise RuntimeError("No face backend could be loaded.\n" + "\n".join(errors) +
                       "\nSee README step 3 for how to install one.")


def embed_path(path, backend=None):
    img = cv2.imread(str(path))
    if img is None:
        raise FileNotFoundError(path)
    return (backend or get_backend()).embed(img)
