"""Simulate re-uploads: known operations on an image (BGR uint8)."""
import numpy as np
import cv2


def jpeg(img, q):
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, int(q)])
    return cv2.imdecode(buf, cv2.IMREAD_COLOR)


def rescale(img, f):
    h, w = img.shape[:2]
    small = cv2.resize(img, (max(8, int(w * f)), max(8, int(h * f))), interpolation=cv2.INTER_AREA)
    return cv2.resize(small, (w, h), interpolation=cv2.INTER_LINEAR)


def blur(img, sigma=2.5):
    return cv2.GaussianBlur(img, (0, 0), sigma)


def lowlight(img, factor=0.3, seed=0):
    rng = np.random.default_rng(seed)
    out = img.astype(np.float32) * factor + rng.normal(0, 4, img.shape)
    return np.clip(out, 0, 255).astype(np.uint8)


def screenshot(img):
    return jpeg(blur(rescale(img, 0.5), 1.0), 60)


def chain(img):
    return jpeg(blur(rescale(jpeg(img, 50), 0.4), 1.5), 30)


DEGRADATIONS = {
    "clean": lambda im: im.copy(),
    "jpeg60": lambda im: jpeg(im, 60),
    "jpeg30": lambda im: jpeg(im, 30),
    "resize50": lambda im: rescale(im, 0.5),
    "resize25": lambda im: rescale(im, 0.25),
    "blur": lambda im: blur(im, 2.5),
    "lowlight": lambda im: lowlight(im),
    "screenshot": screenshot,
    "chain": chain,
}
