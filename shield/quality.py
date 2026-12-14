"""Degradation estimator: rates an image 0 (clean) .. 3 (heavily degraded).

Three no-reference features: sharpness (variance of Laplacian), JPEG blockiness
(8x8 grid edges), and darkness. They are combined into one badness score d, and the
cut points between levels are quantiles of d on a CALIBRATION set (fit once).
"""
import json
import numpy as np
import cv2


def features(img):
    g = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    g160 = cv2.resize(g, (160, 160), interpolation=cv2.INTER_AREA)
    sharp = float(cv2.Laplacian(g160, cv2.CV_64F).var())
    gf = g.astype(np.float64)
    dx = np.abs(np.diff(gf, axis=1))
    cols = np.arange(dx.shape[1])
    on = dx[:, (cols % 8) == 7].mean() if dx.shape[1] > 16 else 0.0
    off = dx[:, (cols % 8) != 7].mean() if dx.shape[1] > 16 else 1.0
    block = float(on / (off + 1e-6))
    dark = float(max(0.0, 110.0 - g.mean()))
    return {"log_sharp": float(np.log(sharp + 1.0)), "block": block, "dark": dark}


class QualityEstimator:
    def __init__(self, mu=None, sd=None, cuts=None):
        self.mu, self.sd, self.cuts = mu, sd, cuts

    @staticmethod
    def _vec(f):
        return np.array([f["log_sharp"], f["block"], f["dark"]])

    def _badness(self, f):
        z = (self._vec(f) - np.array(self.mu)) / np.array(self.sd)
        return float(-z[0] + 0.5 * z[1] + 0.5 * z[2])

    def fit(self, feats):
        X = np.array([self._vec(f) for f in feats])
        self.mu = X.mean(0).tolist()
        self.sd = (X.std(0) + 1e-6).tolist()
        d = np.array([self._badness(f) for f in feats])
        self.cuts = [float(np.quantile(d, q)) for q in (0.25, 0.5, 0.75)]
        return self

    def level_from_features(self, f):
        d = self._badness(f)
        return int(sum(d > c for c in self.cuts))

    def level(self, img):
        return self.level_from_features(features(img))

    def save(self, path):
        json.dump({"mu": self.mu, "sd": self.sd, "cuts": self.cuts}, open(path, "w"), indent=1)

    @classmethod
    def load(cls, path):
        d = json.load(open(path))
        return cls(d["mu"], d["sd"], d["cuts"])
