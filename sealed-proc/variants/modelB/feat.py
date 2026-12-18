"""Deterministic 33-dim feature extractor. Shipped inside the model package."""
import numpy as np
from PIL import Image


def features(img: Image.Image) -> np.ndarray:
    a = np.asarray(img.resize((63, 63), Image.BICUBIC), dtype=np.float64) / 255.0
    parts = [a.mean(axis=(0, 1)), a.std(axis=(0, 1))]
    for c in range(3):
        h, _ = np.histogram(a[:, :, c], bins=8, range=(0, 1), density=True)
        parts.append(h)
    g = a.mean(axis=2)
    gy, gx = np.gradient(g)
    mag = np.hypot(gx, gy)
    parts.append(np.array([mag.mean(), mag.std(), np.quantile(mag, 0.9)]))
    return np.concatenate(parts)
