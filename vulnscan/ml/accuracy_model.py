"""Logistic-regression model that predicts P(finding is a true positive).

Features are cheap, explainable signals about a finding. The model is trained by
`scripts/train_accuracy_model.py` on (a) a bundled seed dataset and (b) your own
confirm/dismiss decisions across past scans, and saved as weights in `fp_model.json`.
At runtime it nudges each finding's confidence score, so the tool gets more accurate
the more you use it. Pure numpy — no heavy ML dependencies.
"""
from __future__ import annotations

import json
import math
import re
from functools import lru_cache
from pathlib import Path

import numpy as np

MODEL_PATH = Path(__file__).resolve().parent / "fp_model.json"

# Tools whose output is near-deterministic / confirmed-by-signature vs. soft pattern matchers.
_CONFIRMED_TOOLS = {"webprobe", "sqlmap", "grype", "trivy", "openvas", "testssl", "http_checks", "prowler", "modelscan"}
_SOFT_TOOLS = {"semgrep", "bandit", "nikto", "zap", "nuclei", "llm_design_review", "prompt_guard"}
_BASE_CONF = {
    "grype": 82, "trivy": 80, "openvas": 80, "nmap": 55, "sqlmap": 92, "testssl": 85, "gitleaks": 70,
    "semgrep": 68, "bandit": 62, "nikto": 45, "nuclei": 78, "zap": 60, "http_checks": 88, "modelscan": 85,
    "prowler": 85, "prompt_guard": 60, "llm_redteam": 72, "garak": 70, "llm_design_review": 35, "webprobe": 92,
}
_SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_CONF = {"high": 2, "medium": 1, "low": 0}
_TEST_PATH = re.compile(r"(^|/)(tests?|spec|examples?|samples?|mocks?|fixtures?|docs?)s?/", re.I)
_PLACEHOLDER = re.compile(r"(example|sample|dummy|placeholder|changeme|your[_-]?(key|token|secret|password)|xxxx+|<[^>]+>|redacted|foo|bar)", re.I)

FEATURE_NAMES = [
    "base_conf", "severity", "confidence", "num_sources", "has_cve", "has_cvss", "has_epss", "kev",
    "evidence", "confirmed_tool", "soft_tool", "is_dependency", "is_secret", "is_ai_design",
    "in_test_path", "placeholder_secret",
]


def finding_features(f: dict) -> list[float]:
    """Extract a feature vector from a finding dict (works on model-dumped findings)."""
    loc = f.get("location") or {}
    file = (loc.get("file") or "")
    sources = f.get("sources") or [f.get("tool", "")]
    base = max((_BASE_CONF.get(s, 55) for s in sources), default=55)
    evidence = (f.get("evidence") or "")
    cat = f.get("category", "")
    return [
        base / 100.0,
        _SEV.get(f.get("severity", "info"), 0) / 4.0,
        _CONF.get(f.get("confidence", "medium"), 1) / 2.0,
        min(len(set(sources)), 3) / 3.0,
        1.0 if f.get("cve") else 0.0,
        1.0 if f.get("cvss") else 0.0,
        1.0 if f.get("epss") is not None else 0.0,
        1.0 if f.get("kev") else 0.0,
        1.0 if evidence.strip() else 0.0,
        1.0 if any(s in _CONFIRMED_TOOLS for s in sources) else 0.0,
        1.0 if any(s in _SOFT_TOOLS for s in sources) else 0.0,
        1.0 if cat == "dependency" else 0.0,
        1.0 if cat == "secret" else 0.0,
        1.0 if cat in ("ai", "design") else 0.0,
        1.0 if _TEST_PATH.search("/" + file) else 0.0,
        1.0 if (cat == "secret" and _PLACEHOLDER.search(evidence + " " + f.get("title", "")) and
                not re.search(r"(sk-|ghp_|hf_|akia|-----begin)", (evidence + f.get("title", "")).lower())) else 0.0,
    ]


class LogisticModel:
    def __init__(self, weights: list[float], bias: float, mean: list[float] | None = None, std: list[float] | None = None):
        self.w = np.asarray(weights, dtype=float)
        self.b = float(bias)
        self.mean = np.asarray(mean, dtype=float) if mean else np.zeros_like(self.w)
        self.std = np.asarray(std, dtype=float) if std else np.ones_like(self.w)

    def proba(self, x: list[float]) -> float:
        xn = (np.asarray(x, dtype=float) - self.mean) / self.std
        z = float(xn @ self.w + self.b)
        z = max(-60.0, min(60.0, z))  # clip to avoid exp overflow on extreme feature vectors
        return 1.0 / (1.0 + math.exp(-z))

    def to_json(self) -> dict:
        return {"weights": self.w.tolist(), "bias": self.b, "mean": self.mean.tolist(),
                "std": self.std.tolist(), "features": FEATURE_NAMES}


@lru_cache(maxsize=1)
def get_model() -> LogisticModel | None:
    if not MODEL_PATH.exists():
        return None
    try:
        d = json.loads(MODEL_PATH.read_text())
        return LogisticModel(d["weights"], d["bias"], d.get("mean"), d.get("std"))
    except Exception:
        return None


def predict_true_positive(f: dict) -> float | None:
    """Probability (0-1) that the finding is a real true positive, or None if no model is trained."""
    m = get_model()
    if m is None:
        return None
    return m.proba(finding_features(f))


# ---- training (used by scripts/train_accuracy_model.py) ----
def train(X: list[list[float]], y: list[int], epochs: int = 4000, lr: float = 0.1, l2: float = 1e-3) -> LogisticModel:
    X = np.asarray(X, dtype=float)
    y = np.asarray(y, dtype=float)
    mean = X.mean(axis=0)
    std = X.std(axis=0)
    std[std == 0] = 1.0
    Xn = (X - mean) / std
    n, d = Xn.shape
    w = np.zeros(d)
    b = 0.0
    for _ in range(epochs):
        z = Xn @ w + b
        p = 1.0 / (1.0 + np.exp(-z))
        g = p - y
        w -= lr * (Xn.T @ g / n + l2 * w)
        b -= lr * g.mean()
    return LogisticModel(w.tolist(), b, mean.tolist(), std.tolist())
