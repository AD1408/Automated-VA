#!/usr/bin/env python3
"""Train the learned accuracy model (false-positive classifier).

It learns from two sources:
  1. a bundled, labelled seed dataset of realistic findings, and
  2. YOUR confirm/dismiss decisions in past scans (data/scans/*/result.json).

The more findings you confirm/dismiss in the UI, the more the model adapts to your codebase.
Run:   python scripts/train_accuracy_model.py        (inside the container: docker exec vulnscan-api python scripts/train_accuracy_model.py)
"""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vulnscan.config import get_settings  # noqa: E402
from vulnscan.ml.accuracy_model import MODEL_PATH, finding_features, train  # noqa: E402

random.seed(7)


def _f(**kw) -> dict:
    d = {"severity": "medium", "confidence": "medium", "tool": "semgrep", "category": "code",
         "sources": None, "cve": [], "cvss": None, "epss": None, "kev": False, "evidence": "",
         "title": "", "location": {}}
    d.update(kw)
    d["sources"] = d["sources"] or [d["tool"]]
    return d


def seed_dataset() -> tuple[list[dict], list[int]]:
    """Realistic labelled findings. label 1 = true positive, 0 = false positive."""
    rows: list[tuple[dict, int]] = []

    def add(n, finding, label):
        for _ in range(n):
            rows.append((finding, label))

    # --- true positives (confirmed / high-signal) ---
    add(12, _f(tool="webprobe", severity="critical", confidence="high", category="web",
              evidence="token issued", title="SQL injection authentication bypass"), 1)
    add(10, _f(tool="webprobe", severity="high", confidence="high", category="web",
              evidence="payload reflected", title="Reflected XSS"), 1)
    add(10, _f(tool="sqlmap", severity="critical", confidence="high", category="web", evidence="param is injectable"), 1)
    add(12, _f(tool="grype", severity="high", confidence="high", category="dependency",
              cve=["CVE-2021-1234"], cvss=8.1, epss=0.4, evidence="affected version"), 1)
    add(8, _f(tool="grype", severity="critical", confidence="high", category="dependency",
             cve=["CVE-2020-1"], cvss=9.8, epss=0.9, kev=True, evidence="x"), 1)
    add(8, _f(tool="http_checks", severity="medium", confidence="high", category="web",
             evidence="header missing", title="Missing Content-Security-Policy"), 1)
    add(8, _f(tool="gitleaks", severity="high", confidence="medium", category="secret",
             evidence='key = "sk-EXAMPLE-fake"', location={"file": "app/config.py"}), 1)
    add(6, _f(tool="semgrep", severity="high", confidence="high", category="code",
             evidence="cursor.execute(q)", location={"file": "app/db.py"}, cve=[]), 1)
    add(6, _f(tool="trivy", severity="high", confidence="high", category="iac", evidence="root user"), 1)
    add(5, _f(tool="testssl", severity="medium", confidence="high", category="tls", evidence="TLS1.0 offered"), 1)

    # --- false positives ---
    add(12, _f(tool="gitleaks", severity="high", confidence="medium", category="secret",
              evidence='api_key = "your-api-key-here"', title="Generic API Key",
              location={"file": "README.md"}), 0)
    add(10, _f(tool="semgrep", severity="medium", confidence="low", category="code",
              location={"file": "tests/test_db.py"}, evidence="q = 'SELECT 1'"), 0)
    add(8, _f(tool="bandit", severity="low", confidence="low", category="code",
             location={"file": "examples/demo.py"}), 0)
    add(10, _f(tool="llm_design_review", severity="medium", confidence="low", category="design",
              evidence="", title="[Design review] possible missing authz"), 0)
    add(8, _f(tool="nikto", severity="low", confidence="low", category="web",
             evidence="", title="Interesting header"), 0)
    add(6, _f(tool="zap", severity="info", confidence="low", category="web", title="Modern Web Application"), 0)
    add(6, _f(tool="semgrep", severity="low", confidence="low", category="code",
             location={"file": "mocks/sample.py"}, evidence="eval(x)  # test"), 0)
    add(5, _f(tool="gitleaks", severity="medium", confidence="low", category="secret",
             evidence='password = "changeme"', location={"file": "config.example.py"}), 0)

    X = [finding_features(r[0]) for r in rows]
    y = [r[1] for r in rows]
    return X, y, len(rows)


def user_feedback(settings) -> tuple[list[list[float]], list[int], int]:
    X, y, n = [], [], 0
    scans = settings.data_dir / "scans"
    if not scans.exists():
        return X, y, 0
    for result in scans.glob("*/result.json"):
        try:
            data = json.loads(result.read_text())
        except Exception:
            continue
        for f in data.get("findings", []):
            v = f.get("user_verdict")
            if v in ("confirmed", "dismissed"):
                X.append(finding_features(f))
                y.append(1 if v == "confirmed" else 0)
                n += 1
    return X, y, n


def main():
    settings = get_settings()
    Xs, ys, nseed = seed_dataset()
    Xf, yf, nfb = user_feedback(settings)
    # weight user feedback more heavily by repeating it
    X = Xs + Xf * 5
    y = ys + yf * 5
    print(f"training on {nseed} seed + {nfb} feedback samples (feedback x5)")
    model = train(X, y)
    MODEL_PATH.write_text(json.dumps(model.to_json(), indent=1))
    # quick train accuracy
    correct = sum((model.proba(x) >= 0.5) == bool(t) for x, t in zip(Xs, ys))
    print(f"seed accuracy: {correct}/{len(ys)} = {100*correct/len(ys):.0f}%")
    print(f"saved model -> {MODEL_PATH}")
    # show the most influential features
    names = model.to_json()["features"]
    order = sorted(zip(names, model.w.tolist()), key=lambda kv: -abs(kv[1]))
    print("top signals:", ", ".join(f"{n}={w:+.2f}" for n, w in order[:6]))


if __name__ == "__main__":
    main()
