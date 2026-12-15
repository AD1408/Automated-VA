"""Scan-level confidence model — a model built on top of the per-finding scores.

Why this exists
---------------
``correlate.score_accuracy`` gives every finding a 0-100 ``confidence_score`` (how much
we trust *that one* finding). The old scan headline was a plain arithmetic mean of those
scores, which is a poor summary:

  * it is computed over **every** finding, so a pile of low-severity / info noise and the
    findings we already judged false positives drag the number around;
  * it treats a critical and an info as equally important;
  * it ignores how findings **corroborate** each other across independent tools.

This module replaces that flat mean with a small ensemble that aggregates the per-finding
evidence into one calibrated, explainable scan-level confidence:

  1. two base estimators per finding —
       A. the signal score   (confidence_score/100: tool reliability + CVE/KEV/EPSS +
                               cross-tool agreement + AI triage, already computed)
       B. the learned model  (ml.accuracy_model logistic classifier, if trained)
     are blended into a per-finding P(true positive);
  2. the per-finding probabilities are aggregated over the **actionable (open)** findings
     with a **severity risk weighting**, so a critical's trustworthiness counts far more
     than an info's — this is the headline ``scan_confidence``;
  3. supporting signals (cross-tool agreement, score dispersion, the pure learned-model
     view) are returned alongside so the UI and report can show *why*.

Pure-python (math only); no training at inference; degrades to the signal estimator alone
when the learned model has not been trained yet.
"""
from __future__ import annotations

import math

# How much each severity contributes to the scan headline. A critical finding being real
# matters far more to "can I trust this scan" than an info one.
SEV_WEIGHT = {"critical": 5.0, "high": 3.2, "medium": 1.6, "low": 0.8, "info": 0.3}


def _finding_dict(f) -> dict:
    """Feature dict for the learned classifier (mirrors ml.accuracy_model.finding_features)."""
    return {
        "severity": f.severity.value, "confidence": f.confidence.value, "tool": f.tool,
        "category": f.category, "sources": f.sources or [f.tool], "cve": f.cve, "cvss": f.cvss,
        "epss": f.epss, "kev": f.kev, "evidence": f.evidence, "title": f.title,
        "location": {"file": f.location.file},
    }


def _learned_prob(f) -> float | None:
    try:
        from .accuracy_model import predict_true_positive
        return predict_true_positive(_finding_dict(f))
    except Exception:
        return None


def _band(score: int) -> str:
    if score >= 80:
        return "High"
    if score >= 62:
        return "Moderate"
    if score >= 42:
        return "Mixed"
    return "Low"


def _wmean(pairs: list[tuple[float, float]]) -> float:
    """Weighted mean of (weight, value) pairs."""
    wsum = sum(w for w, _ in pairs)
    if wsum <= 0:
        return 0.0
    return sum(w * v for w, v in pairs) / wsum


def scan_confidence(findings: list) -> dict:
    """Aggregate per-finding confidence into a calibrated scan-level confidence model output.

    ``findings`` must already have been through ``score_accuracy`` (so ``confidence_score``,
    ``verdict`` and ``status`` are populated)."""
    scored = [f.confidence_score for f in findings]
    legacy_mean = round(sum(scored) / len(scored)) if scored else 0  # kept for back-compat

    open_f = [f for f in findings if f.status == "open"]
    model_trained = False

    # --- per-finding ensemble probability over the actionable set ---
    weighted_pairs: list[tuple[float, float]] = []   # (risk weight, blended P)
    model_pairs: list[tuple[float, float]] = []      # (risk weight, pure learned-model P)
    corroborated = 0
    for f in open_f:
        w = SEV_WEIGHT.get(f.severity.value, 1.0)
        signal_p = max(0.0, min(1.0, (f.confidence_score or 50) / 100.0))
        learned_p = _learned_prob(f)
        if learned_p is not None:
            model_trained = True
            blended = 0.6 * signal_p + 0.4 * float(learned_p)
            model_pairs.append((w, float(learned_p)))
        else:
            blended = signal_p
        n_sources = len(set(f.sources or [f.tool]))
        if n_sources > 1:
            corroborated += 1
            blended = min(1.0, blended + 0.03 * (n_sources - 1))  # agreement nudge
        weighted_pairs.append((w, blended))

    n_open = len(open_f)
    if n_open == 0:
        return {
            "scan_confidence": 0, "band": "No open findings",
            "mean_confidence": legacy_mean,
            "model": "n/a — no actionable findings to assess",
            "method": "No open findings survived triage, so there is nothing to score.",
            "components": {"n_open": 0}, "agreement_pct": 0, "dispersion": 0,
            "model_trained": model_trained,
        }

    weighted_view = _wmean(weighted_pairs)                 # 0-1, risk-weighted blended
    model_view = _wmean(model_pairs) if model_pairs else None
    headline = round(100 * weighted_view)

    # dispersion: how mixed the open findings' confidence is (0 = unanimous, higher = noisy)
    mean_open = sum((p for _, p in weighted_pairs)) / n_open
    dispersion = round(100 * math.sqrt(sum((p - mean_open) ** 2 for _, p in weighted_pairs) / n_open))
    agreement_pct = round(100 * corroborated / n_open)

    model_name = ("risk-weighted ensemble of the signal score + a trained logistic classifier"
                  if model_trained else
                  "risk-weighted ensemble of the signal score (learned classifier not trained yet)")
    method = ("Per-finding true-positive probability (tool reliability, CVE/KEV/EPSS, cross-tool "
              "agreement, AI triage" + (", learned classifier" if model_trained else "") + "), "
              "aggregated over open findings and weighted by severity — not a flat average.")

    return {
        "scan_confidence": headline,
        "band": _band(headline),
        "mean_confidence": legacy_mean,
        "model": model_name,
        "method": method,
        "agreement_pct": agreement_pct,
        "dispersion": dispersion,
        "model_trained": model_trained,
        "components": {
            "n_open": n_open,
            "signal_view": round(100 * _wmean(weighted_pairs)),
            "model_view": round(100 * model_view) if model_view is not None else None,
            "corroborated": corroborated,
        },
    }
