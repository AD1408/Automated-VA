"""Learned accuracy model: a small logistic-regression classifier that estimates the probability
that a finding is a true positive, trained on labelled examples and on your own confirm/dismiss
feedback. It refines the deterministic confidence score and improves as you triage."""
from .accuracy_model import FEATURE_NAMES, finding_features, get_model, predict_true_positive

__all__ = ["FEATURE_NAMES", "finding_features", "get_model", "predict_true_positive"]
