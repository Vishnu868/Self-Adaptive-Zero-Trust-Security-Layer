"""Turning raw detector scores into a risk score r in [0, 1].

Two mappings are provided:

* ``MinMaxRisk``  - the original project's mapping  r = (s - s_min) / (s_max - s_min),
                    fitted on reference scores and clipped to [0, 1] for unseen flows.
* ``PlattRisk``   - logistic (Platt) calibration fitted on a labelled validation split,
                    r = sigma(a * z + b) with z the standardised score. By default the fit is
                    class-balanced (equal priors), so r = LR / (1 + LR) where LR is the
                    likelihood ratio p(s | attack) / p(s | benign). This makes r independent of
                    the attack prevalence of the calibration split (68 % in UNSW-NB15 train,
                    far below that in production), and the thresholds 0.3 / 0.6 correspond to
                    LR = 0.43 / 1.5.

``StackedFusion`` (extension) fuses several calibrated risks with a class-balanced logistic
regression on their logits:  r = sigma(b + sum_k w_k * logit(r_k)).
"""
from __future__ import annotations

import numpy as np
from sklearn.linear_model import LogisticRegression


class MinMaxRisk:
    def fit(self, scores, y=None):
        self.lo_, self.hi_ = float(np.min(scores)), float(np.max(scores))
        return self

    def transform(self, scores):
        span = max(self.hi_ - self.lo_, 1e-12)
        return np.clip((np.asarray(scores, float) - self.lo_) / span, 0.0, 1.0)


def logit(p, eps=1e-6):
    p = np.clip(np.asarray(p, float), eps, 1 - eps)
    return np.log(p / (1 - p))


class PlattRisk:
    def __init__(self, balanced: bool = True):
        self.balanced = balanced

    def fit(self, scores, y):
        s = np.asarray(scores, float)
        self.mu_, self.sd_ = float(s.mean()), float(s.std() + 1e-12)
        lr = LogisticRegression(C=1e4, max_iter=1000, class_weight="balanced" if self.balanced else None)
        lr.fit(((s - self.mu_) / self.sd_)[:, None], y)
        self.a_, self.b_ = float(lr.coef_[0, 0]), float(lr.intercept_[0])
        return self

    def transform(self, scores):
        z = (np.asarray(scores, float) - self.mu_) / self.sd_
        return 1.0 / (1.0 + np.exp(-(self.a_ * z + self.b_)))


class StackedFusion:
    def fit(self, risks: np.ndarray, y):
        self.lr_ = LogisticRegression(C=1.0, max_iter=1000, class_weight="balanced").fit(logit(risks), y)
        return self

    def transform(self, risks: np.ndarray):
        return self.lr_.predict_proba(logit(risks))[:, 1]

    @property
    def weights(self):
        return {"intercept": float(self.lr_.intercept_[0]), "w": self.lr_.coef_[0].tolist()}


def threshold_actions(risk, low=0.3, high=0.6):
    """Vectorised static policy: 0 = ALLOW, 1 = CHALLENGE, 2 = BLOCK."""
    risk = np.asarray(risk)
    return np.where(risk < low, 0, np.where(risk <= high, 1, 2))
