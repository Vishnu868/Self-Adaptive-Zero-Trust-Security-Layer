"""Evaluation metrics for detectors and enforcement policies."""
from __future__ import annotations

import numpy as np
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score, precision_score,
                             recall_score, roc_auc_score, roc_curve)


def binary_metrics(y, pred) -> dict:
    y, pred = np.asarray(y).astype(int), np.asarray(pred).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "fpr": float(fp / max(fp + tn, 1)),
        "accuracy": float((tp + tn) / len(y)),
        "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn),
    }


def ranking_metrics(y, score) -> dict:
    return {"roc_auc": float(roc_auc_score(y, score)), "pr_auc": float(average_precision_score(y, score))}


def best_f1_threshold(y, score) -> float:
    """Threshold maximising F1 (selected on validation, applied unchanged to test)."""
    qs = np.unique(np.quantile(score, np.linspace(0.01, 0.99, 197)))
    f1s = [f1_score(y, score >= q, zero_division=0) for q in qs]
    return float(qs[int(np.argmax(f1s))])


def threshold_at_fpr(y, score, target_fpr=0.05) -> float:
    fpr, _, thr = roc_curve(y, score)
    ok = np.where(fpr <= target_fpr)[0]
    return float(thr[ok[-1]]) if len(ok) else float(np.max(score))


def action_metrics(y, actions) -> dict:
    """actions: 0 ALLOW / 1 CHALLENGE / 2 BLOCK.

    'flag' = not ALLOW (any verification or denial), 'block' = BLOCK only.
    """
    y, a = np.asarray(y).astype(int), np.asarray(actions)
    out = {"flag": binary_metrics(y, a >= 1), "block": binary_metrics(y, a == 2)}
    n = len(a)
    out["distribution"] = {k: {"flows": int((a == i).sum()), "share": float((a == i).mean())}
                           for i, k in enumerate(["ALLOW", "CHALLENGE", "BLOCK"])}
    out["benign_friction"] = float((a[y == 0] >= 1).mean()) if (y == 0).any() else 0.0
    out["attacks_allowed"] = float((a[y == 1] == 0).mean()) if (y == 1).any() else 0.0
    out["n"] = n
    return out


def per_category(categories, actions) -> dict:
    cats, a = np.asarray(categories), np.asarray(actions)
    return {c: {"n": int((cats == c).sum()),
                "allow": float((a[cats == c] == 0).mean()),
                "challenge": float((a[cats == c] == 1).mean()),
                "block": float((a[cats == c] == 2).mean())} for c in sorted(set(cats))}
