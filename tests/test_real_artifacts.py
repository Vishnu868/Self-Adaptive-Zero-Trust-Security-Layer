"""Checks on the real trained model / results (skipped if not built yet)."""
import json
import os

import pytest

from zerotrust.engine import RiskModel


def _need(root, *p):
    path = os.path.join(root, *p)
    if not os.path.exists(path):
        pytest.skip(f"{path} not built")
    return path


def test_saved_model_scores_real_flow(root):
    m = RiskModel.load(_need(root, "models", "risk_model_isolation_forest.joblib"))
    flow = {"dur": 0.82, "proto": "tcp", "service": "-", "state": "FIN", "spkts": 14, "dpkts": 12,
            "sbytes": 1580, "dbytes": 942, "rate": 31.7, "sttl": 31, "dttl": 29}
    r = m.risk(flow)[0]
    assert 0.0 <= r <= 1.0


def test_metrics_file_consistent(root):
    m = json.load(open(_need(root, "results", "metrics.json")))
    assert m["dataset"]["test"] == 82332
    for d in m["detectors"]:
        assert 0.5 <= d["test_roc_auc"] <= 1.0 or d["detector"] == "one_class_svm"
    dist = m["readme_reproduction"]["distribution"]
    assert sum(v["flows"] for v in dist.values()) == 15018
