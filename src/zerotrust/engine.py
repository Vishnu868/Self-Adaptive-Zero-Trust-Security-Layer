"""End-to-end zero-trust engine: flow metadata -> Level-1 risk -> Level-2 decision -> audit log."""
from __future__ import annotations

import json
import os
import threading
import time

import joblib
import numpy as np
import pandas as pd

from .features import FlowFeaturizer
from .policy import ZeroTrustPolicy, load_config


class RiskModel:
    """Featuriser + one or more detectors, each with a Platt calibrator, + optional fusion.

    * single detector (the original design):  r = Platt_IF(s_IF(x))
    * hybrid (extension):                     r = Fusion(Platt_IF(s_IF(x)), Platt_HGB(s_HGB(x)))
    """

    def __init__(self, featurizer: FlowFeaturizer, detectors: dict, calibrators: dict, fusion=None,
                 name: str = "isolation_forest"):
        self.featurizer, self.detectors, self.calibrators = featurizer, detectors, calibrators
        self.fusion, self.name = fusion, name

    def component_risks(self, X: np.ndarray) -> np.ndarray:
        return np.column_stack([self.calibrators[k].transform(d.score(X)) for k, d in self.detectors.items()])

    def risk_from_matrix(self, X: np.ndarray) -> np.ndarray:
        R = self.component_risks(X)
        return self.fusion.transform(R) if self.fusion is not None else R[:, 0]

    def risk(self, flows: pd.DataFrame | dict) -> np.ndarray:
        if isinstance(flows, dict):
            return self.risk_from_matrix(self.featurizer.transform_record(flows))
        return self.risk_from_matrix(self.featurizer.transform(flows))

    def save(self, path: str) -> None:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path: str) -> "RiskModel":
        return joblib.load(path)


class AuditLog:
    """Append-only JSON-lines audit trail (one record per decision)."""

    def __init__(self, path: str | None):
        self.path = path
        self._lock = threading.Lock()
        if path:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def write(self, record: dict) -> None:
        if not self.path:
            return
        with self._lock, open(self.path, "a") as f:
            f.write(json.dumps(record, default=float) + "\n")


class ZeroTrustEngine:
    def __init__(self, risk_model: RiskModel, config: dict | str = "config/policies.json",
                 audit_path: str | None = None, adaptive: bool | None = None, use_trust: bool = True):
        self.config = load_config(config) if isinstance(config, str) else config
        self.model = risk_model
        self.policy = ZeroTrustPolicy(self.config, adaptive=adaptive, use_trust=use_trust)
        self.audit = AuditLog(audit_path)
        self.meta_fields = self.config.get("metadata_fields", [])
        self._counter = 0

    def evaluate(self, flow: dict, entity_id: str = "anonymous", flow_id=None, now: float | None = None) -> dict:
        t0 = time.perf_counter()
        risk = float(self.model.risk(flow)[0])
        self._counter += 1
        meta = {k: flow[k] for k in self.meta_fields if k in flow}
        d = self.policy.decide(entity_id, risk, flow_id=self._counter if flow_id is None else flow_id,
                               metadata=meta, now=now).to_dict()
        d["latency_ms"] = round((time.perf_counter() - t0) * 1e3, 3)
        self.audit.write(d)
        return d

    def report_challenge(self, entity_id: str, passed: bool, now: float | None = None) -> float:
        trust = self.policy.report_challenge(entity_id, passed, now=now)
        self.audit.write({"event": "step_up_result", "entity_id": entity_id, "passed": passed,
                          "trust_after": round(trust, 4), "timestamp": time.time()})
        return trust
