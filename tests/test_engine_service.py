import json

import numpy as np
import pytest
from fastapi.testclient import TestClient

from zerotrust.data import labels
from zerotrust.engine import RiskModel, ZeroTrustEngine
from zerotrust.features import FlowFeaturizer
from zerotrust.models import IsolationForestDetector
from zerotrust.risk import PlattRisk
from zerotrust.service import create_app, stepup_code, verify_code


@pytest.fixture
def engine(synth, config, tmp_path):
    fz = FlowFeaturizer().fit(synth)
    X, y = fz.transform(synth), labels(synth)
    det = IsolationForestDetector(n_estimators=50).fit(X, y)
    cal = PlattRisk().fit(det.score(X), y)
    model = RiskModel(fz, {"isolation_forest": det}, {"isolation_forest": cal})
    return ZeroTrustEngine(model, config, audit_path=str(tmp_path / "audit.jsonl"))


def test_engine_roundtrip_and_audit(engine, synth, tmp_path):
    rec = synth.drop(columns=["label", "attack_cat", "id"]).iloc[0].to_dict()
    d = engine.evaluate(rec, entity_id="e1")
    assert d["action"] in {"ALLOW", "CHALLENGE", "BLOCK"} and 0 <= d["risk_score"] <= 1
    lines = (tmp_path / "audit.jsonl").read_text().strip().splitlines()
    assert json.loads(lines[-1])["entity_id"] == "e1"


def test_model_save_load(engine, synth, tmp_path):
    p = str(tmp_path / "m.joblib")
    engine.model.save(p)
    m2 = RiskModel.load(p)
    assert np.allclose(m2.risk(synth.head(30)), engine.model.risk(synth.head(30)))


def test_attacks_score_higher(engine, synth):
    r = engine.model.risk(synth)
    y = synth["label"].to_numpy()
    assert r[y == 1].mean() > r[y == 0].mean()


def test_stepup_codes():
    s = b"k"
    c = stepup_code(s, "alice")
    assert verify_code(s, "alice", c) and not verify_code(s, "bob", c) and len(c) == 6


def test_service_endpoints_and_middleware(engine, synth):
    app = create_app(engine=engine, demo=True)
    cl = TestClient(app)
    assert cl.get("/health").json()["status"] == "ok"
    benign = synth[synth.label == 0].drop(columns=["label", "attack_cat", "id"]).iloc[0].to_dict()
    attack = synth[synth.label == 1].drop(columns=["label", "attack_cat", "id"])
    r = cl.post("/v1/evaluate", json={"entity_id": "u1", "flow": benign})
    assert r.status_code == 200 and r.json()["action"] in {"ALLOW", "CHALLENGE", "BLOCK"}
    # hammer the protected API with attack flows: must end up 401/403, never silently allowed
    codes = [cl.get("/api/resource", headers={"X-Entity-ID": "mallory",
                                              "X-Flow": json.dumps(a, default=float)}).status_code
             for a in attack.head(40).to_dict("records")]
    assert codes[-1] == 403
    assert cl.get("/v1/entities/mallory").json()["trust"] < 0.3
    assert cl.get("/api/resource", headers={"X-Flow": "[1,2]"}).status_code == 400
    assert "decisions" in cl.get("/v1/stats").json()


def test_service_stepup_flow(engine):
    app = create_app(engine=engine, demo=True)
    cl = TestClient(app)
    code = cl.post("/v1/demo/issue-code", json={"entity_id": "carol", "flow": {}}).json()["code"]
    before = engine.policy.decide("carol", 0.2).trust_after
    res = cl.post("/v1/step-up", json={"entity_id": "carol", "code": code}).json()
    assert res["passed"] and res["trust"] > before
    bad = cl.post("/v1/step-up", json={"entity_id": "carol", "code": "000000"}).json()
    assert not bad["passed"] or code == "000000"
