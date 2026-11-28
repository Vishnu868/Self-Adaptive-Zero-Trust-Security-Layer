"""HTTP enforcement point: a FastAPI service + middleware that applies the zero-trust layer.

* ``POST /v1/evaluate``      - score one flow for an entity, return the decision record
* ``POST /v1/step-up``       - submit a step-up (one-time) code after a CHALLENGE
* ``GET  /v1/entities/{id}`` - current trust state of an entity
* ``GET  /v1/stats``         - decision counters, current adaptive thresholds
* ``/api/*``                 - protected resources; the middleware evaluates every request:
      headers  X-Entity-ID: <id>,  X-Flow: <JSON flow metadata>,  optional X-StepUp-Code
      ALLOW -> request passes, CHALLENGE -> 401 + WWW-Authenticate: StepUp, BLOCK -> 403

Step-up codes are HMAC-SHA256 time-window codes (TOTP-style, 30 s window) keyed by
``ZT_STEPUP_SECRET``. The out-of-band delivery channel is out of scope; with ``ZT_DEMO=1``
the endpoint ``POST /v1/demo/issue-code`` hands the code to the caller for demonstrations.

Run:  uvicorn zerotrust.service:app --app-dir src   (env ZT_MODEL, ZT_CONFIG, ZT_AUDIT)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import Counter

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .engine import RiskModel, ZeroTrustEngine


class EvaluateRequest(BaseModel):
    entity_id: str = Field(default="anonymous", max_length=128)
    flow: dict


class StepUpRequest(BaseModel):
    entity_id: str = Field(max_length=128)
    code: str = Field(max_length=16)


def stepup_code(secret: bytes, entity_id: str, t: float | None = None, window: int = 30) -> str:
    step = int((time.time() if t is None else t) // window)
    mac = hmac.new(secret, f"{entity_id}:{step}".encode(), hashlib.sha256).digest()
    return f"{int.from_bytes(mac[:4], 'big') % 1_000_000:06d}"


def verify_code(secret: bytes, entity_id: str, code: str, window: int = 30) -> bool:
    now = time.time()
    return any(hmac.compare_digest(stepup_code(secret, entity_id, now + k * window, window), code)
               for k in (-1, 0))


def create_app(model_path: str | None = None, config_path: str | None = None,
               audit_path: str | None = None, engine: ZeroTrustEngine | None = None,
               demo: bool | None = None) -> FastAPI:
    if engine is None:
        model = RiskModel.load(model_path or os.environ.get("ZT_MODEL", "models/risk_model_isolation_forest.joblib"))
        engine = ZeroTrustEngine(model, config_path or os.environ.get("ZT_CONFIG", "config/policies.json"),
                                 audit_path=audit_path or os.environ.get("ZT_AUDIT", "results/logs/service_audit.jsonl"))
    secret = os.environ.get("ZT_STEPUP_SECRET", "").encode() or secrets.token_bytes(32)
    demo = os.environ.get("ZT_DEMO") == "1" if demo is None else demo
    counts: Counter = Counter()
    app = FastAPI(title="Self-Adaptive Zero-Trust Security Layer", version="2.0.0")
    app.state.engine = engine

    @app.middleware("http")
    async def zero_trust_middleware(request: Request, call_next):
        if not request.url.path.startswith("/api/"):
            return await call_next(request)
        entity = request.headers.get("X-Entity-ID", "anonymous")[:128]
        try:
            flow = json.loads(request.headers.get("X-Flow", "{}"))
            if not isinstance(flow, dict):
                raise ValueError
        except ValueError:
            return JSONResponse({"error": "X-Flow must be a JSON object"}, status_code=400)
        d = engine.evaluate(flow, entity_id=entity)
        code = request.headers.get("X-StepUp-Code")
        if d["action"] == "CHALLENGE" and code:
            passed = verify_code(secret, entity, code)
            engine.report_challenge(entity, passed)
            if passed:
                d = {**d, "action": "ALLOW", "response_code": 200, "description": "Step-up verified"}
        counts[d["action"]] += 1
        if d["action"] == "ALLOW":
            response = await call_next(request)
            response.headers["X-ZT-Risk"] = str(d["risk_score"])
            response.headers["X-ZT-Trust"] = str(d["trust_after"])
            return response
        headers = {"WWW-Authenticate": 'StepUp realm="zero-trust"'} if d["action"] == "CHALLENGE" else {}
        return JSONResponse(d, status_code=d["response_code"], headers=headers)

    @app.get("/health")
    def health():
        return {"status": "ok", "model": engine.model.name}

    @app.post("/v1/evaluate")
    def evaluate(req: EvaluateRequest):
        d = engine.evaluate(req.flow, entity_id=req.entity_id)
        counts[d["action"]] += 1
        return d

    @app.post("/v1/step-up")
    def step_up(req: StepUpRequest):
        passed = verify_code(secret, req.entity_id, req.code)
        trust = engine.report_challenge(req.entity_id, passed)
        return {"entity_id": req.entity_id, "passed": passed, "trust": round(trust, 4)}

    @app.get("/v1/entities/{entity_id}")
    def entity(entity_id: str):
        s = engine.policy.entity_summary(entity_id)
        if s is None:
            raise HTTPException(404, "unknown entity")
        return s

    @app.get("/v1/stats")
    def stats():
        lo, hi = engine.policy.thresholds()
        return {"decisions": dict(counts), "entities": len(engine.policy.entities),
                "thresholds": {"low": lo, "high": hi}, "threat_level": engine.policy.theta}

    if demo:
        @app.post("/v1/demo/issue-code")
        def issue_code(req: EvaluateRequest):
            return {"entity_id": req.entity_id, "code": stepup_code(secret, req.entity_id)}

    @app.get("/api/resource")
    def resource():
        return {"data": "protected resource", "served_at": time.time()}

    return app


def __getattr__(name):  # lazy module-level ``app`` for ``uvicorn zerotrust.service:app``
    if name == "app":
        return create_app()
    raise AttributeError(name)
