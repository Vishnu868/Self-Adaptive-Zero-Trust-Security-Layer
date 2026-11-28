#!/usr/bin/env python3
"""Decision-latency benchmark (CPU): per-flow engine decisions, batch scoring and HTTP round trips.

Outputs results/latency.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import sys
import time

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zerotrust.data import TEST_FILE, load_csv  # noqa: E402
from zerotrust.engine import RiskModel, ZeroTrustEngine  # noqa: E402


def pct(x):
    x = np.asarray(x) * 1e3
    return {"mean_ms": float(x.mean()), "p50_ms": float(np.percentile(x, 50)),
            "p95_ms": float(np.percentile(x, 95)), "p99_ms": float(np.percentile(x, 99))}


def set_single_thread(model: RiskModel):
    for d in model.detectors.values():
        if hasattr(d.model, "n_jobs"):
            d.model.n_jobs = 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--out", default="results/latency.json")
    args = ap.parse_args()
    test = load_csv(os.path.join(args.data, TEST_FILE)).sample(args.n, random_state=0)
    records = test.drop(columns=["id", "label", "attack_cat"]).to_dict("records")
    out = {"cpu": platform.processor() or platform.machine(), "cores": os.cpu_count(), "n_flows": args.n}
    for name in ("isolation_forest", "hybrid"):
        model = RiskModel.load(f"models/risk_model_{name}.joblib")
        set_single_thread(model)
        eng = ZeroTrustEngine(model, "config/policies.json")
        for r in records[:50]:  # warm-up
            eng.evaluate(r, entity_id="warm")
        lat = []
        for i, r in enumerate(records):
            t0 = time.perf_counter()
            eng.evaluate(r, entity_id=f"e{i % 100}")
            lat.append(time.perf_counter() - t0)
        t0 = time.perf_counter()
        model.risk(test)
        batch = time.perf_counter() - t0
        pol_lat = []
        for i in range(20000):
            t0 = time.perf_counter()
            eng.policy.decide(f"e{i % 100}", 0.5, now=float(i))
            pol_lat.append(time.perf_counter() - t0)
        out[name] = {"single_flow_end_to_end": pct(lat), "policy_only": pct(pol_lat),
                     "batch_scoring_flows_per_s": float(args.n / batch)}
        print(name, json.dumps(out[name], indent=1), flush=True)

    # HTTP round-trip through the FastAPI middleware (in-process ASGI test client)
    from fastapi.testclient import TestClient
    from zerotrust.service import create_app
    model = RiskModel.load("models/risk_model_isolation_forest.joblib")
    set_single_thread(model)
    app = create_app(engine=ZeroTrustEngine(model, "config/policies.json"))
    client = TestClient(app)
    lat = []
    for i, r in enumerate(records[:500]):
        hdr = {"X-Entity-ID": f"e{i % 50}", "X-Flow": json.dumps(r, default=float)}
        t0 = time.perf_counter()
        client.get("/api/resource", headers=hdr)
        lat.append(time.perf_counter() - t0)
    out["http_middleware_isolation_forest"] = pct(lat)
    print("http", out["http_middleware_isolation_forest"])
    with open(args.out, "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
