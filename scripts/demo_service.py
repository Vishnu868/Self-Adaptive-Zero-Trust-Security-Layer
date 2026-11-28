#!/usr/bin/env python3
"""Live demo: start the zero-trust HTTP service and drive it with REAL UNSW-NB15 test flows.

A benign client ("alice") and a compromised client ("mallory") call the protected endpoint
/api/resource. Each request carries the flow metadata of one real test-set flow (alice: benign
flows; mallory: benign flows, then Exploits/DoS flows). Entity identities, ordering and the
step-up behaviour are SIMULATED for the demonstration. Writes results/demo_transcript.md.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time

import httpx
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from zerotrust.data import TEST_FILE, load_csv  # noqa: E402

PORT = int(os.environ.get("ZT_PORT", "8765"))
BASE = f"http://127.0.0.1:{PORT}"


def main():
    env = {**os.environ, "ZT_DEMO": "1", "ZT_STEPUP_SECRET": "demo-only-secret",
           "ZT_AUDIT": "results/logs/demo_audit.jsonl", "PYTHONPATH": "src"}
    if os.path.exists(env["ZT_AUDIT"]):
        os.remove(env["ZT_AUDIT"])
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "zerotrust.service:app", "--port", str(PORT),
                            "--log-level", "warning"], env=env)
    lines = ["# Live service demo", "",
             "Real UNSW-NB15 test flows; simulated clients, ordering and step-up behaviour.", "",
             "| # | client | flow (truth) | HTTP | action | risk | eff. risk | trust | note |",
             "|---|---|---|---|---|---|---|---|---|"]
    try:
        for _ in range(60):
            try:
                if httpx.get(f"{BASE}/health", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.5)
        test = load_csv(os.path.join("data", TEST_FILE))
        feats = lambda r: json.dumps(r.drop(["id", "label", "attack_cat"]).to_dict(), default=float)  # noqa: E731
        benign = test[test.label == 0].sample(12, random_state=3)
        attack = pd.concat([test[test.attack_cat == "Exploits"].sample(6, random_state=3),
                            test[test.attack_cat == "DoS"].sample(4, random_state=3)])
        script = [("alice", r) for _, r in benign.iloc[:6].iterrows()]
        script += [("mallory", r) for _, r in benign.iloc[6:10].iterrows()]
        script += [("mallory", r) for _, r in attack.iterrows()]
        script += [("alice", r) for _, r in benign.iloc[10:].iterrows()]
        for i, (who, row) in enumerate(script, 1):
            h = {"X-Entity-ID": who, "X-Flow": feats(row)}
            r = httpx.get(f"{BASE}/api/resource", headers=h)
            note = ""
            if r.status_code == 401 and who == "alice":
                # the legitimate user completes step-up (code delivered out of band; demo endpoint)
                code = httpx.post(f"{BASE}/v1/demo/issue-code", json={"entity_id": who, "flow": {}}).json()["code"]
                r2 = httpx.get(f"{BASE}/api/resource", headers={**h, "X-StepUp-Code": code})
                note = f"step-up passed -> HTTP {r2.status_code}"
            elif r.status_code == 401:
                httpx.post(f"{BASE}/v1/step-up", json={"entity_id": who, "code": "123456"})
                note = "step-up failed (attacker lacks 2nd factor)"
            if r.status_code == 200:
                risk, eff, trust, action = r.headers["X-ZT-Risk"], "", r.headers["X-ZT-Trust"], "ALLOW"
            else:
                d = r.json()
                risk, eff, trust, action = d["risk_score"], d["effective_risk"], d["trust_after"], d["action"]
                if "quarantine" in d["reason"].lower():
                    note = (note + "; " if note else "") + "entity quarantined"
            lines.append(f"| {i} | {who} | {row.attack_cat} | {r.status_code} | {action} | {float(risk):.3f} | "
                         f"{eff if eff == '' else f'{eff:.3f}'} | {float(trust):.3f} | {note} |")
        stats = httpx.get(f"{BASE}/v1/stats").json()
        lines += ["", "Final service stats:", "", "```json", json.dumps(stats, indent=2), "```",
                  "", "Entity state:", "", "```json",
                  json.dumps({e: httpx.get(f"{BASE}/v1/entities/{e}").json() for e in ("alice", "mallory")}, indent=2),
                  "```"]
    finally:
        srv.terminate()
        srv.wait(timeout=10)
    with open("results/demo_transcript.md", "w") as f:
        f.write("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
