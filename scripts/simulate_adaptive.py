#!/usr/bin/env python3
"""Adaptive zero-trust simulation on REAL UNSW-NB15 test flows with SIMULATED entities/timeline.

Compares four Level-2 variants (static per-flow / trust only / adaptive thresholds only /
full self-adaptive) for each deployable risk model, over several random seeds.
Outputs: results/simulation_summary.csv, results/simulation_summary.json,
         results/simulation_timeline_<model>.csv.gz (seed 0, full variant + static variant)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zerotrust.policy import load_config  # noqa: E402
from zerotrust.simulate import VARIANTS, SimConfig, build_events, run_policy, summarise  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scores", default="results/test_risk_scores.csv.gz")
    ap.add_argument("--config", default="config/policies.json")
    ap.add_argument("--results", default="results")
    ap.add_argument("--models", nargs="*", default=["isolation_forest", "hybrid_if_hgb"])
    ap.add_argument("--seeds", type=int, default=5)
    args = ap.parse_args()
    cfg = load_config(args.config)
    sc = pd.read_csv(args.scores)
    labels, cats = sc["label"].to_numpy(), sc["attack_cat"].to_numpy()

    rows = []
    for model in args.models:
        risk = sc[f"risk_{model}"].to_numpy()
        for seed in range(args.seeds):
            sim = SimConfig(seed=seed)
            ev = build_events(risk, labels, cats, sim)
            for vname, kw in VARIANTS.items():
                res = run_policy(ev, cfg, cfg=sim, **kw)
                s = summarise(res)
                rows.append({"model": model, "variant": vname, "seed": seed, **s})
                print(f"[{model} | seed {seed} | {vname}] malicious allowed {s['malicious_allowed_rate']:.4f}  "
                      f"benign friction {s['benign_user_flow_friction']:.4f}  denied {s['benign_user_flow_denied']:.4f}  "
                      f"TTD {s['median_time_to_first_denial_s']}", flush=True)
                if seed == 0 and vname.startswith(("full", "static")):
                    tag = "full" if vname.startswith("full") else "static"
                    keep = ["t", "entity", "role", "malicious", "risk", "action", "allowed", "trust",
                            "thr_low", "thr_high", "threat"]
                    res[keep].to_csv(os.path.join(args.results, f"simulation_timeline_{model}_{tag}.csv.gz"),
                                     index=False, compression="gzip", float_format="%.5g")
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(args.results, "simulation_runs.csv"), index=False)
    num = [c for c in df.columns if c not in ("model", "variant", "seed")]
    agg = df.groupby(["model", "variant"], sort=False)[num].agg(["mean", "std"])
    agg.columns = [f"{a}_{b}" for a, b in agg.columns]
    agg.reset_index().to_csv(os.path.join(args.results, "simulation_summary.csv"), index=False)
    out = {"note": "REAL UNSW-NB15 test flows; SIMULATED entities, timeline and step-up outcomes",
           "sim_config": SimConfig().__dict__, "seeds": args.seeds,
           "summary": json.loads(agg.reset_index().to_json(orient="records"))}
    with open(os.path.join(args.results, "simulation_summary.json"), "w") as f:
        json.dump(out, f, indent=2)
    print(agg[["malicious_allowed_rate_mean", "benign_user_flow_friction_mean",
               "benign_user_flow_denied_mean", "median_time_to_first_denial_s_mean"]].round(4))


if __name__ == "__main__":
    main()
