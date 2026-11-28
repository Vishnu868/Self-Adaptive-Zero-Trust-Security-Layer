#!/usr/bin/env python3
"""Train every Level-1 detector, calibrate risk, apply the Level-2 static policy, evaluate.

Protocol
  * official UNSW-NB15 training file -> 80 % train / 20 % validation (stratified by attack_cat)
  * anomaly detectors are fitted on BENIGN train flows only; supervised baselines on all train flows
  * Platt calibration + every threshold choice uses the validation split only
  * all reported numbers are on the untouched official testing file (82,332 flows)

Outputs: results/metrics.json, results/detector_comparison.csv, results/per_category.csv,
         results/test_risk_scores.csv.gz, models/*.joblib
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zerotrust.data import CATEGORY, labels, load_splits  # noqa: E402
from zerotrust.engine import RiskModel  # noqa: E402
from zerotrust.features import FlowFeaturizer  # noqa: E402
from zerotrust.metrics import (action_metrics, best_f1_threshold, binary_metrics, per_category,  # noqa: E402
                               ranking_metrics, threshold_at_fpr)
from zerotrust.models import (ANOMALY_DETECTORS, SUPERVISED_DETECTORS, GradientBoostingDetector,  # noqa: E402
                              IsolationForestDetector)
from zerotrust.policy import load_config  # noqa: E402
from zerotrust.risk import PlattRisk, StackedFusion, threshold_actions  # noqa: E402


def evaluate_scores(name, kind, s_val, s_test, y_val, y_test, low, high, fit_s):
    cal = PlattRisk().fit(s_val, y_val)
    r_val, r_test = cal.transform(s_val), cal.transform(s_test)
    acts = threshold_actions(r_test, low, high)
    thr_f1 = best_f1_threshold(y_val, s_val)
    thr_fpr = threshold_at_fpr(y_val, s_val, 0.05)
    row = {"detector": name, "type": kind, "fit_seconds": round(fit_s, 2),
           **{f"test_{k}": v for k, v in ranking_metrics(y_test, s_test).items()},
           "val_roc_auc": ranking_metrics(y_val, s_val)["roc_auc"]}
    for tag, m in [("policy_flag", action_metrics(y_test, acts)["flag"]),
                   ("policy_block", action_metrics(y_test, acts)["block"]),
                   ("bestf1", binary_metrics(y_test, s_test >= thr_f1)),
                   ("fpr5", binary_metrics(y_test, s_test >= thr_fpr))]:
        for k in ("precision", "recall", "f1", "fpr", "accuracy"):
            row[f"{tag}_{k}"] = m[k]
    return row, cal, r_test, acts


def readme_reproduction(data_dir, cfg, seed=42):
    """Re-run the original pipeline: 15,018-flow sample of the training file, IF fitted on all
    (mixed, unlabelled) flows, min-max risk, thresholds 0.3 / 0.6."""
    from zerotrust.data import TRAIN_FILE, load_csv
    from zerotrust.risk import MinMaxRisk
    df = load_csv(os.path.join(data_dir, TRAIN_FILE)).sample(15018, random_state=seed).reset_index(drop=True)
    fz = FlowFeaturizer().fit(df)
    X = fz.transform(df)
    det = IsolationForestDetector(n_estimators=200, max_samples="auto", benign_only=False, seed=seed).fit(X)
    s = det.score(X)
    r = MinMaxRisk().fit(s).transform(s)
    acts = threshold_actions(r, cfg["thresholds"]["low"], cfg["thresholds"]["high"])
    y = labels(df)
    out = action_metrics(y, acts)
    out["roc_auc"] = ranking_metrics(y, s)["roc_auc"]
    out["attack_share"] = float(y.mean())
    out["per_category"] = per_category(df[CATEGORY], acts)
    return out, pd.DataFrame({"risk_score": r, "action": acts, "label": y, "attack_cat": df[CATEGORY]})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data")
    ap.add_argument("--config", default="config/policies.json")
    ap.add_argument("--results", default="results")
    ap.add_argument("--models", default="models")
    ap.add_argument("--max-train", type=int, default=None, help="optional stratified subsample for quick runs")
    ap.add_argument("--skip", nargs="*", default=[], help="detector names to skip")
    args = ap.parse_args()
    os.makedirs(args.results, exist_ok=True)
    os.makedirs(args.models, exist_ok=True)
    cfg = load_config(args.config)
    low, high = cfg["thresholds"]["low"], cfg["thresholds"]["high"]

    t0 = time.time()
    sp = load_splits(args.data, max_train=args.max_train)
    fz = FlowFeaturizer().fit(sp.train)
    Xtr, Xva, Xte = fz.transform(sp.train), fz.transform(sp.val), fz.transform(sp.test)
    ytr, yva, yte = labels(sp.train), labels(sp.val), labels(sp.test)
    print(f"[data] train {Xtr.shape} (benign {int((ytr == 0).sum())}), val {Xva.shape}, test {Xte.shape}, "
          f"{len(fz.feature_names_)} features, {time.time() - t0:.1f}s", flush=True)

    # ---- Isolation Forest hyper-parameters: small grid, selected on validation ROC-AUC
    grid = []
    for ms in (256, 1024, 4096, 8192):
        for mf in (1.0, 0.5):
            det = IsolationForestDetector(n_estimators=300, max_samples=ms, seed=42)
            det.model.set_params(max_features=mf)
            det.fit(Xtr, ytr)
            auc = ranking_metrics(yva, det.score(Xva))["roc_auc"]
            grid.append({"max_samples": ms, "max_features": mf, "val_roc_auc": auc})
            print(f"[if-grid] max_samples={ms} max_features={mf} val ROC-AUC {auc:.4f}", flush=True)
    best = max(grid, key=lambda g: g["val_roc_auc"])
    pd.DataFrame(grid).to_csv(os.path.join(args.results, "isolation_forest_grid.csv"), index=False)

    def make(cls):
        if cls is IsolationForestDetector:
            d = IsolationForestDetector(n_estimators=300, max_samples=best["max_samples"], seed=42)
            d.model.set_params(max_features=best["max_features"])
            return d
        return cls()

    rows, fitted, cals, test_risk, val_risk = [], {}, {}, {}, {}
    for cls in ANOMALY_DETECTORS + SUPERVISED_DETECTORS:
        det = make(cls)
        if det.name in args.skip:
            continue
        t1 = time.time()
        det.fit(Xtr, ytr)
        fit_s = time.time() - t1
        s_val, s_test = det.score(Xva), det.score(Xte)
        kind = "supervised" if det.supervised else "anomaly (benign-only)"
        row, cal, r_test, _ = evaluate_scores(det.name, kind, s_val, s_test, yva, yte, low, high, fit_s)
        rows.append(row)
        fitted[det.name], cals[det.name], test_risk[det.name] = det, cal, r_test
        val_risk[det.name] = cal.transform(s_val)
        print(f"[{det.name}] fit {fit_s:.1f}s  test ROC-AUC {row['test_roc_auc']:.4f}  "
              f"policy-flag F1 {row['policy_flag_f1']:.4f} FPR {row['policy_flag_fpr']:.4f}", flush=True)

    # ---- hybrid (extension): stacked fusion of calibrated IF risk and calibrated HGB risk
    fusion_weights = None
    if "isolation_forest" in fitted and "hist_gradient_boosting" in fitted:
        iso, hgb = fitted["isolation_forest"], fitted["hist_gradient_boosting"]
        keys = ["isolation_forest", "hist_gradient_boosting"]
        fusion = StackedFusion().fit(np.column_stack([val_risk[k] for k in keys]), yva)
        fusion_weights = fusion.weights
        r_va = fusion.transform(np.column_stack([val_risk[k] for k in keys]))
        r_te = fusion.transform(np.column_stack([test_risk[k] for k in keys]))
        row = {"detector": "hybrid_if_hgb", "type": "hybrid (stacked)", "fit_seconds": None,
               **{f"test_{k}": v for k, v in ranking_metrics(yte, r_te).items()},
               "val_roc_auc": ranking_metrics(yva, r_va)["roc_auc"]}
        acts = threshold_actions(r_te, low, high)
        thr_f1, thr_fpr = best_f1_threshold(yva, r_va), threshold_at_fpr(yva, r_va, 0.05)
        for tag, m in [("policy_flag", action_metrics(yte, acts)["flag"]),
                       ("policy_block", action_metrics(yte, acts)["block"]),
                       ("bestf1", binary_metrics(yte, r_te >= thr_f1)),
                       ("fpr5", binary_metrics(yte, r_te >= thr_fpr))]:
            for k in ("precision", "recall", "f1", "fpr", "accuracy"):
                row[f"{tag}_{k}"] = m[k]
        rows.append(row)
        test_risk["hybrid_if_hgb"] = r_te
        print(f"[hybrid] test ROC-AUC {row['test_roc_auc']:.4f} policy-flag F1 {row['policy_flag_f1']:.4f} "
              f"FPR {row['policy_flag_fpr']:.4f}", flush=True)

        RiskModel(fz, {"isolation_forest": iso}, {"isolation_forest": cals["isolation_forest"]},
                  name="isolation_forest").save(os.path.join(args.models, "risk_model_isolation_forest.joblib"))
        RiskModel(fz, {k: fitted[k] for k in keys}, {k: cals[k] for k in keys}, fusion=fusion,
                  name="hybrid_if_hgb").save(os.path.join(args.models, "risk_model_hybrid.joblib"))

    comp = pd.DataFrame(rows)
    comp.to_csv(os.path.join(args.results, "detector_comparison.csv"), index=False)

    # ---- per-category behaviour + full action metrics for the two deployable risk models
    per_cat, actions_summary = {}, {}
    for name in ("isolation_forest", "hybrid_if_hgb", "hist_gradient_boosting"):
        if name in test_risk:
            acts = threshold_actions(test_risk[name], low, high)
            per_cat[name] = per_category(sp.test[CATEGORY], acts)
            actions_summary[name] = action_metrics(yte, acts)
    pc = [{"model": m, "attack_cat": c, **v} for m, d in per_cat.items() for c, v in d.items()]
    pd.DataFrame(pc).to_csv(os.path.join(args.results, "per_category.csv"), index=False)

    scores = pd.DataFrame({"label": yte, "attack_cat": sp.test[CATEGORY]})
    for name, r in test_risk.items():
        scores[f"risk_{name}"] = np.round(r, 5)
    scores.to_csv(os.path.join(args.results, "test_risk_scores.csv.gz"), index=False, compression="gzip")

    # ---- README reproduction
    repro, repro_df = readme_reproduction(args.data, cfg)
    repro_df.to_csv(os.path.join(args.results, "readme_reproduction_scores.csv.gz"), index=False, compression="gzip")
    print("[readme-repro]", {k: v["share"] for k, v in repro["distribution"].items()},
          "ROC-AUC", round(repro["roc_auc"], 4))

    metrics = {
        "dataset": {"train": len(sp.train), "val": len(sp.val), "test": len(sp.test),
                    "train_benign": int((ytr == 0).sum()), "test_attack_share": float(yte.mean()),
                    "n_features": len(fz.feature_names_), "features": fz.feature_names_},
        "thresholds": {"low": low, "high": high},
        "isolation_forest_grid": grid, "isolation_forest_best": best, "fusion_weights": fusion_weights,
        "calibration": {k: {"a": c.a_, "b": c.b_, "mu": c.mu_, "sd": c.sd_} for k, c in cals.items()},
        "detectors": rows,
        "policy_actions": actions_summary,
        "per_category": per_cat,
        "readme_reproduction": repro,
        "runtime_seconds": round(time.time() - t0, 1),
    }
    with open(os.path.join(args.results, "metrics.json"), "w") as f:
        json.dump(metrics, f, indent=2)
    print(f"[done] {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()
