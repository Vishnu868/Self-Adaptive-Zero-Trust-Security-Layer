#!/usr/bin/env python3
"""Leave-one-attack-category-out ("zero-day") evaluation.

For every attack category c, all flows of category c are removed from the training AND the
validation (calibration) data; the models are then asked to catch c in the official test set.
This measures how each design copes with an attack family it has never seen:
  * Isolation Forest  - never sees attacks during fitting (benign-only); calibration without c
  * HGB (supervised)  - trained on the remaining 8 attack families
  * Hybrid            - stacked fusion of both, fitted on validation without c
Reported: recall on category c at the policy thresholds (flag = risk >= 0.3, block = risk > 0.6)
and the benign FPR (flag) on the test set. Output: results/zero_day.csv
"""
from __future__ import annotations

import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from zerotrust.data import CATEGORY, labels, load_splits  # noqa: E402
from zerotrust.features import FlowFeaturizer  # noqa: E402
from zerotrust.models import GradientBoostingDetector, IsolationForestDetector  # noqa: E402
from zerotrust.risk import PlattRisk, StackedFusion  # noqa: E402


def main():
    sp = load_splits("data")
    fz = FlowFeaturizer().fit(sp.train)
    Xtr, Xva, Xte = fz.transform(sp.train), fz.transform(sp.val), fz.transform(sp.test)
    ytr, yva, yte = labels(sp.train), labels(sp.val), labels(sp.test)
    ctr, cva, cte = (sp.train[CATEGORY].to_numpy(), sp.val[CATEGORY].to_numpy(), sp.test[CATEGORY].to_numpy())

    iso = IsolationForestDetector(n_estimators=300, max_samples=8192, seed=42)
    iso.model.set_params(max_features=0.5)
    iso.fit(Xtr, ytr)  # benign-only: identical for every held-out category
    s_iso_va, s_iso_te = iso.score(Xva), iso.score(Xte)

    rows = []
    for c in sorted(set(cte) - {"Normal"}):
        mtr, mva = ctr != c, cva != c
        hgb = GradientBoostingDetector().fit(Xtr[mtr], ytr[mtr])
        cal_i = PlattRisk().fit(s_iso_va[mva], yva[mva])
        s_h_va, s_h_te = hgb.score(Xva), hgb.score(Xte)
        cal_h = PlattRisk().fit(s_h_va[mva], yva[mva])
        r_va = np.column_stack([cal_i.transform(s_iso_va), cal_h.transform(s_h_va)])
        r_te = np.column_stack([cal_i.transform(s_iso_te), cal_h.transform(s_h_te)])
        fus = StackedFusion().fit(r_va[mva], yva[mva])
        risks = {"isolation_forest": r_te[:, 0], "hist_gradient_boosting": r_te[:, 1],
                 "hybrid_if_hgb": fus.transform(r_te), "max(IF, HGB)": r_te.max(1)}
        held, ben = cte == c, yte == 0
        for name, r in risks.items():
            rows.append({"held_out": c, "n_test": int(held.sum()), "model": name,
                         "recall_flag": float((r[held] >= 0.3).mean()), "recall_block": float((r[held] > 0.6).mean()),
                         "benign_fpr_flag": float((r[ben] >= 0.3).mean())})
        print(c, {k: round(float((v[held] >= 0.3).mean()), 3) for k, v in risks.items()}, flush=True)
    df = pd.DataFrame(rows)
    df.to_csv("results/zero_day.csv", index=False)
    piv = df.pivot(index="held_out", columns="model", values="recall_flag")
    print(piv.round(3))
    w = df.groupby("model").apply(lambda g: np.average(g.recall_flag, weights=g.n_test), include_groups=False)
    print("weighted mean recall (flag):", w.round(3).to_dict())


if __name__ == "__main__":
    main()
