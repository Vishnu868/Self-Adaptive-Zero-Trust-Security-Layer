#!/usr/bin/env python3
"""Render every figure in results/figures/ from the saved results (no retraining)."""
from __future__ import annotations

import json
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402
from sklearn.metrics import precision_recall_curve, roc_curve  # noqa: E402

R = "results"
F = os.path.join(R, "figures")
os.makedirs(F, exist_ok=True)

INK, INK2, GRID = "#191919", "#666666", "#e7e7e7"
SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]
STATUS = {"ALLOW": "#0aac23", "CHALLENGE": "#fbb315", "BLOCK": "#dc3c3d"}
ACTIONS = ["ALLOW", "CHALLENGE", "BLOCK"]
plt.rcParams.update({
    "figure.dpi": 110, "savefig.dpi": 150, "font.size": 10, "axes.edgecolor": GRID,
    "axes.labelcolor": INK2, "axes.titlecolor": INK, "axes.titleweight": "bold", "xtick.color": INK2,
    "ytick.color": INK2, "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.8,
    "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
    "legend.frameon": False, "lines.linewidth": 2, "figure.facecolor": "white",
})
PRETTY = {"isolation_forest": "Isolation Forest", "mahalanobis": "Mahalanobis", "one_class_svm": "One-class SVM",
          "lof": "LOF", "autoencoder": "Autoencoder", "logistic_regression": "Logistic regression",
          "random_forest": "Random forest", "hist_gradient_boosting": "Hist. gradient boosting",
          "hybrid_if_hgb": "Hybrid IF + HGB"}


def save(fig, name):
    fig.tight_layout()
    fig.savefig(os.path.join(F, name), bbox_inches="tight")
    plt.close(fig)
    print("saved", name)


def fig_architecture():
    fig, ax = plt.subplots(figsize=(11.5, 5.2))
    ax.set_xlim(0, 11.5)
    ax.set_ylim(-0.9, 4.7)
    ax.set_xlim(0, 11.6)
    ax.axis("off")
    W, H = 2.0, 1.25
    boxes = {
        "flow": (0.2, 2.9, "Flow metadata\n(no payload)\n34 numeric + 3 categorical", "#cce3fd"),
        "feat": (2.5, 2.9, "Feature pipeline\nlog1p · z-score\ntop-k one-hot", "#cce3fd"),
        "det": (4.8, 2.9, "Level-1 detector\nIsolation Forest\n(+ HGB in hybrid)", "#cce3fd"),
        "cal": (7.1, 2.9, "Risk calibration\nbalanced Platt\nr ∈ [0, 1]", "#cce3fd"),
        "audit": (0.2, 0.3, "Audit log (JSONL)\ndashboard\nHTTP 200 / 401 / 403", "#e6e6e6"),
        "adapt": (4.8, 0.3, "Adaptive thresholds\nthreat θ vs baseline θ₀\nτ' = τ − δ", "#fde2d2"),
        "trust": (7.1, 0.3, "Entity trust T_e\nEWMA · idle decay\nstep-up feedback", "#fde2d2"),
        "policy": (9.4, 1.6, "Policy engine\nr_eff = w·r + (1−w)(1−T)\nALLOW / CHALLENGE\n/ BLOCK", "#fde2d2"),
    }
    for x, y, t, c in boxes.values():
        ax.add_patch(FancyBboxPatch((x, y), W, H, boxstyle="round,pad=0.05,rounding_size=0.12",
                                    fc=c, ec=INK2, lw=1))
        ax.text(x + W / 2, y + H / 2, t, ha="center", va="center", fontsize=8.6, color=INK)

    def route(pts, label=None, lxy=None):
        xs, ys = zip(*pts)
        ax.plot(xs[:-1], ys[:-1], color=INK2, lw=1.3, solid_capstyle="round")
        ax.annotate("", xy=pts[-1], xytext=pts[-2], arrowprops=dict(arrowstyle="->", color=INK2, lw=1.3))
        if label:
            ax.text(*lxy, label, fontsize=7.8, color=INK2, ha="left", va="bottom")

    mid = 2.9 + H / 2
    for x0 in (2.2, 4.5, 6.8):
        route([(x0, mid), (x0 + 0.3, mid)])
    route([(9.1, mid), (10.4, mid), (10.4, 2.85)], "flow risk r", (10.45, 3.0))
    route([(9.1, 0.95), (10.0, 0.95), (10.0, 1.6)], "trust T_e", (10.05, 1.0))
    route([(5.8, 0.3), (5.8, -0.15), (10.9, -0.15), (10.9, 1.6)], "τ_low', τ_high'", (9.2, -0.1))
    route([(9.4, 2.35), (1.2, 2.35), (1.2, 1.55)], "decision record (every flow)", (1.3, 2.4))
    route([(9.4, 1.8), (8.1, 1.8), (8.1, 1.55)], "step-up result", (8.2, 1.84))
    ax.text(0.2, 4.45, "Level 1 · ML risk assessment", fontsize=11, weight="bold", color="#1757ac")
    ax.text(0.2, -0.7, "Level 2 · Self-adaptive zero-trust enforcement", fontsize=11, weight="bold", color="#b4501c")
    save(fig, "architecture.png")


def fig_detectors(m, sc):
    det = pd.DataFrame(m["detectors"])
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.8))
    y = sc["label"].to_numpy()
    order = ["isolation_forest", "mahalanobis", "lof", "autoencoder", "one_class_svm",
             "logistic_regression", "random_forest", "hist_gradient_boosting"]
    for i, name in enumerate(order):
        r = sc[f"risk_{name}"].to_numpy()
        fpr, tpr, _ = roc_curve(y, r)
        p, rc, _ = precision_recall_curve(y, r)
        ls = "-" if i < 5 else "--"
        auc = det.set_index("detector").loc[name, "test_roc_auc"]
        axes[0].plot(fpr, tpr, ls, color=SERIES[i], label=f"{PRETTY[name]} ({auc:.3f})", lw=1.8)
        axes[1].plot(rc, p, ls, color=SERIES[i], label=PRETTY[name], lw=1.8)
    axes[0].plot([0, 1], [0, 1], ":", color=INK2, lw=1)
    axes[0].set(xlabel="False-positive rate", ylabel="True-positive rate",
                title="ROC curves, official test set (AUC)")
    axes[1].set(xlabel="Recall", ylabel="Precision", title="Precision-recall curves, official test set")
    axes[0].legend(fontsize=8, loc="lower right")
    axes[1].legend(fontsize=8, loc="lower left")
    fig.text(0.5, -0.02, "solid = anomaly detectors (benign-only training) · dashed = supervised baselines",
             ha="center", color=INK2)
    save(fig, "roc_pr_curves.png")

    det = det.set_index("detector").loc[order + ["hybrid_if_hgb"]]
    fig, ax = plt.subplots(figsize=(11, 4.4))
    x = np.arange(len(det))
    w = 0.27
    for k, (col, lab) in enumerate([("test_roc_auc", "ROC-AUC"), ("policy_flag_f1", "F1 (flag = risk ≥ 0.3)"),
                                    ("policy_flag_fpr", "FPR (flag)")]):
        ax.bar(x + (k - 1) * w, det[col], w - 0.03, color=SERIES[k], label=lab)
        for xi, v in zip(x, det[col]):
            ax.text(xi + (k - 1) * w, v + 0.01, f"{v:.2f}", ha="center", fontsize=6.8, color=INK2)
    ax.set_xticks(x, [PRETTY[n] for n in det.index], rotation=25, ha="right")
    ax.set(ylim=(0, 1.08), title="Level-1 detector comparison on the official UNSW-NB15 test set (82,332 flows)")
    ax.legend(ncol=3, loc="upper left")
    save(fig, "detector_comparison.png")


def fig_risk_dist(sc, low=0.3, high=0.6):
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.2), sharey=True)
    for ax, name in zip(axes, ["isolation_forest", "hybrid_if_hgb"]):
        r = sc[f"risk_{name}"]
        bins = np.linspace(0, 1, 51)
        ax.hist(r[sc.label == 0], bins, color=SERIES[0], alpha=0.75, label="benign", density=True)
        ax.hist(r[sc.label == 1], bins, color=SERIES[1], alpha=0.6, label="attack", density=True)
        for t in (low, high):
            ax.axvline(t, ls="--", color=INK, lw=1)
        ax.text(low / 2, ax.get_ylim()[1] * 0.92, "ALLOW", ha="center", color=INK2)
        ax.text((low + high) / 2, ax.get_ylim()[1] * 0.92, "CHALLENGE", ha="center", color=INK2)
        ax.text((high + 1) / 2, ax.get_ylim()[1] * 0.92, "BLOCK", ha="center", color=INK2)
        ax.set(title=f"Risk score distribution: {PRETTY[name]}", xlabel="calibrated risk r")
        ax.legend(loc="center right")
    axes[0].set_ylabel("density")
    save(fig, "risk_distribution.png")


def fig_action_matrix(m):
    fig, axes = plt.subplots(1, 2, figsize=(11, 3.6))
    for ax, name in zip(axes, ["isolation_forest", "hybrid_if_hgb"]):
        pa = m["policy_actions"][name]
        fl, bl = pa["flag"], pa["block"]
        # rows: true benign / attack ; cols: ALLOW / CHALLENGE / BLOCK
        ben = [fl["tn"], fl["fp"] - bl["fp"], bl["fp"]]
        att = [fl["fn"], fl["tp"] - bl["tp"], bl["tp"]]
        M = np.array([ben, att], float)
        Mn = M / M.sum(1, keepdims=True)
        ax.imshow(Mn, cmap="Blues", vmin=0, vmax=1)
        for i in range(2):
            for j in range(3):
                ax.text(j, i, f"{int(M[i, j]):,}\n{Mn[i, j]:.1%}", ha="center", va="center",
                        color="white" if Mn[i, j] > 0.55 else INK, fontsize=9)
        ax.set_xticks(range(3), ACTIONS)
        ax.set_yticks(range(2), ["benign", "attack"])
        ax.grid(False)
        ax.set_title(f"Decision matrix: {PRETTY[name]}")
    save(fig, "decision_matrix.png")


def fig_per_category(m):
    rows = []
    for name in ["isolation_forest", "hybrid_if_hgb"]:
        for c, v in m["per_category"][name].items():
            rows.append({"model": name, "cat": c, **v})
    df = pd.DataFrame(rows)
    cats = (df[df.model == "isolation_forest"].sort_values("allow")["cat"]).tolist()
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.6), sharey=True)
    for ax, name in zip(axes, ["isolation_forest", "hybrid_if_hgb"]):
        d = df[df.model == name].set_index("cat").loc[cats]
        left = np.zeros(len(d))
        for a in ACTIONS:
            v = d[a.lower()].to_numpy()
            ax.barh(cats, v, left=left, color=STATUS[a], label=a, edgecolor="white", linewidth=1)
            left += v
        ax.set(xlim=(0, 1), title=f"Action by traffic category: {PRETTY[name]}", xlabel="share of flows")
    axes[0].legend(ncol=3, loc="lower left", bbox_to_anchor=(0, 1.08))
    save(fig, "per_category_actions.png")


def fig_readme(m):
    rep = m["readme_reproduction"]
    orig = {"ALLOW": 0.852, "CHALLENGE": 0.098, "BLOCK": 0.050}
    fig, axes = plt.subplots(1, 2, figsize=(12, 4.2))
    x = np.arange(3)
    axes[0].bar(x - 0.2, [orig[a] for a in ACTIONS], 0.38, color=SERIES[6], label="reported in original README")
    axes[0].bar(x + 0.2, [rep["distribution"][a]["share"] for a in ACTIONS], 0.38, color=SERIES[0],
                label="reproduced (same pipeline)")
    for xi, a in zip(x, ACTIONS):
        axes[0].text(xi - 0.2, orig[a] + 0.01, f"{orig[a]:.1%}", ha="center", fontsize=8, color=INK2)
        v = rep["distribution"][a]["share"]
        axes[0].text(xi + 0.2, v + 0.01, f"{v:.1%}", ha="center", fontsize=8, color=INK2)
    axes[0].set_xticks(x, ACTIONS)
    axes[0].set(title="Original pipeline: action shares (15,018 flows)", ylim=(0, 1))
    axes[0].legend()
    d = pd.read_csv(os.path.join(R, "readme_reproduction_scores.csv.gz"))
    bins = np.linspace(0, 1, 51)
    axes[1].hist(d.risk_score[d.label == 0], bins, color=SERIES[0], alpha=0.75, density=True, label="benign")
    axes[1].hist(d.risk_score[d.label == 1], bins, color=SERIES[1], alpha=0.6, density=True, label="attack")
    for t in (0.3, 0.6):
        axes[1].axvline(t, ls="--", color=INK, lw=1)
    axes[1].set(title=f"Original pipeline risk (min-max IF on mixed traffic), ROC-AUC {rep['roc_auc']:.3f}",
                xlabel="risk score")
    axes[1].legend()
    save(fig, "readme_reproduction.png")


def fig_if_grid(m):
    g = pd.DataFrame(m["isolation_forest_grid"])
    fig, ax = plt.subplots(figsize=(6, 3.6))
    for k, mf in enumerate(sorted(g.max_features.unique())):
        d = g[g.max_features == mf]
        ax.plot(d.max_samples, d.val_roc_auc, "o-", color=SERIES[k], label=f"max_features = {mf}", ms=7)
    ax.set_xscale("log", base=2)
    ax.set(xlabel="max_samples (ψ)", ylabel="validation ROC-AUC", title="Isolation Forest grid (validation split)")
    ax.legend()
    save(fig, "isolation_forest_grid.png")


def fig_simulation():
    path = os.path.join(R, "simulation_summary.csv")
    if not os.path.exists(path):
        return
    s = pd.read_csv(path)
    variants = s.variant.unique().tolist()
    short = ["static\n(original)", "trust\nonly", "adaptive\nthresholds", "full\nself-adaptive"]
    metrics = [("malicious_allowed_rate", "Malicious flows allowed ↓"),
               ("benign_user_flow_denied", "Benign flows denied ↓"),
               ("benign_user_flow_friction", "Benign flows challenged or blocked ↓")]
    fig, axes = plt.subplots(1, 3, figsize=(13, 4))
    for ax, (col, title) in zip(axes, metrics):
        for k, model in enumerate(["isolation_forest", "hybrid_if_hgb"]):
            d = s[s.model == model].set_index("variant").loc[variants]
            x = np.arange(len(variants)) + (k - 0.5) * 0.38
            ax.bar(x, d[f"{col}_mean"], 0.36, yerr=d[f"{col}_std"], color=SERIES[k], label=PRETTY[model],
                   capsize=3, error_kw={"ecolor": INK2, "lw": 1})
            for xi, v in zip(x, d[f"{col}_mean"]):
                ax.text(xi, v + 0.004, f"{v:.1%}", ha="center", fontsize=7, color=INK2)
        ax.set_xticks(np.arange(len(variants)), short, fontsize=8)
        ax.set_title(title)
    axes[1].legend(loc="upper right")
    fig.suptitle("Adaptive-policy simulation: real test flows, simulated entities (mean ± sd over 5 seeds)",
                 color=INK, y=1.02)
    save(fig, "simulation_variants.png")

    tl = pd.read_csv(os.path.join(R, "simulation_timeline_isolation_forest_full.csv.gz"))
    fig, axes = plt.subplots(3, 1, figsize=(12, 9), sharex=True)
    b = (tl.t // 30) * 30
    g = tl.groupby(b)
    axes[0].plot(g.threat.mean().index, g.threat.mean(), color=SERIES[1], label="threat level θ (fast EWMA)")
    axes[0].plot(g.thr_low.mean().index, g.thr_low.mean(), color=SERIES[0], label="τ_low (adaptive)")
    axes[0].plot(g.thr_high.mean().index, g.thr_high.mean(), color=SERIES[6], label="τ_high (adaptive)")
    axes[0].axvspan(1800, 2400, color="#f2a600", alpha=0.12, lw=0)
    axes[0].text(2100, axes[0].get_ylim()[1] * 0.95, "attack surge window", ha="center", color=INK2, fontsize=8)
    axes[0].set(title="Global threat level and adaptive thresholds", ylabel="value")
    axes[0].legend(ncol=3, fontsize=8, loc="lower left")
    for k, ent in enumerate(["user-000", "user-001", "attacker-00", "attacker-01"]):
        e = tl[tl.entity == ent]
        axes[1].plot(e.t, e.trust, color=[SERIES[0], SERIES[2], SERIES[1], SERIES[7]][k], lw=1.5,
                     ls="-" if k < 2 else "--", label=ent)
    axes[1].axhline(0.15, ls=":", color=INK, lw=1)
    axes[1].text(10, 0.17, "quarantine threshold", fontsize=8, color=INK2)
    axes[1].set(title="Per-entity trust (continuous verification)", ylabel="trust T_e", ylim=(0, 1))
    axes[1].legend(ncol=4, fontsize=8, loc="lower left")
    for a, code in zip(ACTIONS, range(3)):
        axes[2].plot(tl.t, (tl.action == code).cumsum(), color=STATUS[a], label=a)
    axes[2].plot(tl.t, (tl.malicious == 1).cumsum(), color=INK2, ls=":", lw=1.5, label="malicious flows (truth)")
    axes[2].set(title="Cumulative decisions", xlabel="simulated time (s)", ylabel="flows")
    axes[2].legend(ncol=4, fontsize=8, loc="upper left")
    save(fig, "simulation_timeline.png")


def fig_dashboard(sc):
    """Test-set version of the original project's 4-panel enforcement dashboard."""
    r = sc["risk_isolation_forest"].to_numpy()
    acts = np.where(r < 0.3, 0, np.where(r <= 0.6, 1, 2))
    fig, ax = plt.subplots(2, 2, figsize=(13, 8))
    ax[0, 0].hist(r, bins=60, color=SERIES[0])
    for t in (0.3, 0.6):
        ax[0, 0].axvline(t, ls="--", color=INK, lw=1)
    ax[0, 0].set_title("Risk score distribution")
    counts = [(acts == i).sum() for i in range(3)]
    ax[0, 1].bar(ACTIONS, counts, color=[STATUS[a] for a in ACTIONS])
    for i, v in enumerate(counts):
        ax[0, 1].text(i, v, f"{v:,} ({v / len(acts):.1%})", ha="center", va="bottom", color=INK2)
    ax[0, 1].set_title("Enforcement action distribution")
    idx = np.arange(0, len(r), 10)
    for i, a in enumerate(ACTIONS):
        sel = idx[acts[idx] == i]
        ax[1, 0].scatter(sel, r[sel], s=3, color=STATUS[a], label=a)
    for t in (0.3, 0.6):
        ax[1, 0].axhline(t, ls="--", color=INK, lw=1)
    ax[1, 0].set(title="Risk score timeline (every 10th flow)", xlabel="flow index")
    ax[1, 0].legend(markerscale=4, ncol=3)
    for i, a in enumerate(ACTIONS):
        ax[1, 1].plot((acts == i).cumsum(), color=STATUS[a], label=a)
    ax[1, 1].legend()
    ax[1, 1].set(title="Cumulative enforcement actions", xlabel="flow index")
    fig.suptitle("Zero-Trust enforcement dashboard: Isolation Forest, official test set", fontsize=13, color=INK)
    save(fig, "zero_trust_dashboard.png")


def fig_latency():
    p = os.path.join(R, "latency.json")
    if not os.path.exists(p):
        return
    L = json.load(open(p))
    items = [("IF engine\n(single flow)", L["isolation_forest"]["single_flow_end_to_end"]),
             ("Hybrid engine\n(single flow)", L["hybrid"]["single_flow_end_to_end"]),
             ("HTTP middleware\n(IF, in-process)", L["http_middleware_isolation_forest"]),
             ("Policy only", L["isolation_forest"]["policy_only"])]
    fig, ax = plt.subplots(figsize=(8, 3.8))
    x = np.arange(len(items))
    for k, q in enumerate(["p50_ms", "p95_ms", "p99_ms"]):
        v = [it[1][q] for it in items]
        ax.bar(x + (k - 1) * 0.26, v, 0.24, color=SERIES[k], label=q.replace("_ms", ""))
        for xi, vv in zip(x, v):
            ax.text(xi + (k - 1) * 0.26, vv * 1.05, f"{vv:.2g}", ha="center", fontsize=7, color=INK2)
    ax.set_yscale("log")
    ax.set_xticks(x, [it[0] for it in items], fontsize=8)
    ax.set(ylabel="milliseconds (log scale)", title=f"Decision latency on CPU ({L['cores']} cores)")
    ax.legend(ncol=3)
    save(fig, "latency.png")


def fig_zero_day():
    p = os.path.join(R, "zero_day.csv")
    if not os.path.exists(p):
        return
    d = pd.read_csv(p)
    models = ["isolation_forest", "hist_gradient_boosting", "max(IF, HGB)"]
    names = {"isolation_forest": "Isolation Forest (benign-only)", "hist_gradient_boosting": "HGB (family unseen)",
             "max(IF, HGB)": "max(IF, HGB)"}
    cats = d[d.model == "hist_gradient_boosting"].sort_values("recall_flag")["held_out"].tolist()
    fig, axes = plt.subplots(1, 2, figsize=(12.5, 4.4), gridspec_kw={"width_ratios": [2.2, 1]})
    x = np.arange(len(cats))
    for k, mname in enumerate(models):
        v = d[d.model == mname].set_index("held_out").loc[cats]
        axes[0].bar(x + (k - 1) * 0.27, v.recall_flag, 0.25, color=SERIES[k], label=names[mname])
        axes[1].bar(x + (k - 1) * 0.27, v.benign_fpr_flag, 0.25, color=SERIES[k])
    axes[0].set_xticks(x, cats, rotation=30, ha="right")
    axes[1].set_xticks(x, cats, rotation=30, ha="right", fontsize=7)
    axes[0].set(ylim=(0, 1.05), ylabel="recall on held-out family (risk ≥ 0.3)",
                title="Zero-day test: attack family removed from training")
    axes[1].set(ylim=(0, 1.05), title="Benign FPR (risk ≥ 0.3)")
    axes[0].set_ylim(0, 1.2)
    axes[0].set_yticks(np.linspace(0, 1, 6))
    axes[0].legend(loc="upper left", ncol=3, fontsize=8)
    save(fig, "zero_day.png")


def main():
    m = json.load(open(os.path.join(R, "metrics.json")))
    sc = pd.read_csv(os.path.join(R, "test_risk_scores.csv.gz"))
    fig_architecture()
    fig_detectors(m, sc)
    fig_risk_dist(sc)
    fig_action_matrix(m)
    fig_per_category(m)
    fig_readme(m)
    fig_if_grid(m)
    fig_dashboard(sc)
    fig_simulation()
    fig_latency()
    fig_zero_day()


if __name__ == "__main__":
    sys.exit(main())
