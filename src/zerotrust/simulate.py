"""Adaptive-behaviour simulation.

REAL flows, SIMULATED entities and timeline. UNSW-NB15 flows carry no stable user / host
identity, so to exercise per-entity continuous verification we assign real test-set flows
to simulated entities on a simulated one-hour timeline:

* benign users emit only benign test flows (Poisson arrivals);
* attackers behave benignly first, then switch to attack flows of one category
  (a compromised host / insider that starts an attack campaign); a campaign
  "surge" window in the middle activates most attackers at once;
* step-up authentication outcome (an assumption, not data): benign users pass
  with probability ``p_pass_benign``, attackers with ``p_pass_attacker``
  (e.g. an attacker holding stolen credentials but not the second factor).

The per-flow risk scores come from the trained Level-1 model; only the grouping,
timing and step-up outcomes are simulated.
"""
from __future__ import annotations

from dataclasses import dataclass

import numpy as np
import pandas as pd

from .policy import ZeroTrustPolicy

ACTION_CODE = {"ALLOW": 0, "CHALLENGE": 1, "BLOCK": 2}


@dataclass
class SimConfig:
    duration: float = 3600.0
    n_benign: int = 300
    n_attackers: int = 30
    benign_rate: float = 1 / 20.0     # flows per second per benign user
    attack_rate: float = 1 / 5.0      # flows per second per active attacker
    surge: tuple = (1800.0, 2400.0)   # most attackers start inside this window
    surge_fraction: float = 0.7
    p_pass_benign: float = 0.95
    p_pass_attacker: float = 0.05
    seed: int = 0


def build_events(risk: np.ndarray, labels: np.ndarray, cats: np.ndarray, cfg: SimConfig) -> pd.DataFrame:
    rng = np.random.default_rng(cfg.seed)
    benign_idx = np.where(labels == 0)[0]
    attack_cats = [c for c in np.unique(cats[labels == 1])]
    rows = []
    for u in range(cfg.n_benign):
        n = rng.poisson(cfg.benign_rate * cfg.duration)
        ts = np.sort(rng.uniform(0, cfg.duration, n))
        idx = rng.choice(benign_idx, n)
        rows.append(pd.DataFrame({"t": ts, "entity": f"user-{u:03d}", "role": "benign", "flow": idx}))
    for a in range(cfg.n_attackers):
        if rng.random() < cfg.surge_fraction:
            start = rng.uniform(*cfg.surge)
        else:
            start = rng.uniform(300, cfg.duration - 300)
        cat = attack_cats[a % len(attack_cats)]
        pool = np.where(cats == cat)[0]
        nb = rng.poisson(cfg.benign_rate * start)
        tb = np.sort(rng.uniform(0, start, nb))
        na = rng.poisson(cfg.attack_rate * (cfg.duration - start))
        ta = np.sort(rng.uniform(start, cfg.duration, na))
        rows.append(pd.DataFrame({"t": tb, "entity": f"attacker-{a:02d}", "role": "attacker-benign-phase",
                                  "flow": rng.choice(benign_idx, nb)}))
        rows.append(pd.DataFrame({"t": ta, "entity": f"attacker-{a:02d}", "role": "attacker",
                                  "flow": rng.choice(pool, na), "attack_cat": cat, "attack_start": start}))
    ev = pd.concat(rows, ignore_index=True).sort_values("t", kind="stable").reset_index(drop=True)
    ev["risk"] = risk[ev["flow"].to_numpy()]
    ev["malicious"] = labels[ev["flow"].to_numpy()].astype(int)
    return ev


def run_policy(events: pd.DataFrame, config: dict, adaptive: bool, use_trust: bool, cfg: SimConfig) -> pd.DataFrame:
    pol = ZeroTrustPolicy(config, adaptive=adaptive, use_trust=use_trust)
    rng = np.random.default_rng(cfg.seed + 1)
    out = np.zeros((len(events), 6))
    is_att = (events["role"] == "attacker").to_numpy()  # compromised only after attack start
    for i, (t, ent, r) in enumerate(zip(events["t"].to_numpy(), events["entity"].to_numpy(), events["risk"].to_numpy())):
        d = pol.decide(ent, r, now=t)
        a = ACTION_CODE[d.action]
        allowed = a == 0
        if a == 1:
            p = cfg.p_pass_attacker if is_att[i] else cfg.p_pass_benign
            passed = rng.random() < p
            pol.report_challenge(ent, passed, now=t)
            allowed = passed
        lo, hi = pol.thresholds()
        out[i] = (a, allowed, d.trust_after, lo, hi, pol.theta)
    res = events.copy()
    res["action"], res["allowed"] = out[:, 0].astype(int), out[:, 1].astype(bool)
    res["trust"], res["thr_low"], res["thr_high"], res["threat"] = out[:, 2], out[:, 3], out[:, 4], out[:, 5]
    res.attrs["entities"] = {k: (v.quarantines, v.first_quarantine) for k, v in pol.entities.items()}
    return res


def summarise(res: pd.DataFrame) -> dict:
    mal = res["malicious"] == 1
    ben_users = res["role"] == "benign"
    att = res[res["role"] == "attacker"]
    ttd, leaked_after = [], []
    for ent, g in att.groupby("entity"):
        denied = g[~g["allowed"]]
        if len(denied):
            ttd.append(float(denied["t"].iloc[0] - g["attack_start"].iloc[0]))
        else:
            ttd.append(float("nan"))
    ben = res[ben_users]
    ben_denied_users = ben.groupby("entity")["action"].apply(lambda a: (a == 2).any())
    ents = res.attrs.get("entities", {})
    starts = att.groupby("entity")["attack_start"].first()
    ttq = [ents[e][1] - st if ents.get(e, (0, None))[1] is not None else float("nan") for e, st in starts.items()]
    ttq = np.array([max(0.0, x) if not np.isnan(x) else x for x in ttq])
    ben_ids = res.loc[ben_users, "entity"].unique()
    return {
        "attackers_quarantined": float(np.mean(~np.isnan(ttq))) if len(ttq) else 0.0,
        "median_time_to_quarantine_s": float(np.nanmedian(ttq)) if np.any(~np.isnan(ttq)) else None,
        "benign_users_quarantined": float(np.mean([ents.get(e, (0, None))[0] > 0 for e in ben_ids])),
        "attack_flows_allowed_after_start": float(att["allowed"].mean()) if len(att) else 0.0,
        "flows": int(len(res)),
        "malicious_flows": int(mal.sum()),
        "malicious_allowed_rate": float(res.loc[mal, "allowed"].mean()),
        "benign_user_flow_friction": float((ben["action"] >= 1).mean()),
        "benign_user_flow_denied": float((~ben["allowed"]).mean()),
        "benign_users_ever_blocked": float(ben_denied_users.mean()),
        "attackers_detected": float(np.mean(~np.isnan(ttd))),
        "median_time_to_first_denial_s": float(np.nanmedian(ttd)) if np.any(~np.isnan(ttd)) else None,
        "mean_time_to_first_denial_s": float(np.nanmean(ttd)) if np.any(~np.isnan(ttd)) else None,
    }


VARIANTS = {
    "static (per-flow, original)": dict(adaptive=False, use_trust=False),
    "trust only": dict(adaptive=False, use_trust=True),
    "adaptive thresholds only": dict(adaptive=True, use_trust=False),
    "full self-adaptive (trust + adaptive)": dict(adaptive=True, use_trust=True),
}
