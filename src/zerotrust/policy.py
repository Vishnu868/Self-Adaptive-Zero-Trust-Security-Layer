"""Level 2: continuous trust scoring + self-adaptive zero-trust policy enforcement.

Notation (per entity e, flow t, flow risk r_t from Level 1):

  idle decay      T_e <- T0 + (T_e - T0) * exp(-dt / tau)
  effective risk  r_eff = w * r_t + (1 - w) * (1 - T_e)
  trust update    T_e <- (1 - alpha) * T_e + alpha * (1 - r_t)
  threat level    theta  <- (1 - beta)  * theta  + beta  * 1[r_t >= tau_low]   (fast EWMA)
  baseline        theta0 <- (1 - beta0) * theta0 + beta0 * 1[r_t >= tau_low]   (slow EWMA)
  warm-up         for the first N flows theta0 = running mean of the alert indicator, delta = 0
                  (the layer self-calibrates its "normal" alert rate on the traffic it protects)
  threshold shift delta = min(delta_max, kappa * max(0, theta - theta0))
                  tau_low' = tau_low - delta,  tau_high' = tau_high - delta
  action          ALLOW if r_eff < tau_low';  CHALLENGE if r_eff <= tau_high';  else BLOCK
  step-up result  pass: T_e <- T_e + g * (1 - T_e)      fail: T_e <- f * T_e
  quarantine      T_e < T_q  -> every request is BLOCKed for Q seconds
"""
from __future__ import annotations

import json
import math
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

LEVELS = ("LOW", "MEDIUM", "HIGH")

REASONS = {
    "LOW": "Behaviour consistent with normal traffic baseline",
    "MEDIUM": "Suspicious behaviour pattern based on risk score",
    "HIGH": "Strong deviation from baseline - likely attack behaviour",
    "QUARANTINE": "Entity quarantined after failed verification / low trust",
}


def load_config(path: str = "config/policies.json") -> dict:
    with open(path) as f:
        return json.load(f)


@dataclass
class EntityState:
    trust: float
    last_seen: float
    flows: int = 0
    challenges: int = 0
    failures: int = 0
    quarantined_until: float = 0.0
    quarantines: int = 0
    first_quarantine: float | None = None


@dataclass
class Decision:
    flow_id: int | str
    entity_id: str
    risk_score: float
    effective_risk: float
    trust_before: float
    trust_after: float
    trust_level: str
    action: str
    description: str
    response_code: int
    thresholds: dict
    reason: str
    timestamp: str
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


class ZeroTrustPolicy:
    """Thread-safe policy engine holding per-entity trust and the global threat level."""

    def __init__(self, config: dict, adaptive: bool | None = None, use_trust: bool = True):
        self.cfg = config
        self.low0 = float(config["thresholds"]["low"])
        self.high0 = float(config["thresholds"]["high"])
        self.policies = config["policies"]
        t = config.get("trust", {})
        self.T0 = t.get("initial", 0.7)
        self.alpha = t.get("alpha", 0.2)
        self.w = t.get("flow_weight", 0.7) if use_trust else 1.0
        self.tau = t.get("idle_tau_seconds", 600)
        self.gain = t.get("challenge_pass_gain", 0.5)
        self.fail = t.get("challenge_fail_factor", 0.3)
        self.Tq = t.get("quarantine_trust", 0.2) if use_trust else -1.0
        self.Q = t.get("quarantine_seconds", 300)
        a = config.get("adaptive", {})
        self.adaptive = a.get("enabled", True) if adaptive is None else adaptive
        self.beta = a.get("beta", 0.02)
        self.theta0 = a.get("baseline_alert_rate", 0.1)
        self.beta0 = a.get("baseline_beta", 3e-5)
        self.warmup = int(a.get("warmup_flows", 0))
        self.n_seen = 0
        self.kappa = a.get("kappa", 0.5)
        self.max_shift = a.get("max_shift", 0.15)
        self.use_trust = use_trust
        self.theta = self.theta0
        self.entities: dict[str, EntityState] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ helpers
    def thresholds(self) -> tuple[float, float]:
        if not self.adaptive or self.n_seen < self.warmup:
            return self.low0, self.high0
        shift = min(self.max_shift, self.kappa * max(0.0, self.theta - self.theta0))
        return self.low0 - shift, self.high0 - shift

    def _entity(self, eid: str, now: float) -> EntityState:
        st = self.entities.get(eid)
        if st is None:
            st = self.entities[eid] = EntityState(trust=self.T0, last_seen=now)
        elif self.use_trust:
            dt = max(0.0, now - st.last_seen)
            st.trust = self.T0 + (st.trust - self.T0) * math.exp(-dt / self.tau)
        return st

    @staticmethod
    def _level(r: float, lo: float, hi: float) -> str:
        return "LOW" if r < lo else ("MEDIUM" if r <= hi else "HIGH")

    # ------------------------------------------------------------------ main API
    def decide(self, entity_id: str, risk: float, flow_id=0, metadata: dict | None = None,
               now: float | None = None) -> Decision:
        now = time.time() if now is None else now
        risk = float(min(1.0, max(0.0, risk)))
        with self._lock:
            st = self._entity(entity_id, now)
            lo, hi = self.thresholds()
            t_before = st.trust
            r_eff = self.w * risk + (1.0 - self.w) * (1.0 - st.trust)
            if self.use_trust and now < st.quarantined_until:
                level, reason = "HIGH", REASONS["QUARANTINE"]
            else:
                level = self._level(r_eff, lo, hi)
                reason = REASONS[level]
            # continuous verification: every flow updates trust and the threat level
            if self.use_trust:
                st.trust = (1 - self.alpha) * st.trust + self.alpha * (1 - risk)
                if level == "HIGH":
                    st.trust = min(st.trust, t_before)  # a blocked flow never raises trust
                if st.trust < self.Tq and now >= st.quarantined_until:
                    st.quarantined_until = now + self.Q
                    st.quarantines += 1
                    if st.first_quarantine is None:
                        st.first_quarantine = now
            st.flows += 1
            st.last_seen = now
            if level == "MEDIUM":
                st.challenges += 1
            alert = float(risk >= self.low0)
            self.n_seen += 1
            if self.n_seen <= self.warmup:  # self-calibration of the baseline alert rate
                self.theta0 += (alert - self.theta0) / self.n_seen
                self.theta = self.theta0
            else:
                self.theta = (1 - self.beta) * self.theta + self.beta * alert
                self.theta0 = (1 - self.beta0) * self.theta0 + self.beta0 * alert
            pol = self.policies[level]
            return Decision(
                flow_id=flow_id, entity_id=entity_id, risk_score=round(risk, 4),
                effective_risk=round(r_eff, 4), trust_before=round(t_before, 4),
                trust_after=round(st.trust, 4), trust_level=level, action=pol["action"],
                description=pol["description"], response_code=int(pol["response_code"]),
                thresholds={"low": round(lo, 4), "high": round(hi, 4), "threat_level": round(self.theta, 4),
                            "baseline": round(self.theta0, 4)},
                reason=reason, timestamp=datetime.fromtimestamp(now, timezone.utc).isoformat(timespec="seconds"),
                metadata=metadata or {},
            )

    def report_challenge(self, entity_id: str, passed: bool, now: float | None = None) -> float:
        """Feed back the outcome of step-up authentication; returns the new trust."""
        now = time.time() if now is None else now
        with self._lock:
            st = self._entity(entity_id, now)
            if not self.use_trust:
                return st.trust
            if passed:
                st.trust += self.gain * (1.0 - st.trust)
                st.failures = 0
            else:
                st.trust *= self.fail
                st.failures += 1
                if st.trust < self.Tq:
                    st.quarantined_until = now + self.Q
                    st.quarantines += 1
                    if st.first_quarantine is None:
                        st.first_quarantine = now
            st.last_seen = now
            return st.trust

    def entity_summary(self, entity_id: str) -> dict | None:
        st = self.entities.get(entity_id)
        return None if st is None else asdict(st)
