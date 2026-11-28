import copy

from zerotrust.policy import ZeroTrustPolicy


def test_static_thresholds_match_readme(config):
    p = ZeroTrustPolicy(config, adaptive=False, use_trust=False)
    assert p.decide("a", 0.1, now=0).action == "ALLOW"
    assert p.decide("a", 0.45, now=1).action == "CHALLENGE"
    d = p.decide("a", 0.9, now=2)
    assert d.action == "BLOCK" and d.response_code == 403


def test_decision_record_fields(config):
    d = ZeroTrustPolicy(config).decide("e", 0.47, flow_id=1042, metadata={"dur": 0.82}, now=0).to_dict()
    for k in ("flow_id", "risk_score", "trust_level", "action", "description", "response_code",
              "timestamp", "reason", "metadata", "effective_risk", "trust_before", "trust_after", "thresholds"):
        assert k in d


def test_trust_drops_under_attack_and_quarantines(config):
    p = ZeroTrustPolicy(config, adaptive=False)
    trusts = [p.decide("bad", 0.95, now=t).trust_after for t in range(15)]
    assert all(b <= a for a, b in zip(trusts, trusts[1:]))
    # once quarantined even a low-risk flow is blocked
    d = p.decide("bad", 0.01, now=16)
    assert d.action == "BLOCK" and "quarantine" in d.reason.lower()
    # quarantine expires and trust decays back toward the prior over idle time
    later = p.decide("bad", 0.01, now=16 + config["trust"]["quarantine_seconds"] + 3600)
    assert later.action != "BLOCK"


def test_trusted_entity_gets_lower_effective_risk(config):
    p = ZeroTrustPolicy(config, adaptive=False)
    for t in range(30):
        p.decide("good", 0.05, now=t)
    d_good = p.decide("good", 0.35, now=31)
    d_new = p.decide("new", 0.35, now=31)
    assert d_good.effective_risk < d_new.effective_risk


def test_step_up_feedback(config):
    p = ZeroTrustPolicy(config, adaptive=False)
    t0 = p.decide("u", 0.4, now=0).trust_after
    assert p.report_challenge("u", True, now=1) > t0
    t = p.report_challenge("u", False, now=2)
    for i in range(5):
        t = p.report_challenge("u", False, now=3 + i)
    assert t < config["trust"]["quarantine_trust"]
    assert p.decide("u", 0.0, now=10).action == "BLOCK"


def test_adaptive_thresholds_tighten_in_surge_and_are_bounded(config):
    cfg = copy.deepcopy(config)
    cfg["adaptive"]["warmup_flows"] = 200
    p = ZeroTrustPolicy(cfg, adaptive=True, use_trust=False)
    lo0, hi0 = p.thresholds()
    for t in range(200):  # warm-up on calm traffic: baseline alert rate ~ 0
        p.decide(f"w{t}", 0.05, now=t)
    assert p.thresholds() == (lo0, hi0) and p.theta0 < 0.01
    for t in range(600):
        p.decide(f"x{t}", 0.9, now=200 + t)  # surge of alerts
    lo, hi = p.thresholds()
    assert lo < lo0 and hi < hi0
    assert lo0 - lo <= cfg["adaptive"]["max_shift"] + 1e-9
    off = ZeroTrustPolicy(cfg, adaptive=False)
    for t in range(300):
        off.decide(f"x{t}", 0.9, now=t)
    assert off.thresholds() == (cfg["thresholds"]["low"], cfg["thresholds"]["high"])
