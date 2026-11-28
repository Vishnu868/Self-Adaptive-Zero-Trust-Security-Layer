import numpy as np
import pytest
from sklearn.metrics import roc_auc_score

from zerotrust.data import labels
from zerotrust.features import FlowFeaturizer
from zerotrust.models import (ANOMALY_DETECTORS, SUPERVISED_DETECTORS, CompiledForest,
                              IsolationForestDetector)
from zerotrust.risk import MinMaxRisk, PlattRisk, StackedFusion, threshold_actions


@pytest.fixture
def xy(synth):
    fz = FlowFeaturizer().fit(synth)
    return fz.transform(synth), labels(synth)


@pytest.mark.parametrize("cls", ANOMALY_DETECTORS + SUPERVISED_DETECTORS)
def test_detectors_separate_synthetic_attacks(cls, xy):
    X, y = xy
    det = cls()
    if hasattr(det, "max_train"):
        det.max_train = 500
    det.fit(X, y)
    s = det.score(X)
    assert s.shape == (len(X),) and np.isfinite(s).all()
    assert roc_auc_score(y, s) > 0.75, det.name


def test_compiled_forest_matches_sklearn(xy):
    X, y = xy
    det = IsolationForestDetector(n_estimators=50, max_samples=256).fit(X, y)
    det.model.set_params()  # untouched
    ref = det.model.score_samples(X)
    assert np.allclose(CompiledForest(det.model).score_samples(X), ref, atol=1e-12)


def test_compiled_forest_with_feature_subsampling(xy):
    X, y = xy
    det = IsolationForestDetector(n_estimators=30, max_samples=128)
    det.model.set_params(max_features=0.5)
    det.fit(X, y)
    assert np.allclose(det.compiled.score_samples(X), det.model.score_samples(X), atol=1e-12)


def test_risk_mappings_are_bounded_and_monotone():
    rng = np.random.default_rng(0)
    s = np.r_[rng.normal(0, 1, 500), rng.normal(3, 1, 500)]
    y = np.r_[np.zeros(500), np.ones(500)]
    for cal in (MinMaxRisk().fit(s), PlattRisk().fit(s, y)):
        r = cal.transform(np.sort(s))
        assert (r >= 0).all() and (r <= 1).all() and (np.diff(r) >= -1e-12).all()
    assert MinMaxRisk().fit(s).transform([s.max() + 10])[0] == 1.0


def test_balanced_platt_is_prior_independent():
    rng = np.random.default_rng(1)
    s_b, s_a = rng.normal(0, 1, 4000), rng.normal(2, 1, 4000)
    r1 = PlattRisk().fit(np.r_[s_b, s_a[:400]], np.r_[np.zeros(4000), np.ones(400)]).transform([1.0])[0]
    r2 = PlattRisk().fit(np.r_[s_b[:400], s_a], np.r_[np.zeros(400), np.ones(4000)]).transform([1.0])[0]
    assert abs(r1 - 0.5) < 0.08 and abs(r2 - 0.5) < 0.08  # midpoint between classes -> ~0.5


def test_stacked_fusion_and_thresholds():
    rng = np.random.default_rng(2)
    y = rng.integers(0, 2, 600)
    R = np.column_stack([np.clip(0.3 * y + rng.random(600) * 0.7, 0, 1), np.clip(0.5 * y + rng.random(600) * 0.5, 0, 1)])
    f = StackedFusion().fit(R, y)
    assert roc_auc_score(y, f.transform(R)) >= roc_auc_score(y, R[:, 0])
    assert threshold_actions([0.1, 0.3, 0.6, 0.61]).tolist() == [0, 1, 1, 2]
