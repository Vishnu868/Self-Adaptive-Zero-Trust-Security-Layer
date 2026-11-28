import numpy as np

from zerotrust.data import PAYLOAD_DERIVED, feature_columns
from zerotrust.features import FlowFeaturizer


def test_payload_and_label_columns_excluded(synth):
    cols = feature_columns(synth)
    for c in PAYLOAD_DERIVED + ["label", "attack_cat", "id"]:
        assert c not in cols


def test_featurizer_shapes_and_scaling(synth):
    fz = FlowFeaturizer(top_k=3).fit(synth)
    X = fz.transform(synth)
    assert X.shape == (len(synth), len(fz.feature_names_))
    num = X[:, : len(fz.numeric_)]
    assert np.allclose(num.mean(0), 0, atol=1e-4) and np.allclose(num.std(0), 1, atol=1e-2)
    onehot = X[:, len(fz.numeric_):]
    assert np.allclose(onehot.sum(1), len(fz.categorical_))  # exactly one hot per categorical


def test_transform_record_matches_batch(synth):
    fz = FlowFeaturizer().fit(synth)
    X = fz.transform(synth.head(20))
    recs = synth.head(20).to_dict("records")
    Xr = np.vstack([fz.transform_record(r) for r in recs])
    assert np.allclose(X, Xr, atol=1e-6)


def test_unseen_category_and_missing_values(synth):
    fz = FlowFeaturizer().fit(synth)
    rec = {"proto": "never-seen", "dur": "not-a-number"}  # most fields missing
    x = fz.transform_record(rec)
    assert np.isfinite(x).all()
