"""Level-1 detectors.

Every detector exposes ``fit(X, y)`` and ``score(X)``, where a larger score means
"more likely malicious". Heavy-tailed scores are returned on a log scale and supervised
models return log-odds, so that a 1-D logistic (Platt) calibration fits them well; both are
monotone transforms and leave ROC-AUC unchanged. Unsupervised (anomaly) detectors are fitted on benign
training flows only, which models a zero-trust *known-good baseline*;
supervised baselines see both classes.
"""
from __future__ import annotations

import numpy as np
from sklearn.covariance import LedoitWolf
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest, RandomForestClassifier
from sklearn.kernel_approximation import Nystroem
from sklearn.linear_model import LogisticRegression, SGDOneClassSVM
from sklearn.neighbors import LocalOutlierFactor
from sklearn.neural_network import MLPRegressor
from sklearn.pipeline import make_pipeline


class Detector:
    name = "base"
    supervised = False

    def fit(self, X, y=None):
        raise NotImplementedError

    def score(self, X) -> np.ndarray:
        raise NotImplementedError


def _benign(X, y, max_n=None, seed=0):
    Xb = X if y is None else X[np.asarray(y) == 0]
    if max_n and len(Xb) > max_n:
        Xb = Xb[np.random.default_rng(seed).choice(len(Xb), max_n, replace=False)]
    return Xb


# ----------------------------------------------------------------- anomaly detectors
class CompiledForest:
    """Vectorised re-implementation of ``IsolationForest.score_samples`` for low-latency scoring.

    All isolation trees are packed into flat node arrays; a batch of flows descends every tree
    simultaneously (one numpy step per tree level, depth <= ceil(log2(max_samples))). Each leaf
    stores  h(leaf) = depth(leaf) + c(n_leaf) - 1, so  s(x) = 2^{-sum_t h_t(x) / (T * c(psi))}.
    Numerically identical to scikit-learn (checked in tests/test_models.py).
    """

    def __init__(self, forest: IsolationForest):
        from sklearn.ensemble._iforest import _average_path_length
        lefts, rights, feats, thrs, vals, roots, off = [], [], [], [], [], [], 0
        for t, est in enumerate(forest.estimators_):
            tr = est.tree_
            fmap = np.asarray(forest.estimators_features_[t])
            leaf = tr.children_left == -1
            lefts.append(np.where(leaf, -1, tr.children_left + off))
            rights.append(np.where(leaf, -1, tr.children_right + off))
            feats.append(np.where(leaf, 0, fmap[np.maximum(tr.feature, 0)]))
            thrs.append(tr.threshold)
            vals.append(forest._decision_path_lengths[t] + forest._average_path_length_per_tree[t] - 1.0)
            roots.append(off)
            off += tr.node_count
        self.left, self.right = np.concatenate(lefts), np.concatenate(rights)
        self.feat, self.thr, self.val = np.concatenate(feats), np.concatenate(thrs), np.concatenate(vals)
        self.is_leaf = self.left == -1
        self.roots = np.asarray(roots)
        self.denom = len(forest.estimators_) * float(_average_path_length([forest._max_samples])[0])

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float32)
        node = np.broadcast_to(self.roots, (len(X), len(self.roots))).copy()
        active = ~self.is_leaf[node]
        while active.any():
            n = node[active]
            go_left = X[np.nonzero(active)[0], self.feat[n]] <= self.thr[n]
            node[active] = np.where(go_left, self.left[n], self.right[n])
            active = ~self.is_leaf[node]
        depth = self.val[node].sum(axis=1)
        return -(2.0 ** (-depth / self.denom))


class IsolationForestDetector(Detector):
    """Liu et al. (2008): anomaly score s(x) = 2^{-E[h(x)] / c(n)}; we return -score_samples."""
    name = "isolation_forest"

    def __init__(self, n_estimators=300, max_samples=256, benign_only=True, seed=42):
        self.benign_only = benign_only
        self.model = IsolationForest(n_estimators=n_estimators, max_samples=max_samples,
                                     contamination="auto", random_state=seed, n_jobs=-1)

    def fit(self, X, y=None):
        self.model.fit(_benign(X, y) if self.benign_only else X)
        self.compiled = CompiledForest(self.model)
        return self

    def score(self, X):
        compiled = getattr(self, "compiled", None)
        if compiled is not None and len(X) <= 512:  # low-latency path for online decisions
            return -compiled.score_samples(X)
        return -self.model.score_samples(X)


class MahalanobisDetector(Detector):
    """Distance to the benign centroid under a shrunk (Ledoit-Wolf) covariance."""
    name = "mahalanobis"

    def fit(self, X, y=None):
        self.model = LedoitWolf().fit(_benign(X, y))
        return self

    def score(self, X):
        return 0.5 * np.log(self.model.mahalanobis(X) + 1e-9)  # log of the distance


class OneClassSVMDetector(Detector):
    """RBF one-class SVM, approximated with Nystroem features + SGD for CPU scalability."""
    name = "one_class_svm"

    def __init__(self, n_components=300, nu=0.05, seed=42):
        self.model = make_pipeline(Nystroem(gamma=0.05, n_components=n_components, random_state=seed),
                                   SGDOneClassSVM(nu=nu, random_state=seed))

    def fit(self, X, y=None):
        self.model.fit(_benign(X, y))
        return self

    def score(self, X):
        return -self.model.decision_function(X)


class LOFDetector(Detector):
    """Local Outlier Factor in novelty mode, fitted on a benign subset (O(n^2) memory otherwise)."""
    name = "lof"

    def __init__(self, n_neighbors=20, max_train=20000, seed=42):
        self.max_train, self.seed = max_train, seed
        self.model = LocalOutlierFactor(n_neighbors=n_neighbors, novelty=True, n_jobs=-1)

    def fit(self, X, y=None):
        self.model.fit(_benign(X, y, self.max_train, self.seed))
        return self

    def score(self, X):
        return np.log(-self.model.score_samples(X))


class AutoencoderDetector(Detector):
    """Under-complete MLP autoencoder (d -> 32 -> 8 -> 32 -> d); score = reconstruction MSE."""
    name = "autoencoder"

    def __init__(self, hidden=(32, 8, 32), max_iter=150, seed=42):
        self.model = MLPRegressor(hidden_layer_sizes=hidden, activation="relu", max_iter=max_iter,
                                  early_stopping=True, random_state=seed, batch_size=512)

    def fit(self, X, y=None):
        Xb = _benign(X, y)
        self.model.fit(Xb, Xb)
        return self

    def score(self, X):
        return np.log(np.mean((self.model.predict(X) - X) ** 2, axis=1) + 1e-9)


# ----------------------------------------------------------------- supervised baselines
class _SupervisedDetector(Detector):
    supervised = True

    def fit(self, X, y=None):
        self.model.fit(X, y)
        return self

    def predict_proba(self, X):
        return self.model.predict_proba(X)[:, 1]

    def score(self, X):
        p = np.clip(self.predict_proba(X), 1e-6, 1 - 1e-6)
        return np.log(p / (1 - p))


class LogisticDetector(_SupervisedDetector):
    name = "logistic_regression"

    def __init__(self, seed=42):
        self.model = LogisticRegression(max_iter=2000, C=1.0, random_state=seed)


class RandomForestDetector(_SupervisedDetector):
    name = "random_forest"

    def __init__(self, seed=42):
        self.model = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, n_jobs=-1, random_state=seed)


class GradientBoostingDetector(_SupervisedDetector):
    name = "hist_gradient_boosting"

    def __init__(self, seed=42):
        self.model = HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1, random_state=seed)


ANOMALY_DETECTORS = [IsolationForestDetector, MahalanobisDetector, OneClassSVMDetector,
                     LOFDetector, AutoencoderDetector]
SUPERVISED_DETECTORS = [LogisticDetector, RandomForestDetector, GradientBoostingDetector]
