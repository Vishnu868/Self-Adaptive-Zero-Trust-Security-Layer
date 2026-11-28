"""Feature engineering for flow metadata (no payload features).

Pipeline (fitted on training data only):
  1. numeric features  -> signed log1p  x' = sign(x) * log(1 + |x|)   (heavy-tailed byte/packet counts)
                        -> StandardScaler  z = (x' - mu) / sigma
  2. categorical       -> one-hot over the top-k most frequent values per column, the rest -> "other"
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.preprocessing import StandardScaler

from .data import CATEGORICAL, feature_columns


class FlowFeaturizer(BaseEstimator, TransformerMixin):
    def __init__(self, top_k: int = 8, log_transform: bool = True):
        self.top_k = top_k
        self.log_transform = log_transform

    # -- fitting --------------------------------------------------------------
    def fit(self, df: pd.DataFrame, y=None):
        cols = feature_columns(df)
        self.categorical_ = [c for c in CATEGORICAL if c in cols]
        self.numeric_ = [c for c in cols if c not in self.categorical_]
        self.vocab_ = {c: df[c].value_counts().index[: self.top_k].tolist() for c in self.categorical_}
        num = self._numeric(df)
        self.medians_ = np.nanmedian(num, axis=0)
        self.scaler_ = StandardScaler().fit(self._impute(num))
        self.feature_names_ = list(self.numeric_) + [
            f"{c}={v}" for c in self.categorical_ for v in self.vocab_[c] + ["other"]
        ]
        return self

    # -- transforming -----------------------------------------------------------
    def _numeric(self, df: pd.DataFrame) -> np.ndarray:
        x = df.reindex(columns=self.numeric_).apply(pd.to_numeric, errors="coerce").to_numpy(dtype=float)
        if self.log_transform:
            x = np.sign(x) * np.log1p(np.abs(x))
        return x

    def _impute(self, x: np.ndarray) -> np.ndarray:
        bad = ~np.isfinite(x)
        if bad.any():
            x = x.copy()
            x[bad] = np.take(self.medians_, np.where(bad)[1])
        return x

    def _onehot(self, df: pd.DataFrame) -> np.ndarray:
        blocks = []
        for c in self.categorical_:
            vocab = self.vocab_[c]
            vals = df[c].astype(str).to_numpy() if c in df.columns else np.array(["other"] * len(df))
            m = np.zeros((len(df), len(vocab) + 1), dtype=float)
            idx = {v: i for i, v in enumerate(vocab)}
            for r, v in enumerate(vals):
                m[r, idx.get(v, len(vocab))] = 1.0
            blocks.append(m)
        return np.hstack(blocks) if blocks else np.zeros((len(df), 0))

    def transform(self, df: pd.DataFrame) -> np.ndarray:
        num = self.scaler_.transform(self._impute(self._numeric(df)))
        num = np.clip(num, -20, 20)  # guard against extreme unseen values
        return np.hstack([num, self._onehot(df)]).astype(np.float32)

    def transform_record(self, record: dict) -> np.ndarray:
        """Featurise one flow given as a dict without pandas (low-latency online path).

        Produces exactly the same vector as ``transform(pd.DataFrame([record]))``.
        """
        def num(v):
            try:
                return float(v)
            except (TypeError, ValueError):
                return np.nan
        x = np.array([num(record.get(c)) for c in self.numeric_], dtype=float)
        if self.log_transform:
            x = np.sign(x) * np.log1p(np.abs(x))
        bad = ~np.isfinite(x)
        x[bad] = self.medians_[bad]
        x = np.clip((x - self.scaler_.mean_) / self.scaler_.scale_, -20, 20)
        parts = [x]
        for c in self.categorical_:
            vocab = self.vocab_[c]
            oh = np.zeros(len(vocab) + 1)
            v = str(record.get(c, "other")).strip()
            oh[vocab.index(v) if v in vocab else len(vocab)] = 1.0
            parts.append(oh)
        return np.concatenate(parts).astype(np.float32)[None, :]
