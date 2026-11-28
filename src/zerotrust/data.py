"""Loading UNSW-NB15 and building leak-free train / validation / test splits."""
from __future__ import annotations

import os
from dataclasses import dataclass

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

TRAIN_FILE = "UNSW_NB15_training-set.csv"
TEST_FILE = "UNSW_NB15_testing-set.csv"
LABEL = "label"
CATEGORY = "attack_cat"

# Columns that are identifiers or targets, never model inputs.
NON_FEATURES = ["id", LABEL, CATEGORY]

# Columns that can only be computed by reading application payloads (HTTP / FTP
# deep packet inspection). They are unavailable when traffic is TLS-encrypted,
# so the metadata-only design of this project excludes them.
PAYLOAD_DERIVED = ["trans_depth", "response_body_len", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd"]

CATEGORICAL = ["proto", "service", "state"]


def load_csv(path: str) -> pd.DataFrame:
    df = pd.read_csv(path, low_memory=False)
    df.columns = [c.strip().lstrip("﻿") for c in df.columns]
    for c in CATEGORICAL + [CATEGORY]:
        if c in df.columns:
            df[c] = df[c].astype(str).str.strip()
    if CATEGORY in df.columns:
        df[CATEGORY] = df[CATEGORY].replace({"": "Normal", "nan": "Normal"})
    return df


@dataclass
class Splits:
    train: pd.DataFrame  # model fitting (80 % of the official training partition)
    val: pd.DataFrame    # calibration + threshold / hyper-parameter selection (20 %)
    test: pd.DataFrame   # official UNSW-NB15 testing partition, touched only for final numbers


def load_splits(data_dir: str = "data", val_size: float = 0.2, seed: int = 42,
                max_train: int | None = None) -> Splits:
    """Official train file -> stratified train/val; official test file -> held-out test.

    ``max_train`` optionally subsamples the training part (stratified) for quick runs.
    """
    full = load_csv(os.path.join(data_dir, TRAIN_FILE))
    test = load_csv(os.path.join(data_dir, TEST_FILE))
    strat = full[CATEGORY]
    train, val = train_test_split(full, test_size=val_size, stratify=strat, random_state=seed)
    if max_train and len(train) > max_train:
        train, _ = train_test_split(train, train_size=max_train, stratify=train[CATEGORY], random_state=seed)
    return Splits(train.reset_index(drop=True), val.reset_index(drop=True), test.reset_index(drop=True))


def feature_columns(df: pd.DataFrame) -> list[str]:
    drop = set(NON_FEATURES) | set(PAYLOAD_DERIVED)
    return [c for c in df.columns if c not in drop]


def labels(df: pd.DataFrame) -> np.ndarray:
    return df[LABEL].to_numpy().astype(int)
