"""Shared fixtures. Tests use a small SYNTHETIC UNSW-NB15-shaped frame (sanity checks only)
so they run in seconds without the real dataset; tests that need the trained model / real data
are skipped when those files are absent."""
import os
import sys

import numpy as np
import pandas as pd
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

NUMERIC = ["dur", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "sload", "dload",
           "sinpkt", "dinpkt", "smean", "dmean", "ct_srv_src", "ct_dst_ltm"]


def make_synthetic(n=1200, attack_frac=0.3, seed=0) -> pd.DataFrame:
    """Benign flows ~ log-normal around a baseline; attacks are shifted / heavier-tailed."""
    rng = np.random.default_rng(seed)
    y = (rng.random(n) < attack_frac).astype(int)
    data = {}
    for j, c in enumerate(NUMERIC):
        base = rng.lognormal(mean=1 + j % 3, sigma=0.5, size=n)
        data[c] = np.where(y == 1, base * rng.lognormal(1.5, 1.0, n), base)
    df = pd.DataFrame(data)
    df["proto"] = np.where(y == 1, rng.choice(["udp", "unas", "tcp"], n), rng.choice(["tcp", "udp"], n))
    df["service"] = rng.choice(["-", "http", "dns"], n)
    df["state"] = np.where(y == 1, "INT", "FIN")
    df["trans_depth"] = 0  # payload-derived: must be ignored
    df["id"] = np.arange(n)
    df["label"] = y
    df["attack_cat"] = np.where(y == 1, "Exploits", "Normal")
    return df


@pytest.fixture
def synth():
    return make_synthetic()


@pytest.fixture
def config():
    from zerotrust.policy import load_config
    return load_config(os.path.join(ROOT, "config", "policies.json"))


@pytest.fixture
def root():
    return ROOT
