# Self-Adaptive Zero-Trust Security Layer for Encrypted Network Applications

**A two-level security layer. Level 1 scores every network flow for risk using only flow metadata, so it needs no payload and no TLS decryption. Level 2 turns that risk into adaptive zero-trust decisions (ALLOW, CHALLENGE through step-up authentication, or BLOCK). It does this with a per-entity trust score that is re-verified on every flow, together with thresholds that tighten automatically during attack surges.**

> *"Never trust, always verify."* Every flow gets a fresh trust evaluation.

This repository is a **complete, from-scratch rebuild** of the project, run end-to-end on the real
**UNSW-NB15** benchmark (CPU only, about 4 minutes in total; Python 3.13, scikit-learn 1.9). All numbers below come from `results/` and are
reproducible with `bash scripts/run_all.sh`.
📄 Full report: [`REPORT.md`](REPORT.md) · 📘 Long guide (simple + technical explanations, code walkthrough, viva Q&A): [`docs/Project_Guide.pdf`](docs/Project_Guide.pdf)

---

## Why

TLS protects privacy, but it also blinds intrusion-detection systems that rely on deep packet inspection. Attackers
use encrypted channels for command-and-control, malware delivery and data exfiltration. Most existing work does
either ML detection **or** zero-trust enforcement. This project **combines both** in one adaptive layer:

* **Metadata only.** It uses durations, packet and byte counts, rates, TTLs, timing and connection counters. The
  features that need DPI (`trans_depth`, `response_body_len`, `ct_flw_http_mthd`, `is_ftp_login`, `ct_ftp_cmd`)
  are **deliberately excluded**.
* **Continuous verification.** Each entity carries a trust score `T_e` that every flow, every step-up result and
  idle time update.
* **Self-adaptive.** The layer learns its own normal alert rate during a warm-up period. When the live alert rate
  climbs above that baseline, both thresholds drop, so the policy gets stricter during an attack surge.

## Architecture

![architecture](results/figures/architecture.png)

```mermaid
flowchart LR
    A[Flow metadata<br/>no payload] --> B[Features<br/>log1p · z-score · one-hot]
    B --> C[Level 1<br/>Isolation Forest<br/>benign-only baseline]
    C --> D[Balanced Platt<br/>risk r in 0..1]
    D --> P{Policy engine<br/>r_eff = w·r + 1-w·1-T}
    T[Entity trust T_e<br/>EWMA · decay · step-up] --> P
    AD[Adaptive thresholds<br/>threat vs baseline] --> P
    P -- "r_eff < τ_low" --> AL[ALLOW 200]
    P -- "τ_low ≤ r_eff ≤ τ_high" --> CH[CHALLENGE 401<br/>step-up auth]
    P -- "> τ_high or quarantined" --> BL[BLOCK 403]
    CH -- pass / fail --> T
```

| Component | File | What it does |
|---|---|---|
| Data and splits | `src/zerotrust/data.py` | Official train file → 80/20 stratified train/validation; official test file held out |
| Features | `src/zerotrust/features.py` | 34 numeric (signed log1p + z-score) + 3 categorical (top-8 one-hot) = 61 features |
| Level 1 detectors | `src/zerotrust/models.py` | Isolation Forest (+ a vectorised "compiled" scorer), Mahalanobis, one-class SVM, LOF, autoencoder; supervised LR / RF / HGB baselines |
| Risk calibration | `src/zerotrust/risk.py` | Class-balanced Platt scaling (prior-independent), min-max (original), stacked fusion |
| Level 2 policy | `src/zerotrust/policy.py` | Trust EWMA, idle decay, step-up feedback, quarantine, adaptive thresholds, decision records |
| Engine | `src/zerotrust/engine.py` | flow → risk → decision → JSONL audit log |
| HTTP service | `src/zerotrust/service.py` | FastAPI + middleware: 200 / 401 (`WWW-Authenticate: StepUp`) / 403; HMAC step-up codes |
| Simulation | `src/zerotrust/simulate.py` | Real test flows assigned to simulated users/attackers on a one-hour timeline |

## Dataset: UNSW-NB15 (real data)

The original README names UNSW-NB15 (Moustafa & Slay, 2015), and it remains the best fit. It is a public,
widely used benchmark of **modern** traffic: 9 attack families plus normal traffic, with flow-level metadata
features that are also observable on encrypted traffic. It ships with an official train/test partition.
`scripts/download_data.py` fetches the **unmodified official CSVs** (resumable, with SHA-256 verification):

| Split | Source | Flows | Benign | Attack |
|---|---|---|---|---|
| train | 80 % of `UNSW_NB15_training-set.csv` (stratified by category) | 140,272 | 44,800 | 95,472 |
| validation | 20 % of the same file (calibration, thresholds, model selection) | 35,069 | 11,200 | 23,869 |
| **test** | official `UNSW_NB15_testing-set.csv` (never touched for fitting) | **82,332** | 37,000 | 45,332 |

The full dataset is used (no subsampling). Synthetic data appears **only** in unit tests (sanity checks). The
adaptive simulation uses **real** test flows, but its entity identities and timeline are **simulated**, and it
is labelled as such everywhere.

## Results (reproduced, official test set)

### Level 1: detectors (ROC-AUC, and the static policy at the README thresholds 0.3 / 0.6)

"Flag" means not ALLOW (risk ≥ 0.3). "Block" means risk > 0.6.

| Detector | Type | ROC-AUC | PR-AUC | Flag precision | Flag recall | Flag F1 | Flag FPR | Block FPR |
|---|---|---|---|---|---|---|---|---|
| **Isolation Forest** (project model) | anomaly, benign-only | **0.874** | 0.892 | 0.741 | 0.879 | 0.804 | 0.376 | 0.135 |
| Mahalanobis | anomaly | 0.882 | 0.907 | 0.733 | 0.902 | 0.809 | 0.402 | 0.129 |
| LOF (20k benign subset) | anomaly | 0.917 | 0.918 | 0.779 | 0.944 | 0.853 | 0.328 | 0.092 |
| Autoencoder (MLP) | anomaly | 0.901 | 0.917 | 0.735 | 0.906 | 0.811 | 0.401 | 0.102 |
| One-class SVM (Nyström) | anomaly | 0.668 | 0.695 | 0.588 | 0.936 | 0.722 | 0.804 | 0.061 |
| Logistic regression | supervised | 0.965 | 0.972 | 0.775 | 0.984 | 0.867 | 0.351 | 0.178 |
| Random forest | supervised | 0.983 | 0.987 | 0.814 | 0.988 | 0.893 | 0.276 | 0.114 |
| Hist. gradient boosting | supervised | 0.984 | 0.989 | 0.813 | 0.985 | 0.891 | 0.277 | 0.124 |
| **Hybrid IF + HGB** (extension) | stacked | **0.984** | 0.989 | 0.814 | 0.985 | 0.891 | 0.276 | 0.125 |

![detectors](results/figures/detector_comparison.png)

### Level 2: adaptive zero-trust (real flows, simulated entities, 5 seeds, mean)

The simulation has 300 benign users and 30 attackers on a one-hour timeline (about 66.5k flows), with an attack
surge between 30 and 40 minutes. Step-up outcomes are an assumption: benign users pass 95% of the time and
attackers pass 5% of the time.

| Risk model | Policy variant | Malicious flows allowed ↓ | Benign flows denied ↓ | Benign flows challenged or blocked ↓ | Attackers quarantined | Median time to quarantine |
|---|---|---|---|---|---|---|
| Isolation Forest | static per-flow (original design) | 18.4 % | 14.8 % | 37.6 % | 0 % | n/a |
| Isolation Forest | + trust | 0.50 % | 8.0 % | 33.5 % | 100 % | 44.5 s |
| Isolation Forest | + adaptive thresholds | 16.8 % | 15.9 % | 39.9 % | 0 % | n/a |
| Isolation Forest | **full self-adaptive** | **0.36 %** | 8.8 % | 36.0 % | 100 % | 46.3 s |
| Hybrid IF + HGB | static per-flow | 1.63 % | 13.3 % | 27.6 % | 0 % | n/a |
| Hybrid IF + HGB | **full self-adaptive** | **0.01 %** | **7.6 %** | 26.1 % | 100 % | 41.2 s |

Per-entity trust is what makes the layer effective. It cuts leaked malicious flows by 37–54× compared with
per-flow decisions alone, and it roughly **halves** benign denials, because trusted users get the benefit of the doubt.
Adaptive thresholds lower leakage a little more during the surge, at a small extra cost in benign friction.

![simulation](results/figures/simulation_variants.png)

### Decision latency (CPU, 4 cores)

| Path | p50 | p95 | p99 |
|---|---|---|---|
| Engine, single flow, Isolation Forest (compiled scorer) | 0.27 ms | 0.35 ms | 0.39 ms |
| Engine, single flow, hybrid IF + HGB | 2.22 ms | 2.59 ms | 3.53 ms |
| HTTP middleware round trip (in-process ASGI) | 1.85 ms | 2.75 ms | 3.48 ms |
| Policy decision only | 0.005 ms | 0.005 ms | 0.009 ms |

Batch scoring runs at about 27k flows/s. The vectorised Isolation Forest scorer is numerically identical to
scikit-learn (difference below 1e-15) and is about 50× faster per flow than calling `score_samples`.

### Results reported in the original project (README) vs. this rebuild

The original README reported, on **15,018 flows**: ALLOW 12,789 (85.2 %), CHALLENGE 1,472 (9.8 %) and BLOCK 757
(5.0 %). Re-running that **same pipeline** gives **74.4 % / 20.9 % / 4.7 %**. That pipeline was Isolation Forest
fitted on a random 15,018-flow sample of the training file, mixed and unlabelled, with min-max risk scaling and
thresholds 0.3 / 0.6. The shares are close in shape but not identical; the original data sample, preprocessing
details and library versions are unknown. More importantly, the rebuild measures what the original did not
report. The training file is **68 % attacks**, so an Isolation Forest fitted on mixed traffic learns attacks as
"normal". Its ROC-AUC against the labels is **0.197, worse than random**, and **79 %** of the ALLOW decisions
(8,831 of 11,179) go to attacks. The rebuild fixes this by fitting the detector on **benign flows only** (a known-good baseline) and
calibrating risk on a labelled validation split. That raises ROC-AUC to 0.874.
See [`REPORT.md` §7.5](REPORT.md) and `results/figures/readme_reproduction.png`.

## Quick start

```bash
pip install -r requirements.txt
python scripts/download_data.py         # official UNSW-NB15 CSVs into data/ (sha256-verified, resumable)
bash scripts/run_all.sh                 # train + evaluate + simulate + latency + zero-day + demo + figures + tests
# or step by step:
python scripts/train_evaluate.py        # Level 1 models -> models/*.joblib, results/metrics.json
python scripts/simulate_adaptive.py     # Level 2 adaptive simulation
python scripts/benchmark_latency.py     # decision latency
python scripts/zero_day_eval.py         # leave-one-attack-family-out
python scripts/demo_service.py          # live HTTP demo -> results/demo_transcript.md
python scripts/make_figures.py
python scripts/build_guide.py           # docs/Project_Guide.pdf
pytest -q                               # 31 tests
```

Run the service yourself:

```bash
PYTHONPATH=src ZT_DEMO=1 uvicorn zerotrust.service:app --port 8000
curl -s localhost:8000/v1/evaluate -H 'content-type: application/json' \
  -d '{"entity_id":"alice","flow":{"dur":0.82,"proto":"tcp","service":"-","state":"FIN","spkts":14,"dpkts":12,"sbytes":1580,"dbytes":942,"rate":31.7,"sttl":31,"dttl":29}}'
```

Example decision record (a real line from the demo's audit log; benign flow, entity `alice`):

```json
{
 "flow_id": 2,
 "entity_id": "alice",
 "risk_score": 0.6256,
 "effective_risk": 0.5141,
 "trust_before": 0.746,
 "trust_after": 0.6717,
 "trust_level": "MEDIUM",
 "action": "CHALLENGE",
 "description": "Step-up authentication required",
 "response_code": 401,
 "thresholds": {
  "low": 0.3,
  "high": 0.6,
  "threat_level": 0.5,
  "baseline": 0.5
 },
 "reason": "Suspicious behaviour pattern based on risk score",
 "timestamp": "2026-11-28T04:27:56+00:00",
 "metadata": {
  "dur": 4e-06,
  "proto": "udp",
  "service": "-",
  "spkts": 2,
  "dpkts": 0,
  "sbytes": 78,
  "dbytes": 0,
  "rate": 250000.0006
 },
 "latency_ms": 0.527
}
```

## Project structure

```
├── config/policies.json          # thresholds, actions, trust + adaptive parameters
├── src/zerotrust/                # the library (data, features, models, risk, policy, engine, service, simulate, metrics)
├── scripts/                      # download, train/evaluate, simulate, latency, zero-day, demo, figures, PDF guide, run_all.sh
├── models/                       # trained risk models (joblib, ~14–15 MB each)
├── results/                      # metrics.json, CSV tables, per-flow test risk scores, simulation timelines, logs
│   └── figures/                  # all figures used in README / REPORT / guide
├── tests/                        # pytest suite (synthetic sanity data + checks on real artefacts)
├── docs/Project_Guide.pdf        # long explanatory guide
├── REPORT.md                     # full project report
└── requirements.txt / pyproject.toml
```

## Limitations (short version, see REPORT §9)

* UNSW-NB15 has a known **train → test distribution shift**. Thresholds tuned to 5 % FPR on validation give
  7–19 % FPR on test, and about 38 % of benign test flows score ≥ 0.3 (CHALLENGE or BLOCK) with Isolation Forest.
  Step-up authentication absorbs much of this, but the friction is real.
* Flows in UNSW-NB15 carry no stable user identity, so per-entity results come from a **simulation**: real flows
  with a simulated grouping and timeline. The step-up pass rates are assumptions.
* Metadata features come from a lab testbed (2015). Real encrypted traffic (TLS 1.3, QUIC) needs validation on
  newer data, for example CIC-IDS2017/2018 or encrypted-traffic sets.

## Future work

Streaming deployment (flow export from Zeek/NetFlow), drift detection with periodic re-calibration, deep sequence
models (autoencoders, LSTMs) on per-entity flow sequences, threat-intelligence feeds as trust priors, and
integration with cloud identity providers for real step-up (WebAuthn/OTP).

## References

1. S. Rose, O. Borchert, S. Mitchell, S. Connelly, "Zero Trust Architecture," NIST SP 800-207, 2020.
2. F. T. Liu, K. M. Ting, Z.-H. Zhou, "Isolation Forest," IEEE ICDM, 2008.
3. N. Moustafa, J. Slay, "UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems," MilCIS, 2015.
4. M. Gambo, A. Almulhem, "A Survey on Zero Trust Security Architecture: Challenges and Future Directions," IEEE Access, vol. 11, 2023 (as cited in the original README).
5. J. Platt, "Probabilistic Outputs for Support Vector Machines," Advances in Large Margin Classifiers, 1999.
6. M. M. Breunig et al., "LOF: Identifying Density-Based Local Outliers," ACM SIGMOD, 2000.

## Team

Team 12 · Department of Artificial Intelligence, Amrita Vishwa Vidyapeetham, Coimbatore · Guide: Ms. Likha O V

- Dodla Nithya Sai
- M. Vishnu Vardhan
- P. Sreekar Reddy
- S. Beena Reddy
