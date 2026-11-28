# Self-Adaptive Zero-Trust Security Layer for Encrypted Network Applications

**Project report: full rebuild and re-evaluation on UNSW-NB15**

Team 12 · Department of Artificial Intelligence, Amrita Vishwa Vidyapeetham, Coimbatore · Guide: Ms. Likha O V

---

## Abstract

Encryption protects users but blinds payload-based intrusion detection. We present a two-level security layer
that needs no decryption. **Level 1** estimates a per-flow risk score from flow metadata alone (no payload
features), using an Isolation Forest fitted on benign traffic and calibrated into a prior-independent risk
`r ∈ [0, 1]`. **Level 2** is a zero-trust policy engine. It maintains a continuously updated trust score per
entity, blends it with the flow risk, and enforces **ALLOW / CHALLENGE (step-up authentication) / BLOCK**. Its
thresholds tighten automatically when the live alert rate rises above a self-calibrated baseline. On the
official UNSW-NB15 test partition (82,332 flows), the benign-only Isolation Forest reaches ROC-AUC **0.874**
(LOF 0.917, supervised gradient boosting 0.984). Re-running the original design shows that an Isolation Forest
fitted on the mixed, attack-dominated training file scores ROC-AUC **0.197**, worse than chance. That is the
main defect this rebuild corrects. In a simulation that groups real test flows into 300 users and 30 attackers,
per-entity trust reduces the share of malicious flows allowed from **18.4 % to 0.36 %** (Isolation Forest)
and from **1.63 % to 0.01 %** (hybrid IF + HGB), while roughly halving benign denials. Every decision takes
**0.27 ms** (p50) on a CPU.

## 1. Problem statement

TLS/SSL now carries most enterprise traffic. Deep packet inspection either fails or requires TLS interception,
which is costly, intrusive and incompatible with privacy policies and certificate pinning. Attackers use the same
encrypted channels for command-and-control, malware delivery and exfiltration. At the same time, perimeter
security assumes that anything inside the network is trustworthy, an assumption that zero-trust architecture
(ZTA, NIST SP 800-207) rejects: every request must be authenticated, authorised and continuously evaluated.

Two gaps motivate this project:

1. ML intrusion-detection papers usually stop at a classifier score. They do not turn it into an
   access-control decision with graded responses.
2. ZTA frameworks describe a policy engine fed by "risk signals" but rarely specify how those signals are
   computed from traffic that cannot be decrypted.

## 2. Objectives

1. Detect anomalous or malicious flows using **only metadata** observable on encrypted traffic.
2. Convert detector output into a **calibrated risk score** with a stable meaning across deployments.
3. Build a **zero-trust policy engine** that maps risk and entity trust to ALLOW / CHALLENGE / BLOCK, with HTTP
   semantics (200 / 401 / 403) and an auditable JSON record per decision.
4. Make the layer **self-adaptive**: continuous trust per entity, feedback from step-up authentication,
   quarantine, and thresholds that respond to the global threat level.
5. Evaluate honestly on a real public benchmark: proper splits, precision, recall, F1, ROC-AUC, PR-AUC, FPR,
   per-category behaviour, zero-day generalisation and decision latency. Compare against sensible baselines and
   against the original project's reported numbers.

## 3. Threat model

| Aspect | Assumption |
|---|---|
| Protected asset | Services and resources behind an enforcement point (gateway, reverse proxy or service mesh) |
| Adversary | External attacker or compromised internal host (insider / stolen credentials) generating the 9 UNSW-NB15 attack families: Fuzzers, Analysis, Backdoors, DoS, Exploits, Generic, Reconnaissance, Shellcode, Worms |
| Visibility | Flow metadata only (sizes, counts, timing, TTL, protocol/service/state, connection counters). Payload is encrypted or out of scope |
| Attacker capability | Can send arbitrary traffic and may hold a valid first factor (password / session). Does **not** hold the second factor used for step-up, so passes only with small probability |
| Out of scope | Adversarial ML evasion (deliberate feature mimicry), poisoning of the benign baseline, compromise of the enforcement point itself, volumetric DDoS mitigation |
| Trust anchors | Integrity of the flow exporter, of the model files, and of the step-up secret (`ZT_STEPUP_SECRET`) |

Zero-trust tenets implemented (NIST SP 800-207 §2.1): per-session access decisions (every flow), dynamic policy
based on observable state (risk, trust, threat level), continuous monitoring of asset behaviour (trust EWMA), and
strict authentication enforcement before access (step-up on CHALLENGE).

## 4. Dataset

### 4.1 Choice: UNSW-NB15

The original README specifies UNSW-NB15. We keep it because it is the best fit for the problem:

* **Real, public and standard.** Moustafa & Slay (2015) generated it with the IXIA PerfectStorm tool at the UNSW
  Canberra Cyber Range, mixing real modern normal traffic with synthetic attack behaviour. It is one of the most
  used NIDS benchmarks after KDD'99, and it is far less dated than KDD'99 or NSL-KDD.
* **Flow-level metadata features** (Argus/Bro-derived): the same kind of information an exporter can produce for
  TLS traffic without decryption.
* **An official train/test partition** (175,341 / 82,332 records), which allows a clean held-out evaluation.
* **Nine attack families**, which allows per-category and leave-one-family-out ("zero-day") analysis.

The official host does not allow scripted downloads. `scripts/download_data.py` therefore fetches the unmodified
official CSVs from public git-LFS mirrors, resumes partial downloads, and verifies SHA-256 digests
(`bec7dd5e…` train, `734fe664…` test) and row counts.

### 4.2 Splits

| Split | Origin | Flows | Benign | Attack | Use |
|---|---|---|---|---|---|
| train | 80 % of official training file, stratified by `attack_cat` | 140,272 | 44,800 | 95,472 | fitting (anomaly detectors: benign rows only) |
| validation | remaining 20 % | 35,069 | 11,200 | 23,869 | calibration, threshold and hyper-parameter selection, fusion weights |
| test | official testing file | 82,332 | 37,000 | 45,332 | final numbers only |

Test category counts: Generic 18,871 · Exploits 11,132 · Fuzzers 6,062 · DoS 4,089 · Reconnaissance 3,496 ·
Analysis 677 · Backdoor 583 · Shellcode 378 · Worms 44. The whole dataset is used and nothing is subsampled,
except that LOF is fitted on a 20,000-flow benign subset because of its O(n²) memory.

### 4.3 Metadata-only feature set

From 45 columns we drop identifiers and targets (`id`, `label`, `attack_cat`). We also drop five **payload-derived**
columns that need HTTP/FTP deep packet inspection: `trans_depth`, `response_body_len`, `ct_flw_http_mthd`,
`is_ftp_login`, `ct_ftp_cmd`. That leaves 34 numeric features and 3 categorical ones (`proto`, `service`, `state`).

## 5. Methodology

### 5.1 Feature engineering

For numeric feature `x_j` (heavy-tailed byte/packet counts and rates):

$$x'_j = \operatorname{sign}(x_j)\,\log(1+|x_j|),\qquad z_j = \frac{x'_j-\mu_j}{\sigma_j},\qquad z_j \leftarrow \operatorname{clip}(z_j,-20,20)$$

Here `μ_j, σ_j` are fitted on the training split. Missing or invalid values are imputed with the training
median. Categorical columns are one-hot encoded over their 8 most frequent training values plus an `other`
bucket, so unseen protocols map safely to `other`. The result is **61 features** (34 + 3 × 9).

### 5.2 Level 1: Isolation Forest (project model)

An isolation tree recursively splits a random feature at a random threshold until each point is isolated.
Anomalies are isolated in fewer splits. With `h(x)` the path length and `c(n)` the average path length of an
unsuccessful BST search,

$$c(n)=2H(n-1)-\frac{2(n-1)}{n},\qquad H(i)\approx\ln i+0.5772,\qquad s(x,n)=2^{-\mathbb{E}[h(x)]/c(n)}.$$

`s → 1` means anomalous and `s ≪ 0.5` means normal. We use the anomaly score `-score_samples(x)`.

**Key design decision: benign-only fitting.** The detector models a *known-good baseline* of trusted
traffic. It is fitted on the 44,800 benign training flows only. Labels are used only to select the
known-good subset and to calibrate (§5.3). Hyper-parameters were chosen on validation ROC-AUC over
`max_samples ∈ {256, 1024, 4096, 8192}` × `max_features ∈ {1.0, 0.5}` with 300 trees. Best:
`ψ = 8192`, `max_features = 0.5`, validation AUC 0.897 (`results/isolation_forest_grid.csv`).

**Low-latency scorer.** scikit-learn's `score_samples` costs about 10 ms per call regardless of batch size.
`CompiledForest` packs all trees into flat arrays, so a batch descends every tree simultaneously in about 13
vectorised steps. Each leaf stores `depth + c(n_leaf) − 1`. The output matches scikit-learn to within 1e-15,
which the unit tests check.

### 5.3 Risk calibration

Raw scores have arbitrary scales. The original project used min-max scaling,
`r = (s − s_min)/(s_max − s_min)`, which depends on the extreme values of one batch and has no probabilistic
meaning. We use **class-balanced Platt scaling** on the validation split:

$$r(x) = \sigma\!\big(a\,\tfrac{s(x)-\mu_s}{\sigma_s}+b\big),\qquad (a,b)=\arg\min \sum_i w_{y_i}\,\ell_{\log}\big(y_i, r(x_i)\big),\quad w_y=\tfrac{N}{2N_y}.$$

With balanced weights, `r = Λ/(1+Λ)`, where `Λ = p(s|attack)/p(s|benign)` is the likelihood ratio. The risk
therefore **does not depend on the attack prevalence** of the calibration data. That matters because validation
is 68 % attacks while production traffic is overwhelmingly benign. An unbalanced fit pushed almost every flow
above 0.3. The README thresholds 0.3 and 0.6 correspond to likelihood ratios of 0.43 and 1.5. For Isolation
Forest: `a = 2.29`, `b = 0.85`.

**Hybrid (extension).** Calibrated risks are fused with a class-balanced logistic regression on their logits,
`r = σ(β₀ + Σ_k β_k logit r_k)`, fitted on validation.

### 5.4 Baselines

| Baseline | Kind | Setting |
|---|---|---|
| Mahalanobis distance | anomaly, benign-only | Ledoit-Wolf shrunk covariance; score `log d_M` |
| One-class SVM | anomaly, benign-only | RBF approximated by Nyström (300 comp., γ = 0.05) + SGD-OCSVM (ν = 0.05) |
| Local Outlier Factor | anomaly, benign-only | k = 20, novelty mode, 20k benign subset |
| Autoencoder | anomaly, benign-only | MLP 61-32-8-32-61, ReLU, Adam, early stopping; score `log MSE` |
| Logistic regression | supervised | L2, C = 1 |
| Random forest | supervised | 200 trees, min_samples_leaf = 2 |
| Hist. gradient boosting (HGB) | supervised | 300 iterations, lr 0.1 |

The supervised models are an **upper reference**. They see labelled attacks of every family, which a deployment
cannot assume for novel attacks (see the zero-day study, §7.4).

### 5.5 Level 2: continuous trust and adaptive policy

For entity `e`, flow `t` at time `now`, with flow risk `r_t`:

| Step | Equation | Default |
|---|---|---|
| Idle decay toward the prior | `T_e ← T₀ + (T_e − T₀)·exp(−Δt/τ)` | T₀ = 0.7, τ = 600 s |
| Effective risk | `r_eff = w·r_t + (1 − w)·(1 − T_e)` | w = 0.7 |
| Action | ALLOW if `r_eff < τ_low'`; CHALLENGE if `r_eff ≤ τ_high'`; else BLOCK | τ_low = 0.3, τ_high = 0.6 |
| Trust update (every flow) | `T_e ← (1 − α)T_e + α(1 − r_t)` (a BLOCKed flow never raises trust) | α = 0.2 |
| Step-up pass | `T_e ← T_e + g(1 − T_e)` | g = 0.5 |
| Step-up fail | `T_e ← f·T_e` | f = 0.5 |
| Quarantine | `T_e < T_q` ⇒ every request BLOCKed for Q seconds | T_q = 0.15, Q = 300 s |
| Threat level (fast EWMA) | `θ ← (1 − β)θ + β·1[r_t ≥ τ_low]` | β = 0.005 |
| Baseline (slow EWMA) | `θ₀ ← (1 − β₀)θ₀ + β₀·1[r_t ≥ τ_low]`; running mean during the first 2,000 flows (self-calibration) | β₀ = 3·10⁻⁵ |
| Threshold shift | `δ = min(δ_max, κ·max(0, θ − θ₀))`, `τ' = τ − δ` | κ = 0.5, δ_max = 0.15 |

Design notes:

* The **zero-trust prior** `T₀ = 0.7 < 1`: a new entity is never fully trusted.
* `w = 0.7` keeps the current flow dominant. An entity with perfect trust still gets at least a CHALLENGE when
  `r_t ≥ 0.43`, and blocking a fully trusted entity needs `r_t > 0.86`.
* The baseline must adapt **much more slowly** than the threat level. An earlier version with a 55-second
  baseline time constant simply followed the attack surge, and the thresholds never moved (§8).
* Parameters live in `config/policies.json`. Each decision produces a JSON record with the flow id, risk,
  effective risk, trust before and after, level, action, HTTP code, current thresholds, reason, timestamp and
  metadata.

### 5.6 Enforcement service

`src/zerotrust/service.py` (FastAPI) exposes `POST /v1/evaluate`, `POST /v1/step-up`, `GET /v1/entities/{id}` and
`GET /v1/stats`. An HTTP **middleware** guards every `/api/*` route. It reads `X-Entity-ID` and `X-Flow` (JSON
flow metadata), evaluates the request, and returns:

* **200** with `X-ZT-Risk` and `X-ZT-Trust` headers for ALLOW,
* **401** with `WWW-Authenticate: StepUp` for CHALLENGE,
* **403** for BLOCK.

A request that carries a valid `X-StepUp-Code` answers its own challenge. Codes are HMAC-SHA256 time-window OTPs
(30 s windows, constant-time comparison). The out-of-band delivery channel is outside the scope of this project.

### 5.7 Evaluation protocol

* All fitting uses train. All calibration, thresholds, fusion weights and the Isolation Forest grid use
  validation. Test is used once, for reporting.
* **Static policy metrics:** "flag" means not ALLOW (risk ≥ 0.3) and "block" means risk > 0.6. We report
  precision, recall, F1, FPR and accuracy. ROC-AUC and PR-AUC are reported on the scores. We also report two
  operating points chosen on validation: best-F1 and 5 % FPR.
* **Per-category action shares** and a **leave-one-family-out** zero-day study.
* **Adaptive behaviour:** a simulation (§6) with 5 seeds, reported as mean ± sd.
* **Latency:** per-flow engine decision (2,000 flows), policy-only, batch throughput, and the HTTP round trip
  through the middleware (500 requests, in-process ASGI client), all on a 4-core CPU.

## 6. Simulation design (real flows, simulated entities)

UNSW-NB15 records have no stable user or session identity, so per-entity trust cannot be evaluated directly. We
therefore assign **real test-set flows** to simulated entities on a simulated one-hour timeline:

* **300 benign users.** Poisson arrivals at 1 flow / 20 s, each flow drawn from the benign test flows.
* **30 attackers** (compromised hosts). They behave benignly until a start time, then emit flows of one attack
  family at 1 flow / 5 s. For 70 % of attackers the start time is drawn inside a surge window (30–40 min).
* **Step-up outcomes (assumption):** legitimate users pass with p = 0.95. A compromised entity passes with
  p = 0.05, because it lacks the second factor.
* **Four Level-2 variants:** static per-flow (the original design), trust only, adaptive thresholds only, and
  full self-adaptive. Each runs with both deployable risk models over 5 seeds (about 66.5k flows per run).

Only the grouping, timing and step-up outcomes are simulated. Every risk score comes from the trained model on a
real flow.

## 7. Results

All numbers are from `results/` (see `metrics.json`, `detector_comparison.csv`, `simulation_summary.csv`,
`zero_day.csv`, `latency.json`).

### 7.1 Level 1 detectors (official test set, 82,332 flows)

| Detector | ROC-AUC | PR-AUC | Flag P | Flag R | Flag F1 | Flag FPR | Block P | Block R | Block FPR | F1 @ best-F1 (val) | Recall @ 5 % val-FPR (test FPR) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| **Isolation Forest** | **0.874** | 0.892 | 0.741 | 0.879 | 0.804 | 0.376 | 0.870 | 0.739 | 0.135 | 0.806 | 0.684 (0.086) |
| Mahalanobis | 0.882 | 0.907 | 0.733 | 0.902 | 0.809 | 0.402 | 0.875 | 0.732 | 0.129 | 0.809 | 0.695 (0.077) |
| One-class SVM | 0.668 | 0.695 | 0.588 | 0.936 | 0.722 | 0.804 | 0.861 | 0.306 | 0.061 | 0.712 | 0.331 (0.081) |
| LOF | 0.917 | 0.918 | 0.779 | 0.944 | 0.853 | 0.328 | 0.912 | 0.782 | 0.092 | 0.849 | 0.829 (0.116) |
| Autoencoder | 0.901 | 0.917 | 0.735 | 0.906 | 0.811 | 0.401 | 0.904 | 0.776 | 0.102 | 0.839 | 0.749 (0.074) |
| Logistic regression | 0.965 | 0.972 | 0.775 | 0.984 | 0.867 | 0.351 | 0.864 | 0.921 | 0.178 | 0.865 | 0.905 (0.145) |
| Random forest | 0.983 | 0.987 | 0.814 | 0.988 | 0.893 | 0.276 | 0.910 | 0.944 | 0.114 | 0.888 | 0.970 (0.185) |
| Hist. gradient boosting | 0.984 | 0.989 | 0.813 | 0.985 | 0.891 | 0.277 | 0.904 | 0.956 | 0.124 | 0.894 | 0.971 (0.194) |
| **Hybrid IF + HGB** | **0.984** | 0.989 | 0.814 | 0.985 | 0.891 | 0.276 | 0.904 | 0.956 | 0.125 | 0.894 | 0.971 (0.193) |

Training times on CPU: Isolation Forest 0.8 s, autoencoder 10 s, HGB 3.3 s, random forest 6.4 s.

![ROC and PR curves](results/figures/roc_pr_curves.png)

Action distribution on the test set (static thresholds):

| Model | ALLOW | CHALLENGE | BLOCK | Accuracy (flag vs label) |
|---|---|---|---|---|
| Isolation Forest | 28,582 (34.7 %) | 15,251 (18.5 %) | 38,499 (46.8 %) | 0.764 |
| Hybrid IF + HGB | 27,485 (33.4 %) | 6,881 (8.4 %) | 47,966 (58.3 %) | 0.868 |

![risk distribution](results/figures/risk_distribution.png)
![decision matrix](results/figures/decision_matrix.png)

### 7.2 Per-category behaviour

![per category](results/figures/per_category_actions.png)

With Isolation Forest, Generic attacks (98.4 % blocked), Analysis, Backdoor and DoS are almost always flagged.
**Fuzzers (42.6 % allowed), Shellcode (45.8 %) and Reconnaissance (38.6 %) often look benign** at the metadata
level. The supervised HGB closes most of these gaps but still allows 10 % of Fuzzers. Fuzzers are the
benign-looking family in UNSW-NB15.

### 7.3 Adaptive zero-trust (simulation, 5 seeds)

| Model | Variant | Malicious allowed | Benign denied | Benign friction | Benign users quarantined | Attackers quarantined | Median time to quarantine |
|---|---|---|---|---|---|---|---|
| IF | static (original) | 18.41 ± 0.73 % | 14.76 % | 37.57 % | 0 % | 0 % | n/a |
| IF | trust only | 0.50 ± 0.16 % | 7.98 % | 33.51 % | 0.07 % | 100 % | 44.5 ± 4.6 s |
| IF | adaptive only | 16.83 ± 0.68 % | 15.90 % | 39.93 % | 0 % | 0 % | n/a |
| IF | **full** | **0.36 ± 0.08 %** | 8.84 % | 35.96 % | 0 % | 100 % | 46.3 ± 5.4 s |
| Hybrid | static (original) | 1.63 ± 0.13 % | 13.27 % | 27.61 % | 0 % | 0 % | n/a |
| Hybrid | trust only | 0.03 ± 0.01 % | 6.00 % | 23.50 % | 0 % | 100 % | 40.8 ± 3.9 s |
| Hybrid | adaptive only | 1.33 ± 0.11 % | 14.59 % | 29.52 % | 0 % | 0 % | n/a |
| Hybrid | **full** | **0.01 ± 0.01 %** | 7.58 % | 26.10 % | 0 % | 100 % | 41.2 ± 5.5 s |

"Benign denied" counts flows from benign users that were blocked or failed step-up. "Friction" counts flows that
were challenged or blocked. The first denial of an attacker's flow happens a median of about 3–4 s after its
attack starts in every variant.

![simulation variants](results/figures/simulation_variants.png)
![simulation timeline](results/figures/simulation_timeline.png)

The timeline (Isolation Forest, seed 0) shows the self-calibrated baseline at about 0.39. During the surge the
threat level rises to about 0.50 and `τ_low` falls from 0.30 to about 0.26. Attackers' trust collapses below the
quarantine line within seconds of their attack start, while benign users' trust stays between 0.6 and 0.9.

### 7.4 Zero-day generalisation (leave one attack family out)

For each family, its flows are removed from train **and** validation. The test question is how much of that
family is flagged (risk ≥ 0.3).

| Held-out family | IF (benign-only) | HGB (family unseen) | max(IF, HGB) | Benign FPR IF / HGB / max |
|---|---|---|---|---|
| Fuzzers | **0.527** | 0.432 | **0.693** | 0.31 / 0.06 / 0.35 |
| Analysis | 0.926 | 0.962 | 0.965 | 0.38 / 0.26 / 0.51 |
| Exploits | 0.912 | 0.984 | 0.990 | 0.38 / 0.30 / 0.53 |
| Shellcode | 0.532 | 0.984 | 0.995 | 0.37 / 0.28 / 0.51 |
| Reconnaissance | 0.605 | 0.997 | 0.998 | 0.35 / 0.29 / 0.50 |
| DoS | 0.953 | 0.998 | 1.000 | 0.39 / 0.29 / 0.53 |
| Generic | 0.997 | 1.000 | 1.000 | 0.49 / 0.33 / 0.64 |
| Backdoor | 0.952 | 1.000 | 1.000 | 0.38 / 0.28 / 0.51 |
| Worms | 0.909 | 1.000 | 1.000 | 0.38 / 0.28 / 0.51 |

![zero day](results/figures/zero_day.png)

### 7.5 Results reported in the original project vs. this rebuild

| | Original README (reported) | Rebuild: original pipeline re-run | Rebuild: new design (test set) |
|---|---|---|---|
| Data | 15,018 UNSW-NB15 flows | 15,018-flow random sample of the training file (68.1 % attacks) | official test set, 82,332 flows |
| Detector | Isolation Forest, contamination auto | IF, 200 trees, fitted on the same mixed sample | IF fitted on benign train flows, ψ = 8192 |
| Risk mapping | min-max | min-max | balanced Platt |
| ALLOW | 12,789 (85.2 %) | 11,179 (74.4 %) | 28,582 (34.7 %) |
| CHALLENGE | 1,472 (9.8 %) | 3,137 (20.9 %) | 15,251 (18.5 %) |
| BLOCK | 757 (5.0 %) | 702 (4.7 %) | 38,499 (46.8 %) |
| ROC-AUC vs labels | not reported | **0.197** | **0.874** |
| Attacks allowed | not reported | 86.3 % | 12.1 % |
| Benign flows flagged | not reported | 50.9 % | 37.6 % |

![readme reproduction](results/figures/readme_reproduction.png)

**Explaining the differences.** The original sample, random seed handling, preprocessing details and library
versions are not recoverable, so exact shares cannot be expected to match. The *shape*, roughly 75–85 % ALLOW and
5 % BLOCK, is reproduced. The README presented "most flows fall below the low-risk threshold" as expected, but
in this file 68 % of flows **are attacks**. Isolation Forest isolates *rare* points. When most of the data is
attack traffic (Generic attacks are thousands of near-identical DNS flows), the attacks form the dense "normal"
mass and benign flows look anomalous. The resulting ranking is inverted (ROC-AUC 0.197), and 97.6 % of Generic
attacks were ALLOWed. The README noted that "normal flows are mostly identified correctly", but in the re-run
only 49.1 % of benign flows were ALLOWed.

The rebuild keeps the original idea (unsupervised Isolation Forest, metadata only, the 0.3 / 0.6 thresholds,
ALLOW / CHALLENGE / BLOCK) and changes three things: a benign-only known-good baseline, prior-independent
calibration, and evaluation on the held-out official test set.

### 7.6 Latency

| Path (CPU, 4 cores) | mean | p50 | p95 | p99 |
|---|---|---|---|---|
| Engine, single flow, IF (compiled) | 0.28 ms | 0.27 ms | 0.35 ms | 0.39 ms |
| Engine, single flow, hybrid IF + HGB | 2.28 ms | 2.22 ms | 2.59 ms | 3.53 ms |
| HTTP middleware round trip, IF | 2.02 ms | 1.85 ms | 2.75 ms | 3.48 ms |
| Policy only | 0.005 ms | 0.005 ms | 0.005 ms | 0.009 ms |
| Batch scoring | about 27,400 flows/s | | | |

Before the compiled scorer, the same IF engine path took 14.0 ms per flow (p50 13.7 ms).

![latency](results/figures/latency.png)

### 7.7 Live service demo

`scripts/demo_service.py` starts the real HTTP service and sends 22 requests carrying real test flows
(`results/demo_transcript.md`):

* The benign client *alice* is ALLOWed or challenged. Every challenge is passed by step-up, and her trust ends
  at 0.885.
* The client *mallory* behaves benignly for 2 requests, is blocked once on a benign flow that scored 0.995 (a
  false positive), fails 2 step-ups, is blocked on Exploits flows, and is **quarantined at request 15**. From
  then on every request returns 403, including the DoS flows.

## 8. Discussion

**Benign-only fitting is essential.** The largest single improvement over the original design comes from what
the unsupervised model is fitted on, not from the model itself. Zero trust is naturally framed as "verify
against a known-good baseline", and fitting on that baseline turns an inverted detector (AUC 0.197) into a useful
one (0.874).

**Unsupervised versus supervised.** On UNSW-NB15, supervised models are far stronger: AUC 0.984 against 0.874.
They also generalise surprisingly well to held-out families, because the families share low-level traits (short
TTL-anomalous, single-packet or high-rate flows). The learned fusion weights confirm this: logit weight 0.005
for IF against 1.01 for HGB, so the hybrid is essentially HGB. The anomaly detector still earns its place on the
hardest, benign-looking family. With Fuzzers unseen, IF flags 53 % against HGB's 43 %, and the OR-combination
flags 69 %. That costs benign FPR, which is why it is reported rather than adopted as the default. LOF is the
strongest unsupervised detector (AUC 0.917), but it costs O(n·k) memory at fit time and is slower at inference.
Isolation Forest stays the default for its training speed (0.8 s) and its 0.27 ms decisions.

**Trust is the strongest Level-2 mechanism.** Per-flow decisions alone let about 18 % of attack flows through
with IF, because each flow is judged in isolation. Accumulating evidence per entity, and using failed step-ups
as strong negative evidence, quarantines every simulated attacker within about 41–46 s. It also *reduces*
benign denials, because well-behaved entities get headroom (`r_eff < r`). Adaptive thresholds alone give a
modest leakage reduction (18.4 → 16.8 %) at a cost of about 2.4 points of extra benign friction. They are
useful as a surge response, not as a primary defence.

**Calibration and dataset shift.** Thresholds selected on validation for 5 % FPR give 7–19 % FPR on the test
set. This is the documented distribution shift between UNSW-NB15's training and testing partitions, and it
explains the high benign flag rates (28–38 % of benign test flows score ≥ 0.3). In a deployment, the
self-calibrating baseline absorbs part of this for the adaptive mechanism. Periodic re-calibration (§10) would
address the rest.

**An engineering lesson from development.** The first version of the adaptive baseline adapted with a 55-second
time constant, so it simply followed the surge and the thresholds never moved. A self-calibrating warm-up plus a
roughly 30-minute baseline time constant fixed this. A second simulation bug made compromised hosts fail step-up
before their attack began, which exaggerated the trust benefit. It was found and fixed before the final results.

## 9. Limitations

1. **Simulated entities.** UNSW-NB15 has no user identity, so trust and quarantine results depend on the
   simulation's assumptions: arrival rates, surge timing, and step-up pass rates of 95 % and 5 %. They show
   mechanism behaviour, not field performance.
2. **Benign friction is high** with the README thresholds (CHALLENGE for 18–24 % of benign flows in the
   simulation). A deployment would tune τ and w per environment, which config already allows.
3. **Dataset age and nature.** UNSW-NB15 (2015) mixes real normal traffic with synthetic attacks in a testbed.
   Its features are Argus/Bro flow statistics, not TLS-specific features such as JA3/JA4 fingerprints,
   certificate data or packet-length sequences.
4. **No adversarial robustness analysis.** An attacker who mimics benign metadata (padding, rate limiting) could
   evade Level 1. Trust accumulation raises the attacker's cost but does not remove the risk.
5. **The step-up channel is a stub.** HMAC time-window codes illustrate the protocol. A real deployment would
   use WebAuthn or an IdP-issued OTP.
6. **Validation-based calibration needs labels.** The anomaly detector itself is label-free, but mapping scores
   to calibrated risk uses a labelled validation split.

## 10. Future work

* Streaming deployment: Zeek/NetFlow/IPFIX export feeding the engine, with entity = source IP, device
  certificate or workload identity.
* Drift monitoring and scheduled re-calibration of Platt parameters on recent labelled incidents.
* Sequence models over per-entity flow histories (LSTM or Transformer autoencoders).
* Encrypted-traffic-specific features (TLS handshake metadata, JA4, packet-size and timing sequences) and
  evaluation on CIC-IDS2017/2018 and modern encrypted datasets.
* Threat-intelligence feeds as trust priors (`T₀` per entity reputation), and integration with cloud
  identity-aware proxies.

## 11. Conclusion

The rebuilt layer delivers the original vision as a measured, working system. Metadata-only risk scoring feeds
a zero-trust policy engine that re-verifies every flow. On real UNSW-NB15 data, the corrected Level 1 (benign-only
Isolation Forest, calibrated risk) reaches ROC-AUC 0.874, against 0.197 for the original configuration. Level 2's
continuous trust cuts attack traffic allowed by 37–54× in simulation while reducing benign denials, and every
decision takes well under a millisecond on a CPU.

## References

1. S. Rose, O. Borchert, S. Mitchell, S. Connelly, *Zero Trust Architecture*, NIST Special Publication 800-207, 2020.
2. F. T. Liu, K. M. Ting, Z.-H. Zhou, "Isolation Forest," *Proc. IEEE ICDM*, pp. 413–422, 2008.
3. N. Moustafa, J. Slay, "UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems (UNSW-NB15 Network Data Set)," *Proc. MilCIS*, 2015.
4. N. Moustafa, J. Slay, "The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set," *Information Security Journal: A Global Perspective*, 25(1–3), 2016.
5. M. Gambo, A. Almulhem, "A Survey on Zero Trust Security Architecture: Challenges and Future Directions," *IEEE Access*, vol. 11, 2023 (as cited in the original project).
6. J. Platt, "Probabilistic Outputs for Support Vector Machines and Comparisons to Regularized Likelihood Methods," in *Advances in Large Margin Classifiers*, MIT Press, 1999.
7. M. M. Breunig, H.-P. Kriegel, R. T. Ng, J. Sander, "LOF: Identifying Density-Based Local Outliers," *Proc. ACM SIGMOD*, 2000.
8. B. Schölkopf, J. Platt, J. Shawe-Taylor, A. Smola, R. Williamson, "Estimating the Support of a High-Dimensional Distribution," *Neural Computation*, 13(7), 2001.
9. O. Ledoit, M. Wolf, "A well-conditioned estimator for large-dimensional covariance matrices," *Journal of Multivariate Analysis*, 88(2), 2004.
10. F. Pedregosa et al., "Scikit-learn: Machine Learning in Python," *JMLR*, 12, 2011.
11. R. Sommer, V. Paxson, "Outside the Closed World: On Using Machine Learning for Network Intrusion Detection," *IEEE S&P*, 2010.
