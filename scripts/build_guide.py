#!/usr/bin/env python3
"""Build docs/Project_Guide.pdf: a long, two-level explanation of the whole project.

Every topic is explained twice: "In simple words" (analogies, no maths) and
"Technical detail" (equations, settings, numbers). Result tables are read from results/
so the guide always matches the latest run.
"""
from __future__ import annotations

import json
import os

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Image, KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate,
                                Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

R, FIG = "results", "results/figures"
OUT = "docs/Project_Guide.pdf"

# ------------------------------------------------------------------ fonts & styles
FONT, BOLD, MONO = "Helvetica", "Helvetica-Bold", "Courier"
_dv = "/usr/share/fonts/truetype/dejavu/"
if os.path.exists(_dv + "DejaVuSans.ttf"):
    pdfmetrics.registerFont(TTFont("DV", _dv + "DejaVuSans.ttf"))
    pdfmetrics.registerFont(TTFont("DVB", _dv + "DejaVuSans-Bold.ttf"))
    pdfmetrics.registerFont(TTFont("DVM", _dv + "DejaVuSansMono.ttf"))
    pdfmetrics.registerFontFamily("DV", normal="DV", bold="DVB", italic="DV", boldItalic="DVB")
    FONT, BOLD, MONO = "DV", "DVB", "DVM"

BLUE, ORANGE, INK, INK2 = colors.HexColor("#1757ac"), colors.HexColor("#b4501c"), colors.HexColor("#191919"), colors.HexColor("#666666")
ss = getSampleStyleSheet()
S = {
    "title": ParagraphStyle("t", fontName=BOLD, fontSize=24, leading=30, alignment=TA_CENTER, textColor=INK),
    "subtitle": ParagraphStyle("st", fontName=FONT, fontSize=12.5, leading=18, alignment=TA_CENTER, textColor=INK2),
    "h1": ParagraphStyle("h1", fontName=BOLD, fontSize=17, leading=22, spaceBefore=6, spaceAfter=8, textColor=BLUE),
    "h2": ParagraphStyle("h2", fontName=BOLD, fontSize=12.5, leading=16, spaceBefore=8, spaceAfter=4, textColor=INK,
                         keepWithNext=1),
    "body": ParagraphStyle("b", fontName=FONT, fontSize=10, leading=14.2, spaceAfter=5, textColor=INK),
    "simple_h": ParagraphStyle("sh", fontName=BOLD, fontSize=10.5, leading=14, textColor=colors.HexColor("#00785f"),
                               keepWithNext=1),
    "tech_h": ParagraphStyle("th", fontName=BOLD, fontSize=10.5, leading=14, textColor=ORANGE, keepWithNext=1),
    "eq": ParagraphStyle("eq", fontName=MONO, fontSize=9.2, leading=13, leftIndent=18, spaceBefore=2,
                         spaceAfter=6, textColor=colors.HexColor("#0e3d7e")),
    "code": ParagraphStyle("c", fontName=MONO, fontSize=7.8, leading=10, leftIndent=8, textColor=INK,
                           backColor=colors.HexColor("#f4f6f8"), borderPadding=4, spaceBefore=3, spaceAfter=8),
    "cap": ParagraphStyle("cap", fontName=FONT, fontSize=8.5, leading=11, alignment=TA_CENTER, textColor=INK2,
                          spaceAfter=10),
    "cell": ParagraphStyle("cell", fontName=FONT, fontSize=8, leading=10, textColor=INK),
    "cellb": ParagraphStyle("cellb", fontName=BOLD, fontSize=8, leading=10, textColor=colors.white),
    "q": ParagraphStyle("q", fontName=BOLD, fontSize=10, leading=14, spaceBefore=6, textColor=INK),
    "toc1": ParagraphStyle("toc1", fontName=FONT, fontSize=10.5, leading=15, leftIndent=10),
    "toc2": ParagraphStyle("toc2", fontName=FONT, fontSize=9, leading=12, leftIndent=28, textColor=INK2),
}


class Doc(SimpleDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Paragraph) and f.style.name in ("h1", "h2"):
            lvl = 0 if f.style.name == "h1" else 1
            key = f"k{id(f)}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(f.getPlainText(), key, level=lvl, closed=lvl > 0)
            self.notify("TOCEntry", (lvl, f.getPlainText(), self.page, key))


def footer(canv, doc):
    canv.saveState()
    canv.setFont(FONT, 8)
    canv.setFillColor(INK2)
    canv.drawString(2 * cm, 1.2 * cm, "Self-Adaptive Zero-Trust Security Layer · Project Guide")
    canv.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"page {doc.page}")
    canv.restoreState()


story: list = []
P = lambda t, s="body": story.append(Paragraph(t, S[s]))  # noqa: E731


def h1(t):
    story.append(PageBreak())
    P(t, "h1")


def h2(t):
    P(t, "h2")


def simple(*paras):
    P("In simple words", "simple_h")
    for p in paras:
        P(p)


def tech(*paras):
    P("Technical detail", "tech_h")
    for p in paras:
        if p.startswith("EQ:"):
            P(p[3:].strip(), "eq")
        else:
            P(p)


def code(t):
    story.append(Preformatted(t.strip("\n"), S["code"]))


def fig(name, caption, width=16.5):
    path = os.path.join(FIG, name)
    if not os.path.exists(path):
        return
    from reportlab.lib.utils import ImageReader
    iw, ih = ImageReader(path).getSize()
    w = width * cm
    story.append(KeepTogether([Image(path, width=w, height=w * ih / iw), Paragraph(caption, S["cap"])]))


def table(rows, widths=None, header=True):
    data = [[Paragraph(str(c), S["cellb"] if (header and i == 0) else S["cell"]) for c in r] for i, r in enumerate(rows)]
    t = Table(data, colWidths=[w * cm for w in widths] if widths else None, repeatRows=1 if header else 0)
    st = [("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#cfd6de")),
          ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f6f8fa")])]
    if header:
        st.append(("BACKGROUND", (0, 0), (-1, 0), BLUE))
    t.setStyle(TableStyle(st))
    story.append(t)
    story.append(Spacer(1, 8))


# ------------------------------------------------------------------ data
M = json.load(open(os.path.join(R, "metrics.json")))
DET = pd.DataFrame(M["detectors"]).set_index("detector")
SIM = pd.read_csv(os.path.join(R, "simulation_summary.csv"))
LAT = json.load(open(os.path.join(R, "latency.json")))
ZD = pd.read_csv(os.path.join(R, "zero_day.csv"))
REP = M["readme_reproduction"]
f3 = lambda x: f"{x:.3f}"  # noqa: E731
pc = lambda x: f"{100 * x:.1f} %"  # noqa: E731
NAMES = {"isolation_forest": "Isolation Forest", "mahalanobis": "Mahalanobis", "one_class_svm": "One-class SVM",
         "lof": "LOF", "autoencoder": "Autoencoder", "logistic_regression": "Logistic regression",
         "random_forest": "Random forest", "hist_gradient_boosting": "Hist. gradient boosting",
         "hybrid_if_hgb": "Hybrid IF + HGB"}

# ================================================================== title + contents
story.append(Spacer(1, 4 * cm))
P("Self-Adaptive Zero-Trust Security Layer<br/>for Encrypted Network Applications", "title")
story.append(Spacer(1, 0.6 * cm))
P("Project Guide: every part of the project, explained twice:<br/>"
  "<b>In simple words</b> (analogies) and <b>Technical detail</b> (equations, settings, numbers)", "subtitle")
story.append(Spacer(1, 1.2 * cm))
P("Dataset: UNSW-NB15 (real, official train/test partitions) · CPU-only · all numbers from results/", "subtitle")
story.append(Spacer(1, 3 * cm))
P("Team 12 · Department of Artificial Intelligence<br/>Amrita Vishwa Vidyapeetham, Coimbatore<br/>Guide: Ms. Likha O V", "subtitle")
story.append(Spacer(1, 0.5 * cm))
P("Dodla Nithya Sai · M. Vishnu Vardhan · P. Sreekar Reddy · S. Beena Reddy", "subtitle")
story.append(PageBreak())
P("Contents", "h1")
toc = TableOfContents()
toc.levelStyles = [S["toc1"], S["toc2"]]
story.append(toc)

# ================================================================== 1
h1("1. The big picture")
simple(
    "Imagine a large office building where every letter arriving is in a sealed, opaque envelope. The security desk "
    "cannot open the envelopes (that would violate privacy), but it can still look at the outside: how heavy the "
    "envelope is, how many arrive at once, who sends them, at what time and how often. A sudden flood of tiny envelopes "
    "at 3 a.m. from one sender looks suspicious even without reading anything.",
    "Encrypted network traffic is exactly like that. Our project looks only at the <i>outside</i> of each network "
    "conversation (a <b>flow</b>): durations, packet counts, byte counts, rates and timings. From these it computes a "
    "<b>risk score</b> between 0 (looks normal) and 1 (looks like an attack).",
    "A second part, the <b>zero-trust gatekeeper</b>, decides what to do with each request: let it through "
    "(<b>ALLOW</b>), ask the user to prove who they are again, for example with a one-time code (<b>CHALLENGE</b>), or "
    "refuse (<b>BLOCK</b>). It remembers how each user has behaved, so a long-standing good user gets a little "
    "benefit of the doubt and a misbehaving one loses it quickly. When the whole building is under attack, the "
    "gatekeeper becomes stricter with everyone.")
tech(
    "Two levels. <b>Level 1</b> (ML risk assessment): a feature pipeline (signed log1p, z-score, one-hot) feeds an "
    "Isolation Forest fitted on benign flows only. Its anomaly score is mapped to a calibrated risk "
    "r ∈ [0, 1] with class-balanced Platt scaling. <b>Level 2</b> (zero-trust enforcement): per-entity trust "
    "T<sub>e</sub> (an EWMA of 1 − r, with idle decay, step-up feedback and quarantine) is blended into an effective "
    "risk r<sub>eff</sub> = w·r + (1 − w)(1 − T<sub>e</sub>). The result is compared with thresholds "
    "τ<sub>low</sub> = 0.3 and τ<sub>high</sub> = 0.6, which shift down by δ when the fast alert-rate EWMA θ "
    "exceeds a self-calibrated baseline θ<sub>0</sub>.",
    "The layer is implemented as a Python library (<font face='%s'>src/zerotrust</font>), a FastAPI service and "
    "middleware returning HTTP 200/401/403, and a set of reproducible scripts. On the official UNSW-NB15 test set "
    "(82,332 flows) the Isolation Forest reaches ROC-AUC %s, and one decision takes %.2f ms (p50) on a CPU." %
    (MONO, f3(DET.loc["isolation_forest", "test_roc_auc"]), LAT["isolation_forest"]["single_flow_end_to_end"]["p50_ms"]))
fig("architecture.png", "Figure 1. Architecture: Level 1 (blue) computes risk; Level 2 (orange) enforces zero trust.")

h2("1.1 What was rebuilt, and why")
P("The original project's files were lost; only the README remained. Everything here was rebuilt from that README: "
  "the dataset it names (UNSW-NB15), its two-level design, its Isolation Forest, and its thresholds 0.3 / 0.6 with "
  "ALLOW / CHALLENGE / BLOCK. Then everything was <b>measured properly</b>. The rebuild also discovered a serious "
  "flaw in the original configuration (section 14) and fixed it, and it adds the parts that make the layer "
  "<i>self-adaptive</i>: continuous trust, step-up feedback, quarantine and adaptive thresholds.")

h2("1.2 One request, step by step (a worked example)")
simple("Follow one real request from the live demo. The user <i>alice</i> has made one normal request, so her trust "
       "is 0.746. Her next flow looks unusual to the model (risk 0.626). Because she has some trust, the gatekeeper "
       "softens the risk a little (to 0.514). That lands in the middle band, so she is asked to verify herself. She "
       "passes, her trust goes back up, and her later normal requests go straight through.")
tech("Numbers from <font face='%s'>results/logs/demo_audit.jsonl</font> (request 2, real UNSW-NB15 benign flow):" % MONO,
     "EQ: Level 1   r = Platt(IF score) = 0.6256",
     "EQ: Level 2   r_eff = 0.7·0.6256 + 0.3·(1 − 0.746) = 0.4379 + 0.0762 = 0.5141",
     "EQ: decision  0.3 ≤ 0.5141 ≤ 0.6  ⇒  CHALLENGE (HTTP 401, WWW-Authenticate: StepUp)",
     "EQ: trust     T ← 0.8·0.746 + 0.2·(1 − 0.6256) = 0.6717",
     "EQ: step-up   pass  ⇒  T ← T + 0.5·(1 − T)   (the retried request is itself evaluated again first)",
     "The same flow for a brand-new entity (T = 0.7) would give r<sub>eff</sub> = 0.528, also CHALLENGE. For "
     "<i>mallory</i>, after two failed step-ups and a run of Exploits flows, trust fell below 0.15 at request 15 "
     "and every later request was blocked, whatever its risk.")

# ================================================================== 2
h1("2. Zero trust in one chapter")
simple(
    "Old-style security is like a castle with a moat: once you cross the drawbridge, you can walk anywhere inside. "
    "If an attacker gets in once (a stolen password, an infected laptop), the castle trusts them completely.",
    "Zero trust is more like an airport. You show your boarding pass at security, again at the gate, and staff "
    "watch for unusual behaviour the whole time. Being inside does not make you trusted. Every request is checked, "
    "every time.")
tech(
    "NIST SP 800-207 defines zero-trust architecture (ZTA) around a <b>policy decision point</b> (policy engine plus "
    "policy administrator) and a <b>policy enforcement point</b> (PEP). The engine computes access decisions from "
    "identity, device state, behaviour and threat intelligence. This project's mapping is:",
    "• Policy engine: <font face='%s'>ZeroTrustPolicy.decide()</font>, fed by Level-1 risk, entity trust and the "
    "global threat level.<br/>"
    "• PEP: the FastAPI middleware in front of <font face='%s'>/api/*</font>.<br/>"
    "• Tenets implemented: per-request decisions; dynamic policy; continuous monitoring (trust EWMA); strict "
    "re-authentication (step-up on CHALLENGE); least privilege when trust is low (quarantine)." % (MONO, MONO))

h2("2.1 Threat model: who are we defending against?")
simple("We assume an attacker who can send any traffic they like and may even have stolen a user's password, but "
       "does not have the user's phone (the second factor). We cannot read the contents of traffic. We do not "
       "cover attackers who deliberately study the model to fool it, or attackers who take over the security layer "
       "itself.")
table([["Aspect", "Assumption"],
       ["Adversary", "External attacker or compromised internal host; the 9 UNSW-NB15 attack families"],
       ["Visibility", "Flow metadata only; payload encrypted"],
       ["Attacker capability", "Arbitrary traffic; may hold a first factor, not the second (passes step-up with p ≈ 0.05)"],
       ["Out of scope", "Adversarial evasion and mimicry, poisoning of the benign baseline, compromise of the enforcement point, volumetric DDoS"],
       ["Trust anchors", "Integrity of the flow exporter, the model files and the step-up secret"]], [4, 12.5])

# ================================================================== 3
h1("3. The dataset: UNSW-NB15")
simple(
    "To teach and test a security system you need examples of normal traffic and of attacks, labelled correctly. "
    "UNSW-NB15 is a public collection made by the University of New South Wales: researchers generated a mix of "
    "real everyday traffic and nine kinds of attacks in a lab, then described each conversation with about forty "
    "measurements. It comes already split into a training file and a testing file.",
    "We chose it because the original README named it, it is a standard benchmark that examiners recognise, and its "
    "measurements are the kind you can still collect when traffic is encrypted.")
tech(
    "Official partitions: training file 175,341 flows (56,000 normal / 119,341 attack), testing file 82,332 flows "
    "(37,000 / 45,332). Attack families: Generic, Exploits, Fuzzers, DoS, Reconnaissance, Analysis, Backdoor, "
    "Shellcode, Worms. Download: <font face='%s'>scripts/download_data.py</font> fetches the unmodified official CSVs from "
    "public git-LFS mirrors, resumes partial downloads with HTTP Range requests, and verifies SHA-256 and row counts. "
    "Raw data is not committed." % MONO)
table([["Split", "Origin", "Flows", "Benign", "Attack", "Used for"],
       ["train", "80 % of training file (stratified by category)", "140,272", "44,800", "95,472", "fitting"],
       ["validation", "20 % of training file", "35,069", "11,200", "23,869", "calibration, thresholds, model selection"],
       ["test", "official testing file", "82,332", "37,000", "45,332", "final numbers only"]],
      [2, 5, 1.6, 1.6, 1.6, 4.4])
P("Why three splits? If you tune a threshold on the same data you report on, the result is optimistic, like a "
  "student who has seen the exam. Validation is the practice exam; test is the real one, opened once.")

# ================================================================== 4
h1("4. Features and preprocessing")
simple(
    "A flow is described by numbers like 'bytes sent = 1580' and labels like 'protocol = tcp'. Computers learn best "
    "when numbers are on similar scales, but byte counts range from 0 to billions. So we squash big numbers with a "
    "logarithm (1,000,000 becomes about 14), centre and scale every column, and turn labels like 'tcp' into on/off "
    "switches.",
    "We also throw away five columns that could only be computed by <i>reading inside</i> the envelope (for example "
    "the HTTP method). Keeping them would be cheating for an encrypted-traffic system.")
tech(
    "Dropped: <font face='%s'>id, label, attack_cat</font> (identifiers and targets) and the payload-derived "
    "<font face='%s'>trans_depth, response_body_len, ct_flw_http_mthd, is_ftp_login, ct_ftp_cmd</font>. Kept: 34 numeric "
    "and 3 categorical columns (proto, service, state). Total: 61 model inputs." % (MONO, MONO),
    "EQ: x' = sign(x)·log(1 + |x|)        z = (x' − μ_train) / σ_train,  clipped to [−20, 20]",
    "Missing or invalid values are replaced by the training median. Categorical columns are one-hot encoded over "
    "their 8 most frequent training values plus an 'other' bucket, so unseen values never crash the service. "
    "A pandas-free <font face='%s'>transform_record()</font> gives the identical vector for a single flow, which "
    "is the low-latency online path." % MONO)

# ================================================================== 5
h1("5. Level 1: the Isolation Forest")
simple(
    "Play '20 questions' to find one person in a crowd. Someone ordinary ('brown hair, medium height') needs many "
    "questions, because lots of people match. Someone unusual ('three-metre-tall person in a red cape') is found in "
    "two questions. The Isolation Forest plays this game with random questions like 'are bytes sent above 1,200?'. "
    "Flows that get isolated after only a few questions are unusual, and unusual means risky.",
    "We let it learn only from known-good traffic. It learns what 'ordinary' looks like, and anything that stands "
    "out from that gets a high score. This matches the zero-trust idea of a trusted baseline.")
tech(
    "An isolation tree splits a random feature at a random value between its min and max, recursively, on a "
    "subsample of ψ points. The anomaly score of x is",
    "EQ: s(x, ψ) = 2^( −E[h(x)] / c(ψ) ),   c(n) = 2H(n−1) − 2(n−1)/n,   H(i) ≈ ln i + 0.5772",
    "Here h(x) is the path length (plus c(n<sub>leaf</sub>) for unresolved leaves). s near 1 means anomalous. "
    "Settings: 300 trees, contamination='auto'. Grid on validation ROC-AUC over ψ ∈ {256, 1024, 4096, 8192} × "
    "max_features ∈ {1.0, 0.5}. Best: ψ = 8192, max_features = 0.5 (validation AUC %s). Fit time: %.1f s on "
    "44,800 benign flows." % (f3(M["isolation_forest_best"]["val_roc_auc"]), DET.loc["isolation_forest", "fit_seconds"]))
fig("isolation_forest_grid.png", "Figure 2. Isolation Forest hyper-parameter grid (validation split only).", 10)
h2("5.1 The compiled forest (speed)")
simple("scikit-learn's Isolation Forest is fast for big batches but slow for a single flow (about 10 ms), "
       "because it loops over 300 trees in Python. We rewrote the scoring so that all trees are walked at once, "
       "like 300 people taking one step together instead of one after another.")
tech("<font face='%s'>CompiledForest</font> flattens all trees into node arrays (left, right, feature, threshold, "
     "leaf value = depth + c(n<sub>leaf</sub>) − 1). A batch of flows advances through every tree in one numpy "
     "step per level (at most about 13 levels). The result equals scikit-learn to within 1e-15 (unit-tested), and "
     "single-flow scoring drops from about 10.7 ms to about 0.2 ms." % MONO)

# ================================================================== 6
h1("6. Baselines: what we compare against")
simple("A result means little on its own. We compare against four other 'spot the unusual' methods and three "
       "methods that learn from labelled attacks. The labelled ones are like a guard trained with photos of known "
       "criminals: excellent at catching those, less sure about brand-new ones.")
tech("Anomaly detectors (benign-only): Mahalanobis distance with Ledoit-Wolf covariance; one-class SVM (RBF "
     "kernel approximated by 300 Nyström components, SGD-OCSVM, ν = 0.05); Local Outlier Factor (k = 20, novelty "
     "mode, 20k benign subset); MLP autoencoder 61-32-8-32-61, scored by reconstruction MSE. Supervised: logistic "
     "regression, random forest (200 trees), histogram gradient boosting (300 iterations). Heavy-tailed scores are "
     "log-transformed and supervised outputs converted to log-odds; both transforms are monotone, so ROC-AUC is "
     "unchanged.")

# ================================================================== 7
h1("7. From score to risk: calibration")
simple(
    "Each detector speaks its own language: one says '0.52', another '7.3'. The gatekeeper needs one common "
    "language: a risk between 0 and 1 where 0.3 and 0.6 mean the same thing whatever detector is used. Calibration "
    "is the translator.",
    "There is a subtlety. Our practice data is 68 % attacks, but real networks are mostly normal traffic. A "
    "translator trained naively would think 'most things are attacks' and call everything risky. We use a "
    "<i>balanced</i> translator that gives normal and attack examples equal weight, so the risk reflects the "
    "evidence in the flow, not how common attacks happened to be in our data.")
tech(
    "Class-balanced Platt scaling, fitted on validation with weights w<sub>y</sub> = N / (2N<sub>y</sub>):",
    "EQ: r(x) = σ( a·(s(x) − μ_s)/σ_s + b ),   σ(u) = 1/(1 + e^(−u))",
    "With balanced weights the fitted r estimates Λ/(1 + Λ), where Λ = p(s | attack) / p(s | benign) is the "
    "likelihood ratio. So r = 0.3 means Λ ≈ 0.43 and r = 0.6 means Λ = 1.5. For Isolation Forest: a = %.2f, b = %.2f. "
    "The original project used min-max scaling r = (s − s<sub>min</sub>)/(s<sub>max</sub> − s<sub>min</sub>), which "
    "depends on the extremes of one batch and is unusable online. It is kept only to reproduce the original." %
    (M["calibration"]["isolation_forest"]["a"], M["calibration"]["isolation_forest"]["b"]),
    "Hybrid extension: r = σ(β<sub>0</sub> + Σ<sub>k</sub> β<sub>k</sub>·logit r<sub>k</sub>), a balanced logistic "
    "regression over the calibrated IF and HGB risks. Learned weights: IF %.3f, HGB %.3f (IF adds almost nothing "
    "on the families HGB has seen)." % tuple(M["fusion_weights"]["w"]))
fig("risk_distribution.png", "Figure 3. Calibrated risk of benign vs attack test flows, with the 0.3 / 0.6 thresholds.")

# ================================================================== 8
h1("8. Level 2: continuous trust")
simple(
    "Think of a credit score for each user or device. It starts at a cautious middle value (0.7, never full trust; "
    "that is the 'zero' in zero trust). Every normal flow nudges it up a little, every risky flow pulls it down, "
    "and passing an extra identity check raises it a lot. Failing that check cuts it in half. If the score drops "
    "below a floor (0.15), the device is put in quarantine: everything is blocked for 5 minutes. If a device goes "
    "quiet, its score slowly drifts back to the cautious middle, because old good behaviour should not be trusted "
    "forever.")
tech(
    "For entity e and flow risk r<sub>t</sub>:",
    "EQ: idle decay    T ← T0 + (T − T0)·exp(−Δt/τ)              T0 = 0.7, τ = 600 s",
    "EQ: effective     r_eff = w·r_t + (1 − w)·(1 − T)             w = 0.7",
    "EQ: update        T ← (1 − α)·T + α·(1 − r_t)                 α = 0.2",
    "EQ: step-up pass  T ← T + g·(1 − T)     fail  T ← f·T          g = 0.5, f = 0.5",
    "EQ: quarantine    T < 0.15  ⇒  BLOCK every request for Q = 300 s",
    "A BLOCKed flow can never raise trust. Effect of w: a fully trusted entity (T = 1) still gets CHALLENGE once "
    "r<sub>t</sub> ≥ 0.43 and BLOCK once r<sub>t</sub> > 0.86. A brand-new entity (T = 0.7) starts with a 0.09 risk "
    "surcharge.")

# ================================================================== 9
h1("9. Level 2: self-adaptive thresholds")
simple(
    "A smoke detector in a kitchen should not scream every time someone makes toast, but if the whole building "
    "starts filling with smoke it should become extra sensitive. Our layer first watches traffic for a while to "
    "learn how many alerts are 'normal for this network'. If alerts suddenly become much more frequent than that "
    "(an attack wave), it lowers its thresholds, so borderline flows get challenged or blocked sooner. When things "
    "calm down, the thresholds go back.")
tech(
    "EQ: threat level  θ  ← (1 − β)·θ + β·1[r_t ≥ τ_low]           β  = 0.005  (fast)",
    "EQ: baseline      θ0 ← (1 − β0)·θ0 + β0·1[r_t ≥ τ_low]        β0 = 3·10⁻⁵ (slow)",
    "EQ: warm-up       first 2,000 flows: θ0 = running mean, δ = 0",
    "EQ: shift         δ = min(0.15, 0.5·max(0, θ − θ0)),   τ_low' = τ_low − δ,   τ_high' = τ_high − δ",
    "The baseline must adapt <b>much</b> more slowly than θ. At about 18 flows/s in the simulation, β = 0.005 "
    "averages roughly the last 11 s and β<sub>0</sub> roughly the last 30 min. An earlier version with "
    "β<sub>0</sub> = 0.001 (about 55 s) followed the attack wave, so the thresholds never moved. That bug was "
    "found by looking at the timeline plot.")

# ================================================================== 10
h1("10. The policy engine and the decision record")
simple("The policy engine is the judge. It reads the flow's risk, the entity's trust and the current thresholds, "
       "gives a verdict (ALLOW, CHALLENGE or BLOCK), and writes it down in a logbook with all the reasons, so that "
       "any decision can be audited later.")
tech("Decision rule: quarantined ⇒ BLOCK; else r<sub>eff</sub> &lt; τ<sub>low</sub>' ⇒ ALLOW (HTTP 200); "
     "r<sub>eff</sub> ≤ τ<sub>high</sub>' ⇒ CHALLENGE (401); otherwise BLOCK (403). The engine is thread-safe "
     "(a lock around entity state). Every decision becomes one JSON line in the audit log:")
code(json.dumps({"flow_id": 2, "entity_id": "alice", "risk_score": 0.6256, "effective_risk": 0.5141,
                 "trust_before": 0.746, "trust_after": 0.6717, "trust_level": "MEDIUM", "action": "CHALLENGE",
                 "description": "Step-up authentication required", "response_code": 401,
                 "thresholds": {"low": 0.3, "high": 0.6, "threat_level": 0.5, "baseline": 0.5},
                 "reason": "Suspicious behaviour pattern based on risk score",
                 "metadata": {"dur": 4e-06, "proto": "udp", "spkts": 2, "sbytes": 78}}, indent=1))

# ================================================================== 11
h1("11. The enforcement service (HTTP)")
simple("The security layer runs as a small web service. Any application can sit behind it: before a request "
       "reaches the app, the service checks it. A normal request goes through. A suspicious one gets "
       "'401: please verify yourself', and the client can retry with a one-time code. A dangerous one gets "
       "'403: forbidden'.")
tech("FastAPI app (<font face='%s'>src/zerotrust/service.py</font>). Middleware on /api/*: headers X-Entity-ID and "
     "X-Flow (flow metadata as JSON), optional X-StepUp-Code. Endpoints: POST /v1/evaluate, POST /v1/step-up, "
     "GET /v1/entities/{id}, GET /v1/stats, GET /health. Step-up codes are 6-digit HMAC-SHA256 values over "
     "(entity, 30-second window), checked with a constant-time comparison and accepting the previous window. "
     "The secret comes from ZT_STEPUP_SECRET. With ZT_DEMO=1 a demo endpoint issues codes (it stands in for "
     "SMS or an authenticator app)." % MONO)
code("PYTHONPATH=src ZT_DEMO=1 uvicorn zerotrust.service:app --port 8000\n"
     "curl -s localhost:8000/v1/evaluate -H 'content-type: application/json' \\\n"
     "  -d '{\"entity_id\":\"alice\",\"flow\":{\"dur\":0.82,\"proto\":\"tcp\",\"spkts\":14,\"sbytes\":1580}}'")

# ================================================================== 12
h1("12. How we measure: evaluation metrics")
simple(
    "Picture a metal detector at the airport. <b>Recall</b>: of all the people carrying knives, how many did it "
    "catch? <b>Precision</b>: of all the people it beeped at, how many really had knives? <b>False-positive rate</b>: "
    "how many innocent travellers got stopped? <b>F1</b> balances precision and recall. <b>ROC-AUC</b> asks: if I "
    "pick one attacker and one innocent person at random, how often does the detector rank the attacker as more "
    "suspicious? 1.0 is perfect and 0.5 is a coin flip.")
tech(
    "EQ: precision = TP/(TP+FP)   recall = TPR = TP/(TP+FN)   FPR = FP/(FP+TN)   F1 = 2PR/(P+R)",
    "ROC-AUC is the area under TPR versus FPR across all thresholds (threshold-free ranking quality). PR-AUC is "
    "average precision. Three-way actions are scored twice: <b>flag</b> = not ALLOW (r ≥ 0.3) and <b>block</b> = "
    "r > 0.6. Extra operating points come from validation: the best-F1 threshold, and the threshold at 5 % "
    "validation FPR. Latency is measured with time.perf_counter around single decisions (p50, p95, p99).")

# ================================================================== 13
h1("13. Results: Level 1 detectors")
rows = [["Detector", "ROC-AUC", "PR-AUC", "Flag P", "Flag R", "Flag F1", "Flag FPR", "Block FPR"]]
for n in ["isolation_forest", "mahalanobis", "lof", "autoencoder", "one_class_svm", "logistic_regression",
          "random_forest", "hist_gradient_boosting", "hybrid_if_hgb"]:
    d = DET.loc[n]
    rows.append([NAMES[n], f3(d.test_roc_auc), f3(d.test_pr_auc), f3(d.policy_flag_precision),
                 f3(d.policy_flag_recall), f3(d.policy_flag_f1), f3(d.policy_flag_fpr), f3(d.policy_block_fpr)])
table(rows, [4.2, 1.6, 1.6, 1.5, 1.5, 1.6, 1.7, 1.8])
simple("The labelled-attack methods (bottom rows) are the strongest, because they have seen every attack family. "
       "Among methods that never see attacks, LOF is best, and our Isolation Forest is respectable (0.87) while "
       "being the fastest. The one-class SVM struggles. All methods flag a sizeable share of normal test traffic: "
       "UNSW-NB15's test file looks somewhat different from its training file.")
fig("detector_comparison.png", "Figure 4. Detector comparison on the official test set.")
fig("roc_pr_curves.png", "Figure 5. ROC and precision-recall curves.")
fig("decision_matrix.png", "Figure 6. Decision matrix (rows: truth; columns: action) with the static 0.3 / 0.6 policy.")
fig("per_category_actions.png", "Figure 7. Actions per traffic category. Fuzzers, Shellcode and Reconnaissance are the hardest for IF.")
fig("zero_trust_dashboard.png", "Figure 8. The original project's dashboard, regenerated on the official test set.")

# ================================================================== 14
h1("14. The original project vs. this rebuild")
simple(
    "The original README reported that about 85 % of flows were allowed and only 5 % blocked, and called that "
    "'as expected'. We re-ran the same recipe. But the training file is 68 % attacks! An 'odd-one-out' detector "
    "trained on a crowd that is mostly attackers learns that attackers are the normal ones, so it lets them in and "
    "flags the innocent minority. Measured against the true labels, the original recipe is <b>worse than a coin "
    "flip</b>. The fix is simple: learn 'normal' only from known-good traffic.")
dist = REP["distribution"]
table([["", "Original README (reported)", "Original pipeline re-run", "Rebuild (test set)"],
       ["ALLOW", "12,789 (85.2 %)", f"{dist['ALLOW']['flows']:,} ({pc(dist['ALLOW']['share'])})",
        f"{M['policy_actions']['isolation_forest']['distribution']['ALLOW']['flows']:,}"],
       ["CHALLENGE", "1,472 (9.8 %)", f"{dist['CHALLENGE']['flows']:,} ({pc(dist['CHALLENGE']['share'])})",
        f"{M['policy_actions']['isolation_forest']['distribution']['CHALLENGE']['flows']:,}"],
       ["BLOCK", "757 (5.0 %)", f"{dist['BLOCK']['flows']:,} ({pc(dist['BLOCK']['share'])})",
        f"{M['policy_actions']['isolation_forest']['distribution']['BLOCK']['flows']:,}"],
       ["ROC-AUC", "not reported", f3(REP["roc_auc"]), f3(DET.loc["isolation_forest", "test_roc_auc"])],
       ["Attacks allowed", "not reported", pc(REP["attacks_allowed"]),
        pc(M["policy_actions"]["isolation_forest"]["attacks_allowed"])]],
      [3, 4, 4, 4])
tech("Original pipeline: 15,018-flow random sample of the training file (68.1 % attacks); Isolation Forest "
     "(200 trees) fitted on that same mixed, unlabelled sample; min-max risk; thresholds 0.3 / 0.6. The action "
     "shares are reproduced in shape (74.4 / 20.9 / 4.7 % against the reported 85.2 / 9.8 / 5.0 %). Exact equality "
     "cannot be expected because the original sample, preprocessing and library versions are unknown. Generic "
     "attacks, thousands of near-identical DNS flows, form the densest region, so they look the most 'normal' "
     "(97.6 % ALLOWed).")
fig("readme_reproduction.png", "Figure 9. Left: reported vs reproduced action shares. Right: the inverted risk distribution.")

# ================================================================== 15
h1("15. The adaptive simulation")
simple(
    "The dataset has no names attached to flows, so we cannot directly test 'trust per user'. We built a pretend "
    "office: 300 normal users and 30 compromised machines. Each pretend user sends <b>real</b> normal flows from "
    "the test set. Each compromised machine sends real normal flows at first, then switches to real attack flows. "
    "Most attackers start together in a 'wave' between minutes 30 and 40. When challenged, real users pass 95 % "
    "of the time and attackers 5 % (they have the password but not the phone). We compared four gatekeepers, "
    "five times each with different random seeds.")
rows = [["Risk model", "Variant", "Malicious allowed", "Benign denied", "Benign friction", "Time to quarantine"]]
for _, r in SIM.iterrows():
    ttq = r["median_time_to_quarantine_s_mean"]
    rows.append([NAMES[r.model], r.variant, f"{100 * r.malicious_allowed_rate_mean:.2f} %", pc(r.benign_user_flow_denied_mean),
                 pc(r.benign_user_flow_friction_mean), "n/a" if pd.isna(ttq) else f"{ttq:.1f} s"])
table(rows, [3, 4.6, 2.3, 2.2, 2.2, 2.4])
tech("Simulation: one hour; benign Poisson rate 1/20 s; attacker rate 1/5 s; 70 % of attack starts inside "
     "[1800, 2400] s; about 66.5k flows per run; 5 seeds. Metrics: malicious flows allowed (ALLOW, or CHALLENGE then "
     "passed); benign flows denied (BLOCK or failed step-up); benign friction (CHALLENGE or BLOCK); time from attack "
     "start to quarantine. Only the grouping, timing and step-up outcomes are simulated. Every risk comes from the "
     "real model on a real flow.")
simple("Result: remembering each user's behaviour (trust) is what really works. It stops almost all attack flows "
       "(from 18 % leaking down to well under 1 %) and annoys normal users <i>less</i>, because good users earn "
       "headroom. Adaptive thresholds alone help only a little and add some friction, but they do respond to the "
       "wave.")
fig("simulation_variants.png", "Figure 10. Four Level-2 variants (mean ± sd over 5 seeds).")
fig("simulation_timeline.png", "Figure 11. One run: threat level and thresholds (top), trust of two users and two attackers (middle), cumulative decisions (bottom).")

# ================================================================== 16
h1("16. Zero-day test: unseen attack families")
simple("What if a completely new kind of attack appears? We pretend each attack family is brand new: we hide it "
       "from training, then see whether it gets caught. The labelled-attack model (HGB) still catches most new "
       "families, because attacks share telltale signs. But for Fuzzers, which look a lot like normal traffic, our "
       "Isolation Forest catches more, and using both together catches the most.")
piv = ZD.pivot(index="held_out", columns="model", values="recall_flag")
fpr = ZD.pivot(index="held_out", columns="model", values="benign_fpr_flag")
rows = [["Held-out family", "IF recall", "HGB recall", "max(IF,HGB) recall", "Benign FPR IF / HGB / max"]]
for c in piv.sort_values("hist_gradient_boosting").index:
    rows.append([c, f3(piv.loc[c, "isolation_forest"]), f3(piv.loc[c, "hist_gradient_boosting"]),
                 f3(piv.loc[c, "max(IF, HGB)"]),
                 f"{fpr.loc[c, 'isolation_forest']:.2f} / {fpr.loc[c, 'hist_gradient_boosting']:.2f} / {fpr.loc[c, 'max(IF, HGB)']:.2f}"])
table(rows, [3.4, 2.2, 2.2, 3.2, 4.6])
tech("Protocol: for each family c, its flows are removed from both train and validation (so calibration is also "
     "blind to c). HGB is retrained; Isolation Forest is unchanged (it never sees attacks) but recalibrated without "
     "c. Recall is measured on family c in the test set at r ≥ 0.3.")
fig("zero_day.png", "Figure 12. Leave-one-family-out recall and the benign false-positive cost.")

# ================================================================== 17
h1("17. Speed: decision latency")
L = LAT
table([["Path", "p50", "p95", "p99"],
       ["Engine, single flow, IF (compiled)"] + [f"{L['isolation_forest']['single_flow_end_to_end'][k]:.2f} ms" for k in ("p50_ms", "p95_ms", "p99_ms")],
       ["Engine, single flow, hybrid"] + [f"{L['hybrid']['single_flow_end_to_end'][k]:.2f} ms" for k in ("p50_ms", "p95_ms", "p99_ms")],
       ["HTTP middleware round trip"] + [f"{L['http_middleware_isolation_forest'][k]:.2f} ms" for k in ("p50_ms", "p95_ms", "p99_ms")],
       ["Policy only"] + [f"{L['isolation_forest']['policy_only'][k]:.4f} ms" for k in ("p50_ms", "p95_ms", "p99_ms")]],
      [7, 2.5, 2.5, 2.5])
simple("A decision takes about a quarter of a millisecond: thousands of decisions per second on an ordinary laptop "
       "processor, with no graphics card.")
fig("latency.png", "Figure 13. Latency percentiles (log scale).", 12)

# ================================================================== 18
h1("18. Code walkthrough")
files = [
    ("scripts/download_data.py", "Resumable, checksum-verified download of the two official CSVs. Tries several mirrors; HTTP Range resume of a .part file; SHA-256 and row-count checks."),
    ("src/zerotrust/data.py", "load_csv() strips BOM/whitespace; load_splits() returns Splits(train, val, test) with a stratified 80/20 split; feature_columns() removes identifiers, targets and the five payload-derived columns."),
    ("src/zerotrust/features.py", "FlowFeaturizer: fit() learns medians, scaler and top-k vocabularies; transform() for DataFrames; transform_record() for one dict (pandas-free, identical output)."),
    ("src/zerotrust/models.py", "Detector interface fit/score (larger = riskier). CompiledForest + IsolationForestDetector; Mahalanobis, one-class SVM, LOF, autoencoder; LR, RF, HGB returning log-odds."),
    ("src/zerotrust/risk.py", "MinMaxRisk (original), PlattRisk (balanced), StackedFusion (hybrid), threshold_actions() (vectorised static policy)."),
    ("src/zerotrust/policy.py", "ZeroTrustPolicy: entity states, trust maths, quarantine, adaptive thresholds, report_challenge(); Decision dataclass = the audit record."),
    ("src/zerotrust/engine.py", "RiskModel (featuriser + detectors + calibrators + optional fusion; save/load with joblib), AuditLog (JSONL), ZeroTrustEngine.evaluate()."),
    ("src/zerotrust/service.py", "FastAPI app factory create_app(), the zero-trust middleware, HMAC step-up codes, REST endpoints."),
    ("src/zerotrust/simulate.py", "build_events() (real flows → simulated entities/timeline), run_policy(), summarise(), the four VARIANTS."),
    ("src/zerotrust/metrics.py", "binary/ranking/action metrics, best-F1 and fixed-FPR threshold selection, per-category shares."),
    ("scripts/train_evaluate.py", "Full Level-1 experiment: IF grid, all detectors, calibration, hybrid, README reproduction; writes metrics.json and models."),
    ("scripts/simulate_adaptive.py · zero_day_eval.py · benchmark_latency.py · demo_service.py · make_figures.py · run_all.sh", "The remaining experiments, the live demo, figures and the one-command pipeline."),
    ("tests/", "31 pytest tests: synthetic sanity data for features/models/policy/service, plus checks on real artefacts when present."),
]
table([["File", "What it does"]] + [[f"<font face='{MONO}'>{a}</font>", b] for a, b in files], [5.5, 11])
h2("18.1 The heart of the engine")
code('''def evaluate(self, flow: dict, entity_id="anonymous", ...):
    risk = float(self.model.risk(flow)[0])          # Level 1: features -> IF -> Platt
    d = self.policy.decide(entity_id, risk, ...)     # Level 2: trust + thresholds -> action
    self.audit.write(d)                              # JSONL audit trail
    return d''')
h2("18.2 The decision rule")
code('''r_eff = self.w * risk + (1.0 - self.w) * (1.0 - st.trust)
if now < st.quarantined_until:   level = "HIGH"            # quarantine
else:                            level = "LOW" if r_eff < lo else ("MEDIUM" if r_eff <= hi else "HIGH")
st.trust = (1 - self.alpha) * st.trust + self.alpha * (1 - risk)   # continuous verification''')
h2("18.3 How to run everything")
code('''pip install -r requirements.txt
python scripts/download_data.py      # data/ (verified)
bash scripts/run_all.sh              # ~4 min on 4 CPU cores
pytest -q                            # 31 tests
python scripts/build_guide.py        # this PDF''')

# ================================================================== 19
h1("19. Limitations and future work")
simple("Honest limits: the 'users' in the simulation are pretend groupings of real flows; the identity-check pass "
       "rates are assumptions; the dataset is from 2015 and was made in a lab; a clever attacker could try to make "
       "attack traffic look normal; and with the original thresholds, normal users are asked to verify themselves "
       "quite often.")
tech("(1) Simulated entities and step-up rates. (2) Train-to-test shift in UNSW-NB15: 5 % validation FPR becomes "
     "7–19 % on test; 28–38 % of benign test flows score ≥ 0.3. (3) No adversarial-evasion or poisoning analysis. "
     "(4) The step-up channel is a stub (use WebAuthn or IdP OTP in production). (5) Calibration needs a labelled "
     "validation set. Future work: streaming deployment with Zeek/IPFIX; drift monitoring and periodic "
     "re-calibration; sequence autoencoders or LSTMs per entity; TLS-specific features (JA4, packet-size "
     "sequences); evaluation on CIC-IDS2017/2018; threat-intel reputation as trust priors.")

# ================================================================== 20 viva
h1("20. Likely viva questions, with answers")
QA = [
    ("What problem does the project solve?", "Detecting malicious activity in encrypted traffic without decryption, and turning that detection into graded zero-trust access decisions (ALLOW / CHALLENGE / BLOCK) that adapt over time."),
    ("Why metadata only?", "Payload is encrypted. Decrypting via TLS interception is costly, privacy-invasive and breaks pinning. Flow metadata (sizes, counts, timing, TTL) stays visible. We removed five DPI-derived columns to stay honest."),
    ("Why UNSW-NB15?", "Named in the original README; public, standard, modern compared with KDD'99/NSL-KDD; flow-level features; official train/test split; nine attack families for per-category and zero-day analysis."),
    ("Why Isolation Forest?", "Unsupervised (no attack labels needed for fitting), linear-time training, sub-millisecond scoring with our compiled scorer, few parameters, and it fits the 'deviation from a trusted baseline' idea."),
    ("Why train it on benign flows only?", "The training file is 68 % attacks. Fitted on mixed data, IF treats the attack majority as normal (ROC-AUC 0.197). Fitting on known-good traffic gives 0.874."),
    ("Isn't using benign labels cheating for an unsupervised method?", "It is semi-supervised novelty detection: we need a trusted reference set of normal traffic, which organisations can collect. We never show it attacks."),
    ("What is Platt scaling and why balanced?", "A logistic map from score to probability. Balanced weights make it estimate LR/(1+LR), independent of the attack prevalence in the calibration data (68 % here, far lower in production)."),
    ("What do thresholds 0.3 and 0.6 mean?", "With balanced calibration, likelihood ratios of about 0.43 and 1.5. Below 0.3 the evidence favours benign; above 0.6 it favours attack; in between we ask for step-up."),
    ("How is trust computed?", "An EWMA of 1 − risk with α = 0.2, starting at 0.7, decaying back to 0.7 when idle (τ = 600 s), raised by passed step-ups, halved by failed ones; below 0.15 ⇒ quarantine for 300 s."),
    ("Why does trust reduce benign denials?", "r_eff = 0.7·r + 0.3·(1 − T). A user with T ≈ 0.85 gets a 0.045 surcharge instead of 0.09 for a newcomer, and occasional high-risk flows are absorbed by passing step-up."),
    ("What makes the system self-adaptive?", "(1) per-entity trust that evolves with behaviour and step-up results; (2) a self-calibrated baseline alert rate; (3) thresholds that tighten when the live alert rate exceeds the baseline."),
    ("Why must the baseline be slow?", "If it adapts as fast as the threat level, it follows the attack wave and the difference θ − θ0 stays near zero, so thresholds never move. We observed exactly this and fixed it."),
    ("What are your main results?", "IF ROC-AUC 0.874 on 82,332 test flows (LOF 0.917, HGB 0.984). In simulation, trust reduces malicious flows allowed from 18.4 % to 0.36 % (IF) and from 1.63 % to 0.01 % (hybrid) and halves benign denials. Decisions take 0.27 ms p50."),
    ("Why not just use the supervised model?", "On known families it is better and it is the default in the hybrid. But it needs labelled examples of each attack. On Fuzzers held out, IF catches 53 % against HGB's 43 %, and the OR-combination 69 %."),
    ("Why is the false-positive rate high?", "UNSW-NB15's test benign traffic differs from training benign traffic (a known shift). Thresholds at 5 % validation FPR give 7–19 % test FPR. CHALLENGE (not BLOCK) absorbs most of it, and trust lowers denials."),
    ("How did you validate the compiled forest?", "Unit tests compare it with scikit-learn's score_samples on random data, with and without feature subsampling; maximum difference about 1e-15."),
    ("How do you avoid data leakage?", "Fitting on train; calibration, grid search, fusion and thresholds on validation; the official test file only for final metrics. Payload-derived features removed."),
    ("Why do original and reproduced numbers differ?", "The original sample, seed handling and library versions are unknown. The shape is reproduced (most flows ALLOWed, about 5 % BLOCKed), but we additionally show that this configuration inverts the ranking."),
    ("What is the threat model?", "External or insider attacker who can send arbitrary traffic and may hold a first factor but not the second. Payload invisible. Out of scope: adversarial ML, baseline poisoning, compromise of the enforcement point."),
    ("How does the HTTP service enforce decisions?", "Middleware on /api/*: 200 with risk/trust headers, 401 with WWW-Authenticate: StepUp, 403. A valid X-StepUp-Code on a challenged request is verified (HMAC time-window code), fed back into trust, and lets the request through."),
    ("What does 'zero-day' mean in your experiment?", "Leave-one-family-out: an attack family is removed from training and calibration and then tested on, simulating a new attack type."),
    ("What would you change for production?", "Real identities (device certificates or workload IDs), streaming flow export, drift monitoring with re-calibration, WebAuthn step-up, TLS-specific features, and per-tenant threshold tuning."),
    ("How long does everything take to run?", "About 4 minutes on 4 CPU cores for training, evaluation, simulation, latency, zero-day, demo and figures. Isolation Forest itself trains in under 1 s."),
    ("What is the role of the audit log?", "Accountability: every decision is a JSON line with risk, trust before and after, thresholds, action, reason and metadata, so incidents and false positives can be reviewed."),
    ("Is the simulation real data?", "The flows and their risks are real UNSW-NB15 test flows. The assignment of flows to users, the timing and the step-up outcomes are simulated and labelled as such."),
]
for q, a in QA:
    story.append(KeepTogether([Paragraph("Q. " + q, S["q"]), Paragraph("A. " + a, S["body"])]))

# ================================================================== 21 glossary
h1("21. Glossary")
G = [
    ("Anomaly detection", "Learning what normal looks like and flagging deviations; needs no attack examples."),
    ("Audit log", "Append-only record of every decision (JSON lines) for later review."),
    ("Autoencoder", "Neural network trained to reproduce its input through a bottleneck; high reconstruction error signals unusual input."),
    ("Baseline alert rate θ0", "The self-calibrated 'normal' fraction of flows with risk ≥ 0.3."),
    ("BLOCK", "Deny the request (HTTP 403)."),
    ("Calibration", "Mapping raw scores to probabilities or risks with a consistent meaning."),
    ("CHALLENGE / step-up", "Ask for additional authentication (HTTP 401) before allowing."),
    ("Class-balanced", "Giving both classes equal total weight when fitting."),
    ("Compiled forest", "Our vectorised Isolation Forest scorer, identical to scikit-learn but about 50× faster per flow."),
    ("Continuous verification", "Re-evaluating trust on every request, not only at login."),
    ("DPI", "Deep packet inspection: reading packet payloads; impossible on encrypted traffic without interception."),
    ("Effective risk r_eff", "Blend of flow risk and distrust: w·r + (1 − w)(1 − T)."),
    ("Entity", "A user, device, workload or source host whose trust is tracked."),
    ("EWMA", "Exponentially weighted moving average: new = (1 − α)·old + α·observation."),
    ("F1 score", "Harmonic mean of precision and recall."),
    ("False-positive rate (FPR)", "Share of benign flows wrongly flagged."),
    ("Flow", "One network conversation summarised by metadata (Argus/Bro features in UNSW-NB15)."),
    ("Gradient boosting (HGB)", "Ensemble of small decision trees added sequentially to fix previous errors; supervised."),
    ("HMAC", "Keyed hash used here to create time-window one-time codes."),
    ("Isolation Forest", "Ensemble of random trees; anomalies are isolated in fewer random splits."),
    ("Likelihood ratio", "p(evidence | attack) / p(evidence | benign)."),
    ("LOF", "Local Outlier Factor: compares a point's local density with its neighbours'."),
    ("Mahalanobis distance", "Distance from the benign centre that accounts for feature correlations."),
    ("Metadata", "Information about traffic (sizes, timing, counts) rather than its content."),
    ("Middleware", "Code that intercepts every HTTP request before the application handles it."),
    ("NIST SP 800-207", "US standard that defines zero-trust architecture."),
    ("One-class SVM", "Learns a boundary around normal data in a kernel space."),
    ("Platt scaling", "Logistic regression on a single score to produce probabilities."),
    ("Policy engine", "Component that decides ALLOW / CHALLENGE / BLOCK."),
    ("PR-AUC", "Area under the precision-recall curve (average precision)."),
    ("Precision", "Of flagged flows, the share that are attacks."),
    ("Quarantine", "Temporary block of all requests from an entity with very low trust."),
    ("Recall (TPR)", "Of attacks, the share that were flagged."),
    ("Risk score r", "Calibrated value in [0, 1]; higher means more likely malicious."),
    ("ROC-AUC", "Probability that a random attack is ranked above a random benign flow."),
    ("Stratified split", "A split that preserves category proportions in each part."),
    ("Threat level θ", "Fast EWMA of the alert indicator; rises during attack waves."),
    ("Trust T_e", "Per-entity score in [0, 1]; starts at 0.7 and evolves with behaviour."),
    ("UNSW-NB15", "Public network-intrusion benchmark from UNSW Canberra (2015)."),
    ("Zero trust", "Security model: never trust by location, always verify every request."),
    ("Zero-day", "An attack type not seen before; simulated by leaving a family out of training."),
]
table([["Term", "Meaning"]] + [list(g) for g in G], [4.3, 12.2])

P("References", "h2")
for ref in [
    "S. Rose et al., Zero Trust Architecture, NIST SP 800-207, 2020.",
    "F. T. Liu, K. M. Ting, Z.-H. Zhou, Isolation Forest, IEEE ICDM, 2008.",
    "N. Moustafa, J. Slay, UNSW-NB15: A Comprehensive Data Set for Network Intrusion Detection Systems, MilCIS, 2015.",
    "M. Gambo, A. Almulhem, A Survey on Zero Trust Security Architecture: Challenges and Future Directions, IEEE Access, 2023 (as cited in the original project).",
    "J. Platt, Probabilistic Outputs for Support Vector Machines, 1999.",
    "M. M. Breunig et al., LOF: Identifying Density-Based Local Outliers, ACM SIGMOD, 2000.",
    "F. Pedregosa et al., Scikit-learn: Machine Learning in Python, JMLR, 2011.",
]:
    P("• " + ref)

if __name__ == "__main__":
    os.makedirs("docs", exist_ok=True)
    doc = Doc(OUT, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm, topMargin=2 * cm, bottomMargin=2 * cm,
              title="Self-Adaptive Zero-Trust Security Layer: Project Guide", author="Team 12")
    doc.multiBuild(story, onLaterPages=footer, onFirstPage=lambda c, d: None)
    print("wrote", OUT)
