#!/usr/bin/env bash
# Full pipeline, CPU only (~3 minutes on 4 cores). Long steps can be detached with:
#   setsid nohup bash scripts/run_all.sh > results/logs/run_all.log 2>&1 &
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results/logs
python scripts/download_data.py                                   # UNSW-NB15 (verified sha256)
python scripts/train_evaluate.py   | tee results/logs/train_evaluate.log
python scripts/simulate_adaptive.py | tee results/logs/simulate_adaptive.log
python scripts/benchmark_latency.py | tee results/logs/benchmark_latency.log
python scripts/zero_day_eval.py    | tee results/logs/zero_day_eval.log
python scripts/demo_service.py     > results/logs/demo_service.log
python scripts/make_figures.py
python -m pytest -q
python scripts/build_guide.py
