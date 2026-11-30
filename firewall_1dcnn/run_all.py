"""
One-Click Full Experimental Pipeline Runner (Professor Feedback Reflected):
  1. Download official CIC-IDS2017 (8 files) — skips if already downloaded
  2. 5-Stage Preprocessing -> 52 features, 7 classes, Stratified 70/15/15 — skips if already processed
  3. Train Exp1 (Initial 1D-CNN), Exp2 (Proposed Calibrated 1D-CNN), BaselineMLP + ONNX Benchmark
  4. Evaluate ALL models on 100% IDENTICAL Train(1.75M) / Test(375K) Split
  5. Run Real-Time IPS Daemon Replay Verification (Detect -> Policy Block -> SQLite DB)
  6. Generate all 12 High-Res Report Figures (300 DPI), report_summary.md, & hwp_edit_guide.md
"""

import argparse
import time
import config
from src.download_data import download_cicids2017
from src.preprocess import run_preprocessing
from src.train import run_training
from src.evaluate import run_evaluation
from src.daemon import IPSDaemon
from src.generate_diagrams import run_all_diagrams


def main():
    parser = argparse.ArgumentParser(description="Run full 1D-CNN IPS experiment pipeline")
    parser.add_argument("--force-preprocess", action="store_true", help="Re-run preprocessing even if .npy files exist")
    args = parser.parse_args()

    t0 = time.perf_counter()
    download_cicids2017()

    processed_ready = all(
        (config.DATA_PROCESSED_DIR / fn).exists()
        for fn in ["X_train.npy", "y_train.npy", "X_val.npy", "y_val.npy", "X_test.npy", "y_test.npy", "X_test_raw.npy"]
    ) and (config.RESULTS_DIR / "dataset_stats.json").exists()

    if processed_ready and not args.force_preprocess:
        print("[Skip] Preprocessed CIC-IDS2017 arrays already exist in data/processed/. Proceeding directly to training.")
    else:
        run_preprocessing()

    run_training()
    run_evaluation()

    daemon = IPSDaemon(backend="onnx", dry_run=True)
    try:
        daemon.run_replay_benchmark(num_flows=400, reset_db=True, delay_sec=0.0)
    finally:
        daemon.firewall.shutdown()

    run_all_diagrams()
    elapsed = time.perf_counter() - t0
    print("\n" + "=" * 78)
    print(f"ALL EXPERIMENTS COMPLETED SUCCESSFULLY in {elapsed/60:.1f} minutes!")
    print("=" * 78)


if __name__ == "__main__":
    main()
