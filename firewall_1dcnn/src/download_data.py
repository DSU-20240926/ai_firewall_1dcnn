"""
Download the official 8-file CIC-IDS2017 MachineLearningCVE dataset.
Primary source: Hugging Face Parquet mirror (bvsam/cic-ids-2017).
Fallback source: Hugging Face CSV mirror (c01dsnap/CIC-IDS2017).
"""

import shutil
import sys
from pathlib import Path
from huggingface_hub import hf_hub_download

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config


def download_cicids2017() -> list[Path]:
    """Download all 8 CIC-IDS2017 files into data/raw/ if not already present."""
    existing_parquet = sorted(config.DATA_RAW_DIR.glob("*.parquet"))
    if len(existing_parquet) == len(config.HF_PARQUET_FILES):
        print(f"[Download] Found all {len(existing_parquet)} Parquet files in {config.DATA_RAW_DIR}")
        return existing_parquet

    existing_csv = sorted(config.DATA_RAW_DIR.glob("*.csv"))
    if len(existing_csv) == len(config.HF_CSV_FALLBACK_FILES):
        print(f"[Download] Found all {len(existing_csv)} CSV files in {config.DATA_RAW_DIR}")
        return existing_csv

    downloaded: list[Path] = []
    print(f"[Download] Downloading CIC-IDS2017 (8 Parquet files) from Hugging Face ({config.HF_PARQUET_REPO})...")
    try:
        for rel_path in config.HF_PARQUET_FILES:
            fname = Path(rel_path).name
            dest = config.DATA_RAW_DIR / fname
            if dest.exists() and dest.stat().st_size > 1000:
                print(f"  [Skip] Already exists: {fname} ({dest.stat().st_size / 1e6:.1f} MB)")
                downloaded.append(dest)
                continue
            cached = hf_hub_download(repo_id=config.HF_PARQUET_REPO, filename=rel_path, repo_type="dataset")
            shutil.copy2(cached, dest)
            print(f"  [OK] {fname} ({dest.stat().st_size / 1e6:.1f} MB)")
            downloaded.append(dest)
        return downloaded
    except Exception as exc:
        print(f"[Warning] Parquet mirror failed ({exc}). Falling back to CSV mirror ({config.HF_CSV_FALLBACK_REPO})...")
        downloaded.clear()
        for fname in config.HF_CSV_FALLBACK_FILES:
            dest = config.DATA_RAW_DIR / fname
            if dest.exists() and dest.stat().st_size > 1000:
                downloaded.append(dest)
                continue
            cached = hf_hub_download(repo_id=config.HF_CSV_FALLBACK_REPO, filename=fname, repo_type="dataset")
            shutil.copy2(cached, dest)
            print(f"  [OK] {fname} ({dest.stat().st_size / 1e6:.1f} MB)")
            downloaded.append(dest)
        return downloaded


if __name__ == "__main__":
    files = download_cicids2017()
    total_mb = sum(f.stat().st_size for f in files) / 1e6
    print(f"[Download] Complete! {len(files)} files ready ({total_mb:.1f} MB total).")
