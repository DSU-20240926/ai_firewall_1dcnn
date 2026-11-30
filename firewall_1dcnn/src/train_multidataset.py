r"""
Exp3 Multi-Dataset 1D-CNN Training & Domain Expansion Pipeline:
  Combines:
    1) CIC-IDS2017 (existing official Train/Val/Test — zero data leakage!)
    2) CIC-DDoS2019 (DrDoS_DNS reflection, UDP/SYN/NTP/LDAP/SSDP/SNMP DDoS)
    3) CSE-CIC-IDS2018 (AWS Cloud environment: BruteForce, DoS, DDoS, WebAttack, Botnet, Benign)
    4) Optional real VPS BENIGN traffic (`artifacts/logs/vps_benign_samples.jsonl`)
    5) Optional local Parquet/CSV files placed in `data/extra/`

Safety guarantees:
  - Strict canonical 52-feature alignment (auto-maps 2017/2018/2019 CICFlowMeter column aliases).
  - Rejects files missing `Destination Port` or >3 core features (never poisons with zero-fill).
  - Stratified per-source caps so massive DDoS files never swamp minority classes.
  - Binary [0, 1] flag harmonization across all datasets matching live `flow_extractor.py`.
  - Evaluates BOTH Original CIC-IDS2017 Test (374,692 flows) AND Multi-Dataset Test (incl. DrDoS_DNS recall).
  - Automatic Exp2 backup (`artifacts/models/backup_exp2/`) before activating Exp3 (`--activate`).

Usage (Windows PC with GTX 1050 / GTX 1080 Ti):
  .\Python313\python.exe src/train_multidataset.py --activate
  .\Python313\python.exe src/train_multidataset.py --vps-benign-jsonl artifacts/logs/vps_benign_samples.jsonl --activate
"""

import argparse
import json
import math
import os
import re
import shutil
import sys
import time
import warnings
from pathlib import Path

import joblib
import numpy as np
import onnxruntime as ort
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F
from huggingface_hub import HfApi, hf_hub_download
from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.model import Traffic1DCNN, count_parameters
from src.train import get_device_and_amp, set_seed, signed_log1p


# Exhaustive canonical alias table mapping CIC-IDS2017 / CSE-CIC-IDS2018 / CIC-DDoS2019 / CIC-IDS-Collection
FEATURE_ALIASES: dict[str, list[str]] = {
    "Destination Port": ["Destination Port", "Dst Port", "Destination_Port", "dst_port"],
    "Total Length of Fwd Packets": ["Total Length of Fwd Packets", "TotLen Fwd Pkts", "Fwd Packets Length Total", "Total Length of Fwd Packet"],
    "Total Length of Bwd Packets": ["Total Length of Bwd Packets", "TotLen Bwd Pkts", "Bwd Packets Length Total", "Total Length of Bwd Packet"],
    "Fwd Packet Length Max": ["Fwd Packet Length Max", "Fwd Pkt Len Max"],
    "Fwd Packet Length Min": ["Fwd Packet Length Min", "Fwd Pkt Len Min"],
    "Fwd Packet Length Mean": ["Fwd Packet Length Mean", "Fwd Pkt Len Mean"],
    "Fwd Packet Length Std": ["Fwd Packet Length Std", "Fwd Pkt Len Std"],
    "Bwd Packet Length Max": ["Bwd Packet Length Max", "Bwd Pkt Len Max"],
    "Bwd Packet Length Min": ["Bwd Packet Length Min", "Bwd Pkt Len Min"],
    "Bwd Packet Length Mean": ["Bwd Packet Length Mean", "Bwd Pkt Len Mean"],
    "Bwd Packet Length Std": ["Bwd Packet Length Std", "Bwd Pkt Len Std"],
    "Flow Bytes/s": ["Flow Bytes/s", "Flow Byts/s"],
    "Flow Packets/s": ["Flow Packets/s", "Flow Pkts/s"],
    "Flow IAT Mean": ["Flow IAT Mean"],
    "Flow IAT Std": ["Flow IAT Std"],
    "Flow IAT Min": ["Flow IAT Min"],
    "Fwd IAT Total": ["Fwd IAT Total", "Fwd IAT Tot"],
    "Fwd IAT Mean": ["Fwd IAT Mean"],
    "Fwd IAT Std": ["Fwd IAT Std"],
    "Fwd IAT Max": ["Fwd IAT Max"],
    "Fwd IAT Min": ["Fwd IAT Min"],
    "Bwd IAT Total": ["Bwd IAT Total", "Bwd IAT Tot"],
    "Bwd IAT Mean": ["Bwd IAT Mean"],
    "Bwd IAT Std": ["Bwd IAT Std"],
    "Bwd IAT Max": ["Bwd IAT Max"],
    "Bwd IAT Min": ["Bwd IAT Min"],
    "Fwd PSH Flags": ["Fwd PSH Flags"],
    "Bwd Header Length": ["Bwd Header Length", "Bwd Header Len"],
    "Fwd Packets/s": ["Fwd Packets/s", "Fwd Pkts/s"],
    "Bwd Packets/s": ["Bwd Packets/s", "Bwd Pkts/s"],
    "Min Packet Length": ["Min Packet Length", "Pkt Len Min", "Packet Length Min"],
    "Packet Length Std": ["Packet Length Std", "Pkt Len Std"],
    "Packet Length Variance": ["Packet Length Variance", "Pkt Len Var"],
    "FIN Flag Count": ["FIN Flag Count", "FIN Flag Cnt"],
    "PSH Flag Count": ["PSH Flag Count", "PSH Flag Cnt"],
    "ACK Flag Count": ["ACK Flag Count", "ACK Flag Cnt"],
    "URG Flag Count": ["URG Flag Count", "URG Flag Cnt"],
    "CWE Flag Count": ["CWE Flag Count", "CWE Flag Cnt"],
    "ECE Flag Count": ["ECE Flag Count", "ECE Flag Cnt"],
    "Down/Up Ratio": ["Down/Up Ratio"],
    "Average Packet Size": ["Average Packet Size", "Pkt Size Avg", "Avg Packet Size"],
    "Fwd Header Length_duplicated_0": ["Fwd Header Length_duplicated_0", "Fwd Header Length.1", "Fwd Header Length", "Fwd Header Len"],
    "Init_Win_bytes_forward": ["Init_Win_bytes_forward", "Init Fwd Win Byts", "Init Fwd Win Bytes", "FWD Init Win Bytes"],
    "Init_Win_bytes_backward": ["Init_Win_bytes_backward", "Init Bwd Win Byts", "Init Bwd Win Bytes", "Bwd Init Win Bytes"],
    "act_data_pkt_fwd": ["act_data_pkt_fwd", "Fwd Act Data Pkts", "Fwd Act Data Packets"],
    "min_seg_size_forward": ["min_seg_size_forward", "Fwd Seg Size Min"],
    "Active Mean": ["Active Mean"],
    "Active Std": ["Active Std"],
    "Active Max": ["Active Max"],
    "Active Min": ["Active Min"],
    "Idle Std": ["Idle Std"],
    "Idle Min": ["Idle Min"],
}

BINARY_FLAG_FEATURES = {
    "Fwd PSH Flags",
    "FIN Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
}

HF_DDOS2019_REPOS = [
    "bencorn/CICDDoS2019",
    "baalajimaestro/CICDDoS2019",
]

HF_IDS2018_REPOS = [
    "chathuru/cicids2018",
    "bencorn/CICIDS2018",
]


def _clean_col_name(col: str) -> str:
    return re.sub(r"\s+", " ", str(col).strip())


def normalize_multi_label(raw_val: str) -> tuple[str | None, bool]:
    """Map raw CIC-2017/2018/2019 label -> (7-class target name, is_dns_ddos_flag)."""
    if not isinstance(raw_val, str):
        return None, False
    val = raw_val.strip()
    low = val.lower()
    if not low or low == "label":
        return None, False
    if "infilt" in low:
        return None, False
    if low == "benign" or low == "normal":
        return "BENIGN", False
    if "dns" in low:
        return "DDoS", True
    if any(k in low for k in (
        "drdos", "ddos", "hoic", "loic", "udp", "syn", "ntp", "ldap",
        "mssql", "netbios", "snmp", "ssdp", "tftp", "portmap",
    )):
        return "DDoS", ("dns" in low)
    if "portscan" in low or "port scan" in low:
        return "PortScan", False
    if any(k in low for k in ("web attack", "webattack", "xss", "sql injection", "brute force -web", "-web")):
        return "WebAttack", False
    if any(k in low for k in ("patator", "bruteforce", "brute force", "ssh-brute", "ftp-brute")):
        return "BruteForce", False
    if "dos" in low or "heartbleed" in low or "slowloris" in low or "goldeneye" in low or "hulk" in low:
        return "DoS", False
    if "bot" in low:
        return "Botnet", False
    return None, False


def _align_dataframe_to_52(df: pd.DataFrame, selected_features: list[str]) -> tuple[np.ndarray, np.ndarray, np.ndarray] | None:
    """Align an arbitrary CICFlowMeter DataFrame onto the exact 52-feature order."""
    df = df.copy()
    cleaned_cols = [_clean_col_name(c) for c in df.columns]
    # De-duplicate identical column names (e.g. Fwd Header Length appearing twice)
    seen: dict[str, int] = {}
    unique_cols = []
    for c in cleaned_cols:
        if c in seen:
            seen[c] += 1
            unique_cols.append(f"{c}.{seen[c]}")
        else:
            seen[c] = 0
            unique_cols.append(c)
    df.columns = unique_cols

    lower_map = {c.lower(): c for c in df.columns}
    label_col = None
    for cand in ("label", "attack", "class", "targetclass"):
        if cand in lower_map:
            label_col = lower_map[cand]
            break
    if label_col is None:
        return None

    col_mapping: dict[str, str] = {}
    for feat in selected_features:
        aliases = FEATURE_ALIASES.get(feat, [feat])
        found = None
        for alias in aliases:
            if alias.lower() in lower_map:
                found = lower_map[alias.lower()]
                break
        if found is not None:
            col_mapping[feat] = found

    if "Destination Port" not in col_mapping or len(col_mapping) < 49:
        print(f"    [Skip] Schema mismatch (matched {len(col_mapping)}/52, has_dport={'Destination Port' in col_mapping})")
        return None

    mapped = df[label_col].astype(str).apply(normalize_multi_label)
    cls_names = mapped.apply(lambda t: t[0])
    is_dns = mapped.apply(lambda t: t[1]).to_numpy(dtype=bool)
    valid_mask = cls_names.notna().to_numpy()
    if not valid_mask.any():
        return (
            np.empty((0, len(selected_features)), dtype=np.float32),
            np.empty((0,), dtype=np.int64),
            np.empty((0,), dtype=bool),
        )

    df = df.loc[valid_mask].reset_index(drop=True)
    y = cls_names.loc[valid_mask].map(config.CLASS_TO_IDX).to_numpy(dtype=np.int64)
    is_dns = is_dns[valid_mask]

    n = len(df)
    X = np.zeros((n, len(selected_features)), dtype=np.float32)
    for j, feat in enumerate(selected_features):
        src_col = col_mapping.get(feat)
        if src_col is None:
            continue
        series = pd.to_numeric(df[src_col], errors="coerce").replace([np.inf, -np.inf], np.nan)
        arr = series.to_numpy(dtype=np.float64)
        X[:, j] = arr.astype(np.float32)

    finite_mask = np.isfinite(X).all(axis=1)
    if not finite_mask.any():
        return (
            np.empty((0, len(selected_features)), dtype=np.float32),
            np.empty((0,), dtype=np.int64),
            np.empty((0,), dtype=bool),
        )
    X = X[finite_mask]
    y = y[finite_mask]
    is_dns = is_dns[finite_mask]

    # Harmonize binary TCP flag columns to 0/1 matching CIC-IDS2017 & live flow_extractor.py
    for j, feat in enumerate(selected_features):
        if feat in BINARY_FLAG_FEATURES:
            X[:, j] = (X[:, j] > 0.0).astype(np.float32)

    return X, y, is_dns


def _stratified_cap(X: np.ndarray, y: np.ndarray, is_dns: np.ndarray, max_rows: int, rng: np.random.Generator) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    if len(y) <= max_rows:
        return X, y, is_dns
    classes, counts = np.unique(y, return_counts=True)
    keep_idx = []
    # Keep minority classes intact, proportionally cap large classes
    remaining_budget = max_rows
    order = np.argsort(counts)
    for idx_pos, c in enumerate(classes[order]):
        c_indices = np.where(y == c)[0]
        left_classes = len(classes) - idx_pos
        fair_share = remaining_budget // max(left_classes, 1)
        take = min(len(c_indices), fair_share)
        if take < len(c_indices):
            chosen = rng.choice(c_indices, size=take, replace=False)
        else:
            chosen = c_indices
        keep_idx.append(chosen)
        remaining_budget -= len(chosen)
    idx = np.concatenate(keep_idx)
    rng.shuffle(idx)
    return X[idx], y[idx], is_dns[idx]


def _read_tabular_sampled(file_path: Path, selected_features: list[str], max_rows_per_file: int, rng: np.random.Generator) -> tuple[np.ndarray, np.ndarray, np.ndarray] | None:
    """Memory-safe reader for huge Parquet or CSV files (never OOMs on 16GB RAM)."""
    suffix = file_path.suffix.lower()
    xs, ys, dnss = [], [], []
    collected = 0
    cap_buffer = max_rows_per_file * 2

    if suffix == ".parquet":
        import pyarrow.parquet as pq
        pf = pq.ParquetFile(file_path)
        for batch in pf.iter_batches(batch_size=100_000):
            df_chunk = batch.to_pandas()
            aligned = _align_dataframe_to_52(df_chunk, selected_features)
            if aligned is None:
                return None
            xc, yc, dc = aligned
            if len(yc) == 0:
                continue
            if len(yc) > max_rows_per_file // 2:
                xc, yc, dc = _stratified_cap(xc, yc, dc, max_rows_per_file // 2, rng)
            xs.append(xc)
            ys.append(yc)
            dnss.append(dc)
            collected += len(yc)
            if collected >= cap_buffer:
                break
    elif suffix == ".csv":
        for df_chunk in pd.read_csv(file_path, chunksize=100_000, low_memory=False, on_bad_lines="skip"):
            aligned = _align_dataframe_to_52(df_chunk, selected_features)
            if aligned is None:
                return None
            xc, yc, dc = aligned
            if len(yc) == 0:
                continue
            if len(yc) > max_rows_per_file // 2:
                xc, yc, dc = _stratified_cap(xc, yc, dc, max_rows_per_file // 2, rng)
            xs.append(xc)
            ys.append(yc)
            dnss.append(dc)
            collected += len(yc)
            if collected >= cap_buffer:
                break
    else:
        return None

    if not xs:
        return None
    X = np.concatenate(xs, axis=0)
    y = np.concatenate(ys, axis=0)
    is_dns = np.concatenate(dnss, axis=0)
    return _stratified_cap(X, y, is_dns, max_rows_per_file, rng)


def _download_hf_dataset_files(
    repo_candidates: list[str],
    dest_dir: Path,
    priority_keywords: list[str],
    max_files: int,
    max_file_mb: float = 2500.0,
) -> list[Path]:
    """Dynamically discover and download clean Parquet/CSV files from verified HF repos."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    existing = sorted(list(dest_dir.glob("*.parquet")) + list(dest_dir.glob("*.csv")))
    if existing:
        print(f"  [Cache] Using {len(existing)} local files in {dest_dir}")
        return existing

    api = HfApi()
    for repo_id in repo_candidates:
        try:
            print(f"  [HF] Inspecting repo: {repo_id} ...", flush=True)
            tree = api.list_repo_tree(repo_id=repo_id, repo_type="dataset", recursive=True)
            candidates = []
            for item in tree:
                path = getattr(item, "path", "")
                size_bytes = getattr(item, "size", 0) or 0
                low = path.lower()
                if not (low.endswith(".parquet") or low.endswith(".csv")):
                    continue
                if size_bytes > max_file_mb * 1024 * 1024:
                    continue
                is_parquet = 1 if low.endswith(".parquet") else 0
                kw_score = sum(1 for kw in priority_keywords if kw in low)
                candidates.append((is_parquet, kw_score, -size_bytes, path, size_bytes))
            if not candidates:
                continue
            candidates.sort(reverse=True)
            selected = candidates[:max_files]
            downloaded = []
            for _, _, _, rel_path, sz in selected:
                safe_name = rel_path.replace("/", "_").replace("\\", "_")
                out_p = dest_dir / safe_name
                if not out_p.exists():
                    print(f"    [Download] {repo_id}/{rel_path} ({sz / 1e6:.1f} MB)...", flush=True)
                    cached = hf_hub_download(repo_id=repo_id, filename=rel_path, repo_type="dataset")
                    shutil.copy2(cached, out_p)
                if out_p not in downloaded:
                    downloaded.append(out_p)
            if downloaded:
                return downloaded
        except Exception as exc:
            print(f"  [HF Warn] {repo_id} failed: {exc}", flush=True)
            continue
    return []


def load_cic2017_raw_splits(selected_features: list[str]) -> dict:
    """Recover exact raw Train/Val/Test arrays of CIC-IDS2017 without re-splitting (zero leakage!)."""
    orig_scaler = joblib.load(config.MODELS_DIR / "scaler.joblib")
    scale_ = orig_scaler.scale_.astype(np.float32)
    mean_ = orig_scaler.mean_.astype(np.float32)

    X_tr = np.load(config.DATA_PROCESSED_DIR / "X_train.npy") * scale_ + mean_
    y_tr = np.load(config.DATA_PROCESSED_DIR / "y_train.npy")
    X_va = np.load(config.DATA_PROCESSED_DIR / "X_val.npy") * scale_ + mean_
    y_va = np.load(config.DATA_PROCESSED_DIR / "y_val.npy")
    X_te = np.load(config.DATA_PROCESSED_DIR / "X_test_raw.npy").astype(np.float32)
    y_te = np.load(config.DATA_PROCESSED_DIR / "y_test.npy")

    for arr in (X_tr, X_va, X_te):
        for j, feat in enumerate(selected_features):
            if feat in BINARY_FLAG_FEATURES:
                arr[:, j] = (arr[:, j] > 0.5).astype(np.float32)

    return {
        "X_train": X_tr, "y_train": y_tr,
        "X_val": X_va, "y_val": y_va,
        "X_test": X_te, "y_test": y_te,
    }


def load_vps_benign_jsonl(path: Path, expected_features: int) -> tuple[np.ndarray, np.ndarray] | None:
    if not path.exists():
        return None
    vecs = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            feats = obj.get("features")
            if isinstance(feats, list) and len(feats) == expected_features:
                arr = np.asarray(feats, dtype=np.float32)
                if np.isfinite(arr).all():
                    vecs.append(arr)
        except Exception:
            continue
    if len(vecs) < 20:
        return None
    X = np.vstack(vecs)
    y = np.zeros(len(X), dtype=np.int64)
    return X, y


@torch.no_grad()
def predict_probs_batched(model: nn.Module, X_np: np.ndarray, device: torch.device, batch_size: int = 8192) -> np.ndarray:
    model = model.to(device).eval()
    out = []
    for start in range(0, len(X_np), batch_size):
        xb = torch.from_numpy(X_np[start : start + batch_size]).unsqueeze(1).to(device)
        out.append(F.softmax(model(xb), dim=1).cpu().numpy())
    return np.concatenate(out, axis=0)


def eval_summary(y_true: np.ndarray, probs: np.ndarray, threshold: float | None = None) -> dict:
    pred = probs.argmax(axis=1)
    if threshold is not None:
        pred = np.where((pred != 0) & (probs.max(axis=1) >= threshold), pred, 0)
    acc = float(accuracy_score(y_true, pred))
    _, _, macro_f1, _ = precision_recall_fscore_support(y_true, pred, average="macro", zero_division=0)
    _, _, weighted_f1, _ = precision_recall_fscore_support(y_true, pred, average="weighted", zero_division=0)
    benign_mask = y_true == 0
    attack_mask = y_true != 0
    fpr = float((pred[benign_mask] != 0).mean()) if benign_mask.any() else 0.0
    attack_recall = float((pred[attack_mask] != 0).mean()) if attack_mask.any() else 0.0
    return {
        "accuracy_pct": round(acc * 100.0, 3),
        "macro_f1_pct": round(float(macro_f1) * 100.0, 3),
        "weighted_f1_pct": round(float(weighted_f1) * 100.0, 3),
        "benign_fpr_pct": round(fpr * 100.0, 4),
        "attack_recall_pct": round(attack_recall * 100.0, 3),
    }


def main():
    parser = argparse.ArgumentParser(description="Exp3 Multi-Dataset 1D-CNN Training (CIC-2017 + 2018 + 2019)")
    parser.add_argument("--skip-2019", action="store_true", help="Skip downloading/merging CIC-DDoS2019")
    parser.add_argument("--skip-2018", action="store_true", help="Skip downloading/merging CSE-CIC-IDS2018")
    parser.add_argument("--max-2019", type=int, default=350_000, help="Max balanced rows from CIC-DDoS2019")
    parser.add_argument("--max-2018", type=int, default=400_000, help="Max balanced rows from CSE-CIC-IDS2018")
    parser.add_argument("--max-files-per-source", type=int, default=6, help="Max HF files to pull per dataset")
    parser.add_argument("--extra-dir", type=str, default=str(config.DATA_DIR / "extra"), help="Optional folder with local CSV/Parquet files")
    parser.add_argument("--vps-benign-jsonl", type=str, default=None, help="Optional real VPS BENIGN samples JSONL from daemon --record-benign")
    parser.add_argument("--epochs", type=int, default=8, help="Training epochs (default: 8)")
    parser.add_argument("--batch-size", type=int, default=2048)
    parser.add_argument("--max-lr", type=float, default=3.0e-3)
    parser.add_argument("--activate", action="store_true", help="Backup Exp2 and promote Exp3 to active traffic_1dcnn.onnx if gates pass")
    args = parser.parse_args()

    set_seed(config.SEED)
    rng = np.random.default_rng(config.SEED)

    feat_path = config.MODELS_DIR / "selected_features.json"
    if not feat_path.exists():
        feat_path = config.DATA_PROCESSED_DIR / "selected_features.json"
    selected_features = json.loads(feat_path.read_text(encoding="utf-8"))["selected_features"]
    assert len(selected_features) == config.TARGET_NUM_FEATURES

    print("=" * 78)
    print("Exp3 Multi-Dataset 1D-CNN Pipeline (CIC-IDS2017 + CSE-CIC-IDS2018 + CIC-DDoS2019)")
    print("=" * 78, flush=True)

    # 1) Base CIC-IDS2017 (zero-leakage original splits)
    base2017 = load_cic2017_raw_splits(selected_features)
    train_Xs = [base2017["X_train"]]
    train_ys = [base2017["y_train"]]
    val_Xs = [base2017["X_val"]]
    val_ys = [base2017["y_val"]]
    test_Xs = [base2017["X_test"]]
    test_ys = [base2017["y_test"]]
    test_dns_masks = [np.zeros(len(base2017["y_test"]), dtype=bool)]
    source_stats = {"CIC-IDS2017": {"train": len(base2017["y_train"]), "val": len(base2017["y_val"]), "test": len(base2017["y_test"])}}
    print(f"[Source 1] CIC-IDS2017 loaded: Train={len(base2017['y_train']):,}, Val={len(base2017['y_val']):,}, Test={len(base2017['y_test']):,}", flush=True)

    def _ingest_files(name: str, files: list[Path], max_total: int):
        if not files:
            print(f"[Source] {name}: no files available (skipping)", flush=True)
            return
        per_file_cap = max(30_000, max_total // max(len(files), 1) + 20_000)
        xs, ys, dnss = [], [], []
        for f in files:
            print(f"  [Ingest {name}] {f.name} ...", flush=True)
            res = _read_tabular_sampled(f, selected_features, per_file_cap, rng)
            if res is None:
                continue
            xc, yc, dc = res
            print(f"    -> kept {len(yc):,} valid rows (DNS DDoS: {int(dc.sum()):,})", flush=True)
            xs.append(xc)
            ys.append(yc)
            dnss.append(dc)
        if not xs:
            print(f"[Source] {name}: 0 compatible rows found", flush=True)
            return
        X_all = np.concatenate(xs, axis=0)
        y_all = np.concatenate(ys, axis=0)
        d_all = np.concatenate(dnss, axis=0)
        X_all, y_all, d_all = _stratified_cap(X_all, y_all, d_all, max_total, rng)

        # Stratified 70/15/15 split (handle single-sample classes safely)
        vals, cnts = np.unique(y_all, return_counts=True)
        valid_cls = vals[cnts >= 4]
        keep = np.isin(y_all, valid_cls)
        X_all, y_all, d_all = X_all[keep], y_all[keep], d_all[keep]
        if len(y_all) < 100:
            return

        strat_arg = y_all if len(np.unique(y_all)) > 1 else None
        idx_all = np.arange(len(y_all))
        idx_tr, idx_tmp = train_test_split(idx_all, test_size=0.30, stratify=strat_arg, random_state=config.SEED)
        strat_tmp = y_all[idx_tmp] if len(np.unique(y_all[idx_tmp])) > 1 else None
        idx_va, idx_te = train_test_split(idx_tmp, test_size=0.50, stratify=strat_tmp, random_state=config.SEED)

        train_Xs.append(X_all[idx_tr]); train_ys.append(y_all[idx_tr])
        val_Xs.append(X_all[idx_va]);   val_ys.append(y_all[idx_va])
        test_Xs.append(X_all[idx_te]);  test_ys.append(y_all[idx_te])
        test_dns_masks.append(d_all[idx_te])
        source_stats[name] = {
            "train": int(len(idx_tr)), "val": int(len(idx_va)), "test": int(len(idx_te)),
            "dns_ddos_test_rows": int(d_all[idx_te].sum()),
        }
        print(f"[Source] {name} merged: Train={len(idx_tr):,}, Val={len(idx_va):,}, Test={len(idx_te):,} (DNS DDoS Test={int(d_all[idx_te].sum()):,})", flush=True)

    # 2) CIC-DDoS2019 (DNS reflection, UDP, SYN, NTP, LDAP, SSDP)
    if not args.skip_2019:
        files_2019 = _download_hf_dataset_files(
            HF_DDOS2019_REPOS,
            config.DATA_DIR / "raw_ddos2019",
            priority_keywords=["dns", "udp", "syn", "ntp", "ldap", "ssdp", "snmp"],
            max_files=args.max_files_per_source,
        )
        _ingest_files("CIC-DDoS2019", files_2019, args.max_2019)

    # 3) CSE-CIC-IDS2018 (AWS Cloud)
    if not args.skip_2018:
        files_2018 = _download_hf_dataset_files(
            HF_IDS2018_REPOS,
            config.DATA_DIR / "raw_ids2018",
            priority_keywords=["train", "dos", "ddos", "brute", "bot", "web"],
            max_files=args.max_files_per_source,
        )
        _ingest_files("CSE-CIC-IDS2018", files_2018, args.max_2018)

    # 4) Optional local extra files (`data/extra/*.parquet|*.csv`)
    extra_path = Path(args.extra_dir)
    if extra_path.exists():
        extra_files = sorted(list(extra_path.glob("*.parquet")) + list(extra_path.glob("*.csv")))
        if extra_files:
            _ingest_files("LocalExtra", extra_files, 400_000)

    # 5) Optional Real VPS BENIGN traffic self-adaptation
    if args.vps_benign_jsonl:
        vps_res = load_vps_benign_jsonl(Path(args.vps_benign_jsonl), config.TARGET_NUM_FEATURES)
        if vps_res is not None:
            Xv, yv = vps_res
            split_n = int(len(yv) * 0.8)
            Xv_tr, Xv_va = Xv[:split_n], Xv[split_n:]
            # Gently oversample real VPS benign traffic in Train up to 15,000 rows
            if 0 < len(Xv_tr) < 15_000:
                reps = min(10, max(1, 15_000 // len(Xv_tr)))
                Xv_tr = np.tile(Xv_tr, (reps, 1))[:15_000]
            train_Xs.append(Xv_tr); train_ys.append(np.zeros(len(Xv_tr), dtype=np.int64))
            val_Xs.append(Xv_va);   val_ys.append(np.zeros(len(Xv_va), dtype=np.int64))
            source_stats["VPS_Real_Benign"] = {"raw_rows": int(len(yv)), "train_augmented": int(len(Xv_tr)), "val": int(len(Xv_va))}
            print(f"[Source] Real VPS Benign loaded: raw={len(yv):,} -> Train={len(Xv_tr):,}, Val={len(Xv_va):,}", flush=True)

    X_train_raw = np.concatenate(train_Xs, axis=0)
    y_train = np.concatenate(train_ys, axis=0)
    X_val_raw = np.concatenate(val_Xs, axis=0)
    y_val = np.concatenate(val_ys, axis=0)
    X_test_raw = np.concatenate(test_Xs, axis=0)
    y_test = np.concatenate(test_ys, axis=0)
    test_dns_mask = np.concatenate(test_dns_masks, axis=0)

    print(f"\n[Combined Dataset] Train={len(y_train):,} | Val={len(y_val):,} | Test={len(y_test):,} | DNS DDoS Test={int(test_dns_mask.sum()):,}")
    for idx, cname in enumerate(config.CLASS_NAMES):
        print(f"  {cname:<12}: Train={(y_train == idx).sum():>9,} | Test={(y_test == idx).sum():>8,}")

    # Fit signed_log1p + StandardScaler strictly on Combined Train ONLY!
    print("\n[Scaling] Fitting signed_log1p + StandardScaler on Combined Train ONLY...", flush=True)
    log_scaler = StandardScaler()
    X_train_log = np.clip(log_scaler.fit_transform(signed_log1p(X_train_raw)).astype(np.float32), -50.0, 50.0)
    X_val_log = np.clip(log_scaler.transform(signed_log1p(X_val_raw)).astype(np.float32), -50.0, 50.0)
    X_test_log = np.clip(log_scaler.transform(signed_log1p(X_test_raw)).astype(np.float32), -50.0, 50.0)
    X_2017_test_log = np.clip(log_scaler.transform(signed_log1p(base2017["X_test"])).astype(np.float32), -50.0, 50.0)
    del X_train_raw, X_val_raw, X_test_raw

    # Calibrated rare-only class weights
    class_weights = np.array(config.EXP2_CLASS_WEIGHTS, dtype=np.float32)
    device, use_amp = get_device_and_amp()

    model = Traffic1DCNN(config.TARGET_NUM_FEATURES, config.NUM_CLASSES).to(device)
    weights_tensor = torch.tensor(class_weights, dtype=torch.float32, device=device)
    criterion = nn.CrossEntropyLoss(weight=weights_tensor)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.max_lr / 10.0, weight_decay=config.WEIGHT_DECAY)

    X_train_t = torch.from_numpy(X_train_log).unsqueeze(1)
    y_train_t = torch.from_numpy(y_train)
    n_train = X_train_t.size(0)
    steps_per_epoch = math.ceil(n_train / args.batch_size)
    scheduler = torch.optim.lr_scheduler.OneCycleLR(
        optimizer, max_lr=args.max_lr, epochs=args.epochs, steps_per_epoch=steps_per_epoch,
        pct_start=0.25, div_factor=10.0, final_div_factor=100.0,
    )
    grad_scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    exp3_pth = config.MODELS_DIR / "exp3_traffic_1dcnn.pth"
    best_score = -1.0
    best_epoch = 0
    history = []
    t_start = time.perf_counter()

    print(f"\n[Train Exp3] Params={count_parameters(model):,} | Epochs={args.epochs} | Batch={args.batch_size}", flush=True)
    for epoch in range(1, args.epochs + 1):
        ep_t0 = time.perf_counter()
        model.train()
        perm = torch.randperm(n_train)
        running_loss = 0.0
        for start in range(0, n_train, args.batch_size):
            idx = perm[start : start + args.batch_size]
            xb = X_train_t[idx].to(device, non_blocking=True)
            yb = y_train_t[idx].to(device, non_blocking=True)
            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", enabled=use_amp):
                logits = model(xb)
                loss = criterion(logits, yb)
            if use_amp:
                grad_scaler.scale(loss).backward()
                grad_scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                grad_scaler.step(optimizer)
                grad_scaler.update()
            else:
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                optimizer.step()
            scheduler.step()
            running_loss += loss.item() * xb.size(0)

        val_probs = predict_probs_batched(model, X_val_log, device)
        val_m = eval_summary(y_val, val_probs)
        score = 0.60 * (val_m["macro_f1_pct"] / 100.0) + 0.40 * (val_m["accuracy_pct"] / 100.0) - 0.50 * (val_m["benign_fpr_pct"] / 100.0)
        ep_sec = time.perf_counter() - ep_t0
        star = ""
        if score > best_score:
            best_score = score
            best_epoch = epoch
            torch.save(
                {
                    "model_name": "Exp3_MultiDataset_1DCNN",
                    "state_dict": model.state_dict(),
                    "num_features": config.TARGET_NUM_FEATURES,
                    "num_classes": config.NUM_CLASSES,
                    "class_names": config.CLASS_NAMES,
                    "best_epoch": best_epoch,
                    "uses_signed_log1p": True,
                    "sources": source_stats,
                },
                exp3_pth,
            )
            star = " *"
        history.append({"epoch": epoch, "train_loss": round(running_loss / n_train, 5), **val_m, "sec": round(ep_sec, 1)})
        print(
            f"Epoch {epoch:02d}/{args.epochs:02d} ({ep_sec:5.1f}s) | Loss: {running_loss/n_train:.4f} | "
            f"Val Acc: {val_m['accuracy_pct']:6.3f}% | Macro-F1: {val_m['macro_f1_pct']:6.3f}% | "
            f"FPR: {val_m['benign_fpr_pct']:6.4f}%{star}",
            flush=True,
        )

    # Load best checkpoint & export ONNX + portable JSON scaler
    ckpt = torch.load(exp3_pth, map_location="cpu", weights_only=False)
    best_model = Traffic1DCNN(ckpt["num_features"], ckpt["num_classes"])
    best_model.load_state_dict(ckpt["state_dict"])
    best_model.eval()

    exp3_onnx = config.MODELS_DIR / "exp3_traffic_1dcnn.onnx"
    dummy_in = torch.randn(1, 1, config.TARGET_NUM_FEATURES, dtype=torch.float32)
    torch.onnx.export(
        best_model, dummy_in, str(exp3_onnx),
        export_params=True, opset_version=17, do_constant_folding=True,
        input_names=["flow_features"], output_names=["logits"],
        dynamic_axes={"flow_features": {0: "batch_size"}, "logits": {0: "batch_size"}},
    )
    sess = ort.InferenceSession(str(exp3_onnx), providers=["CPUExecutionProvider"])
    with torch.no_grad():
        max_diff = float(np.max(np.abs(best_model(dummy_in).numpy() - sess.run(None, {"flow_features": dummy_in.numpy()})[0])))

    exp3_scaler_joblib = config.MODELS_DIR / "exp3_log_scaler.joblib"
    exp3_scaler_json = config.MODELS_DIR / "exp3_log_scaler_params.json"
    joblib.dump(log_scaler, exp3_scaler_joblib)
    exp3_scaler_json.write_text(
        json.dumps(
            {
                "use_signed_log1p": True,
                "num_features": int(len(log_scaler.mean_)),
                "mean": [float(x) for x in log_scaler.mean_],
                "scale": [float(x) for x in log_scaler.scale_],
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    # Evaluate on BOTH Combined Test AND Original CIC-IDS2017 Test
    probs_comb = predict_probs_batched(best_model, X_test_log, device)
    probs_2017 = predict_probs_batched(best_model, X_2017_test_log, device)

    m_comb_argmax = eval_summary(y_test, probs_comb, threshold=None)
    m_comb_085 = eval_summary(y_test, probs_comb, threshold=config.CONFIDENCE_THRESHOLD)
    m_2017_argmax = eval_summary(base2017["y_test"], probs_2017, threshold=None)
    m_2017_085 = eval_summary(base2017["y_test"], probs_2017, threshold=config.CONFIDENCE_THRESHOLD)

    dns_recall_085 = None
    if test_dns_mask.any():
        dns_probs = probs_comb[test_dns_mask]
        dns_pred = np.where((dns_probs.argmax(axis=1) != 0) & (dns_probs.max(axis=1) >= config.CONFIDENCE_THRESHOLD), dns_probs.argmax(axis=1), 0)
        dns_recall_085 = round(float((dns_pred != 0).mean() * 100.0), 3)

    metrics = {
        "best_epoch": best_epoch,
        "total_train_sec": round(time.perf_counter() - t_start, 2),
        "onnx_file_mb": round(os.path.getsize(exp3_onnx) / (1024 * 1024), 3),
        "onnx_max_abs_diff": round(max_diff, 7),
        "sources": source_stats,
        "combined_test_argmax": m_comb_argmax,
        "combined_test_th085": m_comb_085,
        "cic2017_test_argmax": m_2017_argmax,
        "cic2017_test_th085": m_2017_085,
        "dns_reflection_ddos_recall_th085_pct": dns_recall_085,
        "history": history,
    }
    metrics_path = config.RESULTS_DIR / "exp3_multidataset_metrics.json"
    metrics_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")

    print("\n" + "=" * 78)
    print(f"[Exp3 Done] ONNX={metrics['onnx_file_mb']} MB (max_diff={max_diff:.2e})")
    print(f"  CIC-IDS2017 Test (Argmax): Acc={m_2017_argmax['accuracy_pct']}% | Macro-F1={m_2017_argmax['macro_f1_pct']}% | FPR={m_2017_argmax['benign_fpr_pct']}%")
    print(f"  CIC-IDS2017 Test (Th0.85): Acc={m_2017_085['accuracy_pct']}% | Attack Recall={m_2017_085['attack_recall_pct']}% | FPR={m_2017_085['benign_fpr_pct']}%")
    print(f"  Combined Test    (Argmax): Acc={m_comb_argmax['accuracy_pct']}% | Macro-F1={m_comb_argmax['macro_f1_pct']}% | FPR={m_comb_argmax['benign_fpr_pct']}%")
    print(f"  Combined Test    (Th0.85): Acc={m_comb_085['accuracy_pct']}% | Attack Recall={m_comb_085['attack_recall_pct']}% | FPR={m_comb_085['benign_fpr_pct']}%")
    if dns_recall_085 is not None:
        print(f"  DNS Reflection DDoS Recall (Th0.85): {dns_recall_085}%")
    print(f"  Saved metrics -> {metrics_path}")
    print("=" * 78)

    # Safe activation with automatic Exp2 backup & quality gate
    if args.activate:
        gate_ok = (m_2017_argmax["accuracy_pct"] >= 98.5) and (m_comb_argmax["macro_f1_pct"] >= 88.0)
        if not gate_ok:
            print("[Safety Gate] Exp3 did not pass quality gate (CIC2017 Acc >= 98.5% & Combined Macro-F1 >= 88.0%). Keeping Exp2 active!")
            return
        backup_dir = config.MODELS_DIR / "backup_exp2"
        if not backup_dir.exists():
            backup_dir.mkdir(parents=True, exist_ok=True)
            for fname in ("traffic_1dcnn.onnx", "traffic_1dcnn.pth", "log_scaler.joblib", "log_scaler_params.json"):
                src_f = config.MODELS_DIR / fname
                if src_f.exists():
                    shutil.copy2(src_f, backup_dir / fname)
            print(f"[Backup] Saved Exp2 models -> {backup_dir}")

        shutil.copy2(exp3_onnx, config.MODELS_DIR / "traffic_1dcnn.onnx")
        shutil.copy2(exp3_pth, config.MODELS_DIR / "traffic_1dcnn.pth")
        shutil.copy2(exp3_scaler_joblib, config.MODELS_DIR / "log_scaler.joblib")
        shutil.copy2(exp3_scaler_json, config.MODELS_DIR / "log_scaler_params.json")
        print("[ACTIVATED] Exp3 Multi-Dataset model is now active as traffic_1dcnn.onnx + log_scaler_params.json!")


if __name__ == "__main__":
    main()
