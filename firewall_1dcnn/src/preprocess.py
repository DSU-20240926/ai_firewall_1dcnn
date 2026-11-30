"""
5-Stage CIC-IDS2017 Data Preprocessing Pipeline (exact report specification):
  Stage 1: Raw flow loading (8 official MachineLearningCVE files)
  Stage 2: Missing value (NaN), Infinity (Inf/-Inf), and duplicate row removal
  Stage 3: Zero-variance & high-multicollinearity pruning -> exactly 52 core numeric features
  Stage 4: StandardScaler normalization (fit strictly on Train ONLY) + Class Weights
  Stage 5: Stratified Split Train(70%) / Validation(15%) / Test(15%) -> (N, 1, 52) tensor-ready arrays
"""

import json
import re
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config


def normalize_label(raw_val: str) -> str | None:
    if not isinstance(raw_val, str):
        return None
    val = raw_val.strip()
    if val in config.RAW_LABEL_MAPPING:
        return config.RAW_LABEL_MAPPING[val]
    low = val.lower()
    if "web attack" in low:
        return "WebAttack"
    if "dos" in low and "ddos" not in low:
        return "DoS"
    if "ddos" in low:
        return "DDoS"
    if "portscan" in low:
        return "PortScan"
    if "patator" in low or "brute" in low:
        return "BruteForce"
    if "bot" in low:
        return "Botnet"
    if "benign" in low:
        return "BENIGN"
    if "heartbleed" in low:
        return "DoS"
    return None


def load_raw_dataset() -> tuple[pd.DataFrame, dict]:
    parquet_files = sorted(config.DATA_RAW_DIR.glob("*.parquet"))
    csv_files = sorted(config.DATA_RAW_DIR.glob("*.csv"))
    files = parquet_files if parquet_files else csv_files
    if not files:
        raise FileNotFoundError(f"No dataset files in {config.DATA_RAW_DIR}. Run src/download_data.py first.")

    dfs = []
    file_counts = {}
    for f in files:
        df = pd.read_parquet(f) if f.suffix == ".parquet" else pd.read_csv(f, low_memory=False)
        df.columns = [re.sub(r"\s+", " ", str(c).strip()) for c in df.columns]
        if df.columns.duplicated().any():
            seen = {}
            new_cols = []
            for col in df.columns:
                if col in seen:
                    seen[col] += 1
                    new_cols.append(f"{col}.{seen[col]}")
                else:
                    seen[col] = 0
                    new_cols.append(col)
            df.columns = new_cols
        file_counts[f.name] = len(df)
        dfs.append(df)
        print(f"  [Load] {f.name}: {len(df):,} rows, {df.shape[1]} cols")

    full_df = pd.concat(dfs, ignore_index=True)
    print(f"[Stage 1] Loaded total raw records: {len(full_df):,} rows, {full_df.shape[1]} cols")
    return full_df, file_counts


def clean_dataset(df: pd.DataFrame) -> tuple[pd.DataFrame, list[str], dict]:
    stats = {"raw_rows": int(len(df)), "raw_cols": int(df.shape[1])}
    label_col = next((c for c in ["Label", "label", "Attack", "Class"] if c in df.columns), df.columns[-1])
    raw_label_counts = df[label_col].astype(str).str.strip().value_counts().to_dict()
    stats["raw_label_distribution"] = {str(k): int(v) for k, v in raw_label_counts.items()}

    df["TargetClass"] = df[label_col].astype(str).apply(normalize_label)
    excluded_rows = int(df["TargetClass"].isna().sum())
    df = df.dropna(subset=["TargetClass"]).copy()
    stats["excluded_minor_class_rows"] = excluded_rows

    drop_meta = [
        c for c in df.columns
        if c not in (label_col, "TargetClass") and not pd.api.types.is_numeric_dtype(df[c])
    ]
    if drop_meta:
        for c in list(drop_meta):
            converted = pd.to_numeric(df[c], errors="coerce")
            if converted.notna().mean() > 0.9:
                df[c] = converted
                drop_meta.remove(c)
        if drop_meta:
            df = df.drop(columns=drop_meta)

    feature_cols = [c for c in df.columns if c not in (label_col, "TargetClass")]
    numeric_block = df[feature_cols].replace([np.inf, -np.inf], np.nan)
    nan_inf_mask = numeric_block.isna().any(axis=1)
    stats["nan_or_inf_rows_removed"] = int(nan_inf_mask.sum())
    df = df.loc[~nan_inf_mask].copy()
    df[feature_cols] = df[feature_cols].astype(np.float32)

    before_dedup = len(df)
    df = df.drop_duplicates(subset=feature_cols + ["TargetClass"]).reset_index(drop=True)
    stats["duplicate_rows_removed"] = int(before_dedup - len(df))
    stats["cleaned_rows"] = int(len(df))
    print(f"[Stage 2] Cleaned records: {len(df):,}")
    return df, feature_cols, stats


def select_52_features(
    df: pd.DataFrame, feature_cols: list[str], target_count: int = config.TARGET_NUM_FEATURES
) -> tuple[list[str], dict]:
    sample_df = df.sample(n=min(200_000, len(df)), random_state=config.SEED)
    stds = sample_df[feature_cols].std(ddof=0)
    zero_var_cols = stds[stds <= 1e-12].index.tolist()
    kept = [c for c in feature_cols if c not in zero_var_cols]

    dup_named = [c for c in kept if c.endswith(".1")]
    kept = [c for c in kept if c not in dup_named]

    corr_df = sample_df[kept].corr().abs().fillna(0.0)
    corr_mat = corr_df.to_numpy(dtype=np.float64, copy=True)
    np.fill_diagonal(corr_mat, 0.0)
    corr = pd.DataFrame(corr_mat, index=kept, columns=kept)

    pruned_collinear = []
    deprioritize_tokens = ("Subflow", "Avg", "CWE", "ECE", "RST", "URG", "Idle", "Active")
    while len(kept) > target_count:
        sub_corr = corr.loc[kept, kept]
        max_val = sub_corr.values.max()
        idx_i, idx_j = np.unravel_index(np.argmax(sub_corr.values), sub_corr.shape)
        col_a, col_b = kept[idx_i], kept[idx_j]
        score_a = float(sub_corr.loc[col_a].mean()) + (0.02 if any(t in col_a for t in deprioritize_tokens) else 0.0)
        score_b = float(sub_corr.loc[col_b].mean()) + (0.02 if any(t in col_b for t in deprioritize_tokens) else 0.0)
        drop_col = col_a if score_a >= score_b else col_b
        kept.remove(drop_col)
        pruned_collinear.append({"column": drop_col, "paired_with": col_b if drop_col == col_a else col_a, "abs_corr": round(float(max_val), 5)})

    assert len(kept) == target_count
    selection_info = {
        "initial_numeric_features": len(feature_cols),
        "zero_variance_removed": zero_var_cols,
        "duplicate_name_removed": dup_named,
        "multicollinear_removed": pruned_collinear,
        "selected_features": kept,
        "num_selected_features": len(kept),
    }
    return kept, selection_info


def run_preprocessing() -> dict:
    raw_df, file_counts = load_raw_dataset()
    df, feature_cols, clean_stats = clean_dataset(raw_df)
    del raw_df
    selected_features, selection_info = select_52_features(df, feature_cols, config.TARGET_NUM_FEATURES)

    X = df[selected_features].to_numpy(dtype=np.float32)
    y = df["TargetClass"].map(config.CLASS_TO_IDX).to_numpy(dtype=np.int64)
    del df

    train_ratio, val_ratio, test_ratio = config.SPLIT_RATIOS
    X_train, X_temp, y_train, y_temp = train_test_split(
        X, y, test_size=(val_ratio + test_ratio), stratify=y, random_state=config.SEED
    )
    X_val, X_test, y_val, y_test = train_test_split(
        X_temp, y_temp, test_size=test_ratio / (val_ratio + test_ratio), stratify=y_temp, random_state=config.SEED
    )
    del X, y, X_temp, y_temp

    np.save(config.DATA_PROCESSED_DIR / "X_test_raw.npy", X_test)

    scaler = StandardScaler()
    X_train = np.clip(scaler.fit_transform(X_train).astype(np.float32), -50.0, 50.0)
    X_val = np.clip(scaler.transform(X_val).astype(np.float32), -50.0, 50.0)
    X_test = np.clip(scaler.transform(X_test).astype(np.float32), -50.0, 50.0)

    np.save(config.DATA_PROCESSED_DIR / "X_train.npy", X_train)
    np.save(config.DATA_PROCESSED_DIR / "y_train.npy", y_train)
    np.save(config.DATA_PROCESSED_DIR / "X_val.npy", X_val)
    np.save(config.DATA_PROCESSED_DIR / "y_val.npy", y_val)
    np.save(config.DATA_PROCESSED_DIR / "X_test.npy", X_test)
    np.save(config.DATA_PROCESSED_DIR / "y_test.npy", y_test)
    joblib.dump(scaler, config.MODELS_DIR / "scaler.joblib")

    with open(config.DATA_PROCESSED_DIR / "selected_features.json", "w", encoding="utf-8") as f:
        json.dump(selection_info, f, indent=2, ensure_ascii=False)

    counts = np.bincount(y_train, minlength=config.NUM_CLASSES).astype(np.float64)
    w_cal = np.clip(np.power(counts[0] / np.maximum(counts, 1.0), config.EXP2_CLASS_WEIGHT_ALPHA), 1.0, config.EXP2_MAX_CLASS_WEIGHT)

    class_table = []
    tot_all = len(y_train) + len(y_val) + len(y_test)
    for idx, cname in enumerate(config.CLASS_NAMES):
        tr_c, va_c, te_c = int((y_train == idx).sum()), int((y_val == idx).sum()), int((y_test == idx).sum())
        tot_c = tr_c + va_c + te_c
        class_table.append({
            "class_idx": idx,
            "class_name": cname,
            "class_name_ko": config.CLASS_LABELS_KO[cname],
            "total": tot_c,
            "train": tr_c,
            "val": va_c,
            "test": te_c,
            "ratio_pct": round(100.0 * tot_c / tot_all, 4),
            "class_weight": round(float(w_cal[idx]), 4),
        })

    dataset_stats = {
        "file_row_counts": file_counts,
        "cleaning": clean_stats,
        "num_features": len(selected_features),
        "selected_features": selected_features,
        "splits": {"train": int(len(y_train)), "val": int(len(y_val)), "test": int(len(y_test)), "total": int(tot_all)},
        "class_distribution": class_table,
    }
    with open(config.RESULTS_DIR / "dataset_stats.json", "w", encoding="utf-8") as f:
        json.dump(dataset_stats, f, indent=2, ensure_ascii=False)
    print(f"[Done] Saved processed dataset & stats -> {config.DATA_PROCESSED_DIR}")
    return dataset_stats


if __name__ == "__main__":
    run_preprocessing()
