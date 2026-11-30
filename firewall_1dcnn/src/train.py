"""
Fast Staged GPU/CPU Training Pipeline (OneCycleLR + signed_log1p + ONNX-Native Traffic1DCNN):
  - Automatically builds signed_log1p + StandardScaler arrays (X_*_log.npy & log_scaler.joblib)
    from existing preprocessed data (strictly fit on Train split only -> zero data leakage!).
  - Supports `--stage exp2 | mlp | onnx | all`.
  - Reuses completed Exp1 (exp1_initial_1dcnn.pth + exp1_history.json).
  - Exp2 Proposed Traffic1DCNN: 6 epochs (~2.5 min on GTX 1050 FP32) + ONNX export & benchmark.
  - BaselineMLP: 8 epochs (~1.2 min) on IDENTICAL X_train_log & calibrated weights.
"""

import argparse
import json
import math
import os
import random
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import onnxruntime as ort
import torch
import torch.nn as nn
from sklearn.metrics import accuracy_score, f1_score
from sklearn.preprocessing import StandardScaler

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.model import BaselineMLP, Initial1DCNN, Traffic1DCNN, count_parameters


def set_seed(seed: int = config.SEED) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def get_device_and_amp() -> tuple[torch.device, bool]:
    if torch.cuda.is_available():
        try:
            major, minor = torch.cuda.get_device_capability(0)
            x = torch.randn(2, 1, 52, device="cuda")
            _ = nn.Conv1d(1, 4, kernel_size=3, padding=1).to("cuda")(x).sum().item()
            use_amp = major >= 7
            print(f"[Device] CUDA GPU: {torch.cuda.get_device_name(0)} (CC {major}.{minor}) | Precision: {'FP16 AMP' if use_amp else 'FP32'}")
            return torch.device("cuda"), use_amp
        except Exception as exc:
            print(f"[Device] CUDA test failed ({exc}); using CPU.")
    print("[Device] CPU (FP32)")
    return torch.device("cpu"), False


def signed_log1p(arr: np.ndarray) -> np.ndarray:
    """Monotonic heavy-tail stabilizer preserving sign & zero: sign(x) * log1p(|x|)."""
    return np.sign(arr) * np.log1p(np.abs(arr))


def ensure_log_scaled_arrays() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """
    Create signed_log1p + StandardScaler arrays (fit strictly on Train ONLY) if not already saved.
    Eliminates heavy-tail feature compression (e.g., Flow Bytes/s, IAT) for both 1D-CNN and baselines.
    """
    p_tr = config.DATA_PROCESSED_DIR / "X_train_log.npy"
    p_va = config.DATA_PROCESSED_DIR / "X_val_log.npy"
    p_te = config.DATA_PROCESSED_DIR / "X_test_log.npy"
    p_sc = config.MODELS_DIR / "log_scaler.joblib"

    y_train = np.load(config.DATA_PROCESSED_DIR / "y_train.npy")
    y_val = np.load(config.DATA_PROCESSED_DIR / "y_val.npy")
    y_test = np.load(config.DATA_PROCESSED_DIR / "y_test.npy")

    if p_tr.exists() and p_va.exists() and p_te.exists() and p_sc.exists():
        return np.load(p_tr), y_train, np.load(p_va), y_val, np.load(p_te), y_test

    print("[Preprocess-v2] Computing signed_log1p + StandardScaler (fit strictly on Train)...", flush=True)
    orig_scaler = joblib.load(config.MODELS_DIR / "scaler.joblib")
    scale_ = orig_scaler.scale_.astype(np.float32)
    mean_ = orig_scaler.mean_.astype(np.float32)

    raw_tr = np.load(config.DATA_PROCESSED_DIR / "X_train.npy") * scale_ + mean_
    raw_va = np.load(config.DATA_PROCESSED_DIR / "X_val.npy") * scale_ + mean_
    raw_te = np.load(config.DATA_PROCESSED_DIR / "X_test_raw.npy").astype(np.float32)

    log_scaler = StandardScaler()
    X_tr_log = log_scaler.fit_transform(signed_log1p(raw_tr)).astype(np.float32)
    del raw_tr
    X_va_log = log_scaler.transform(signed_log1p(raw_va)).astype(np.float32)
    del raw_va
    X_te_log = log_scaler.transform(signed_log1p(raw_te)).astype(np.float32)
    del raw_te

    np.save(p_tr, X_tr_log)
    np.save(p_va, X_va_log)
    np.save(p_te, X_te_log)
    joblib.dump(log_scaler, p_sc)
    print(f"[Preprocess-v2] Saved X_*_log.npy & {p_sc.name}", flush=True)
    return X_tr_log, y_train, X_va_log, y_val, X_te_log, y_test


def compute_exp2_weights() -> np.ndarray:
    return np.array(config.EXP2_CLASS_WEIGHTS, dtype=np.float32)


@torch.no_grad()
def evaluate_tensors(model: nn.Module, X_t: torch.Tensor, y_t: torch.Tensor, criterion: nn.Module, device: torch.device, batch_size: int = 8192) -> dict:
    model.eval()
    n = X_t.size(0)
    total_loss = 0.0
    preds_list = []
    for start in range(0, n, batch_size):
        xb = X_t[start : start + batch_size].to(device, non_blocking=True)
        yb = y_t[start : start + batch_size].to(device, non_blocking=True)
        logits = model(xb)
        total_loss += criterion(logits, yb).item() * xb.size(0)
        preds_list.append(logits.argmax(dim=1).cpu().numpy())

    y_pred = np.concatenate(preds_list)
    y_true = y_t.numpy()
    acc = float(accuracy_score(y_true, y_pred))
    macro_f1 = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    benign_mask = y_true == 0
    fpr = float((y_pred[benign_mask] != 0).mean()) if benign_mask.any() else 0.0
    return {"loss": total_loss / max(n, 1), "accuracy": acc, "macro_f1": macro_f1, "weighted_f1": weighted_f1, "fpr": fpr}


def train_onecycle(
    model: nn.Module,
    model_name: str,
    save_path: Path,
    X_train_t: torch.Tensor,
    y_train_t: torch.Tensor,
    X_val_t: torch.Tensor,
    y_val_t: torch.Tensor,
    class_weights: np.ndarray,
    device: torch.device,
    use_amp: bool,
    epochs: int,
    max_lr: float = config.LEARNING_RATE,
    batch_size: int = config.BATCH_SIZE,
) -> dict:
    print("\n" + "=" * 78)
    print(f"Training {model_name} | Params: {count_parameters(model):,} | Epochs: {epochs} | OneCycleLR max_lr={max_lr}")
    print(f"Class weights: {np.round(class_weights, 3).tolist()}")
    print("=" * 78, flush=True)

    model = model.to(device)
    weights_tensor = torch.tensor(class_weights, dtype=torch.float32, device=device)
    criterion = nn.CrossEntropyLoss(weight=weights_tensor)
    optimizer = torch.optim.AdamW(model.parameters(), lr=max_lr / 10.0, weight_decay=config.WEIGHT_DECAY)
    n_train = X_train_t.size(0)
    steps_per_epoch = math.ceil(n_train / batch_size)
    scheduler = torch.optim.lr_scheduler.OneCycleLR(
        optimizer, max_lr=max_lr, epochs=epochs, steps_per_epoch=steps_per_epoch, pct_start=0.25, div_factor=10.0, final_div_factor=100.0
    )
    scaler = torch.amp.GradScaler("cuda", enabled=use_amp)

    history = {
        "model_name": model_name,
        "num_parameters": count_parameters(model),
        "device": str(device),
        "class_weights": [round(float(w), 4) for w in class_weights],
        "epochs": [],
    }

    best_score = -1.0
    best_epoch = 0
    t_start = time.perf_counter()

    for epoch in range(1, epochs + 1):
        ep_start = time.perf_counter()
        model.train()
        perm = torch.randperm(n_train)
        running_loss = 0.0
        correct = 0

        for start in range(0, n_train, batch_size):
            idx = perm[start : start + batch_size]
            xb = X_train_t[idx].to(device, non_blocking=True)
            yb = y_train_t[idx].to(device, non_blocking=True)
            optimizer.zero_grad(set_to_none=True)

            with torch.amp.autocast("cuda", enabled=use_amp):
                logits = model(xb)
                loss = criterion(logits, yb)

            if use_amp:
                scaler.scale(loss).backward()
                scaler.unscale_(optimizer)
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                scaler.step(optimizer)
                scaler.update()
            else:
                loss.backward()
                torch.nn.utils.clip_grad_norm_(model.parameters(), max_norm=2.0)
                optimizer.step()
            scheduler.step()

            running_loss += loss.item() * xb.size(0)
            correct += (logits.argmax(dim=1) == yb).sum().item()

        train_loss = running_loss / n_train
        train_acc = correct / n_train
        val_m = evaluate_tensors(model, X_val_t, y_val_t, criterion, device)
        ep_sec = time.perf_counter() - ep_start
        lr_now = optimizer.param_groups[0]["lr"]

        score = 0.60 * val_m["macro_f1"] + 0.40 * val_m["accuracy"] - 0.50 * val_m["fpr"]
        history["epochs"].append({
            "epoch": epoch,
            "lr": float(lr_now),
            "train_loss": float(train_loss),
            "train_acc": float(train_acc),
            "val_loss": float(val_m["loss"]),
            "val_acc": float(val_m["accuracy"]),
            "val_macro_f1": float(val_m["macro_f1"]),
            "val_weighted_f1": float(val_m["weighted_f1"]),
            "val_fpr": float(val_m["fpr"]),
            "epoch_sec": round(ep_sec, 2),
        })

        improved = ""
        if score > best_score:
            best_score = score
            best_epoch = epoch
            torch.save(
                {
                    "model_name": model_name,
                    "state_dict": model.state_dict(),
                    "num_features": config.TARGET_NUM_FEATURES,
                    "num_classes": config.NUM_CLASSES,
                    "class_names": config.CLASS_NAMES,
                    "best_epoch": best_epoch,
                    "val_metrics": val_m,
                    "class_weights": [round(float(w), 4) for w in class_weights],
                    "uses_signed_log1p": True,
                },
                save_path,
            )
            improved = " *"

        print(
            f"Epoch {epoch:02d}/{epochs:02d} ({ep_sec:5.1f}s) | "
            f"Train Loss: {train_loss:.4f} Acc: {train_acc*100:6.2f}% | "
            f"Val Loss: {val_m['loss']:.4f} Acc: {val_m['accuracy']*100:6.2f}% "
            f"Macro-F1: {val_m['macro_f1']*100:6.2f}% FPR: {val_m['fpr']*100:5.3f}%{improved}",
            flush=True,
        )

    total_sec = time.perf_counter() - t_start
    history["best_epoch"] = best_epoch
    history["total_train_sec"] = round(total_sec, 2)
    history["model_file_mb"] = round(os.path.getsize(save_path) / (1024 * 1024), 3)
    print(f"[Saved] {model_name} (best ep={best_epoch}) -> {save_path} ({history['model_file_mb']:.3f} MB, {total_sec:.1f}s)", flush=True)
    return history


def export_onnx_and_benchmark(pth_path: Path, onnx_path: Path) -> dict:
    ckpt = torch.load(pth_path, map_location="cpu", weights_only=False)
    model = Traffic1DCNN(ckpt["num_features"], ckpt["num_classes"])
    model.load_state_dict(ckpt["state_dict"])
    model.eval()

    dummy_input = torch.randn(1, 1, ckpt["num_features"], dtype=torch.float32)
    torch.onnx.export(
        model, dummy_input, str(onnx_path),
        export_params=True, opset_version=17, do_constant_folding=True,
        input_names=["flow_features"], output_names=["logits"],
        dynamic_axes={"flow_features": {0: "batch_size"}, "logits": {0: "batch_size"}},
    )
    onnx_mb = os.path.getsize(onnx_path) / (1024 * 1024)
    sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    with torch.no_grad():
        pt_out = model(dummy_input).numpy()
    ort_out = sess.run(None, {"flow_features": dummy_input.numpy()})[0]
    max_diff = float(np.max(np.abs(pt_out - ort_out)))

    x1_np = np.random.randn(1, 1, 52).astype(np.float32)
    x1_pt = torch.from_numpy(x1_np)
    x64_np = np.random.randn(64, 1, 52).astype(np.float32)
    x64_pt = torch.from_numpy(x64_np)

    with torch.no_grad():
        for _ in range(50):
            model(x1_pt)
        t0 = time.perf_counter()
        for _ in range(500):
            model(x1_pt)
        pt_cpu_1_ms = (time.perf_counter() - t0) * 1000.0 / 500.0
        for _ in range(20):
            model(x64_pt)
        t0 = time.perf_counter()
        for _ in range(100):
            model(x64_pt)
        pt_cpu_64_ms = (time.perf_counter() - t0) * 1000.0 / 100.0

    for _ in range(50):
        sess.run(None, {"flow_features": x1_np})
    t0 = time.perf_counter()
    for _ in range(500):
        sess.run(None, {"flow_features": x1_np})
    ort_cpu_1_ms = (time.perf_counter() - t0) * 1000.0 / 500.0
    for _ in range(20):
        sess.run(None, {"flow_features": x64_np})
    t0 = time.perf_counter()
    for _ in range(100):
        sess.run(None, {"flow_features": x64_np})
    ort_cpu_64_ms = (time.perf_counter() - t0) * 1000.0 / 100.0

    bench = {
        "onnx_file_mb": round(onnx_mb, 3),
        "pth_file_mb": round(os.path.getsize(pth_path) / (1024 * 1024), 3),
        "max_abs_diff_pt_vs_onnx": round(max_diff, 7),
        "pytorch_cpu_single_ms": round(pt_cpu_1_ms, 4),
        "pytorch_cpu_single_fps": round(1000.0 / pt_cpu_1_ms, 1),
        "pytorch_cpu_batch64_per_flow_ms": round(pt_cpu_64_ms / 64.0, 5),
        "onnx_cpu_single_ms": round(ort_cpu_1_ms, 4),
        "onnx_cpu_single_fps": round(1000.0 / ort_cpu_1_ms, 1),
        "onnx_cpu_batch64_per_flow_ms": round(ort_cpu_64_ms / 64.0, 5),
        "speedup_onnx_vs_pt_single": round(pt_cpu_1_ms / max(ort_cpu_1_ms, 1e-6), 2),
    }
    print(f"[ONNX] {onnx_path.name} ({onnx_mb:.3f} MB) | max_diff={max_diff:.2e} | PT CPU: {bench['pytorch_cpu_single_ms']:.4f} ms -> ONNX CPU: {bench['onnx_cpu_single_ms']:.4f} ms ({bench['speedup_onnx_vs_pt_single']}x, {bench['onnx_cpu_single_fps']:,.0f} flows/s)", flush=True)
    return bench


def _load_or_init_history() -> dict:
    hist_path = config.RESULTS_DIR / "training_history.json"
    hist = json.loads(hist_path.read_text(encoding="utf-8")) if hist_path.exists() else {}
    exp1_hist_path = config.RESULTS_DIR / "exp1_history.json"
    if "exp1_initial_1dcnn" not in hist and exp1_hist_path.exists():
        hist["exp1_initial_1dcnn"] = json.loads(exp1_hist_path.read_text(encoding="utf-8"))
    return hist


def _save_history(hist: dict) -> None:
    (config.RESULTS_DIR / "training_history.json").write_text(json.dumps(hist, indent=2, ensure_ascii=False), encoding="utf-8")


def run_training(stage: str = "all"):
    set_seed(config.SEED)
    hist = _load_or_init_history()

    if stage == "onnx":
        hist["onnx_benchmark"] = export_onnx_and_benchmark(config.MODELS_DIR / "traffic_1dcnn.pth", config.MODELS_DIR / "traffic_1dcnn.onnx")
        _save_history(hist)
        return

    device, use_amp = get_device_and_amp()
    X_tr_log, y_train, X_va_log, y_val, _, _ = ensure_log_scaled_arrays()

    X_train_t = torch.from_numpy(X_tr_log).unsqueeze(1)
    y_train_t = torch.from_numpy(y_train)
    X_val_t = torch.from_numpy(X_va_log).unsqueeze(1)
    y_val_t = torch.from_numpy(y_val)
    w_exp2 = compute_exp2_weights()

    if stage in ("all", "exp2"):
        set_seed(config.SEED)
        m2 = Traffic1DCNN(config.TARGET_NUM_FEATURES, config.NUM_CLASSES)
        exp2_path = config.MODELS_DIR / "traffic_1dcnn.pth"
        hist["traffic_1dcnn"] = train_onecycle(
            m2, "Exp2_Proposed_1DCNN (signed_log1p + Sharp1DCNN)", exp2_path,
            X_train_t, y_train_t, X_val_t, y_val_t, w_exp2, device, use_amp, epochs=config.EXP2_EPOCHS, max_lr=config.LEARNING_RATE
        )
        hist["onnx_benchmark"] = export_onnx_and_benchmark(exp2_path, config.MODELS_DIR / "traffic_1dcnn.onnx")
        _save_history(hist)

    if stage in ("all", "mlp"):
        set_seed(config.SEED)
        mlp = BaselineMLP(config.TARGET_NUM_FEATURES, config.NUM_CLASSES)
        mlp_path = config.MODELS_DIR / "baseline_mlp.pth"
        hist["baseline_mlp"] = train_onecycle(
            mlp, "BaselineMLP (signed_log1p + calibrated)", mlp_path,
            X_train_t, y_train_t, X_val_t, y_val_t, w_exp2, device, use_amp, epochs=config.MLP_EPOCHS, max_lr=config.LEARNING_RATE
        )
        _save_history(hist)

    print(f"[Done] Stage '{stage}' complete!", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stage", choices=["all", "exp2", "mlp", "onnx"], default="all")
    args = parser.parse_args()
    run_training(stage=args.stage)
