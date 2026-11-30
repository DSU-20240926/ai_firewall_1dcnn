r"""
Export log_scaler.joblib (scikit-learn StandardScaler) to pure portable JSON
(`artifacts/models/log_scaler_params.json`) so Linux VPS inference is 100% immune
to cross-version scikit-learn / Python pickle differences (e.g., Windows Py3.13 -> Ubuntu Py3.12).

Usage:
  Windows: .\Python313\python.exe scripts/export_scaler_json.py
  Linux:   .venv/bin/python scripts/export_scaler_json.py
"""

import json
import sys
import warnings
from pathlib import Path

import joblib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config


def main() -> None:
    src_path = config.MODELS_DIR / "log_scaler.joblib"
    if not src_path.exists():
        raise FileNotFoundError(f"Scaler file not found: {src_path}")

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        scaler = joblib.load(src_path)

    payload = {
        "use_signed_log1p": True,
        "num_features": int(len(scaler.mean_)),
        "mean": [float(x) for x in scaler.mean_],
        "scale": [float(x) for x in scaler.scale_],
    }
    out_path = config.MODELS_DIR / "log_scaler_params.json"
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"[OK] Exported portable scaler parameters ({payload['num_features']} features) -> {out_path}")


if __name__ == "__main__":
    main()
