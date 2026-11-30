"""
Central configuration for 1D-CNN Abnormal Traffic Detection & Auto-Blocking Firewall.
Aligned with project specification & professor's 10th-week feedback:
- Dataset: CIC-IDS2017 (8 official MachineLearningCVE files -> 2,497,944 cleaned rows)
- Features: 52 core numerical flow metadata features -> input shape (N, 1, 52)
- Classes: 7 traffic classes (1 Normal + 6 Major Network Attacks)
- Experiments: Exp1 (Initial strong weights) -> Exp2 (Calibrated weights + lightweight 1D-CNN)
               + 100% identical-dataset fair comparison against Rule-Based, DT, RF, MLP
- Firewall: Policy-based Linux iptables / cross-platform dry-run IPS controller
"""

from pathlib import Path

# Directory paths
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DATA_RAW_DIR = DATA_DIR / "raw"
DATA_PROCESSED_DIR = DATA_DIR / "processed"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
MODELS_DIR = ARTIFACTS_DIR / "models"
RESULTS_DIR = ARTIFACTS_DIR / "results"
FIGURES_DIR = ARTIFACTS_DIR / "figures"
DB_PATH = ARTIFACTS_DIR / "firewall_events.db"

for _d in [DATA_RAW_DIR, DATA_PROCESSED_DIR, MODELS_DIR, RESULTS_DIR, FIGURES_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# Reproducibility
SEED = 42

# Dataset specification
TARGET_NUM_FEATURES = 52
SPLIT_RATIOS = (0.70, 0.15, 0.15)  # Train, Val, Test (Stratified)

# 7 Traffic Classes (Normal 1 + Malicious 6)
CLASS_NAMES = [
    "BENIGN",      # 0: 정상 트래픽
    "DoS",         # 1: 서비스 거부 (Hulk, GoldenEye, Slowloris, Slowhttptest, Heartbleed)
    "DDoS",        # 2: 분산 서비스 거부
    "PortScan",    # 3: 포트 스캐닝
    "BruteForce",  # 4: 무차별 대입 (FTP-Patator, SSH-Patator)
    "WebAttack",   # 5: 웹 공격 (Brute Force, XSS, SQL Injection)
    "Botnet",      # 6: 봇넷 (Bot C&C)
]

CLASS_LABELS_KO = {
    "BENIGN": "정상 트래픽 (BENIGN)",
    "DoS": "서비스 거부 (DoS)",
    "DDoS": "분산 서비스 거부 (DDoS)",
    "PortScan": "포트 스캐닝 (PortScan)",
    "BruteForce": "무차별 대입 (BruteForce)",
    "WebAttack": "웹 공격 (WebAttack)",
    "Botnet": "봇넷 (Botnet)",
}

CLASS_TO_IDX = {name: idx for idx, name in enumerate(CLASS_NAMES)}
IDX_TO_CLASS = {idx: name for idx, name in enumerate(CLASS_NAMES)}
NUM_CLASSES = len(CLASS_NAMES)

# Mapping from raw CIC-IDS2017 labels
RAW_LABEL_MAPPING = {
    "BENIGN": "BENIGN",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "Bot": "Botnet",
    "FTP-Patator": "BruteForce",
    "SSH-Patator": "BruteForce",
    "DoS Hulk": "DoS",
    "DoS GoldenEye": "DoS",
    "DoS slowloris": "DoS",
    "DoS Slowhttptest": "DoS",
    "Heartbleed": "DoS",
    "Web Attack - Brute Force": "WebAttack",
    "Web Attack - XSS": "WebAttack",
    "Web Attack - Sql Injection": "WebAttack",
    "Web Attack \x96 Brute Force": "WebAttack",
    "Web Attack \x96 XSS": "WebAttack",
    "Web Attack \x96 Sql Injection": "WebAttack",
    "Web Attack \ufffd Brute Force": "WebAttack",
    "Web Attack \ufffd XSS": "WebAttack",
    "Web Attack \ufffd Sql Injection": "WebAttack",
    "Web Attack – Brute Force": "WebAttack",
    "Web Attack – XSS": "WebAttack",
    "Web Attack – Sql Injection": "WebAttack",
}

# Training Hyperparameters (optimized for GTX 1050 FP32 & full 1.75M dataset)
BATCH_SIZE = 2048
EXP1_EPOCHS = 8
EXP2_EPOCHS = 6
MLP_EPOCHS = 8
EARLY_STOPPING_PATIENCE = 4
LEARNING_RATE = 3.0e-3
WEIGHT_DECAY = 1e-4

# Iterative improvement weighting parameters
# Exp1: aggressive sqrt inverse-frequency (33:1 ratio -> high Benign FPR)
# Exp2: signed_log1p + rare-only calibrated weights + ONNX-native Sharp1DCNN
EXP1_CLASS_WEIGHT_ALPHA = 0.50
EXP2_CLASS_WEIGHTS = [1.0, 1.0, 1.0, 1.0, 1.2, 1.8, 4.5]
EXP2_CLASS_WEIGHT_ALPHA = 0.18
EXP2_MAX_CLASS_WEIGHT = 4.50

# IPS & Firewall Policy Configuration
CONFIDENCE_THRESHOLD = 0.85  # Default Softmax threshold specified in report

FIREWALL_POLICIES = {
    "BENIGN":     {"action": "ALLOW",     "ttl_seconds": 0,    "severity": "INFO"},
    "PortScan":   {"action": "TEMP_DROP", "ttl_seconds": 300,  "severity": "MEDIUM"},
    "WebAttack":  {"action": "PERM_DROP", "ttl_seconds": None, "severity": "HIGH"},
    "BruteForce": {"action": "PERM_DROP", "ttl_seconds": None, "severity": "HIGH"},
    "DoS":        {"action": "PERM_DROP", "ttl_seconds": None, "severity": "CRITICAL"},
    "DDoS":       {"action": "PERM_DROP", "ttl_seconds": None, "severity": "CRITICAL"},
    "Botnet":     {"action": "PERM_DROP", "ttl_seconds": None, "severity": "CRITICAL"},
}

DEFAULT_WHITELIST_IPS = {
    "127.0.0.1",
    "::1",
    "0.0.0.0",
}

# Hugging Face CIC-IDS2017 mirrors
HF_PARQUET_REPO = "bvsam/cic-ids-2017"
HF_PARQUET_FILES = [
    "machine_learning/Monday-WorkingHours.pcap_ISCX.csv.parquet",
    "machine_learning/Tuesday-WorkingHours.pcap_ISCX.csv.parquet",
    "machine_learning/Wednesday-workingHours.pcap_ISCX.csv.parquet",
    "machine_learning/Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv.parquet",
    "machine_learning/Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv.parquet",
    "machine_learning/Friday-WorkingHours-Morning.pcap_ISCX.csv.parquet",
    "machine_learning/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv.parquet",
    "machine_learning/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv.parquet",
]

HF_CSV_FALLBACK_REPO = "c01dsnap/CIC-IDS2017"
HF_CSV_FALLBACK_FILES = [
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
]
