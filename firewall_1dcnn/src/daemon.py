"""
Real-Time Abnormal Traffic Detection & Auto-Blocking IPS Daemon.
Supports:
  - `--mode replay`: Replays held-out CIC-IDS2017 Test Set flows through ONNX/PyTorch 1D-CNN,
                     triggers differential iptables policy, logs to SQLite, measures ms latency.
  - `--mode live`:   Hybrid real-time IPS combining:
                       (1) 52-feature 1D-CNN ONNX engine (single-flow deep inspection)
                       (2) Cross-Flow Behavioral Correlator (PortScan, SYN DoS, SSH/FTP BruteForce,
                           DNS Reflection 53/UDP & UDP Flood DDoS)
                     with Linux VPS auto-safeguards, daily JSONL analysis logging
                     (`artifacts/logs/ips_events_YYYY-MM-DD.jsonl` + `ips_alerts.log`),
                     optional real benign flow capture (`--record-benign`), and `--config`.
"""

import argparse
from datetime import datetime
import gc
import json
import logging
import os
import platform
import random
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import warnings
from pathlib import Path

# Suppress noisy Scapy protocol dissection warnings (e.g., malformed ISAKMP 500/UDP)
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

import numpy as np
import onnxruntime as ort

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.behavior_analyzer import CrossFlowAnalyzer, build_bpf_filter
from src.database import FirewallDatabase
from src.firewall_controller import FirewallController
from src.flow_extractor import BiFlowState, FlowTable


def _proto_label(proto: int) -> str:
    return {6: "TCP", 17: "UDP", 1: "ICMP"}.get(int(proto), str(proto))


def _normalize_str_list(val) -> list[str]:
    if not val:
        return []
    if isinstance(val, (list, tuple, set)):
        return [str(item).strip() for item in val if str(item).strip()]
    return [item.strip() for item in str(val).split(",") if item.strip()]


class AnalysisLogger:
    """
    Thread-safe persistent file logger for presentation & post-test analysis:
      - `artifacts/logs/ips_events_YYYY-MM-DD.jsonl` : every flow/alert as structured JSON line
      - `artifacts/logs/ips_alerts.log`              : human-readable alerts only
      - `artifacts/logs/vps_benign_samples.jsonl`    : optional raw 52-d vectors for VPS fine-tuning
    """

    def __init__(
        self,
        log_dir: Path | None = None,
        record_benign_vectors: bool = False,
        max_benign_vectors: int = 30_000,
        retain_days: int = 14,
    ):
        self.log_dir = Path(log_dir) if log_dir else (config.ARTIFACTS_DIR / "logs")
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self._chown_to_project_owner(self.log_dir)
        self.record_benign_vectors = bool(record_benign_vectors)
        self.max_benign_vectors = int(max_benign_vectors)
        self.retain_days = int(retain_days)
        self._lock = threading.Lock()
        self.alerts_log_path = self.log_dir / "ips_alerts.log"
        self.benign_vec_path = self.log_dir / "vps_benign_samples.jsonl"
        self._benign_count = self._count_existing_lines(self.benign_vec_path) if self.record_benign_vectors else 0
        self._prune_old_logs()

    @staticmethod
    def _count_existing_lines(path: Path) -> int:
        if not path.exists():
            return 0
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                return sum(1 for _ in f)
        except Exception:
            return 0

    @staticmethod
    def _chown_to_project_owner(path: Path) -> None:
        """Keep logs owned by the non-root project user (works under both `sudo` and `systemd`)."""
        if not hasattr(os, "chown"):
            return
        uid = gid = None
        uid_s, gid_s = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
        if uid_s and gid_s:
            uid, gid = int(uid_s), int(gid_s)
        else:
            try:
                st = config.BASE_DIR.stat()
                if st.st_uid != 0:
                    uid, gid = st.st_uid, st.st_gid
            except Exception:
                pass
        if uid is not None and gid is not None:
            try:
                os.chown(path, uid, gid)
            except Exception:
                pass

    def _prune_old_logs(self) -> None:
        if self.retain_days <= 0:
            return
        cutoff = time.time() - (self.retain_days * 86400)
        for p in self.log_dir.glob("ips_events_*.jsonl"):
            try:
                if p.stat().st_mtime < cutoff:
                    p.unlink()
            except Exception:
                pass

    def current_events_path(self) -> Path:
        day = datetime.now().strftime("%Y-%m-%d")
        return self.log_dir / f"ips_events_{day}.jsonl"

    def log_event(self, record: dict, is_alert: bool = False) -> None:
        now_local = datetime.now().astimezone()
        now_str = now_local.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        now_iso = now_local.isoformat(timespec="milliseconds")
        payload = {"ts": now_str, "ts_iso": now_iso, **record}
        line = json.dumps(payload, ensure_ascii=False)
        with self._lock:
            ev_path = self.current_events_path()
            is_new_ev = not ev_path.exists()
            with open(ev_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
            if is_new_ev:
                self._chown_to_project_owner(ev_path)
            if is_alert:
                is_new_al = not self.alerts_log_path.exists()
                alert_line = (
                    f"[{now_str}] [{payload.get('engine', 'IPS')}] {payload.get('predicted_class')} "
                    f"({float(payload.get('confidence', 0.0))*100:.1f}%) "
                    f"{payload.get('src_ip')} -> {payload.get('dst_ip')}:{payload.get('dst_port')} "
                    f"({payload.get('protocol')}) | {payload.get('action')} | "
                    f"{payload.get('reason', '')} | {payload.get('cmd', '')} "
                    f"({payload.get('total_latency_ms', 0.0):.2f}ms)\n"
                )
                with open(self.alerts_log_path, "a", encoding="utf-8") as f:
                    f.write(alert_line)
                if is_new_al:
                    self._chown_to_project_owner(self.alerts_log_path)

    def log_benign_vector(self, src_ip: str, dst_port: int, protocol: str, feature_vec: np.ndarray) -> None:
        if not self.record_benign_vectors or self._benign_count >= self.max_benign_vectors:
            return
        entry = {
            "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "dst_port": int(dst_port),
            "protocol": protocol,
            "label": "BENIGN",
            "features": [round(float(x), 6) for x in feature_vec.tolist()],
        }
        with self._lock:
            if self._benign_count >= self.max_benign_vectors:
                return
            is_new = not self.benign_vec_path.exists()
            with open(self.benign_vec_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._benign_count += 1
            if is_new:
                self._chown_to_project_owner(self.benign_vec_path)


def detect_default_linux_iface() -> str | None:
    """Detect the default WAN interface from /proc/net/route on Linux."""
    route_path = Path("/proc/net/route")
    if not route_path.exists():
        return None
    try:
        for line in route_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 4 and parts[1] == "00000000" and (int(parts[3], 16) & 1):
                return parts[0]
    except Exception:
        pass
    return None


def detect_local_ips() -> set[str]:
    """Collect all IPv4/IPv6 addresses assigned to local network interfaces."""
    ips: set[str] = {"127.0.0.1", "::1"}
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family in (socket.AF_INET, socket.AF_INET6) and addr.address:
                    clean = addr.address.split("%")[0]
                    ips.add(clean)
    except Exception:
        try:
            hostname = socket.gethostname()
            for info in socket.getaddrinfo(hostname, None):
                ips.add(info[4][0].split("%")[0])
        except Exception:
            pass
    return ips


def detect_local_lan_subnets() -> set[str]:
    """
    Auto-detect ONLY directly connected LAN subnets from actual OS NIC IPv4/netmask pairs
    (e.g., 192.168.0.0/24, 10.0.0.0/24, or custom router LAN 124.58.110.0/24)
    plus link-local 169.254.0.0/16.
    Does NOT blindly inject unrelated RFC1918 ranges (prevents bogon/neighbor-VM bypass
    such as 192.168.x.x on a single-NIC public cloud VPS). Use `--whitelist-private` if
    all RFC1918 ranges are explicitly desired.
    """
    import ipaddress

    subnets: set[str] = {"169.254.0.0/16"}
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.family != socket.AF_INET or not addr.address or not addr.netmask:
                    continue
                try:
                    iface_obj = ipaddress.IPv4Interface(f"{addr.address}/{addr.netmask}")
                    net = iface_obj.network
                    if iface_obj.ip.is_loopback or net.prefixlen < 16 or net.prefixlen >= 31:
                        continue
                    subnets.add(str(net))
                except ValueError:
                    continue
    except Exception:
        pass
    return subnets


def detect_ssh_client_ips() -> set[str]:
    """Detect active SSH administrator IPs (works even under `sudo` when env vars are stripped)."""
    ips: set[str] = set()
    for env_key in ("SSH_CONNECTION", "SSH_CLIENT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            ips.add(val.split()[0])

    try:
        import psutil
        for conn in psutil.net_connections(kind="inet"):
            if conn.status != "ESTABLISHED" or not conn.raddr or not conn.laddr:
                continue
            is_ssh = conn.laddr.port == 22
            if not is_ssh and conn.pid:
                try:
                    pname = psutil.Process(conn.pid).name().lower()
                    if "sshd" in pname:
                        is_ssh = True
                except Exception:
                    pass
            if is_ssh:
                ips.add(conn.raddr.ip.split("%")[0])
    except Exception:
        pass

    if platform.system().lower() == "linux":
        try:
            res = subprocess.run(["who", "--ips"], capture_output=True, text=True, timeout=2, check=False)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    tokens = line.split()
                    if tokens:
                        cand = tokens[-1].strip("()")
                        if "." in cand or ":" in cand:
                            ips.add(cand)
        except Exception:
            pass
    return ips


def detect_gateway_and_dns_ips() -> set[str]:
    """Detect default gateway and DNS resolver IPs on Linux so host networking cannot break."""
    ips: set[str] = set()
    route_path = Path("/proc/net/route")
    if route_path.exists():
        try:
            for line in route_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 4 and parts[1] == "00000000" and parts[2] != "00000000":
                    gw_ip = socket.inet_ntoa(struct.pack("=L", int(parts[2], 16)))
                    ips.add(gw_ip)
        except Exception:
            pass

    resolv_path = Path("/etc/resolv.conf")
    if resolv_path.exists():
        try:
            for line in resolv_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                stripped = line.strip()
                if stripped.startswith("nameserver"):
                    parts = stripped.split()
                    if len(parts) >= 2:
                        ips.add(parts[1].split("%")[0])
        except Exception:
            pass
    return ips


class InferenceEngine:
    def __init__(self, backend: str = "onnx"):
        self.backend = backend
        self.mean_: np.ndarray | None = None
        self.scale_: np.ndarray | None = None
        self.scaler = None
        self.use_signed_log1p = True

        json_scaler_path = config.MODELS_DIR / "log_scaler_params.json"
        log_scaler_path = config.MODELS_DIR / "log_scaler.joblib"
        legacy_scaler_path = config.MODELS_DIR / "scaler.joblib"

        if json_scaler_path.exists():
            params = json.loads(json_scaler_path.read_text(encoding="utf-8"))
            self.mean_ = np.asarray(params["mean"], dtype=np.float64)
            self.scale_ = np.asarray(params["scale"], dtype=np.float64)
            self.scale_[self.scale_ == 0.0] = 1.0
            self.use_signed_log1p = bool(params.get("use_signed_log1p", True))
        else:
            import joblib
            scaler_file = log_scaler_path if log_scaler_path.exists() else legacy_scaler_path
            self.use_signed_log1p = log_scaler_path.exists()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                self.scaler = joblib.load(scaler_file)
            if hasattr(self.scaler, "mean_") and hasattr(self.scaler, "scale_"):
                self.mean_ = np.asarray(self.scaler.mean_, dtype=np.float64)
                self.scale_ = np.asarray(self.scaler.scale_, dtype=np.float64)
                self.scale_[self.scale_ == 0.0] = 1.0

        feat_candidates = [
            config.MODELS_DIR / "selected_features.json",
            config.DATA_PROCESSED_DIR / "selected_features.json",
        ]
        feat_path = next((p for p in feat_candidates if p.exists()), None)
        if feat_path is None:
            raise FileNotFoundError(
                "selected_features.json not found in artifacts/models/ or data/processed/."
            )
        with open(feat_path, "r", encoding="utf-8") as f:
            self.selected_features = json.load(f)["selected_features"]

        onnx_path = config.MODELS_DIR / "traffic_1dcnn.onnx"
        if backend == "onnx" and onnx_path.exists():
            sess_opts = ort.SessionOptions()
            sess_opts.intra_op_num_threads = 1
            sess_opts.inter_op_num_threads = 1
            self.ort_sess = ort.InferenceSession(
                str(onnx_path),
                sess_options=sess_opts,
                providers=["CPUExecutionProvider"],
            )
            self.pt_model = None
            self._torch = None
            self._F = None
        else:
            import torch
            import torch.nn.functional as F
            from src.model import Traffic1DCNN

            self.backend = "pytorch"
            ckpt = torch.load(config.MODELS_DIR / "traffic_1dcnn.pth", map_location="cpu", weights_only=False)
            self.pt_model = Traffic1DCNN(ckpt["num_features"], ckpt["num_classes"])
            self.pt_model.load_state_dict(ckpt["state_dict"])
            self.pt_model.eval()
            self.ort_sess = None
            self._torch = torch
            self._F = F

    def _scale_vector(self, vec: np.ndarray) -> np.ndarray:
        vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0).astype(np.float64)
        if self.use_signed_log1p:
            vec = np.sign(vec) * np.log1p(np.abs(vec))
        if self.mean_ is not None and self.scale_ is not None:
            scaled = (vec - self.mean_) / self.scale_
        else:
            scaled = self.scaler.transform(vec)
        return np.clip(scaled.astype(np.float32), -50.0, 50.0)

    def predict_probs(self, raw_or_scaled_vec: np.ndarray, already_scaled: bool = False) -> tuple[np.ndarray, float]:
        t0 = time.perf_counter()
        vec = raw_or_scaled_vec.reshape(1, -1)
        if not already_scaled:
            vec = self._scale_vector(vec)
        else:
            vec = vec.astype(np.float32)
        x = vec.reshape(1, 1, -1)

        if self.backend == "onnx":
            logits = self.ort_sess.run(None, {"flow_features": x})[0][0]
            exp_l = np.exp(logits - np.max(logits))
            probs = exp_l / np.sum(exp_l)
        else:
            with self._torch.no_grad():
                probs = self._F.softmax(self.pt_model(self._torch.from_numpy(x)), dim=1).numpy()[0]

        return probs, (time.perf_counter() - t0) * 1000.0

    def predict_single(self, raw_or_scaled_vec: np.ndarray, already_scaled: bool = False) -> tuple[str, float, float]:
        probs, inf_ms = self.predict_probs(raw_or_scaled_vec, already_scaled=already_scaled)
        cls_idx = int(np.argmax(probs))
        return config.IDX_TO_CLASS[cls_idx], float(probs[cls_idx]), inf_ms


class IPSDaemon:
    def __init__(
        self,
        backend: str = "onnx",
        dry_run: bool | None = None,
        threshold: float = config.CONFIDENCE_THRESHOLD,
        portscan_ttl: int | None = None,
        whitelist: set[str] | list[str] | None = None,
        max_ttl: int | None = None,
        also_docker_user: bool = False,
        ttl_escalation: bool = True,
        escalated_max_ttl: int = 3600,
        log_dir: Path | None = None,
        record_benign: bool = False,
    ):
        self.threshold = float(threshold)
        self.engine = InferenceEngine(backend=backend)
        self.db = FirewallDatabase(config.DB_PATH)
        self.firewall = FirewallController(
            self.db,
            dry_run=dry_run,
            whitelist=whitelist,
            portscan_ttl_override=portscan_ttl,
            confidence_threshold=self.threshold,
            max_ttl_override=max_ttl,
            also_docker_user=also_docker_user,
            ttl_escalation=ttl_escalation,
            escalated_max_ttl=escalated_max_ttl,
        )
        self.analysis_logger = AnalysisLogger(log_dir=log_dir, record_benign_vectors=record_benign)
        self._dash_server = None
        self._dash_thread: threading.Thread | None = None
        AnalysisLogger._chown_to_project_owner(config.DB_PATH)

    def start_embedded_dashboard(
        self,
        host: str = "127.0.0.1",
        port: int = 8000,
        username: str = "admin",
        password: str = "",
    ) -> None:
        import uvicorn
        from src import dashboard as dash_mod

        dash_mod.bind_runtime(self.db, self.firewall)
        dash_mod.configure_auth(username=username, password=password)
        uv_cfg = uvicorn.Config(
            dash_mod.app,
            host=host,
            port=int(port),
            log_level="error",
            access_log=False,
        )
        server = uvicorn.Server(uv_cfg)
        server.install_signal_handlers = lambda: None
        self._dash_server = server
        self._dash_thread = threading.Thread(target=server.run, daemon=True)
        self._dash_thread.start()
        if password:
            auth_desc = f"ENABLED (user='{username}')" if username else "ENABLED (password-only)"
        else:
            auth_desc = "DISABLED (localhost-only; set dashboard_password if exposed via Nginx!)"
        print(
            f"[IPS Web] Embedded SOC Dashboard running at http://{host}:{port} | Auth: {auth_desc}",
            flush=True,
        )

    def stop_embedded_dashboard(self) -> None:
        if self._dash_server is not None:
            self._dash_server.should_exit = True
        if self._dash_thread is not None and self._dash_thread.is_alive():
            self._dash_thread.join(timeout=3.0)

    def inspect_flow(
        self,
        feature_vec: np.ndarray,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: str = "TCP",
        already_scaled: bool = False,
        pkts: int = 0,
        write_analysis_log: bool = False,
    ) -> dict:
        t_start = time.perf_counter()
        probs, inf_ms = self.engine.predict_probs(feature_vec, already_scaled=already_scaled)
        order = np.argsort(probs)[::-1]
        pred_cls = config.IDX_TO_CLASS[int(order[0])]
        conf = float(probs[int(order[0])])
        top2_cls = config.IDX_TO_CLASS[int(order[1])]
        top2_conf = float(probs[int(order[1])])

        if pred_cls != "BENIGN" and conf >= self.threshold:
            fw_res = self.firewall.apply_policy(src_ip, pred_cls, conf)
        else:
            fw_res = {
                "blocked": False,
                "action": "ALLOW" if pred_cls == "BENIGN" else "MONITOR_LOW_CONF",
                "severity": "INFO" if pred_cls == "BENIGN" else "LOW",
                "cmd": "",
                "block_ms": 0.0,
            }

        total_ms = (time.perf_counter() - t_start) * 1000.0
        already_blocked = bool(fw_res.get("already_blocked", False))
        if not already_blocked:
            self.db.log_event(
                src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol,
                predicted_class=pred_cls, confidence=conf, action=fw_res["action"],
                severity=fw_res["severity"], inference_ms=inf_ms, total_latency_ms=total_ms,
            )
        result = {
            "engine": "1D-CNN",
            "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": int(dst_port),
            "protocol": protocol, "pkts": int(pkts),
            "predicted_class": pred_cls, "confidence": round(conf, 4),
            "top2_class": top2_cls, "top2_conf": round(top2_conf, 4),
            "action": fw_res["action"], "severity": fw_res["severity"],
            "already_blocked": already_blocked,
            "ttl_seconds": fw_res.get("ttl_seconds"),
            "cmd": fw_res.get("cmd", ""), "inference_ms": round(inf_ms, 4),
            "total_latency_ms": round(total_ms, 4),
        }
        if write_analysis_log and not already_blocked:
            is_alert = fw_res["action"] in ("TEMP_DROP", "PERM_DROP", "WHITELISTED")
            self.analysis_logger.log_event(result, is_alert=is_alert)
            # Record both high-confidence BENIGN flows AND whitelisted admin hard-negatives
            if not already_scaled and ((pred_cls == "BENIGN" and conf >= 0.90) or fw_res["action"] == "WHITELISTED"):
                self.analysis_logger.log_benign_vector(src_ip, dst_port, protocol, feature_vec)
        return result

    def trigger_hybrid_alert(self, event: dict, write_analysis_log: bool = True) -> dict:
        t_start = time.perf_counter()
        pred_cls = event["predicted_class"]
        conf = float(event["confidence"])
        src_ip = event["src_ip"]
        dst_ip = event["dst_ip"]
        dst_port = int(event["dst_port"])
        protocol = event.get("protocol", "TCP")

        fw_res = self.firewall.apply_policy(src_ip, pred_cls, conf)
        total_ms = (time.perf_counter() - t_start) * 1000.0
        already_blocked = bool(fw_res.get("already_blocked", False))
        if not already_blocked:
            self.db.log_event(
                src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol,
                predicted_class=pred_cls, confidence=conf, action=fw_res["action"],
                severity=fw_res["severity"], inference_ms=0.02, total_latency_ms=total_ms,
            )
        result = {
            "engine": "HYBRID",
            "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port,
            "protocol": protocol, "pkts": 0,
            "predicted_class": pred_cls, "confidence": round(conf, 4),
            "action": fw_res["action"], "severity": fw_res["severity"],
            "already_blocked": already_blocked,
            "ttl_seconds": fw_res.get("ttl_seconds"),
            "cmd": fw_res.get("cmd", ""), "reason": event.get("reason", ""),
            "inference_ms": 0.02, "total_latency_ms": round(total_ms, 4),
        }
        if write_analysis_log and not already_blocked:
            self.analysis_logger.log_event(result, is_alert=True)
        return result

    def run_replay_benchmark(self, num_flows: int = 400, reset_db: bool = True, delay_sec: float = 0.0) -> dict:
        if reset_db:
            self.db.clear_all()

        x_raw_path = config.DATA_PROCESSED_DIR / "X_test_raw.npy"
        y_test_path = config.DATA_PROCESSED_DIR / "y_test.npy"
        if not x_raw_path.exists() or not y_test_path.exists():
            raise FileNotFoundError(
                f"Replay dataset files missing in {config.DATA_PROCESSED_DIR}. "
                "On a VPS without CIC-IDS2017 datasets, run `--mode live` instead."
            )

        X_test_raw = np.load(x_raw_path)
        y_test = np.load(y_test_path)
        feat_names = self.engine.selected_features
        dport_idx = feat_names.index("Destination Port") if "Destination Port" in feat_names else None

        rng = random.Random(config.SEED)
        chosen_indices = []
        benign_idx = np.where(y_test == 0)[0]
        chosen_indices.extend(rng.sample(benign_idx.tolist(), min(int(num_flows * 0.60), len(benign_idx))))

        per_attack = max(1, (num_flows - len(chosen_indices)) // (config.NUM_CLASSES - 1))
        for c in range(1, config.NUM_CLASSES):
            c_idx = np.where(y_test == c)[0]
            chosen_indices.extend(rng.sample(c_idx.tolist(), min(per_attack, len(c_idx))))
        rng.shuffle(chosen_indices)

        attacker_pools = {
            "DoS":        [f"185.220.101.{i}" for i in range(10, 22)],
            "DDoS":       [f"45.155.205.{i}" for i in range(30, 50)],
            "PortScan":   [f"198.51.100.{i}" for i in range(50, 68)],
            "BruteForce": [f"203.0.113.{i}" for i in range(70, 82)],
            "WebAttack":  [f"91.240.118.{i}" for i in range(100, 112)],
            "Botnet":     [f"194.26.135.{i}" for i in range(120, 132)],
        }
        benign_pool = [f"192.168.10.{i}" for i in range(10, 90)]

        inf_latencies, total_latencies, block_latencies = [], [], []
        correct = blocked_true_attacks = total_true_attacks = false_blocks_on_benign = total_true_benign = 0
        policy_counts = {"ALLOW": 0, "MONITOR_LOW_CONF": 0, "TEMP_DROP": 0, "PERM_DROP": 0}

        for idx in chosen_indices:
            true_cls = config.IDX_TO_CLASS[int(y_test[idx])]
            vec = X_test_raw[idx]
            dst_port = int(vec[dport_idx]) if dport_idx is not None else 80
            src_ip = rng.choice(benign_pool) if true_cls == "BENIGN" else rng.choice(attacker_pools[true_cls])

            res = self.inspect_flow(vec, src_ip=src_ip, dst_ip="10.0.0.10", dst_port=dst_port, already_scaled=False)
            inf_latencies.append(res["inference_ms"])
            total_latencies.append(res["total_latency_ms"])
            policy_counts[res["action"]] = policy_counts.get(res["action"], 0) + 1

            if res["predicted_class"] == true_cls:
                correct += 1
            if true_cls == "BENIGN":
                total_true_benign += 1
                if res["action"] in ("TEMP_DROP", "PERM_DROP"):
                    false_blocks_on_benign += 1
            else:
                total_true_attacks += 1
                if res["action"] in ("TEMP_DROP", "PERM_DROP"):
                    blocked_true_attacks += 1
                    block_latencies.append(res["total_latency_ms"])
            if delay_sec > 0:
                time.sleep(delay_sec)

        bench = {
            "backend": self.engine.backend,
            "confidence_threshold": self.threshold,
            "total_replayed_flows": len(chosen_indices),
            "replay_accuracy_pct": round(100.0 * correct / max(len(chosen_indices), 1), 3),
            "attack_block_rate_pct": round(100.0 * blocked_true_attacks / max(total_true_attacks, 1), 3),
            "benign_false_block_rate_pct": round(100.0 * false_blocks_on_benign / max(total_true_benign, 1), 4),
            "policy_action_counts": policy_counts,
            "inference_ms": {
                "mean": round(float(np.mean(inf_latencies)), 4),
                "median": round(float(np.median(inf_latencies)), 4),
                "p95": round(float(np.percentile(inf_latencies, 95)), 4),
                "p99": round(float(np.percentile(inf_latencies, 99)), 4),
            },
            "end_to_end_ms": {
                "mean": round(float(np.mean(total_latencies)), 4),
                "median": round(float(np.median(total_latencies)), 4),
                "p95": round(float(np.percentile(total_latencies, 95)), 4),
                "p99": round(float(np.percentile(total_latencies, 99)), 4),
            },
            "block_trigger_end_to_end_ms": {
                "mean": round(float(np.mean(block_latencies)), 4) if block_latencies else 0.0,
                "p95": round(float(np.percentile(block_latencies, 95)), 4) if block_latencies else 0.0,
            },
            "raw_inference_latencies_ms": [round(x, 4) for x in inf_latencies],
            "raw_total_latencies_ms": [round(x, 4) for x in total_latencies],
            "db_summary": self.db.get_summary(),
        }
        with open(config.RESULTS_DIR / "ips_benchmark.json", "w", encoding="utf-8") as f:
            json.dump(bench, f, indent=2, ensure_ascii=False)

        print(
            f"[IPS Replay] {bench['total_replayed_flows']} flows | "
            f"Acc: {bench['replay_accuracy_pct']:.2f}% | "
            f"Block Rate: {bench['attack_block_rate_pct']:.2f}% | "
            f"False Block: {bench['benign_false_block_rate_pct']:.3f}% | "
            f"Inf: {bench['inference_ms']['mean']:.3f} ms | "
            f"E2E: {bench['end_to_end_ms']['mean']:.3f} ms (P95: {bench['end_to_end_ms']['p95']:.3f} ms)"
        )
        return bench

    def run_live_sniffer(
        self,
        iface: str | None = None,
        duration_sec: int = 0,
        flow_timeout: float = 3.0,
        min_packets: int = 2,
        inbound_only: bool = True,
        whitelist_docker: bool = True,
        whitelist_private: bool = False,
        auto_whitelist_lan: bool = False,
        ignore_ports: list[str] | None = None,
        hybrid_enabled: bool = True,
        portscan_ports: int = 15,
        dos_syns: int = 120,
        bruteforce_syns: int = 12,
        dns_udp_pkts: int = 50,
        udp_flood_pkts: int = 200,
        verbose: bool = False,
    ) -> None:
        from scapy.all import AsyncSniffer
        from scapy.layers.inet import IP as ScapyIP

        if iface is None and platform.system().lower() == "linux":
            iface = detect_default_linux_iface()

        bpf_filter = build_bpf_filter(ignore_ports, base="tcp or udp")

        local_ips = detect_local_ips()
        ssh_ips = detect_ssh_client_ips()
        infra_ips = detect_gateway_and_dns_ips()
        auto_wl = set(local_ips) | set(ssh_ips) | set(infra_ips)
        detected_lan_subnets: set[str] = set()
        if whitelist_docker:
            auto_wl.add("172.16.0.0/12")
        if whitelist_private:
            auto_wl.update({"10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"})
        if auto_whitelist_lan:
            detected_lan_subnets = detect_local_lan_subnets()
            auto_wl.update(detected_lan_subnets)
        self.firewall.add_whitelist(auto_wl)

        behavior = (
            CrossFlowAnalyzer(
                portscan_port_threshold=portscan_ports,
                dos_syn_threshold=dos_syns,
                bruteforce_syn_threshold=bruteforce_syns,
                dns_udp_threshold=dns_udp_pkts,
                udp_flood_threshold=udp_flood_pkts,
            )
            if hybrid_enabled
            else None
        )

        mode_str = "DRY-RUN MONITOR (NO KERNEL BLOCK)" if self.firewall.dry_run else "LIVE LINUX IPTABLES ENFORCEMENT"
        engine_str = (
            f"HYBRID (1D-CNN ONNX + Cross-Flow PS>={portscan_ports}/5s, DoS>={dos_syns}/5s, "
            f"BF>={bruteforce_syns}/15s, DNS-UDP>={dns_udp_pkts}/5s, UDP-Flood>={udp_flood_pkts}/5s)"
            if hybrid_enabled
            else f"1D-CNN ONLY ({self.engine.backend})"
        )
        print("=" * 78)
        print(f"[IPS Live] Mode: {mode_str}")
        print(f"[IPS Live] Engine: {engine_str}")
        print(f"[IPS Live] Interface: {iface or 'scapy-default'} | BPF: {bpf_filter}")
        print(f"[IPS Live] Threshold: {self.threshold:.2f} | Flow Timeout: {flow_timeout}s | Min Packets: {min_packets} | Inbound-Only: {inbound_only}")
        print(f"[IPS Live] Analysis Logs: {self.analysis_logger.current_events_path()}")
        print(f"[IPS Live] Alerts Log:    {self.analysis_logger.alerts_log_path}")
        if self.analysis_logger.record_benign_vectors:
            print(f"[IPS Live] Recording Benign 52-d Vectors -> {self.analysis_logger.benign_vec_path}")
        if self.firewall.max_ttl_override:
            if self.firewall.ttl_escalation:
                print(
                    f"[IPS Live] Safety Cap & TTL Escalation: base<={self.firewall.max_ttl_override}s "
                    f"-> 3rd: 600s -> 4th+: {max(self.firewall.max_ttl_override, self.firewall.escalated_max_ttl)}s"
                )
            else:
                print(f"[IPS Live] Safety Cap: ALL blocks capped to TTL <= {self.firewall.max_ttl_override}s")
        if self.firewall.use_docker_user:
            print("[IPS Live] Docker Integration: Mirroring rules into DOCKER-USER chain")
        if auto_whitelist_lan:
            print(f"[IPS Live] Auto-Whitelisted LAN/Private Subnets: {sorted(detected_lan_subnets)}")
        print(f"[IPS Live] Auto-Protected SSH IPs: {sorted(ssh_ips) or ['NONE DETECTED - pass --whitelist <YOUR_IP>!']}")
        print(f"[IPS Live] Protected Whitelist ({len(self.firewall.whitelist)} entries): {sorted(self.firewall.whitelist)}")
        print("=" * 78, flush=True)

        flow_table = FlowTable(self.engine.selected_features, flow_timeout_sec=flow_timeout)
        stop_event = threading.Event()
        start_ts = time.time()
        stats = {
            "packets": 0,
            "flows_inspected": 0,
            "ai_alerts": 0,
            "hybrid_alerts": 0,
            "outbound_skipped": 0,
            "min_pkt_skipped": 0,
            "dropped_while_blocked": 0,
            "teardown_skipped": 0,
        }

        def process_completed_flow(st: BiFlowState, vec: np.ndarray) -> None:
            if st.total_packets < min_packets:
                stats["min_pkt_skipped"] += 1
                return
            if inbound_only and (st.src_ip in local_ips or st.dst_ip not in local_ips):
                stats["outbound_skipped"] += 1
                return
            if self.firewall.is_actively_blocked(st.src_ip):
                stats["dropped_while_blocked"] += 1
                return
            if st.is_tcp_teardown_fragment():
                stats["teardown_skipped"] += 1
                return
            stats["flows_inspected"] += 1
            proto_name = _proto_label(st.protocol)
            res = self.inspect_flow(
                vec, st.src_ip, st.dst_ip, st.dst_port,
                protocol=proto_name, pkts=st.total_packets, write_analysis_log=True,
            )
            if res.get("already_blocked"):
                stats["dropped_while_blocked"] += 1
                return
            if res["action"] in ("TEMP_DROP", "PERM_DROP", "WHITELISTED"):
                stats["ai_alerts"] += 1
                ttl_tag = f" [TTL={res['ttl_seconds']}s]" if res.get("ttl_seconds") else ""
                print(
                    f"  [ALERT][1D-CNN] {res['predicted_class']} ({res['confidence']*100:.1f}%) "
                    f"{res['src_ip']} -> {res['dst_ip']}:{res['dst_port']} ({proto_name}, pkts={st.total_packets}) "
                    f"| {res['action']}{ttl_tag} | {res['cmd']} ({res['total_latency_ms']:.2f}ms)",
                    flush=True,
                )
            elif verbose:
                print(
                    f"  [FLOW]          {res['predicted_class']} ({res['confidence']*100:.1f}%) "
                    f"{res['src_ip']} -> {res['dst_ip']}:{res['dst_port']} ({proto_name}, pkts={st.total_packets}) "
                    f"| {res['action']} ({res['total_latency_ms']:.2f}ms)",
                    flush=True,
                )

        def periodic_flusher() -> None:
            last_gc = time.time()
            while not stop_event.wait(timeout=1.0):
                try:
                    for st, vec in flow_table.flush_expired():
                        if stop_event.is_set():
                            break
                        process_completed_flow(st, vec)
                    now_t = time.time()
                    if (now_t - last_gc) >= 300.0:
                        gc.collect()
                        last_gc = now_t
                except Exception as exc:
                    print(f"  [WARN] Periodic flush error: {exc}", flush=True)

        flusher_thread = threading.Thread(target=periodic_flusher, daemon=True)
        flusher_thread.start()

        prev_handlers: dict[int, object] = {}
        if threading.current_thread() is threading.main_thread():
            def _handle_shutdown_signal(signum, frame):
                stop_event.set()
            for sig_name in ("SIGINT", "SIGTERM"):
                sig = getattr(signal, sig_name, None)
                if sig is not None:
                    prev_handlers[sig] = signal.signal(sig, _handle_shutdown_signal)

        def handle_packet(pkt):
            if stop_event.is_set():
                return
            stats["packets"] += 1
            if pkt.haslayer(ScapyIP):
                pkt_src = pkt[ScapyIP].src
                if self.firewall.is_actively_blocked(pkt_src):
                    stats["dropped_while_blocked"] += 1
                    return

            if behavior is not None:
                h_evt = behavior.inspect_scapy_packet(pkt, local_ips, inbound_only=inbound_only)
                if h_evt is not None:
                    h_res = self.trigger_hybrid_alert(h_evt, write_analysis_log=True)
                    if h_res.get("already_blocked"):
                        stats["dropped_while_blocked"] += 1
                        return
                    stats["hybrid_alerts"] += 1
                    ttl_tag = f" [TTL={h_res['ttl_seconds']}s]" if h_res.get("ttl_seconds") else ""
                    print(
                        f"  [ALERT][HYBRID] {h_res['predicted_class']} ({h_res['confidence']*100:.1f}%, {h_res['reason']}) "
                        f"{h_res['src_ip']} -> {h_res['dst_ip']}:{h_res['dst_port']} ({h_res['protocol']}) "
                        f"| {h_res['action']}{ttl_tag} | {h_res['cmd']} ({h_res['total_latency_ms']:.2f}ms)",
                        flush=True,
                    )
                    return

            ready = flow_table.ingest_scapy_packet(pkt)
            if ready:
                process_completed_flow(*ready)

        sniffer = AsyncSniffer(
            iface=iface,
            filter=bpf_filter,
            prn=handle_packet,
            store=False,
            promisc=False,
        )
        sniffer.start()
        try:
            while not stop_event.wait(timeout=0.5):
                if duration_sec > 0 and (time.time() - start_ts) >= duration_sec:
                    stop_event.set()
                    break
        except KeyboardInterrupt:
            stop_event.set()
        finally:
            stop_event.set()
            print("\n[IPS Live] Shutdown signal received, stopping sniffer cleanly...", flush=True)
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop(join=False)
                if getattr(sniffer, "thread", None) is not None:
                    sniffer.thread.join(timeout=2.0)
            except Exception:
                pass
            flusher_thread.join(timeout=2.0)
            for sig, prev in prev_handlers.items():
                try:
                    signal.signal(sig, prev)
                except Exception:
                    pass
            print(
                f"[IPS Live] Stopped after {time.time() - start_ts:.1f}s | "
                f"Packets: {stats['packets']:,} | Flows: {stats['flows_inspected']:,} | "
                f"Alerts (1D-CNN={stats['ai_alerts']}, Hybrid={stats['hybrid_alerts']}) | "
                f"Skipped (out={stats['outbound_skipped']}, <min_pkts={stats['min_pkt_skipped']}, "
                f"blocked={stats['dropped_while_blocked']}, teardown={stats['teardown_skipped']})",
                flush=True,
            )


def _load_json_config(config_path: str) -> dict:
    p = Path(config_path)
    if not p.exists():
        raise FileNotFoundError(f"Config file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON object.")
    return data


def main():
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("--config", type=str, default=None)
    pre_args, _ = pre_parser.parse_known_args()

    parser = argparse.ArgumentParser(description="1D-CNN Hybrid Real-Time IPS Firewall Daemon")
    parser.add_argument("--config", type=str, default=None, help="JSON config file path (e.g. ips_config.json)")
    parser.add_argument("--mode", choices=["replay", "live"], default="replay")
    parser.add_argument("--backend", choices=["onnx", "pytorch"], default="onnx")
    parser.add_argument("--flows", type=int, default=400, help="Replay flow count")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between replay flows (sec)")
    parser.add_argument("--iface", type=str, default=None, help="Network interface (auto-detected on Linux)")
    parser.add_argument("--duration", type=int, default=0, help="Live sniffing duration in sec (0 = run until Ctrl+C)")
    parser.add_argument("--threshold", type=float, default=config.CONFIDENCE_THRESHOLD, help="Softmax confidence threshold (default: 0.85)")
    parser.add_argument("--flow-timeout", type=float, default=3.0, help="Idle flow expiry timeout in sec")
    parser.add_argument("--min-packets", type=int, default=2, help="Minimum packets per flow before 1D-CNN inspection")
    parser.add_argument("--whitelist", default="", help="Comma-separated IPs or CIDRs to never block")
    parser.add_argument("--ignore-ports", default="", help="Kernel BPF port exclusions (e.g. udp:51820,tcp:5201)")
    parser.add_argument("--whitelist-private", action="store_true", help="Also whitelist RFC1918 private ranges (10/8, 172.16/12, 192.168/16)")
    parser.add_argument("--auto-whitelist-lan", action=argparse.BooleanOptionalAction, default=False, help="Auto-detect & whitelist directly connected NIC LAN subnet(s) (use true on private LAN/WSL, false on public VPS)")
    parser.add_argument("--no-whitelist-docker", action="store_true", help="Do not auto-whitelist Docker 172.16.0.0/12 range")
    parser.add_argument("--inspect-outbound", action="store_true", help="Inspect outbound flows initiated by this host too")
    parser.add_argument("--portscan-ttl", type=int, default=None, help="Override PortScan TEMP_DROP TTL seconds (default: 300)")
    parser.add_argument("--max-ttl", type=int, default=None, help="Safety cap: convert all blocks to TEMP_DROP <= N seconds")
    parser.add_argument("--ttl-escalation", action=argparse.BooleanOptionalAction, default=True, help="Progressively escalate TTL for repeat offenders (base -> 600s -> escalated_max_ttl)")
    parser.add_argument("--escalated-max-ttl", type=int, default=3600, help="Maximum TTL cap when ttl_escalation is enabled (default: 3600s)")
    parser.add_argument("--live-iptables", action="store_true", help="Enable REAL Linux iptables blocking (requires root)")
    parser.add_argument("--docker-user", action="store_true", help="Mirror iptables rules into Docker DOCKER-USER chain if present")
    parser.add_argument("--cleanup-on-exit", action="store_true", help="Remove all iptables rules added by this session on exit")
    parser.add_argument("--no-hybrid", action="store_true", help="Disable Cross-Flow behavioral layer (1D-CNN only)")
    parser.add_argument("--portscan-ports", type=int, default=15, help="Hybrid PortScan threshold: distinct ports in 5s")
    parser.add_argument("--dos-syns", type=int, default=120, help="Hybrid DoS threshold: SYN packets to same port in 5s")
    parser.add_argument("--bruteforce-syns", type=int, default=12, help="Hybrid BruteForce threshold: SYN packets to SSH/FTP in 15s")
    parser.add_argument("--dns-udp-pkts", type=int, default=50, help="Hybrid DNS Reflection DDoS threshold: 53/UDP packets in 5s")
    parser.add_argument("--udp-flood-pkts", type=int, default=200, help="Hybrid UDP Flood DDoS threshold: single-port UDP packets in 5s")
    parser.add_argument("--log-dir", type=str, default=None, help="Directory for daily JSONL & alert analysis logs (default: artifacts/logs)")
    parser.add_argument("--record-benign", action="store_true", help="Save verified BENIGN 52-d vectors to artifacts/logs/vps_benign_samples.jsonl")
    parser.add_argument("--with-dashboard", action="store_true", help="Also run embedded SOC Web Dashboard in the same process")
    parser.add_argument("--dashboard-host", type=str, default="127.0.0.1", help="Embedded dashboard bind host (default: 127.0.0.1)")
    parser.add_argument("--dashboard-port", type=int, default=8000, help="Embedded dashboard bind port (default: 8000)")
    parser.add_argument("--dashboard-user", type=str, default="admin", help="Dashboard login username (set empty string '' for password-only login)")
    parser.add_argument("--dashboard-password", type=str, default="", help="Dashboard login password (empty = auth disabled)")
    parser.add_argument("--verbose", action="store_true", help="Print every inspected flow (including BENIGN)")

    if pre_args.config:
        cfg_data = _load_json_config(pre_args.config)
        valid_keys = {a.dest for a in parser._actions}
        filtered = {k: v for k, v in cfg_data.items() if k in valid_keys}
        parser.set_defaults(**filtered)

    args = parser.parse_args()

    extra_wl = _normalize_str_list(args.whitelist)
    ignore_ports = _normalize_str_list(args.ignore_ports)

    daemon = IPSDaemon(
        backend=args.backend,
        dry_run=(not args.live_iptables),
        threshold=args.threshold,
        portscan_ttl=args.portscan_ttl,
        whitelist=extra_wl,
        max_ttl=args.max_ttl,
        also_docker_user=args.docker_user,
        ttl_escalation=args.ttl_escalation,
        escalated_max_ttl=args.escalated_max_ttl,
        log_dir=Path(args.log_dir) if args.log_dir else None,
        record_benign=args.record_benign,
    )
    try:
        if args.with_dashboard:
            daemon.start_embedded_dashboard(
                host=args.dashboard_host,
                port=args.dashboard_port,
                username=args.dashboard_user,
                password=args.dashboard_password,
            )
        if args.mode == "replay":
            daemon.run_replay_benchmark(num_flows=args.flows, reset_db=True, delay_sec=args.delay)
        else:
            daemon.run_live_sniffer(
                iface=args.iface,
                duration_sec=args.duration,
                flow_timeout=args.flow_timeout,
                min_packets=args.min_packets,
                inbound_only=(not args.inspect_outbound),
                whitelist_docker=(not args.no_whitelist_docker),
                whitelist_private=args.whitelist_private,
                auto_whitelist_lan=args.auto_whitelist_lan,
                ignore_ports=ignore_ports,
                hybrid_enabled=(not args.no_hybrid),
                portscan_ports=args.portscan_ports,
                dos_syns=args.dos_syns,
                bruteforce_syns=args.bruteforce_syns,
                dns_udp_pkts=args.dns_udp_pkts,
                udp_flood_pkts=args.udp_flood_pkts,
                verbose=args.verbose,
            )
    finally:
        daemon.stop_embedded_dashboard()
        daemon.firewall.shutdown(cleanup_rules=args.cleanup_on_exit)


if __name__ == "__main__":
    main()
