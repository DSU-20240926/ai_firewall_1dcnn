"""
Real-Time Abnormal Traffic Detection & Auto-Blocking IPS Daemon.
Supports:
  - `--mode replay`: Replays held-out CIC-IDS2017 Test Set flows through ONNX/PyTorch 1D-CNN,
                     triggers differential iptables policy, logs to SQLite, measures ms latency.
  - `--mode live`:   Sniffs live packets via Scapy + libpcap/Npcap with periodic flow expiry,
                     Linux VPS auto-safeguards (auto WAN iface, local/SSH/DNS/gateway whitelist),
                     inbound-only filtering, and optional live `iptables` enforcement.
"""

import argparse
import json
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

import numpy as np
import onnxruntime as ort

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.database import FirewallDatabase
from src.firewall_controller import FirewallController
from src.flow_extractor import BiFlowState, FlowTable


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


def detect_ssh_client_ips() -> set[str]:
    """Detect active SSH administrator IPs (works even under `sudo` when env vars are stripped)."""
    ips: set[str] = set()
    for env_key in ("SSH_CONNECTION", "SSH_CLIENT"):
        val = os.environ.get(env_key, "").strip()
        if val:
            ips.add(val.split()[0])

    # Check active ESTABLISHED SSH connections via psutil (survives `sudo` env reset)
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

    # Fallback: parse `who --ips` on Linux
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

        # 1) Load scaler parameters (prefer portable JSON -> joblib fallback)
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

        # 2) Load 52 selected feature names (check artifacts/models first so git VPS clones always work)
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

        # 3) Load inference runtime (ONNX requires ZERO PyTorch on VPS!)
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

    def predict_single(self, raw_or_scaled_vec: np.ndarray, already_scaled: bool = False) -> tuple[str, float, float]:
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

        cls_idx = int(np.argmax(probs))
        return config.IDX_TO_CLASS[cls_idx], float(probs[cls_idx]), (time.perf_counter() - t0) * 1000.0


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
        )

    def inspect_flow(self, feature_vec: np.ndarray, src_ip: str, dst_ip: str, dst_port: int, protocol: str = "TCP", already_scaled: bool = False) -> dict:
        t_start = time.perf_counter()
        pred_cls, conf, inf_ms = self.engine.predict_single(feature_vec, already_scaled=already_scaled)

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
        self.db.log_event(
            src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, protocol=protocol,
            predicted_class=pred_cls, confidence=conf, action=fw_res["action"],
            severity=fw_res["severity"], inference_ms=inf_ms, total_latency_ms=total_ms,
        )
        return {
            "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port,
            "predicted_class": pred_cls, "confidence": round(conf, 4),
            "action": fw_res["action"], "severity": fw_res["severity"],
            "cmd": fw_res.get("cmd", ""), "inference_ms": round(inf_ms, 4),
            "total_latency_ms": round(total_ms, 4),
        }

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
        verbose: bool = False,
    ) -> None:
        from scapy.all import sniff

        # Auto-detect Linux default WAN iface to avoid sniffing docker0/lo duplicates
        if iface is None and platform.system().lower() == "linux":
            iface = detect_default_linux_iface()

        # Auto-protect VPS local IPs, active SSH admins, default gateway, DNS, and Docker bridge range
        local_ips = detect_local_ips()
        ssh_ips = detect_ssh_client_ips()
        infra_ips = detect_gateway_and_dns_ips()
        auto_wl = set(local_ips) | set(ssh_ips) | set(infra_ips)
        if whitelist_docker:
            auto_wl.add("172.16.0.0/12")
        if whitelist_private:
            auto_wl.update({"10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"})
        self.firewall.add_whitelist(auto_wl)

        mode_str = "DRY-RUN MONITOR (NO KERNEL BLOCK)" if self.firewall.dry_run else "LIVE LINUX IPTABLES ENFORCEMENT"
        print("=" * 78)
        print(f"[IPS Live] Mode: {mode_str}")
        print(f"[IPS Live] Interface: {iface or 'scapy-default'} | Backend: {self.engine.backend} | Threshold: {self.threshold:.2f}")
        print(f"[IPS Live] Flow Timeout: {flow_timeout}s | Min Packets: {min_packets} | Inbound-Only: {inbound_only}")
        if self.firewall.max_ttl_override:
            print(f"[IPS Live] Safety Cap: ALL blocks capped to TTL <= {self.firewall.max_ttl_override}s")
        if self.firewall.use_docker_user:
            print("[IPS Live] Docker Integration: Mirroring rules into DOCKER-USER chain")
        print(f"[IPS Live] Auto-Protected SSH IPs: {sorted(ssh_ips) or ['NONE DETECTED - pass --whitelist <YOUR_IP>!']}")
        print(f"[IPS Live] Protected Whitelist ({len(self.firewall.whitelist)} entries): {sorted(self.firewall.whitelist)}")
        print("=" * 78, flush=True)

        flow_table = FlowTable(self.engine.selected_features, flow_timeout_sec=flow_timeout)
        stop_event = threading.Event()
        start_ts = time.time()

        def process_completed_flow(st: BiFlowState, vec: np.ndarray) -> None:
            if st.total_packets < min_packets:
                return
            if inbound_only and st.src_ip in local_ips:
                return
            proto_name = "TCP" if st.protocol == 6 else ("UDP" if st.protocol == 17 else str(st.protocol))
            res = self.inspect_flow(vec, st.src_ip, st.dst_ip, st.dst_port, protocol=proto_name)
            if res["action"] in ("TEMP_DROP", "PERM_DROP", "WHITELISTED"):
                print(
                    f"  [ALERT] {res['predicted_class']} ({res['confidence']*100:.1f}%) "
                    f"{res['src_ip']} -> {res['dst_ip']}:{res['dst_port']} ({proto_name}, pkts={st.total_packets}) "
                    f"| {res['action']} | {res['cmd']} ({res['total_latency_ms']:.2f}ms)",
                    flush=True,
                )
            elif verbose:
                print(
                    f"  [FLOW]  {res['predicted_class']} ({res['confidence']*100:.1f}%) "
                    f"{res['src_ip']} -> {res['dst_ip']}:{res['dst_port']} ({proto_name}, pkts={st.total_packets}) "
                    f"| {res['action']} ({res['total_latency_ms']:.2f}ms)",
                    flush=True,
                )

        def periodic_flusher() -> None:
            while not stop_event.wait(timeout=1.0):
                try:
                    for st, vec in flow_table.flush_expired():
                        process_completed_flow(st, vec)
                except Exception as exc:
                    print(f"  [WARN] Periodic flush error: {exc}", flush=True)

        flusher_thread = threading.Thread(target=periodic_flusher, daemon=True)
        flusher_thread.start()

        # Graceful SIGTERM handler (for systemd / kill; main thread only)
        prev_sigterm = None
        if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
            def _handle_sigterm(signum, frame):
                stop_event.set()
                raise KeyboardInterrupt()
            prev_sigterm = signal.signal(signal.SIGTERM, _handle_sigterm)

        def handle_packet(pkt):
            ready = flow_table.ingest_scapy_packet(pkt)
            if ready:
                process_completed_flow(*ready)

        try:
            sniff(
                iface=iface,
                filter="ip",
                prn=handle_packet,
                store=False,
                promisc=False,
                timeout=duration_sec if duration_sec > 0 else None,
                stop_filter=lambda _: stop_event.is_set(),
            )
        except KeyboardInterrupt:
            print("\n[IPS Live] Shutdown signal received, flushing remaining flows...", flush=True)
        finally:
            stop_event.set()
            flusher_thread.join(timeout=2.5)
            if prev_sigterm is not None:
                signal.signal(signal.SIGTERM, prev_sigterm)
            for st, vec in flow_table.flush_expired(now=time.time() + flow_timeout + 10.0):
                process_completed_flow(st, vec)
            print(f"[IPS Live] Stopped after {time.time() - start_ts:.1f}s.", flush=True)


def main():
    parser = argparse.ArgumentParser(description="1D-CNN Real-Time IPS Firewall Daemon")
    parser.add_argument("--mode", choices=["replay", "live"], default="replay")
    parser.add_argument("--backend", choices=["onnx", "pytorch"], default="onnx")
    parser.add_argument("--flows", type=int, default=400, help="Replay flow count")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between replay flows (sec)")
    parser.add_argument("--iface", type=str, default=None, help="Network interface (auto-detected on Linux)")
    parser.add_argument("--duration", type=int, default=0, help="Live sniffing duration in sec (0 = run until Ctrl+C)")
    parser.add_argument("--threshold", type=float, default=config.CONFIDENCE_THRESHOLD, help="Softmax confidence threshold (default: 0.85)")
    parser.add_argument("--flow-timeout", type=float, default=3.0, help="Idle flow expiry timeout in sec")
    parser.add_argument("--min-packets", type=int, default=2, help="Minimum packets per flow before inspection")
    parser.add_argument("--whitelist", type=str, default="", help="Comma-separated IPs or CIDRs to never block")
    parser.add_argument("--whitelist-private", action="store_true", help="Also whitelist RFC1918 private ranges (10/8, 172.16/12, 192.168/16)")
    parser.add_argument("--no-whitelist-docker", action="store_true", help="Do not auto-whitelist Docker 172.16.0.0/12 range")
    parser.add_argument("--inspect-outbound", action="store_true", help="Inspect outbound flows initiated by this host too")
    parser.add_argument("--portscan-ttl", type=int, default=None, help="Override PortScan TEMP_DROP TTL seconds (default: 300)")
    parser.add_argument("--max-ttl", type=int, default=None, help="Safety cap: convert all blocks to TEMP_DROP <= N seconds")
    parser.add_argument("--live-iptables", action="store_true", help="Enable REAL Linux iptables blocking (requires root)")
    parser.add_argument("--docker-user", action="store_true", help="Mirror iptables rules into Docker DOCKER-USER chain if present")
    parser.add_argument("--cleanup-on-exit", action="store_true", help="Remove all iptables rules added by this session on exit")
    parser.add_argument("--verbose", action="store_true", help="Print every inspected flow (including BENIGN)")
    args = parser.parse_args()

    extra_wl = [item.strip() for item in args.whitelist.split(",") if item.strip()]
    daemon = IPSDaemon(
        backend=args.backend,
        dry_run=(not args.live_iptables),
        threshold=args.threshold,
        portscan_ttl=args.portscan_ttl,
        whitelist=extra_wl,
        max_ttl=args.max_ttl,
        also_docker_user=args.docker_user,
    )
    try:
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
                verbose=args.verbose,
            )
    finally:
        daemon.firewall.shutdown(cleanup_rules=args.cleanup_on_exit)


if __name__ == "__main__":
    main()
