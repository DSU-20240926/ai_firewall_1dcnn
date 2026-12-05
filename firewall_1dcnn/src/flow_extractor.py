"""
Real-Time Bidirectional Network Flow Feature Extractor (CICFlowMeter-compatible).
Payload-agnostic (works on TLS/SSL encrypted traffic); emits aligned 52-d vectors.
"""

from collections import defaultdict
from dataclasses import dataclass, field
import threading
import time
import numpy as np


def _safe_stats(vals: list[float]) -> tuple[float, float, float, float, float]:
    if not vals:
        return 0.0, 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(vals, dtype=np.float64)
    total = float(arr.sum())
    mean = float(arr.mean())
    std = float(arr.std(ddof=1)) if len(arr) > 1 else 0.0
    return total, mean, std, float(arr.min()), float(arr.max())


@dataclass
class BiFlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int
    start_time: float
    last_time: float
    fwd_lengths: list[float] = field(default_factory=list)
    bwd_lengths: list[float] = field(default_factory=list)
    all_lengths: list[float] = field(default_factory=list)
    fwd_times: list[float] = field(default_factory=list)
    bwd_times: list[float] = field(default_factory=list)
    all_times: list[float] = field(default_factory=list)
    fwd_hdr_bytes: float = 0.0
    bwd_hdr_bytes: float = 0.0
    fwd_init_win: int = -1
    bwd_init_win: int = -1
    fwd_act_data_pkts: int = 0
    fwd_min_seg_size: int = 0
    flags: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    fwd_psh: int = 0
    fwd_urg: int = 0
    bwd_psh: int = 0
    bwd_urg: int = 0

    def update(self, ts: float, is_fwd: bool, pkt_len: int, payload_len: int, hdr_len: int, tcp_flags: int = 0, win_size: int = -1) -> None:
        self.last_time = max(self.last_time, ts)
        self.all_lengths.append(float(payload_len))
        self.all_times.append(ts)

        if is_fwd:
            self.fwd_lengths.append(float(payload_len))
            self.fwd_times.append(ts)
            self.fwd_hdr_bytes += hdr_len
            if win_size >= 0 and self.fwd_init_win == -1:
                self.fwd_init_win = win_size
            if payload_len > 0:
                self.fwd_act_data_pkts += 1
            if hdr_len > 0 and (self.fwd_min_seg_size == 0 or hdr_len < self.fwd_min_seg_size):
                self.fwd_min_seg_size = hdr_len
            if tcp_flags & 0x08:
                self.fwd_psh += 1
            if tcp_flags & 0x20:
                self.fwd_urg += 1
        else:
            self.bwd_lengths.append(float(payload_len))
            self.bwd_times.append(ts)
            self.bwd_hdr_bytes += hdr_len
            if win_size >= 0 and self.bwd_init_win == -1:
                self.bwd_init_win = win_size
            if tcp_flags & 0x08:
                self.bwd_psh += 1
            if tcp_flags & 0x20:
                self.bwd_urg += 1

        for bit, name in [(0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWE")]:
            if tcp_flags & bit:
                self.flags[name] += 1

    @property
    def total_packets(self) -> int:
        return len(self.all_lengths)

    def is_tcp_teardown_fragment(self) -> bool:
        """
        Detect pure idle Keep-Alive teardown / post-timeout ACK/FIN/RST fragments
        (TCP, no SYN flag seen, <= 3 packets, and contains FIN/RST or zero payload).
        Prevents false 1D-CNN DoS alerts when an established HTTP/SSH keep-alive
        socket flushes after flow_timeout and later sends 2 trailing FIN/ACK packets.
        """
        if int(self.protocol) != 6:
            return False
        if self.flags.get("SYN", 0) > 0:
            return False
        if self.total_packets > 3:
            return False
        has_fin_or_rst = (self.flags.get("FIN", 0) > 0) or (self.flags.get("RST", 0) > 0)
        zero_payload = sum(self.all_lengths) <= 0.0
        return has_fin_or_rst or zero_payload

    def to_feature_dict(self) -> dict[str, float]:
        fwd_tot, fwd_mean, fwd_std, fwd_min, fwd_max = _safe_stats(self.fwd_lengths)
        bwd_tot, bwd_mean, bwd_std, bwd_min, bwd_max = _safe_stats(self.bwd_lengths)
        all_tot, all_mean, all_std, all_min, all_max = _safe_stats(self.all_lengths)
        n_fwd, n_bwd, n_all = len(self.fwd_lengths), len(self.bwd_lengths), len(self.all_lengths)

        raw_dur = self.last_time - self.start_time
        if n_all <= 1 and raw_dur <= 0.0:
            duration_us = 0.0
            flow_bps = 0.0
            flow_pps = 0.0
            fwd_pps = 0.0
            bwd_pps = 0.0
        else:
            duration_sec = max(raw_dur, 1e-6)
            duration_us = duration_sec * 1e6
            flow_bps = all_tot / duration_sec
            flow_pps = n_all / duration_sec
            fwd_pps = n_fwd / duration_sec
            bwd_pps = n_bwd / duration_sec

        def iat_stats(ts_list: list[float]):
            if len(ts_list) < 2:
                return 0.0, 0.0, 0.0, 0.0, 0.0
            diffs = np.diff(np.sort(np.asarray(ts_list, dtype=np.float64))) * 1e6
            return float(diffs.sum()), float(diffs.mean()), float(diffs.std(ddof=1)) if len(diffs) > 1 else 0.0, float(diffs.min()), float(diffs.max())

        f_iat_tot, f_iat_mean, f_iat_std, f_iat_min, f_iat_max = iat_stats(self.fwd_times)
        b_iat_tot, b_iat_mean, b_iat_std, b_iat_min, b_iat_max = iat_stats(self.bwd_times)
        _, flow_iat_mean, flow_iat_std, flow_iat_min, flow_iat_max = iat_stats(self.all_times)

        active_vals, idle_vals = [], []
        if len(self.all_times) >= 2:
            ts_sorted = sorted(self.all_times)
            seg_start = seg_end = ts_sorted[0]
            for t in ts_sorted[1:]:
                gap = (t - seg_end) * 1e6
                if gap > 5_000_000:
                    if seg_end > seg_start:
                        active_vals.append((seg_end - seg_start) * 1e6)
                    idle_vals.append(gap)
                    seg_start = t
                seg_end = t
            if seg_end > seg_start:
                active_vals.append((seg_end - seg_start) * 1e6)
        _, act_mean, act_std, act_min, act_max = _safe_stats(active_vals)
        _, idl_mean, idl_std, idl_min, idl_max = _safe_stats(idle_vals)

        return {
            "Destination Port": float(self.dst_port),
            "Flow Duration": duration_us,
            "Total Fwd Packets": float(n_fwd),
            "Total Backward Packets": float(n_bwd),
            "Total Length of Fwd Packets": fwd_tot,
            "Total Length of Bwd Packets": bwd_tot,
            "Fwd Packet Length Max": fwd_max,
            "Fwd Packet Length Min": fwd_min,
            "Fwd Packet Length Mean": fwd_mean,
            "Fwd Packet Length Std": fwd_std,
            "Bwd Packet Length Max": bwd_max,
            "Bwd Packet Length Min": bwd_min,
            "Bwd Packet Length Mean": bwd_mean,
            "Bwd Packet Length Std": bwd_std,
            "Flow Bytes/s": flow_bps,
            "Flow Packets/s": flow_pps,
            "Flow IAT Mean": flow_iat_mean,
            "Flow IAT Std": flow_iat_std,
            "Flow IAT Max": flow_iat_max,
            "Flow IAT Min": flow_iat_min,
            "Fwd IAT Total": f_iat_tot,
            "Fwd IAT Mean": f_iat_mean,
            "Fwd IAT Std": f_iat_std,
            "Fwd IAT Max": f_iat_max,
            "Fwd IAT Min": f_iat_min,
            "Bwd IAT Total": b_iat_tot,
            "Bwd IAT Mean": b_iat_mean,
            "Bwd IAT Std": b_iat_std,
            "Bwd IAT Max": b_iat_max,
            "Bwd IAT Min": b_iat_min,
            "Fwd PSH Flags": 1.0 if self.fwd_psh > 0 else 0.0,
            "Bwd PSH Flags": 1.0 if self.bwd_psh > 0 else 0.0,
            "Fwd URG Flags": 1.0 if self.fwd_urg > 0 else 0.0,
            "Bwd URG Flags": 1.0 if self.bwd_urg > 0 else 0.0,
            "Fwd Header Length": self.fwd_hdr_bytes,
            "Fwd Header Length_duplicated_0": self.fwd_hdr_bytes,
            "Bwd Header Length": self.bwd_hdr_bytes,
            "Fwd Packets/s": fwd_pps,
            "Bwd Packets/s": bwd_pps,
            "Min Packet Length": all_min,
            "Max Packet Length": all_max,
            "Packet Length Mean": all_mean,
            "Packet Length Std": all_std,
            "Packet Length Variance": all_std ** 2,
            "FIN Flag Count": 1.0 if self.flags["FIN"] > 0 else 0.0,
            "SYN Flag Count": 1.0 if self.flags["SYN"] > 0 else 0.0,
            "RST Flag Count": 1.0 if self.flags["RST"] > 0 else 0.0,
            "PSH Flag Count": 1.0 if self.flags["PSH"] > 0 else 0.0,
            "ACK Flag Count": 1.0 if self.flags["ACK"] > 0 else 0.0,
            "URG Flag Count": 1.0 if self.flags["URG"] > 0 else 0.0,
            "CWE Flag Count": 1.0 if self.flags["CWE"] > 0 else 0.0,
            "ECE Flag Count": 1.0 if self.flags["ECE"] > 0 else 0.0,
            "Down/Up Ratio": float(n_bwd // max(n_fwd, 1)) if n_fwd > 0 else 0.0,
            "Average Packet Size": all_tot / max(n_all, 1),
            "Avg Fwd Segment Size": fwd_mean,
            "Avg Bwd Segment Size": bwd_mean,
            "Subflow Fwd Packets": float(n_fwd),
            "Subflow Fwd Bytes": fwd_tot,
            "Subflow Bwd Packets": float(n_bwd),
            "Subflow Bwd Bytes": bwd_tot,
            "Init_Win_bytes_forward": float(self.fwd_init_win),
            "Init_Win_bytes_backward": float(self.bwd_init_win),
            "act_data_pkt_fwd": float(self.fwd_act_data_pkts),
            "min_seg_size_forward": float(self.fwd_min_seg_size),
            "Active Mean": act_mean,
            "Active Std": act_std,
            "Active Max": act_max,
            "Active Min": act_min,
            "Idle Mean": idl_mean,
            "Idle Std": idl_std,
            "Idle Max": idl_max,
            "Idle Min": idl_min,
        }


class FlowTable:
    def __init__(
        self,
        selected_features: list[str],
        flow_timeout_sec: float = 3.0,
        max_pkts_per_flush: int = 30,
        max_active_flows: int = 10_000,
    ):
        self.selected_features = selected_features
        self.flow_timeout_sec = flow_timeout_sec
        self.max_pkts_per_flush = max_pkts_per_flush
        self.max_active_flows = max_active_flows
        self.flows: dict[tuple, BiFlowState] = {}
        self._lock = threading.Lock()

    def ingest_scapy_packet(self, pkt) -> tuple[BiFlowState, np.ndarray] | None:
        from scapy.layers.inet import IP, TCP, UDP

        if not pkt.haslayer(IP):
            return None
        ip = pkt[IP]
        src_ip, dst_ip = ip.src, ip.dst
        proto = int(ip.proto or 0)
        ts = float(getattr(pkt, "time", time.time()))
        pkt_len = len(pkt)

        ip_hdr_len = int((ip.ihl or 5) * 4)
        ip_total_len = int(ip.len) if ip.len is not None else None
        src_port, dst_port, tcp_flags, win_size, hdr_len, payload_len = 0, 0, 0, -1, ip_hdr_len, 0
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            src_port, dst_port = int(tcp.sport), int(tcp.dport)
            tcp_flags = int(tcp.flags)
            win_size = int(tcp.window or 0)
            hdr_len = int(tcp.dataofs * 4) if tcp.dataofs else 20
            if ip_total_len is not None:
                payload_len = max(0, ip_total_len - ip_hdr_len - hdr_len)
            else:
                payload_len = len(tcp.payload)
        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            src_port, dst_port = int(udp.sport), int(udp.dport)
            hdr_len = 8
            if getattr(udp, "len", None) is not None:
                payload_len = max(0, int(udp.len) - 8)
            elif ip_total_len is not None:
                payload_len = max(0, ip_total_len - ip_hdr_len - 8)
            else:
                payload_len = len(udp.payload)

        fwd_key = (src_ip, dst_ip, src_port, dst_port, proto)
        rev_key = (dst_ip, src_ip, dst_port, src_port, proto)
        completed_state: BiFlowState | None = None
        with self._lock:
            if fwd_key in self.flows:
                key, is_fwd = fwd_key, True
            elif rev_key in self.flows:
                key, is_fwd = rev_key, False
            else:
                if len(self.flows) >= self.max_active_flows:
                    oldest_key = next(iter(self.flows))
                    del self.flows[oldest_key]
                key, is_fwd = fwd_key, True
                self.flows[key] = BiFlowState(
                    src_ip=src_ip, dst_ip=dst_ip, src_port=src_port, dst_port=dst_port,
                    protocol=proto, start_time=ts, last_time=ts,
                )

            state = self.flows[key]
            state.update(ts, is_fwd, pkt_len, payload_len, hdr_len, tcp_flags, win_size)
            if bool(tcp_flags & 0x05) or len(state.all_lengths) >= self.max_pkts_per_flush:
                completed_state = self.flows.pop(key)

        if completed_state is not None:
            return completed_state, self._vectorize(completed_state)
        return None

    def flush_expired(self, now: float | None = None) -> list[tuple[BiFlowState, np.ndarray]]:
        now = now if now is not None else time.time()
        expired_states: list[BiFlowState] = []
        with self._lock:
            for key in list(self.flows.keys()):
                st = self.flows[key]
                if (now - st.last_time) >= self.flow_timeout_sec:
                    expired_states.append(self.flows.pop(key))
        return [(st, self._vectorize(st)) for st in expired_states]

    def _vectorize(self, state: BiFlowState) -> np.ndarray:
        fdict = state.to_feature_dict()
        vec = np.array([fdict.get(name, 0.0) for name in self.selected_features], dtype=np.float32)
        return np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
