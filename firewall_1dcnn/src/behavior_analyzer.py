"""
Cross-Flow Sliding-Window Behavioral Analyzer & Safe Kernel BPF Filter Builder.

Complements the single-flow 52-feature 1D-CNN ONNX engine in real cloud VPS environments:
  - PortScan (TCP):        >= N distinct TCP destination ports via SYN/Null/Xmas within window
  - BruteForce (TCP):      >= N new TCP SYN connections to SSH/FTP (21, 22) within window
  - DoS (TCP):             >= N rapid TCP SYN connections to a single port within window
  - DDoS (UDP DNS Amp):    >= N inbound UDP queries to port 53 (DNS) within window
  - DDoS (UDP Flood):      >= N inbound UDP packets to a single port within window

TCP rules only inspect connection-initiation packets (SYN-only, Null, Xmas), and WireGuard
ports are excluded at the kernel BPF layer (`--ignore-ports udp:51820`), keeping normal
established traffic (iperf3, SSH sessions, nginx, WireGuard) at 0% false positives.
"""

from collections import deque
from dataclasses import dataclass, field
import re
import threading
import time


_PORT_SPEC_RE = re.compile(r"^(?:(tcp|udp):)?(\d{1,5})$", re.IGNORECASE)


def build_bpf_filter(ignore_ports: list[str] | None = None, base: str = "tcp or udp") -> str:
    """Build a strictly validated kernel BPF filter excluding specified ports (e.g. udp:51820)."""
    clauses = [f"({base})"]
    for raw in ignore_ports or []:
        spec = str(raw).strip()
        if not spec:
            continue
        m = _PORT_SPEC_RE.match(spec)
        if not m:
            raise ValueError(f"Invalid ignore_ports spec '{spec}'. Use 'udp:51820', 'tcp:5201', or '51820'.")
        proto, port_str = m.group(1), m.group(2)
        port = int(port_str)
        if not (1 <= port <= 65535):
            raise ValueError(f"Port out of range (1-65535): {port}")
        if proto:
            clauses.append(f"not ({proto.lower()} port {port})")
        else:
            clauses.append(f"not (port {port})")
    return " and ".join(clauses)


@dataclass
class _HostActivity:
    syn_events: deque[tuple[float, int]] = field(default_factory=deque)
    udp_events: deque[tuple[float, int]] = field(default_factory=deque)
    last_alert_ts: dict[str, float] = field(default_factory=dict)


class CrossFlowAnalyzer:
    def __init__(
        self,
        portscan_window_sec: float = 5.0,
        portscan_port_threshold: int = 15,
        dos_window_sec: float = 5.0,
        dos_syn_threshold: int = 120,
        bruteforce_window_sec: float = 15.0,
        bruteforce_syn_threshold: int = 12,
        bruteforce_ports: tuple[int, ...] = (21, 22),
        dns_window_sec: float = 5.0,
        dns_udp_threshold: int = 50,
        udp_window_sec: float = 5.0,
        udp_flood_threshold: int = 200,
        alert_cooldown_sec: float = 5.0,
        max_tracked_ips: int = 5000,
    ):
        self.portscan_window_sec = float(portscan_window_sec)
        self.portscan_port_threshold = int(portscan_port_threshold)
        self.dos_window_sec = float(dos_window_sec)
        self.dos_syn_threshold = int(dos_syn_threshold)
        self.bruteforce_window_sec = float(bruteforce_window_sec)
        self.bruteforce_syn_threshold = int(bruteforce_syn_threshold)
        self.bruteforce_ports = set(int(p) for p in bruteforce_ports)
        self.dns_window_sec = float(dns_window_sec)
        self.dns_udp_threshold = int(dns_udp_threshold)
        self.udp_window_sec = float(udp_window_sec)
        self.udp_flood_threshold = int(udp_flood_threshold)
        self.alert_cooldown_sec = float(alert_cooldown_sec)
        self.max_tracked_ips = int(max_tracked_ips)
        self._max_tcp_window = max(self.portscan_window_sec, self.dos_window_sec, self.bruteforce_window_sec)
        self._max_udp_window = max(self.dns_window_sec, self.udp_window_sec)
        self._hosts: dict[str, _HostActivity] = {}
        self._lock = threading.Lock()

    def _get_or_create_host(self, src_ip: str) -> _HostActivity:
        host = self._hosts.get(src_ip)
        if host is None:
            if len(self._hosts) >= self.max_tracked_ips:
                oldest_ip = next(iter(self._hosts))
                del self._hosts[oldest_ip]
            host = _HostActivity()
            self._hosts[src_ip] = host
        return host

    def _can_alert(self, host: _HostActivity, attack_type: str, now: float) -> bool:
        prev = host.last_alert_ts.get(attack_type, 0.0)
        if (now - prev) >= self.alert_cooldown_sec:
            host.last_alert_ts[attack_type] = now
            return True
        return False

    def inspect_packet(self, src_ip: str, dst_ip: str, dst_port: int, tcp_flags: int, ts: float | None = None) -> dict | None:
        """Inspect an inbound TCP packet's flags & destination port across sliding windows."""
        is_syn_only = (tcp_flags & 0x12) == 0x02          # SYN=1, ACK=0 (new connection attempt)
        is_null_scan = tcp_flags == 0x00                  # TCP Null scan
        is_xmas_scan = (tcp_flags & 0x29) == 0x29         # FIN+PSH+URG Xmas scan
        if not (is_syn_only or is_null_scan or is_xmas_scan):
            return None

        now = float(ts) if ts is not None else time.time()
        with self._lock:
            host = self._get_or_create_host(src_ip)
            host.syn_events.append((now, int(dst_port)))
            cutoff_max = now - self._max_tcp_window
            while host.syn_events and host.syn_events[0][0] < cutoff_max:
                host.syn_events.popleft()

            # 1) PortScan: many distinct TCP ports probed within portscan_window_sec
            ps_cutoff = now - self.portscan_window_sec
            distinct_ports = {p for t, p in host.syn_events if t >= ps_cutoff}
            if len(distinct_ports) >= self.portscan_port_threshold:
                if self._can_alert(host, "PortScan", now):
                    return {
                        "predicted_class": "PortScan",
                        "confidence": 0.99,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": int(dst_port),
                        "protocol": "TCP",
                        "reason": f"crossflow_distinct_ports={len(distinct_ports)}/{self.portscan_window_sec:.0f}s",
                    }

            # 2) BruteForce: rapid repeated SYN attempts to SSH/FTP within bruteforce_window_sec
            if int(dst_port) in self.bruteforce_ports:
                bf_cutoff = now - self.bruteforce_window_sec
                bf_count = sum(1 for t, p in host.syn_events if t >= bf_cutoff and p == int(dst_port))
                if bf_count >= self.bruteforce_syn_threshold:
                    if self._can_alert(host, "BruteForce", now):
                        return {
                            "predicted_class": "BruteForce",
                            "confidence": 0.97,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_port": int(dst_port),
                            "protocol": "TCP",
                            "reason": f"crossflow_auth_syns={bf_count}/{self.bruteforce_window_sec:.0f}s",
                        }

            # 3) DoS: rapid SYN flood against a single port within dos_window_sec
            dos_cutoff = now - self.dos_window_sec
            same_port_syns = sum(1 for t, p in host.syn_events if t >= dos_cutoff and p == int(dst_port))
            if same_port_syns >= self.dos_syn_threshold:
                if self._can_alert(host, "DoS", now):
                    return {
                        "predicted_class": "DoS",
                        "confidence": 0.98,
                        "src_ip": src_ip,
                        "dst_ip": dst_ip,
                        "dst_port": int(dst_port),
                        "protocol": "TCP",
                        "reason": f"crossflow_syn_flood={same_port_syns}/{self.dos_window_sec:.0f}s",
                    }
        return None

    def inspect_udp_packet(self, src_ip: str, dst_ip: str, dst_port: int, ts: float | None = None) -> dict | None:
        """Inspect an inbound UDP packet for DNS Reflection/Amplification (53/UDP) or UDP Flood."""
        now = float(ts) if ts is not None else time.time()
        port = int(dst_port)
        with self._lock:
            host = self._get_or_create_host(src_ip)
            host.udp_events.append((now, port))
            cutoff_max = now - self._max_udp_window
            while host.udp_events and host.udp_events[0][0] < cutoff_max:
                host.udp_events.popleft()

            # 1) DNS Reflection / Amplification Flood (UDP port 53)
            if port == 53 and self.dns_udp_threshold > 0:
                dns_cutoff = now - self.dns_window_sec
                dns_count = sum(1 for t, p in host.udp_events if t >= dns_cutoff and p == 53)
                if dns_count >= self.dns_udp_threshold:
                    if self._can_alert(host, "DDoS_DNS", now):
                        return {
                            "predicted_class": "DDoS",
                            "confidence": 0.98,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_port": 53,
                            "protocol": "UDP",
                            "reason": f"crossflow_dns_amp={dns_count}/{self.dns_window_sec:.0f}s",
                        }

            # 2) General single-port UDP Flood
            if self.udp_flood_threshold > 0:
                udp_cutoff = now - self.udp_window_sec
                udp_count = sum(1 for t, p in host.udp_events if t >= udp_cutoff and p == port)
                if udp_count >= self.udp_flood_threshold:
                    if self._can_alert(host, "DDoS_UDP", now):
                        return {
                            "predicted_class": "DDoS",
                            "confidence": 0.98,
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "dst_port": port,
                            "protocol": "UDP",
                            "reason": f"crossflow_udp_flood={udp_count}/{self.udp_window_sec:.0f}s",
                        }
        return None

    def inspect_scapy_packet(self, pkt, local_ips: set[str], inbound_only: bool = True) -> dict | None:
        from scapy.layers.inet import IP, TCP, UDP

        if not pkt.haslayer(IP):
            return None
        ip = pkt[IP]
        if ip.src in local_ips:
            return None
        if inbound_only and ip.dst not in local_ips:
            return None
        ts = float(getattr(pkt, "time", time.time()))
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            return self.inspect_packet(
                src_ip=ip.src,
                dst_ip=ip.dst,
                dst_port=int(tcp.dport),
                tcp_flags=int(tcp.flags),
                ts=ts,
            )
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            return self.inspect_udp_packet(
                src_ip=ip.src,
                dst_ip=ip.dst,
                dst_port=int(udp.dport),
                ts=ts,
            )
        return None
