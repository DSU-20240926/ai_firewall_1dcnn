"""
Automated verification tests for ONNX/PyTorch models, CICFlowMeter feature parity,
Cross-Flow hybrid analyzer (TCP + UDP DNS Amplification/Flood), AnalysisLogger,
safe BPF builder, firewall policies, CIDR whitelist, TTL expiry, DB sync, and cleanup.
Runs cleanly on both Windows (full) and Linux VPS (ONNX-only, without PyTorch).
"""

import json
import sys
import tempfile
import time
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.behavior_analyzer import CrossFlowAnalyzer, build_bpf_filter
from src.daemon import AnalysisLogger, InferenceEngine, detect_local_lan_subnets
from src.database import FirewallDatabase
from src.firewall_controller import FirewallController
from src.flow_extractor import FlowTable


def test_models_pytorch():
    try:
        import torch
        from src.model import BaselineMLP, Traffic1DCNN
    except ImportError:
        print("[SKIP] PyTorch not installed (VPS ONNX-only mode)")
        return

    x = torch.randn(8, 1, config.TARGET_NUM_FEATURES)
    cnn = Traffic1DCNN(config.TARGET_NUM_FEATURES, config.NUM_CLASSES)
    mlp = BaselineMLP(config.TARGET_NUM_FEATURES, config.NUM_CLASSES)
    assert cnn(x).shape == (8, config.NUM_CLASSES)
    assert mlp(x).shape == (8, config.NUM_CLASSES)
    print("[PASS] PyTorch model forward shapes (8, 1, 52) -> (8, 7)")


def test_onnx_inference_engine():
    engine = InferenceEngine(backend="onnx")
    assert engine.backend == "onnx"
    assert len(engine.selected_features) == config.TARGET_NUM_FEATURES
    dummy = np.zeros(config.TARGET_NUM_FEATURES, dtype=np.float32)
    pred_cls, conf, inf_ms = engine.predict_single(dummy, already_scaled=False)
    assert pred_cls in config.CLASS_NAMES
    assert 0.0 <= conf <= 1.0
    assert inf_ms >= 0.0
    print(f"[PASS] ONNX InferenceEngine (PyTorch-free): pred={pred_cls}, conf={conf:.4f}, {inf_ms:.3f}ms")


def test_flow_extractor():
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.packet import Padding

    sample_feats = [
        "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Fwd Packet Length Mean", "Flow Packets/s", "SYN Flag Count", "ACK Flag Count",
        "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    ]
    ft = FlowTable(selected_features=sample_feats, max_pkts_per_flush=3, max_active_flows=2)
    p1 = IP(src="198.51.100.20", dst="10.0.0.5", len=40) / TCP(sport=54321, dport=80, flags="S", dataofs=5, window=1024) / Padding(b"\x00" * 6)
    p2 = IP(src="10.0.0.5", dst="198.51.100.20", len=40) / TCP(sport=80, dport=54321, flags="SA", dataofs=5, window=0)
    p3 = IP(src="198.51.100.20", dst="10.0.0.5", len=40) / TCP(sport=54321, dport=80, flags="FA", dataofs=5, window=1024)
    p1.time, p2.time, p3.time = 1000.0, 1000.01, 1000.02

    assert ft.ingest_scapy_packet(p1) is None
    assert ft.ingest_scapy_packet(p2) is None
    res = ft.ingest_scapy_packet(p3)
    assert res is not None
    state, vec = res
    assert vec.shape == (len(sample_feats),)
    assert state.dst_port == 80
    assert state.total_packets == 3
    assert vec[4] == 0.0, f"Expected 0.0 payload bytes despite Ethernet Padding, got {vec[4]}"
    assert vec[6] == 1.0 and vec[7] == 1.0
    assert vec[8] == 1024.0 and vec[9] == 0.0

    # UDP keeps Init_Win_bytes == -1
    u1 = IP(src="198.51.100.25", dst="10.0.0.5", len=48) / UDP(sport=40000, dport=53, len=28) / (b"A" * 20)
    u2 = IP(src="10.0.0.5", dst="198.51.100.25", len=48) / UDP(sport=53, dport=40000, len=28) / (b"B" * 20)
    u1.time, u2.time = 1500.0, 1500.02
    assert ft.ingest_scapy_packet(u1) is None
    assert ft.ingest_scapy_packet(u2) is None
    u_flushed = ft.flush_expired(now=1505.0)
    assert len(u_flushed) == 1
    _, u_vec = u_flushed[0]
    assert u_vec[8] == -1.0 and u_vec[9] == -1.0

    # Single-packet zero-duration rate fix
    p_single = IP(src="198.51.100.30", dst="10.0.0.5", len=40) / TCP(sport=44444, dport=443, flags="S", dataofs=5)
    p_single.time = 2000.0
    assert ft.ingest_scapy_packet(p_single) is None
    flushed = ft.flush_expired(now=2005.0)
    assert len(flushed) == 1
    st_single, vec_single = flushed[0]
    assert st_single.total_packets == 1
    assert vec_single[5] == 0.0

    # max_active_flows OOM cap
    for port in (1001, 1002, 1003):
        pkt = IP(src="198.51.100.40", dst="10.0.0.5", len=40) / TCP(sport=port, dport=80, flags="S", dataofs=5)
        pkt.time = 3000.0 + port
        ft.ingest_scapy_packet(pkt)
    assert len(ft.flows) <= 2

    # v2 Fix #3: Idle Keep-Alive TCP ACK -> FIN/ACK teardown fragment filter (Cloudflare / SSH FP prevention)
    ft_td = FlowTable(selected_features=sample_feats, max_pkts_per_flush=10)
    td1 = IP(src="172.71.202.128", dst="10.0.0.5", len=40) / TCP(sport=44100, dport=80, flags="A", dataofs=5)
    td2 = IP(src="10.0.0.5", dst="172.71.202.128", len=40) / TCP(sport=80, dport=44100, flags="FA", dataofs=5)
    td1.time, td2.time = 4000.0, 4000.01
    assert ft_td.ingest_scapy_packet(td1) is None
    res_td = ft_td.ingest_scapy_packet(td2)
    assert res_td is not None and res_td[0].is_tcp_teardown_fragment() is True

    # Real 2-packet SYN -> RST/ACK scan MUST NOT be treated as a teardown fragment
    syn1 = IP(src="194.180.49.71", dst="10.0.0.5", len=40) / TCP(sport=55000, dport=8080, flags="S", dataofs=5)
    syn2 = IP(src="10.0.0.5", dst="194.180.49.71", len=40) / TCP(sport=8080, dport=55000, flags="RA", dataofs=5)
    syn1.time, syn2.time = 4100.0, 4100.005
    assert ft_td.ingest_scapy_packet(syn1) is None
    res_syn = ft_td.ingest_scapy_packet(syn2)
    assert res_syn is not None and res_syn[0].is_tcp_teardown_fragment() is False

    print("[PASS] Bidirectional Scapy FlowTable (CICFlowMeter parity, Padding fix, OOM cap, Keep-Alive teardown filter)")


def test_behavior_analyzer_and_bpf():
    assert build_bpf_filter([]) == "(tcp or udp)"
    assert build_bpf_filter(["udp:51820", "tcp:5201"]) == "(tcp or udp) and not (udp port 51820) and not (tcp port 5201)"
    try:
        build_bpf_filter(["udp:51820; rm -rf /"])
        raise AssertionError("Should reject malicious BPF spec")
    except ValueError:
        pass

    analyzer = CrossFlowAnalyzer(
        portscan_window_sec=5.0,
        portscan_port_threshold=15,
        dos_window_sec=5.0,
        dos_syn_threshold=20,
        bruteforce_window_sec=15.0,
        bruteforce_syn_threshold=6,
        dns_window_sec=5.0,
        dns_udp_threshold=10,
        udp_window_sec=5.0,
        udp_flood_threshold=25,
        alert_cooldown_sec=5.0,
    )

    # Normal established TCP ACK/PSH+ACK traffic -> 0% FP
    for i in range(50):
        assert analyzer.inspect_packet("158.180.69.73", "10.0.0.100", 58134 + i, tcp_flags=0x18, ts=100.0 + i * 0.01) is None

    # PortScan
    ps_evt = None
    for port in range(1, 20):
        evt = analyzer.inspect_packet("198.51.100.55", "10.0.0.100", port, tcp_flags=0x02, ts=200.0 + port * 0.05)
        if evt is not None:
            ps_evt = evt
            break
    assert ps_evt is not None and ps_evt["predicted_class"] == "PortScan"

    # BruteForce
    bf_evt = None
    for i in range(10):
        evt = analyzer.inspect_packet("203.0.113.88", "10.0.0.100", 22, tcp_flags=0x02, ts=300.0 + i * 0.2)
        if evt is not None:
            bf_evt = evt
            break
    assert bf_evt is not None and bf_evt["predicted_class"] == "BruteForce"

    # TCP SYN DoS
    dos_evt = None
    for i in range(25):
        evt = analyzer.inspect_packet("185.220.101.9", "10.0.0.100", 80, tcp_flags=0x02, ts=400.0 + i * 0.05)
        if evt is not None:
            dos_evt = evt
            break
    assert dos_evt is not None and dos_evt["predicted_class"] == "DoS"

    # UDP DNS Reflection/Amplification (53/UDP) -> DDoS
    dns_evt = None
    for i in range(12):
        evt = analyzer.inspect_udp_packet("198.51.100.99", "10.0.0.100", 53, ts=500.0 + i * 0.05)
        if evt is not None:
            dns_evt = evt
            break
    assert dns_evt is not None and dns_evt["predicted_class"] == "DDoS" and "dns_amp" in dns_evt["reason"]

    # Normal brief SIP (5060/UDP, 5 packets) -> 0% FP; high-rate UDP flood -> DDoS
    for i in range(5):
        assert analyzer.inspect_udp_packet("198.51.100.101", "10.0.0.100", 5060, ts=600.0 + i * 0.2) is None
    udp_evt = None
    for i in range(30):
        evt = analyzer.inspect_udp_packet("198.51.100.102", "10.0.0.100", 5060, ts=700.0 + i * 0.02)
        if evt is not None:
            udp_evt = evt
            break
    assert udp_evt is not None and udp_evt["predicted_class"] == "DDoS" and "udp_flood" in udp_evt["reason"]

    # LAN multicast/broadcast (dst not in local_ips, e.g. mDNS 224.0.0.251 / SSDP 239.255.255.250 / .255) must be ignored
    from scapy.layers.inet import IP, UDP
    local_ips = {"124.58.110.118", "127.0.0.1"}
    for dst_bcast in ("224.0.0.251", "239.255.255.250", "124.58.110.255"):
        for i in range(30):
            pkt = IP(src="124.58.110.1", dst=dst_bcast) / UDP(sport=5353, dport=53)
            pkt.time = 800.0 + i * 0.01
            assert analyzer.inspect_scapy_packet(pkt, local_ips, inbound_only=True) is None
    print("[PASS] CrossFlowAnalyzer (PortScan, BruteForce, DoS, DNS-Amp DDoS, UDP Flood, LAN Multicast/Broadcast filter) & Safe BPF")


def test_analysis_logger():
    with tempfile.TemporaryDirectory() as tmpdir:
        logger = AnalysisLogger(log_dir=Path(tmpdir), record_benign_vectors=True, max_benign_vectors=2)
        logger.log_event(
            {
                "engine": "HYBRID",
                "src_ip": "198.51.100.99",
                "dst_ip": "10.0.0.100",
                "dst_port": 53,
                "protocol": "UDP",
                "predicted_class": "DDoS",
                "confidence": 0.98,
                "action": "PERM_DROP",
                "reason": "crossflow_dns_amp=50/5s",
                "cmd": "[SIMULATED] iptables -I INPUT -s 198.51.100.99 -j DROP",
                "total_latency_ms": 5.12,
            },
            is_alert=True,
        )
        for _ in range(5):
            logger.log_benign_vector("10.0.0.5", 443, "TCP", np.zeros(config.TARGET_NUM_FEATURES, dtype=np.float32))
        events_lines = logger.current_events_path().read_text(encoding="utf-8").splitlines()
        alert_lines = logger.alerts_log_path.read_text(encoding="utf-8").splitlines()
        benign_lines = logger.benign_vec_path.read_text(encoding="utf-8").splitlines()
        ev_obj = json.loads(events_lines[0])
        assert len(events_lines) == 1 and ev_obj["predicted_class"] == "DDoS"
        assert "ts_iso" in ev_obj and ("+" in ev_obj["ts_iso"] or "Z" in ev_obj["ts_iso"] or "-" in ev_obj["ts_iso"][19:])
        assert len(alert_lines) == 1 and "crossflow_dns_amp=50/5s" in alert_lines[0]
        assert len(benign_lines) == 2 and len(json.loads(benign_lines[0])["features"]) == config.TARGET_NUM_FEATURES
    print("[PASS] AnalysisLogger (daily JSONL + ts_iso timezone, alerts.log, benign vector cap)")


def test_dashboard_runtime_binding():
    import base64
    from src import dashboard as dash_mod

    with tempfile.TemporaryDirectory() as tmpdir:
        db = FirewallDatabase(Path(tmpdir) / "dash.db")
        fw = FirewallController(db, dry_run=True, confidence_threshold=0.88)
        try:
            dash_mod.bind_runtime(db, fw)
            dash_mod.configure_auth("admin", "")
            data = dash_mod.api_summary()
            assert data["live_iptables"] is False
            assert data["auth_enabled"] is False
            assert abs(data["threshold"] - 0.88) < 1e-6
            assert "1D-CNN" in dash_mod.index()

            # ID + Password auth mode
            dash_mod.configure_auth("admin", "s3cr3t!")
            assert dash_mod.is_auth_enabled() is True
            assert dash_mod.api_summary()["auth_enabled"] is True
            login_html = dash_mod._render_login_html()
            assert 'id="username"' in login_html and 'id="password"' in login_html

            tok = dash_mod._create_session_token("admin")
            assert dash_mod._verify_session_token(tok) is True
            assert dash_mod._verify_session_token(tok[:-2] + "XX") is False

            good_basic = "Basic " + base64.b64encode(b"admin:s3cr3t!").decode("ascii")
            bad_basic = "Basic " + base64.b64encode(b"admin:wrong").decode("ascii")
            assert dash_mod._verify_basic_header(good_basic) is True
            assert dash_mod._verify_basic_header(bad_basic) is False

            # Password-only mode (empty username)
            dash_mod.configure_auth("", "onlypw")
            pw_only_html = dash_mod._render_login_html()
            assert 'id="username"' not in pw_only_html and 'id="password"' in pw_only_html
            assert dash_mod._verify_basic_header("Basic " + base64.b64encode(b":onlypw").decode("ascii")) is True

            # Brute-force rate limiter (8 fails -> locked)
            test_ip = "198.51.100.200"
            dash_mod._clear_auth_fails(test_ip)
            for _ in range(8):
                dash_mod._record_auth_fail(test_ip)
            assert dash_mod._check_rate_limited(test_ip) is True
            dash_mod._clear_auth_fails(test_ip)
            assert dash_mod._check_rate_limited(test_ip) is False
        finally:
            dash_mod.configure_auth("admin", "")
            fw.shutdown()
    print("[PASS] Embedded Dashboard bind_runtime, HMAC auth (ID+PW & PW-only), and rate limiting")


def test_firewall_policies_and_vps_safeguards():
    lan_nets = detect_local_lan_subnets()
    assert "169.254.0.0/16" in lan_nets
    # Must NOT blindly inject unrelated /8 or /16 RFC1918 blanket blocks (v2 Fix #4)
    assert "10.0.0.0/8" not in lan_nets and "192.168.0.0/16" not in lan_nets

    with tempfile.TemporaryDirectory() as tmpdir:
        db = FirewallDatabase(Path(tmpdir) / "test.db")
        fw = FirewallController(
            db,
            dry_run=True,
            whitelist={"172.16.0.0/12", "198.51.100.250", "124.58.110.0/24"},
            portscan_ttl_override=2,
            confidence_threshold=0.80,
        )
        try:
            assert fw.apply_policy("127.0.0.1", "DDoS", 0.99)["action"] == "WHITELISTED"
            assert fw.apply_policy("172.17.0.5", "DDoS", 0.99)["action"] == "WHITELISTED"
            assert fw.apply_policy("124.58.110.46", "DDoS", 0.99)["action"] == "WHITELISTED"
            assert fw.apply_policy("198.51.100.250", "DoS", 0.99)["action"] == "WHITELISTED"
            assert fw.apply_policy("1.2.3.4; rm -rf /", "DDoS", 0.99)["action"] == "INVALID_IP"
            assert fw.apply_policy("203.0.113.5", "DDoS", 0.72)["action"] == "MONITOR_LOW_CONF"
            r_custom = fw.apply_policy("203.0.113.6", "DDoS", 0.82)
            assert r_custom["blocked"] and r_custom["action"] == "PERM_DROP"

            r_perm = fw.apply_policy("203.0.113.10", "DDoS", 0.97)
            assert r_perm["blocked"] and r_perm["action"] == "PERM_DROP"
            assert "iptables -I INPUT -s 203.0.113.10 -j DROP" in r_perm["cmd"]
            db.mark_unblocked("203.0.113.10", reason="ADMIN_MANUAL_UNBLOCK")
            r_reblock = fw.apply_policy("203.0.113.10", "DDoS", 0.98)
            assert r_reblock["blocked"] and not r_reblock["already_blocked"]

            r_tmp = fw.apply_policy("198.51.100.77", "PortScan", 0.95)
            assert r_tmp["blocked"] and r_tmp["action"] == "TEMP_DROP"
            assert "198.51.100.77" in {b["ip"] for b in db.get_blocked_ips(active_only=True)}

            time.sleep(3.2)
            active_after = {b["ip"] for b in db.get_blocked_ips(active_only=True)}
            assert "198.51.100.77" not in active_after
            assert "203.0.113.10" in active_after

            fw.shutdown(cleanup_rules=True)
            assert len(db.get_blocked_ips(active_only=True)) == 0
        finally:
            fw.shutdown()

        fw_safe = FirewallController(db, dry_run=True, max_ttl_override=2, ttl_escalation=False)
        try:
            r_cap = fw_safe.apply_policy("203.0.113.99", "DDoS", 0.99)
            assert r_cap["blocked"] and r_cap["action"] == "TEMP_DROP" and r_cap["ttl_seconds"] == 2
            assert fw_safe.is_actively_blocked("203.0.113.99") is True
            # v2 Fix #1: Immediate re-block while TEMP_DROP is active must return already_blocked=True
            r_dup = fw_safe.apply_policy("203.0.113.99", "BruteForce", 0.99)
            assert r_dup["blocked"] and r_dup["already_blocked"] is True
        finally:
            fw_safe.shutdown(cleanup_rules=True)

        # v2 Fix #6: Progressive TTL escalation (120s -> 120s -> 600s -> 3600s)
        fw_esc = FirewallController(db, dry_run=True, max_ttl_override=120, ttl_escalation=True, escalated_max_ttl=3600)
        try:
            ttls = []
            for _ in range(4):
                r = fw_esc.apply_policy("203.0.113.150", "DDoS", 0.99)
                ttls.append(r["ttl_seconds"])
                fw_esc.unblock_ip("203.0.113.150", reason="TTL_EXPIRED")
            assert ttls == [120, 120, 600, 3600], f"Expected [120, 120, 600, 3600], got {ttls}"
            assert fw_esc.is_actively_blocked("203.0.113.150") is False
        finally:
            fw_esc.shutdown(cleanup_rules=True)

        print("[PASS] Firewall policies, CIDR whitelist, dedup active check, TTL escalation, DB resync & cleanup")


if __name__ == "__main__":
    test_models_pytorch()
    test_onnx_inference_engine()
    test_flow_extractor()
    test_behavior_analyzer_and_bpf()
    test_analysis_logger()
    test_dashboard_runtime_binding()
    test_firewall_policies_and_vps_safeguards()
    print("\nALL UNIT TESTS PASSED!")
