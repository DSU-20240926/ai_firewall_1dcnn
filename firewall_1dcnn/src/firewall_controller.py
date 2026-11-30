"""
Policy-Based Automatic Blocking Firewall Controller (IPS Prevention Engine).
  - Linux production mode: `iptables -I INPUT -s <ip> -j DROP` / `-D` on TTL expiry or unblock
  - Supports duplicate-free rule checks (`iptables -C`), CIDR whitelists, IPv6 (`ip6tables`),
    optional Docker `DOCKER-USER` chain mirroring, cross-process SQLite unblock sync,
    safety `--max-ttl` cap, and clean session rollback (`--cleanup-on-exit`).
  - Windows / Safe Demo mode: logs exact iptables command + maintains block table & TTL auto-expiry
  - Policies: PortScan -> TEMP_DROP (TTL 300s), DoS/DDoS/BruteForce/WebAttack/Botnet -> PERM_DROP
"""

import ipaddress
import os
import platform
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.database import FirewallDatabase


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class FirewallController:
    def __init__(
        self,
        db: FirewallDatabase,
        dry_run: bool | None = None,
        whitelist: Iterable[str] | None = None,
        portscan_ttl_override: int | None = None,
        confidence_threshold: float = config.CONFIDENCE_THRESHOLD,
        max_ttl_override: int | None = None,
        also_docker_user: bool = False,
    ):
        self.db = db
        self.is_linux = platform.system().lower() == "linux"
        self.has_iptables = self.is_linux and (shutil.which("iptables") is not None)
        self.has_ip6tables = self.is_linux and (shutil.which("ip6tables") is not None)
        self.is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False

        if dry_run is None:
            self.dry_run = not (self.is_linux and self.has_iptables and self.is_root)
        else:
            self.dry_run = dry_run
            if not self.dry_run and not (self.is_linux and self.has_iptables and self.is_root):
                print(
                    f"[WARN] Live iptables requested, but environment check failed "
                    f"(linux={self.is_linux}, iptables={self.has_iptables}, root={self.is_root}). "
                    "Run with `sudo` on Linux after installing `iptables`.",
                    flush=True,
                )

        self.confidence_threshold = float(confidence_threshold)
        self.portscan_ttl_override = portscan_ttl_override
        self.max_ttl_override = max_ttl_override

        self.whitelist: set[str] = set()
        self._whitelist_networks: list[IPNetwork] = []
        self.add_whitelist(config.DEFAULT_WHITELIST_IPS)
        if whitelist:
            self.add_whitelist(whitelist)

        self.use_docker_user = False
        if also_docker_user and not self.dry_run and self.has_iptables:
            self.use_docker_user = self._chain_exists("iptables", "DOCKER-USER")

        self._active_blocks: dict[str, dict] = {}
        self._managed_ips: set[str] = set()
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._ttl_thread = threading.Thread(target=self._ttl_reaper_loop, daemon=True)
        self._ttl_thread.start()

    def add_whitelist(self, entries: Iterable[str]) -> None:
        for raw in entries:
            item = str(raw).strip()
            if not item:
                continue
            try:
                if "/" in item:
                    net = ipaddress.ip_network(item, strict=False)
                    self._whitelist_networks.append(net)
                    self.whitelist.add(str(net))
                else:
                    addr = ipaddress.ip_address(item)
                    self.whitelist.add(str(addr))
            except ValueError:
                continue

    def _is_whitelisted(self, ip_obj: IPAddress) -> bool:
        if ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_unspecified:
            return True
        if str(ip_obj) in self.whitelist:
            return True
        for net in self._whitelist_networks:
            if ip_obj.version == net.version and ip_obj in net:
                return True
        return False

    @staticmethod
    def _parse_ip(ip: str) -> IPAddress:
        return ipaddress.ip_address(ip.strip())

    @staticmethod
    def _validate_ip(ip: str) -> str:
        return str(ipaddress.ip_address(ip.strip()))

    def _chain_exists(self, tool: str, chain: str) -> bool:
        try:
            res = subprocess.run([tool, "-L", chain, "-n"], capture_output=True, text=True, timeout=2, check=False)
            return res.returncode == 0
        except Exception:
            return False

    def _rule_exists(self, tool: str, chain: str, ip_str: str) -> bool:
        if self.dry_run:
            return False
        try:
            res = subprocess.run(
                [tool, "-C", chain, "-s", ip_str, "-j", "DROP"],
                capture_output=True, text=True, timeout=2, check=False,
            )
            return res.returncode == 0
        except Exception:
            return False

    def _run_tool(self, tool: str, args: list[str]) -> tuple[bool, str]:
        cmd = [tool] + args
        cmd_str = " ".join(cmd)
        if self.dry_run:
            return True, f"[SIMULATED] {cmd_str}"
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=3, check=False)
            if res.returncode == 0:
                return True, cmd_str
            return False, f"{cmd_str} (ERR: {res.stderr.strip()})"
        except Exception as exc:
            return False, f"{cmd_str} (EXC: {exc})"

    def _target_chains(self, ip_obj: IPAddress) -> list[str]:
        chains = ["INPUT"]
        if ip_obj.version == 4 and self.use_docker_user:
            chains.append("DOCKER-USER")
        return chains

    def _insert_drop_rule(self, ip_obj: IPAddress) -> tuple[bool, str]:
        ip_str = str(ip_obj)
        tool = "ip6tables" if ip_obj.version == 6 else "iptables"
        if not self.dry_run:
            if ip_obj.version == 6 and not self.has_ip6tables:
                return False, f"ip6tables unavailable for {ip_str}"
            if ip_obj.version == 4 and not self.has_iptables:
                return False, f"iptables unavailable for {ip_str}"

        logs = []
        all_ok = True
        for chain in self._target_chains(ip_obj):
            if not self.dry_run and self._rule_exists(tool, chain, ip_str):
                logs.append(f"{tool} -I {chain} -s {ip_str} -j DROP (already active)")
                continue
            ok, msg = self._run_tool(tool, ["-I", chain, "-s", ip_str, "-j", "DROP"])
            all_ok = all_ok and ok
            logs.append(msg)
        return all_ok, " && ".join(logs)

    def _delete_drop_rule(self, ip_obj: IPAddress) -> tuple[bool, str]:
        ip_str = str(ip_obj)
        tool = "ip6tables" if ip_obj.version == 6 else "iptables"
        if not self.dry_run:
            if ip_obj.version == 6 and not self.has_ip6tables:
                return False, f"ip6tables unavailable for {ip_str}"
            if ip_obj.version == 4 and not self.has_iptables:
                return False, f"iptables unavailable for {ip_str}"

        logs = []
        all_ok = True
        for chain in self._target_chains(ip_obj):
            if self.dry_run:
                ok, msg = self._run_tool(tool, ["-D", chain, "-s", ip_str, "-j", "DROP"])
                all_ok = all_ok and ok
                logs.append(msg)
                continue
            removed = 0
            for _ in range(10):
                if not self._rule_exists(tool, chain, ip_str):
                    break
                ok, msg = self._run_tool(tool, ["-D", chain, "-s", ip_str, "-j", "DROP"])
                all_ok = all_ok and ok
                removed += 1
                if not ok:
                    logs.append(msg)
                    break
            if removed > 0:
                logs.append(f"{tool} -D {chain} -s {ip_str} -j DROP (removed={removed})")
            else:
                logs.append(f"{tool} -D {chain} -s {ip_str} -j DROP (not present)")
        return all_ok, " && ".join(logs)

    def apply_policy(self, src_ip: str, attack_type: str, confidence: float) -> dict:
        t0 = time.perf_counter()
        policy_cfg = config.FIREWALL_POLICIES.get(
            attack_type, {"action": "ALLOW", "ttl_seconds": 0, "severity": "INFO"}
        )
        action = policy_cfg["action"]
        severity = policy_cfg["severity"]
        ttl = policy_cfg["ttl_seconds"]
        if attack_type == "PortScan" and self.portscan_ttl_override is not None:
            ttl = self.portscan_ttl_override

        if self.max_ttl_override is not None and action in ("PERM_DROP", "TEMP_DROP"):
            action = "TEMP_DROP"
            ttl = min(ttl, self.max_ttl_override) if ttl else self.max_ttl_override

        if action == "ALLOW" or confidence < self.confidence_threshold:
            return {
                "blocked": False,
                "action": "ALLOW" if attack_type == "BENIGN" else "MONITOR_LOW_CONF",
                "severity": "INFO" if attack_type == "BENIGN" else "LOW",
                "cmd": "",
                "block_ms": round((time.perf_counter() - t0) * 1000.0, 4),
            }

        try:
            ip_obj = self._parse_ip(src_ip)
            clean_ip = str(ip_obj)
        except ValueError:
            return {
                "blocked": False,
                "action": "INVALID_IP",
                "severity": "LOW",
                "cmd": "",
                "block_ms": round((time.perf_counter() - t0) * 1000.0, 4),
            }

        if self._is_whitelisted(ip_obj):
            return {
                "blocked": False,
                "action": "WHITELISTED",
                "severity": severity,
                "cmd": "",
                "block_ms": round((time.perf_counter() - t0) * 1000.0, 4),
            }

        # Sync with DB before acquiring self._lock (detects manual unblock from dashboard.py)
        db_active = self.db.is_ip_actively_blocked(clean_ip)

        with self._lock:
            existing = self._active_blocks.get(clean_ip)
            if existing is not None and db_active is None:
                self._active_blocks.pop(clean_ip, None)
                existing = None

            if existing and existing["policy"] == "PERM_DROP":
                tool = "ip6tables" if ip_obj.version == 6 else "iptables"
                if not self.dry_run and not self._rule_exists(tool, "INPUT", clean_ip):
                    self._insert_drop_rule(ip_obj)
                return {
                    "blocked": True,
                    "already_blocked": True,
                    "action": "PERM_DROP",
                    "severity": severity,
                    "cmd": f"{tool} -I INPUT -s {clean_ip} -j DROP (already active)",
                    "block_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }

            ok, cmd_log = self._insert_drop_rule(ip_obj)
            expires_epoch = (time.time() + ttl) if (action == "TEMP_DROP" and ttl) else None
            if ok:
                self._active_blocks[clean_ip] = {
                    "policy": action,
                    "attack_type": attack_type,
                    "expires_at": expires_epoch,
                    "confidence": confidence,
                }
                self._managed_ips.add(clean_ip)

        if ok:
            self.db.upsert_block(
                ip=clean_ip,
                attack_type=attack_type,
                confidence=confidence,
                policy=action,
                ttl_seconds=ttl if action == "TEMP_DROP" else None,
                firewall_cmd=cmd_log,
            )
        return {
            "blocked": ok,
            "already_blocked": False,
            "action": action if ok else "BLOCK_FAILED",
            "severity": severity,
            "ttl_seconds": ttl,
            "cmd": cmd_log,
            "block_ms": round((time.perf_counter() - t0) * 1000.0, 4),
        }

    def unblock_ip(self, ip: str, reason: str = "MANUAL_UNBLOCK") -> dict:
        ip_obj = self._parse_ip(ip)
        clean_ip = str(ip_obj)
        with self._lock:
            self._active_blocks.pop(clean_ip, None)
            self._managed_ips.discard(clean_ip)
            ok, cmd_log = self._delete_drop_rule(ip_obj)
        self.db.mark_unblocked(clean_ip, reason=reason)
        return {"ip": clean_ip, "unblocked": ok, "reason": reason, "cmd": cmd_log}

    def cleanup_all_managed_rules(self) -> list[dict]:
        with self._lock:
            ips = list(self._managed_ips)
        results = []
        for ip in ips:
            try:
                results.append(self.unblock_ip(ip, reason="DAEMON_SHUTDOWN_CLEANUP"))
            except Exception:
                continue
        return results

    def _ttl_reaper_loop(self) -> None:
        while not self._stop_event.wait(timeout=1.0):
            now = time.time()
            expired = []
            with self._lock:
                for ip, meta in list(self._active_blocks.items()):
                    if meta["expires_at"] is not None and now >= meta["expires_at"]:
                        expired.append(ip)
            for ip in expired:
                self.unblock_ip(ip, reason="TTL_EXPIRED")

    def shutdown(self, cleanup_rules: bool = False) -> None:
        self._stop_event.set()
        if self._ttl_thread.is_alive():
            self._ttl_thread.join(timeout=2.0)
        if cleanup_rules:
            self.cleanup_all_managed_rules()
