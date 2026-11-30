"""
SQLite Persistence Layer for the Integrated IPS Firewall & SOC Dashboard.
Uses deterministic contextmanager connection closing (safe on Windows & Linux).
"""

from contextlib import contextmanager
import sqlite3
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config


class FirewallDatabase:
    def __init__(self, db_path: Path = config.DB_PATH, max_events: int = 100_000):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_events = int(max_events)
        self._insert_count = 0
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS detection_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    epoch_ts REAL NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    dst_port INTEGER DEFAULT 0,
                    protocol TEXT DEFAULT 'TCP',
                    predicted_class TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    inference_ms REAL NOT NULL,
                    total_latency_ms REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS blocked_ips (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip TEXT NOT NULL,
                    attack_type TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    policy TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'ACTIVE',
                    blocked_at TEXT NOT NULL,
                    expires_at TEXT,
                    expires_epoch REAL,
                    unblocked_at TEXT,
                    firewall_cmd TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON detection_events(epoch_ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_class ON detection_events(predicted_class);
                CREATE INDEX IF NOT EXISTS idx_blocked_ip_status ON blocked_ips(ip, status);
                """
            )

    def clear_all(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM detection_events")
            conn.execute("DELETE FROM blocked_ips")

    def log_event(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: str,
        predicted_class: str,
        confidence: float,
        action: str,
        severity: str,
        inference_ms: float,
        total_latency_ms: float,
    ) -> int:
        now = time.time()
        ts = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO detection_events
                (timestamp, epoch_ts, src_ip, dst_ip, dst_port, protocol, predicted_class,
                 confidence, action, severity, inference_ms, total_latency_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts, now, src_ip, dst_ip, int(dst_port), protocol, predicted_class,
                    round(float(confidence), 5), action, severity,
                    round(float(inference_ms), 4), round(float(total_latency_ms), 4),
                ),
            )
            last_id = int(cur.lastrowid)
            self._insert_count += 1
            if self.max_events > 0 and self._insert_count % 2000 == 0:
                conn.execute(
                    """
                    DELETE FROM detection_events
                    WHERE id <= (
                        SELECT id FROM detection_events ORDER BY id DESC LIMIT 1 OFFSET ?
                    )
                    """,
                    (self.max_events,),
                )
            return last_id

    def upsert_block(
        self,
        ip: str,
        attack_type: str,
        confidence: float,
        policy: str,
        ttl_seconds: int | None,
        firewall_cmd: str,
    ) -> int:
        now = time.time()
        blocked_at = datetime.fromtimestamp(now).strftime("%Y-%m-%d %H:%M:%S")
        expires_epoch = (now + ttl_seconds) if ttl_seconds else None
        expires_at = (
            datetime.fromtimestamp(expires_epoch).strftime("%Y-%m-%d %H:%M:%S")
            if expires_epoch
            else "PERMANENT"
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE blocked_ips SET status = 'SUPERSEDED', unblocked_at = ? WHERE ip = ? AND status = 'ACTIVE'",
                (blocked_at, ip),
            )
            cur = conn.execute(
                """
                INSERT INTO blocked_ips
                (ip, attack_type, confidence, policy, status, blocked_at, expires_at, expires_epoch, firewall_cmd)
                VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?)
                """,
                (ip, attack_type, round(float(confidence), 5), policy, blocked_at, expires_at, expires_epoch, firewall_cmd),
            )
            return int(cur.lastrowid)

    def mark_unblocked(self, ip: str, reason: str = "EXPIRED") -> None:
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE blocked_ips SET status = ?, unblocked_at = ? WHERE ip = ? AND status = 'ACTIVE'",
                (reason, now_str, ip),
            )

    def is_ip_actively_blocked(self, ip: str) -> dict | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM blocked_ips WHERE ip = ? AND status = 'ACTIVE' ORDER BY id DESC LIMIT 1",
                (ip,),
            ).fetchone()
            return dict(row) if row is not None else None

    def get_summary(self) -> dict:
        with self._lock, self._connect() as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM detection_events").fetchone()[0]
            attack_events = conn.execute(
                "SELECT COUNT(*) FROM detection_events WHERE predicted_class != 'BENIGN'"
            ).fetchone()[0]
            active_blocks = conn.execute(
                "SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE'"
            ).fetchone()[0]
            perm_blocks = conn.execute(
                "SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE' AND policy = 'PERM_DROP'"
            ).fetchone()[0]
            temp_blocks = conn.execute(
                "SELECT COUNT(*) FROM blocked_ips WHERE status = 'ACTIVE' AND policy = 'TEMP_DROP'"
            ).fetchone()[0]
            lat_row = conn.execute(
                "SELECT AVG(inference_ms), AVG(total_latency_ms), MAX(total_latency_ms) FROM detection_events"
            ).fetchone()
            class_rows = conn.execute(
                "SELECT predicted_class, COUNT(*) as cnt FROM detection_events GROUP BY predicted_class"
            ).fetchall()

        return {
            "total_inspected": int(total_events),
            "attacks_detected": int(attack_events),
            "benign_allowed": int(total_events - attack_events),
            "active_blocks": int(active_blocks),
            "permanent_blocks": int(perm_blocks),
            "temporary_blocks": int(temp_blocks),
            "avg_inference_ms": round(float(lat_row[0] or 0.0), 3),
            "avg_total_latency_ms": round(float(lat_row[1] or 0.0), 3),
            "max_total_latency_ms": round(float(lat_row[2] or 0.0), 3),
            "class_counts": {r["predicted_class"]: int(r["cnt"]) for r in class_rows},
        }

    def get_recent_events(self, limit: int = 50) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM detection_events ORDER BY id DESC LIMIT ?", (int(limit),)
            ).fetchall()
            return [dict(r) for r in rows]

    def get_blocked_ips(self, active_only: bool = False, limit: int = 100) -> list[dict]:
        with self._lock, self._connect() as conn:
            if active_only:
                rows = conn.execute(
                    "SELECT * FROM blocked_ips WHERE status = 'ACTIVE' ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM blocked_ips ORDER BY id DESC LIMIT ?", (int(limit),)
                ).fetchall()
            return [dict(r) for r in rows]
