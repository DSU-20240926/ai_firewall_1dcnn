r"""
Live Test Log Analyzer for Presentation & Diagnostics.
Reads `artifacts/logs/ips_events_*.jsonl` (and SQLite `artifacts/firewall_events.db`)
and outputs a clean Markdown summary to stdout + `artifacts/logs/live_test_summary.md`.

Usage:
  Linux VPS: .venv/bin/python scripts/analyze_logs.py
  Windows:   .\Python313\python.exe scripts/analyze_logs.py
"""

from collections import Counter
import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config


def main() -> None:
    log_dir = config.ARTIFACTS_DIR / "logs"
    jsonl_files = sorted(log_dir.glob("ips_events_*.jsonl")) if log_dir.exists() else []
    if not jsonl_files:
        print(f"[Info] No JSONL logs found in {log_dir} yet. Run daemon.py in --mode live first.")
        return

    records = []
    for fpath in jsonl_files:
        for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    if not records:
        print("[Info] Log files are empty.")
        return

    by_class = Counter(r.get("predicted_class", "UNKNOWN") for r in records)
    by_action = Counter(r.get("action", "UNKNOWN") for r in records)
    by_engine = Counter(r.get("engine", "UNKNOWN") for r in records)
    blocked_ips = Counter(
        r.get("src_ip") for r in records if r.get("action") in ("TEMP_DROP", "PERM_DROP")
    )
    low_conf = [r for r in records if r.get("action") == "MONITOR_LOW_CONF"]

    inf_ms = [float(r.get("inference_ms", 0.0)) for r in records if r.get("engine") == "1D-CNN"]
    tot_ms = [float(r.get("total_latency_ms", 0.0)) for r in records]
    block_ms = [
        float(r.get("total_latency_ms", 0.0))
        for r in records
        if r.get("action") in ("TEMP_DROP", "PERM_DROP")
    ]

    lines = [
        "# 실시간 VPS 방화벽 실측 테스트 로그 요약",
        "",
        f"- 분석 로그 파일: `{', '.join(p.name for p in jsonl_files)}`",
        f"- 기록 기간: `{records[0].get('ts')}` ~ `{records[-1].get('ts')}`",
        f"- 총 기록 이벤트: **{len(records):,}건** (1D-CNN: {by_engine.get('1D-CNN', 0):,} / HYBRID: {by_engine.get('HYBRID', 0):,})",
        "",
        "## 1. 처리 지연시간 (Latency 실측)",
        f"- 1D-CNN 순수 추론 지연: 평균 **{np.mean(inf_ms) if inf_ms else 0:.3f} ms** (중앙값 {np.median(inf_ms) if inf_ms else 0:.3f} ms, P95 {np.percentile(inf_ms, 95) if inf_ms else 0:.3f} ms)",
        f"- 전체 이벤트 처리 지연: 평균 **{np.mean(tot_ms):.3f} ms** (P95 {np.percentile(tot_ms, 95):.3f} ms, 최대 {np.max(tot_ms):.3f} ms)",
        f"- 공격 탐지→iptables 차단 지연: 평균 **{np.mean(block_ms) if block_ms else 0:.3f} ms** (총 {len(block_ms):,}회 트리거)",
        "",
        "## 2. 클래스별 탐지 건수",
    ]
    for cls, cnt in by_class.most_common():
        lines.append(f"- `{cls}`: {cnt:,}건")

    lines.append("")
    lines.append("## 3. 방화벽 조치별 건수")
    for act, cnt in by_action.most_common():
        lines.append(f"- `{act}`: {cnt:,}건")

    lines.append("")
    lines.append("## 4. 차단된 출발지 IP Top 10")
    if blocked_ips:
        for ip, cnt in blocked_ips.most_common(10):
            lines.append(f"- `{ip}`: {cnt}회 차단 트리거")
    else:
        lines.append("- 없음")

    lines.append("")
    lines.append(f"## 5. 임계치(0.85) 미만 관찰 처리 (오탐 방어: {len(low_conf)}건)")
    for r in low_conf[-10:]:
        lines.append(
            f"- [{r.get('ts')}] `{r.get('src_ip')}` -> `:{r.get('dst_port')}` ({r.get('protocol')}) "
            f"| {r.get('predicted_class')} ({float(r.get('confidence', 0))*100:.1f}%) | top2={r.get('top2_class')}"
        )

    report = "\n".join(lines) + "\n"
    print(report)
    out_path = log_dir / "live_test_summary.md"
    try:
        out_path.write_text(report, encoding="utf-8")
        print(f"[Saved] {out_path}")
    except PermissionError:
        fallback = Path("/tmp/live_test_summary.md") if Path("/tmp").exists() else (config.BASE_DIR / "live_test_summary.md")
        try:
            fallback.write_text(report, encoding="utf-8")
            print(f"[Saved] {fallback} (Note: {log_dir} is owned by root; run `sudo chown -R $USER:$USER {log_dir}` once)")
        except Exception:
            print(f"[Note] Printed above; run with `sudo` or `sudo chown -R $USER:$USER {log_dir}` to save file.")


if __name__ == "__main__":
    main()
