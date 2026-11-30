r"""
Integrated Security Operations Center (SOC) Web Dashboard (FastAPI).
  - Windows: .\Python313\python.exe -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000
  - Linux VPS (monitor): .venv/bin/python -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000
  - Linux VPS (live unblock): sudo IPS_LIVE_IPTABLES=1 .venv/bin/python -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000
"""

import os
import sys
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from src.daemon import IPSDaemon
from src.database import FirewallDatabase
from src.firewall_controller import FirewallController


def _env_flag(name: str, default: bool = False) -> bool:
    val = os.environ.get(name, "").strip().lower()
    if not val:
        return default
    return val in ("1", "true", "yes", "on")


LIVE_IPTABLES_ENABLED = _env_flag("IPS_LIVE_IPTABLES", default=False)
DOCKER_USER_ENABLED = _env_flag("IPS_DOCKER_USER", default=False)

app = FastAPI(title="1D-CNN AI IPS Firewall SOC Dashboard", version="1.1.0")
db = FirewallDatabase(config.DB_PATH)
fw_ctrl = FirewallController(
    db,
    dry_run=(not LIVE_IPTABLES_ENABLED),
    also_docker_user=DOCKER_USER_ENABLED,
)
_sim_lock = threading.Lock()
_sim_running = False


def bind_runtime(live_db: FirewallDatabase, live_fw: FirewallController) -> None:
    """Attach an active IPSDaemon's DB & FirewallController so firewall + dashboard share one process."""
    global db, fw_ctrl
    old_fw = fw_ctrl
    db = live_db
    fw_ctrl = live_fw
    if old_fw is not None and old_fw is not live_fw:
        old_fw.shutdown(cleanup_rules=False)

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>1D-CNN AI 비정상 트래픽 탐지 및 자동 차단 방화벽 관제 대시보드</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
  :root {
    --bg: #0b1120; --card: #111a2e; --border: #1e2d4a;
    --text: #e2e8f0; --muted: #94a3b8;
    --accent: #38bdf8; --danger: #f43f5e; --warn: #f59e0b; --ok: #10b981;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Malgun Gothic', 'Segoe UI', sans-serif; background: var(--bg); color: var(--text); padding: 20px; }
  header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; padding-bottom: 14px; border-bottom: 1px solid var(--border); flex-wrap: wrap; gap: 12px; }
  .title h1 { font-size: 1.35rem; color: #fff; }
  .title p { font-size: 0.85rem; color: var(--muted); margin-top: 4px; }
  .actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
  .badge-live { background: rgba(16,185,129,0.18); color: var(--ok); border: 1px solid var(--ok); padding: 5px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; }
  .badge-warn { background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid var(--warn); padding: 5px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; }
  button { background: var(--accent); color: #06121f; border: none; padding: 8px 14px; border-radius: 8px; font-weight: 700; cursor: pointer; font-size: 0.85rem; }
  button:hover { opacity: 0.9; }
  button.btn-danger { background: rgba(244,63,94,0.18); color: #fda4af; border: 1px solid var(--danger); padding: 4px 10px; font-size: 0.78rem; }
  .grid-kpi { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px; }
  .kpi-label { font-size: 0.8rem; color: var(--muted); }
  .kpi-val { font-size: 1.8rem; font-weight: 800; margin-top: 6px; }
  .kpi-sub { font-size: 0.78rem; color: var(--muted); margin-top: 4px; }
  .grid-charts { display: grid; grid-template-columns: 1fr 1.4fr; gap: 16px; margin-bottom: 20px; }
  @media (max-width: 960px) { .grid-charts { grid-template-columns: 1fr; } }
  h2 { font-size: 1rem; margin-bottom: 12px; color: #f8fafc; }
  .table-wrap { overflow-x: auto; max-height: 360px; overflow-y: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 0.83rem; }
  th, td { padding: 9px 10px; text-align: left; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { color: var(--muted); position: sticky; top: 0; background: var(--card); font-weight: 600; }
  .pill { padding: 3px 8px; border-radius: 6px; font-size: 0.75rem; font-weight: 700; display: inline-block; }
  .p-BENIGN { background: rgba(16,185,129,0.15); color: #34d399; }
  .p-PortScan { background: rgba(245,158,11,0.18); color: #fbbf24; }
  .p-DoS, .p-DDoS, .p-Botnet { background: rgba(244,63,94,0.2); color: #fb7185; }
  .p-BruteForce, .p-WebAttack { background: rgba(168,85,247,0.2); color: #c084fc; }
  .cmd-code { font-family: Consolas, monospace; font-size: 0.76rem; color: #93c5fd; }
</style>
</head>
<body>
<header>
  <div class="title">
    <h1>🛡️ 1D-CNN 기반 실시간 비정상 트래픽 탐지 및 자동 차단 방화벽 관제</h1>
    <p>ONNX 1D-CNN (52 Flow Features · 7 Classes) + Policy-based Linux iptables IPS</p>
  </div>
  <div class="actions">
    <span class="badge-live" id="statusBadge">● IPS ACTIVE (Threshold ≥ 0.85)</span>
    <button id="simBtn" onclick="runSimulation()">▶ 리플레이 시뮬레이션 (150 Flows)</button>
    <button onclick="refreshAll()" style="background:#1e293b;color:#e2e8f0;border:1px solid #334155;">↻ 새로고침</button>
  </div>
</header>

<div class="grid-kpi">
  <div class="card">
    <div class="kpi-label">총 검사 플로우 (Inspected Flows)</div>
    <div class="kpi-val" id="kTotal">0</div>
    <div class="kpi-sub" id="kBenign">정상 허용: 0건</div>
  </div>
  <div class="card">
    <div class="kpi-label">탐지된 악성 공격 (Detected Attacks)</div>
    <div class="kpi-val" style="color:var(--danger)" id="kAttacks">0</div>
    <div class="kpi-sub">6대 공격 유형 실시간 식별</div>
  </div>
  <div class="card">
    <div class="kpi-label">활성 차단 IP (Active Firewall Blocks)</div>
    <div class="kpi-val" style="color:var(--warn)" id="kBlocks">0</div>
    <div class="kpi-sub" id="kPolicySplit">영구 차단: 0 · 일시(TTL): 0</div>
  </div>
  <div class="card">
    <div class="kpi-label">평균 탐지→차단 지연 (Latency)</div>
    <div class="kpi-val" style="color:var(--accent)" id="kLatency">0.00 ms</div>
    <div class="kpi-sub" id="kInfLatency">AI 순수 추론: 0.00 ms</div>
  </div>
</div>

<div class="grid-charts">
  <div class="card">
    <h2>공격 유형별 탐지 분포 (7-Class Distribution)</h2>
    <canvas id="classChart" height="210"></canvas>
  </div>
  <div class="card">
    <h2>실시간 차단 방화벽 규칙 목록 (Active iptables / Policy List)</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>차단 IP</th><th>공격 유형</th><th>확신도</th><th>정책</th><th>만료 시각</th><th>적용 커맨드</th><th>제어</th></tr>
        </thead>
        <tbody id="blockedTbody"></tbody>
      </table>
    </div>
  </div>
</div>

<div class="card">
  <h2>실시간 트래픽 탐지 로그 (Recent Detection Events)</h2>
  <div class="table-wrap">
    <table>
      <thead>
        <tr><th>발생 시각</th><th>출발지 IP</th><th>목적지</th><th>탐지 클래스</th><th>확신도 (Softmax)</th><th>조치</th><th>추론(ms)</th><th>전체지연(ms)</th></tr>
      </thead>
      <tbody id="eventsTbody"></tbody>
    </table>
  </div>
</div>

<script>
let classChart = null;
function esc(val) {
  return String(val ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
async function refreshAll() {
  const [sumRes, blkRes, evtRes] = await Promise.all([
    fetch('/api/summary'), fetch('/api/blocked'), fetch('/api/events?limit=40')
  ]);
  const summary = await sumRes.json();
  const blocked = await blkRes.json();
  const events = await evtRes.json();

  const badge = document.getElementById('statusBadge');
  if (summary.live_iptables) {
    badge.className = 'badge-live';
    badge.textContent = '● LIVE IPTABLES MODE (Threshold ≥ 0.85)';
  } else {
    badge.className = 'badge-warn';
    badge.textContent = '● MONITOR / DRY-RUN MODE (Threshold ≥ 0.85)';
  }
  const simBtn = document.getElementById('simBtn');
  if (simBtn && summary.replay_available === false) {
    simBtn.style.display = 'none';
  }

  document.getElementById('kTotal').textContent = summary.total_inspected.toLocaleString();
  document.getElementById('kBenign').textContent = `정상 허용: ${summary.benign_allowed.toLocaleString()}건`;
  document.getElementById('kAttacks').textContent = summary.attacks_detected.toLocaleString();
  document.getElementById('kBlocks').textContent = summary.active_blocks.toLocaleString();
  document.getElementById('kPolicySplit').textContent = `영구 차단: ${summary.permanent_blocks} · 일시(TTL): ${summary.temporary_blocks}`;
  document.getElementById('kLatency').textContent = `${summary.avg_total_latency_ms.toFixed(3)} ms`;
  document.getElementById('kInfLatency').textContent = `AI 순수 추론: ${summary.avg_inference_ms.toFixed(3)} ms`;

  const labels = Object.keys(summary.class_counts);
  const values = Object.values(summary.class_counts);
  const colorMap = { BENIGN:'#10b981', DoS:'#f43f5e', DDoS:'#e11d48', PortScan:'#f59e0b', BruteForce:'#a855f7', WebAttack:'#ec4899', Botnet:'#06b6d4' };
  const colors = labels.map(l => colorMap[l] || '#38bdf8');
  if (!classChart) {
    classChart = new Chart(document.getElementById('classChart'), {
      type: 'bar',
      data: { labels, datasets: [{ label: '탐지 건수', data: values, backgroundColor: colors, borderRadius: 6 }] },
      options: { responsive: true, plugins: { legend: { display: false } }, scales: { x: { ticks: { color: '#cbd5e1' }, grid: { color: '#1e293b' } }, y: { ticks: { color: '#cbd5e1' }, grid: { color: '#1e293b' } } } }
    });
  } else {
    classChart.data.labels = labels; classChart.data.datasets[0].data = values; classChart.data.datasets[0].backgroundColor = colors; classChart.update();
  }

  document.getElementById('blockedTbody').innerHTML = blocked.map(b => `
    <tr>
      <td><strong>${esc(b.ip)}</strong></td>
      <td><span class="pill p-${esc(b.attack_type)}">${esc(b.attack_type)}</span></td>
      <td>${(b.confidence * 100).toFixed(2)}%</td>
      <td>${b.policy === 'PERM_DROP' ? '🔴 영구차단' : '🟡 일시차단(TTL)'}</td>
      <td>${esc(b.expires_at)}</td>
      <td class="cmd-code">${esc(b.firewall_cmd)}</td>
      <td><button class="btn-danger" onclick="unblockIp('${encodeURIComponent(b.ip).replace(/'/g, '%27')}')">해제</button></td>
    </tr>
  `).join('') || '<tr><td colspan="7" style="color:#64748b;text-align:center;">활성 차단 IP 없음</td></tr>';

  document.getElementById('eventsTbody').innerHTML = events.map(e => `
    <tr>
      <td>${esc(e.timestamp)}</td><td>${esc(e.src_ip)}</td><td>${esc(e.dst_ip)}:${esc(e.dst_port)} (${esc(e.protocol)})</td>
      <td><span class="pill p-${esc(e.predicted_class)}">${esc(e.predicted_class)}</span></td>
      <td>${(e.confidence * 100).toFixed(2)}%</td><td>${esc(e.action)}</td>
      <td>${Number(e.inference_ms).toFixed(3)}</td><td>${Number(e.total_latency_ms).toFixed(3)}</td>
    </tr>
  `).join('') || '<tr><td colspan="8" style="color:#64748b;text-align:center;">수집된 이벤트 없음</td></tr>';
}
async function unblockIp(encodedIp) {
  await fetch(`/api/unblock/${encodedIp}`, { method: 'POST' });
  refreshAll();
}
async function runSimulation() {
  const res = await fetch('/api/simulate', { method: 'POST' });
  const data = await res.json();
  if (data.status === 'unavailable') {
    alert(data.detail);
    return;
  }
  document.getElementById('statusBadge').textContent = '● SIMULATING TRAFFIC...';
  setTimeout(refreshAll, 600);
  setTimeout(refreshAll, 3000);
}
refreshAll(); setInterval(refreshAll, 2500);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return DASHBOARD_HTML


@app.get("/api/summary")
def api_summary():
    summary = db.get_summary()
    summary["live_iptables"] = not fw_ctrl.dry_run
    summary["threshold"] = fw_ctrl.confidence_threshold
    summary["replay_available"] = (config.DATA_PROCESSED_DIR / "X_test_raw.npy").exists()
    return summary


@app.get("/api/events")
def api_events(limit: int = 50):
    return db.get_recent_events(limit=min(limit, 200))


@app.get("/api/blocked")
def api_blocked(active_only: bool = True):
    return db.get_blocked_ips(active_only=active_only, limit=100)


@app.post("/api/unblock/{ip}")
def api_unblock(ip: str):
    try:
        return fw_ctrl.unblock_ip(ip, reason="ADMIN_MANUAL_UNBLOCK")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/simulate")
def api_simulate():
    if not (config.DATA_PROCESSED_DIR / "X_test_raw.npy").exists():
        return {
            "status": "unavailable",
            "detail": "리플레이 테스트 데이터셋(X_test_raw.npy)이 현재 서버에 없습니다. VPS에서는 live 모드로 동작합니다.",
        }

    global _sim_running
    with _sim_lock:
        if _sim_running:
            return {"status": "already_running"}
        _sim_running = True

    def _worker():
        global _sim_running
        try:
            daemon = IPSDaemon(backend="onnx", dry_run=True)
            daemon.run_replay_benchmark(num_flows=150, reset_db=False, delay_sec=0.015)
            daemon.firewall.shutdown()
        finally:
            with _sim_lock:
                _sim_running = False

    threading.Thread(target=_worker, daemon=True).start()
    return {"status": "started", "flows": 150}
