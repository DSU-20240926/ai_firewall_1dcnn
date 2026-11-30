r"""
Integrated Security Operations Center (SOC) Web Dashboard (FastAPI).
Supports:
  - Embedded mode inside `src/daemon.py --with-dashboard` (single process, shared firewall state)
  - Standalone mode via `uvicorn src.dashboard:app --host 127.0.0.1 --port 8000`
  - Built-in Authentication (ID+PW or Password-only) with HMAC-SHA256 signed HttpOnly cookies,
    full API/Swagger 401 protection, and per-IP login brute-force rate limiting (429).
"""

import base64
from collections import deque
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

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

# Auth runtime state (configured via ips_config.json or IPS_DASHBOARD_USER / IPS_DASHBOARD_PASSWORD)
_AUTH_USER: str = os.environ.get("IPS_DASHBOARD_USER", "admin").strip()
_AUTH_PASSWORD: str = os.environ.get("IPS_DASHBOARD_PASSWORD", "")
_SESSION_SECRET: bytes = secrets.token_bytes(32)
_SESSION_TTL_SEC: int = 12 * 3600
_COOKIE_NAME: str = "ips_soc_session"

# Login brute-force protection (max 8 failed attempts per 300s per client IP)
_AUTH_FAIL_LOCK = threading.Lock()
_AUTH_FAILS: dict[str, deque[float]] = {}
_AUTH_MAX_FAILS = 8
_AUTH_WINDOW_SEC = 300.0


def configure_auth(username: str | None = "admin", password: str | None = "") -> None:
    """Configure dashboard authentication. Empty password disables auth (localhost-only mode)."""
    global _AUTH_USER, _AUTH_PASSWORD
    _AUTH_USER = (username or "").strip()
    _AUTH_PASSWORD = str(password or "")


def is_auth_enabled() -> bool:
    return bool(_AUTH_PASSWORD)


def _client_ip(request: Request) -> str:
    real_ip = request.headers.get("x-real-ip", "").strip()
    if real_ip:
        return real_ip
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _is_https_request(request: Request) -> bool:
    proto = request.headers.get("x-forwarded-proto", "").strip().lower()
    if proto:
        return proto == "https"
    return request.url.scheme == "https"


def _create_session_token(user_label: str) -> str:
    exp = int(time.time()) + _SESSION_TTL_SEC
    payload = f"{user_label}|{exp}".encode("utf-8")
    sig = hmac.new(_SESSION_SECRET, payload, hashlib.sha256).hexdigest()
    raw = f"{user_label}|{exp}|{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _verify_session_token(token: str | None) -> bool:
    if not token:
        return False
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
        parts = raw.rsplit("|", 2)
        if len(parts) != 3:
            return False
        user_label, exp_str, sig = parts
        if int(exp_str) < int(time.time()):
            return False
        expected_sig = hmac.new(_SESSION_SECRET, f"{user_label}|{exp_str}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected_sig)
    except Exception:
        return False


def _verify_basic_header(auth_header: str | None) -> bool:
    if not auth_header or not auth_header.lower().startswith("basic "):
        return False
    try:
        decoded = base64.b64decode(auth_header.split(" ", 1)[1].strip()).decode("utf-8")
        if ":" not in decoded:
            return False
        u, p = decoded.split(":", 1)
        user_ok = (not _AUTH_USER) or secrets.compare_digest(u.strip(), _AUTH_USER)
        pass_ok = secrets.compare_digest(p, _AUTH_PASSWORD)
        return user_ok and pass_ok
    except Exception:
        return False


def _check_rate_limited(ip: str) -> bool:
    now = time.time()
    with _AUTH_FAIL_LOCK:
        dq = _AUTH_FAILS.get(ip)
        if not dq:
            return False
        cutoff = now - _AUTH_WINDOW_SEC
        while dq and dq[0] < cutoff:
            dq.popleft()
        return len(dq) >= _AUTH_MAX_FAILS


def _record_auth_fail(ip: str) -> None:
    now = time.time()
    with _AUTH_FAIL_LOCK:
        if len(_AUTH_FAILS) > 2000:
            _AUTH_FAILS.clear()
        dq = _AUTH_FAILS.setdefault(ip, deque())
        dq.append(now)


def _clear_auth_fails(ip: str) -> None:
    with _AUTH_FAIL_LOCK:
        _AUTH_FAILS.pop(ip, None)


def _is_request_authenticated(request: Request) -> bool:
    if not is_auth_enabled():
        return True
    if _verify_session_token(request.cookies.get(_COOKIE_NAME)):
        return True
    if _verify_basic_header(request.headers.get("authorization")):
        return True
    return False


app = FastAPI(title="1D-CNN AI IPS Firewall SOC Dashboard", version="1.2.0")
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


def _render_login_html() -> str:
    need_user = bool(_AUTH_USER)
    user_field = (
        '<div class="field"><label for="username">아이디 (ID)</label>'
        '<input id="username" name="username" type="text" autocomplete="username" placeholder="admin" required autofocus /></div>'
        if need_user
        else ""
    )
    pw_autofocus = "" if need_user else "autofocus"
    return f"""<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>로그인 — 1D-CNN AI IPS 관제 대시보드</title>
<style>
  :root {{ --bg:#0b1120; --card:#111a2e; --border:#1e2d4a; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --danger:#f43f5e; }}
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{ font-family:'Malgun Gothic','Segoe UI',sans-serif; background:var(--bg); color:var(--text); min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px; }}
  .box {{ width:100%; max-width:390px; background:var(--card); border:1px solid var(--border); border-radius:16px; padding:28px 26px; box-shadow:0 20px 50px rgba(0,0,0,0.45); }}
  .head {{ text-align:center; margin-bottom:22px; }}
  .head h1 {{ font-size:1.25rem; color:#fff; }}
  .head p {{ font-size:0.82rem; color:var(--muted); margin-top:6px; }}
  .field {{ margin-bottom:14px; }}
  label {{ display:block; font-size:0.8rem; color:var(--muted); margin-bottom:6px; }}
  input {{ width:100%; background:#0b1325; border:1px solid #263859; color:#fff; padding:11px 12px; border-radius:9px; font-size:0.95rem; outline:none; }}
  input:focus {{ border-color:var(--accent); }}
  button {{ width:100%; margin-top:6px; background:var(--accent); color:#06121f; border:none; padding:11px; border-radius:9px; font-weight:800; font-size:0.95rem; cursor:pointer; }}
  button:hover {{ opacity:0.92; }}
  .err {{ margin-top:12px; color:#fda4af; font-size:0.82rem; text-align:center; min-height:1.1em; }}
</style>
</head>
<body>
<div class="box">
  <div class="head">
    <h1>🛡️ AI IPS 방화벽 관제 로그인</h1>
    <p>관리자 인증 후 실시간 탐지 및 차단 제어에 접근할 수 있습니다.</p>
  </div>
  <form id="loginForm">
    {user_field}
    <div class="field">
      <label for="password">비밀번호 (Password)</label>
      <input id="password" name="password" type="password" autocomplete="current-password" placeholder="비밀번호 입력" required {pw_autofocus} />
    </div>
    <button type="submit" id="submitBtn">로그인</button>
    <div class="err" id="errMsg"></div>
  </form>
</div>
<script>
document.getElementById('loginForm').addEventListener('submit', async (e) => {{
  e.preventDefault();
  const btn = document.getElementById('submitBtn');
  const err = document.getElementById('errMsg');
  err.textContent = '';
  btn.disabled = true;
  const userEl = document.getElementById('username');
  const payload = {{
    username: userEl ? userEl.value : '',
    password: document.getElementById('password').value
  }};
  try {{
    const res = await fetch('/api/login', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(payload)
    }});
    if (res.ok) {{
      window.location.href = '/';
      return;
    }}
    const data = await res.json().catch(() => ({{}}));
    err.textContent = data.detail || '인증에 실패했습니다.';
  }} catch (ex) {{
    err.textContent = '서버 연결 오류가 발생했습니다.';
  }} finally {{
    btn.disabled = false;
  }}
}});
</script>
</body>
</html>
"""


@app.middleware("http")
async def auth_guard_middleware(request: Request, call_next):
    path = request.url.path
    if not is_auth_enabled() or path in ("/api/login", "/api/logout"):
        return await call_next(request)
    if _is_request_authenticated(request):
        return await call_next(request)
    if path == "/":
        return HTMLResponse(_render_login_html(), status_code=200)
    return JSONResponse({"detail": "Authentication required"}, status_code=401)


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
  button.btn-ghost { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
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
    <p>ONNX 1D-CNN (52 Flow Features · 7 Classes) + Hybrid Cross-Flow Linux iptables IPS</p>
  </div>
  <div class="actions">
    <span class="badge-live" id="statusBadge">● IPS ACTIVE</span>
    <button id="simBtn" onclick="runSimulation()">▶ 리플레이 시뮬레이션 (150 Flows)</button>
    <button class="btn-ghost" onclick="refreshAll()">↻ 새로고침</button>
    <button class="btn-ghost" id="logoutBtn" style="display:none;" onclick="doLogout()">🔒 로그아웃</button>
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
  if (sumRes.status === 401 || blkRes.status === 401 || evtRes.status === 401) {
    window.location.href = '/';
    return;
  }
  const summary = await sumRes.json();
  const blocked = await blkRes.json();
  const events = await evtRes.json();

  const th = Number(summary.threshold ?? 0.85).toFixed(2);
  const badge = document.getElementById('statusBadge');
  if (summary.live_iptables) {
    badge.className = 'badge-live';
    badge.textContent = `● LIVE IPTABLES MODE (Threshold ≥ ${th})`;
  } else {
    badge.className = 'badge-warn';
    badge.textContent = `● MONITOR / DRY-RUN MODE (Threshold ≥ ${th})`;
  }
  const simBtn = document.getElementById('simBtn');
  if (simBtn && summary.replay_available === false) {
    simBtn.style.display = 'none';
  }
  const logoutBtn = document.getElementById('logoutBtn');
  if (logoutBtn && summary.auth_enabled) {
    logoutBtn.style.display = 'inline-block';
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
  const res = await fetch(`/api/unblock/${encodedIp}`, { method: 'POST' });
  if (res.status === 401) { window.location.href = '/'; return; }
  refreshAll();
}
async function doLogout() {
  await fetch('/api/logout', { method: 'POST' });
  window.location.href = '/';
}
async function runSimulation() {
  const res = await fetch('/api/simulate', { method: 'POST' });
  if (res.status === 401) { window.location.href = '/'; return; }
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


@app.post("/api/login")
async def api_login(request: Request):
    if not is_auth_enabled():
        return {"ok": True}

    ip = _client_ip(request)
    if _check_rate_limited(ip):
        raise HTTPException(status_code=429, detail="로그인 시도가 너무 많습니다. 5분 후 다시 시도하세요.")

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="잘못된 요청 형식입니다.")

    username = str(body.get("username", "")).strip()
    password = str(body.get("password", ""))

    user_ok = (not _AUTH_USER) or secrets.compare_digest(username, _AUTH_USER)
    pass_ok = secrets.compare_digest(password, _AUTH_PASSWORD)
    if not (user_ok and pass_ok):
        _record_auth_fail(ip)
        raise HTTPException(status_code=401, detail="아이디 또는 비밀번호가 올바르지 않습니다.")

    _clear_auth_fails(ip)
    token = _create_session_token(_AUTH_USER or "admin")
    resp = JSONResponse({"ok": True})
    resp.set_cookie(
        key=_COOKIE_NAME,
        value=token,
        max_age=_SESSION_TTL_SEC,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    return resp


@app.post("/api/logout")
def api_logout():
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(key=_COOKIE_NAME, path="/")
    return resp


@app.get("/", response_class=HTMLResponse)
def index():
    return DASHBOARD_HTML


@app.get("/api/summary")
def api_summary():
    summary = db.get_summary()
    summary["live_iptables"] = not fw_ctrl.dry_run
    summary["threshold"] = fw_ctrl.confidence_threshold
    summary["auth_enabled"] = is_auth_enabled()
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
