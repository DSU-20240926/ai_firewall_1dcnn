# Ubuntu 24.04+ Linux VPS 배포, 24시간 상시 운영(`systemd`) 및 로그 분석 가이드

최소 사양 **Ubuntu 24.04+ / RAM 1GB / 디스크 10GB** 환경에서 GPU·PyTorch 없이 **1D-CNN ONNX(`0.486 MB`) + Cross-Flow 하이브리드 방화벽 + SOC 웹 관제 대시보드**를 **단일 명령어(단일 프로세스)**로 동시 구동하고 24시간 로그를 축적하는 가이드입니다.

---

## 1. 최초 설치 (Ubuntu VPS)

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip iptables libpcap-dev git

git clone <YOUR_REPO_URL>
cd <REPO_DIR>/firewall_1dcnn

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements-vps.txt

# PyTorch 없이 ONNX + 하이브리드 + 로거 + 내장 대시보드 검증
.venv/bin/python tests/test_pipeline.py
```

---

## 2. 설정 파일 1회 작성 (`ips_config.json`)

```bash
cp ips_config.example.json ips_config.json
vim ips_config.json
```

**24시간 상시 운영 전 필수 확인 항목** (`ips_config.json`은 `.gitignore`에 제외됨):
* `"whitelist"`: **본인 집/관리자 공인 IP를 반드시 넣으세요!** (예: `["58.228.10.20"]` — 재부팅 직후 SSH 접속이 없는 상태에서도 본인 IP를 영구 보호)
* `"auto_whitelist_lan"`: `true`로 두면 OS 네트워크 카드에 연결된 **실제 LAN 서브넷(예: `124.58.110.0/24`, `192.168.x.x/24`, `10.x.x.x/24`) + 표준 사설 대역(`10/8`, `172.16/12`, `192.168/16`, `169.254/16`)을 자동 감지해 화이트리스트 등록** (`false`로 끌 수 있음)
* `"ignore_ports"`: `["udp:51820"]` (WireGuard 커널 BPF 제외 → CPU 부하·오탐 0%)
* `"live_iptables"`: `true` (실제 `iptables` 차단)
* `"with_dashboard"`: `true` (방화벽과 웹 대시보드 `127.0.0.1:8000`을 **한 프로세스로 동시 실행**)
* `"dashboard_user"` / `"dashboard_password"`: Nginx HTTPS 외부 도메인 연동 시 **반드시 비밀번호 설정!** (`"dashboard_user": ""`로 비워두면 **비밀번호만 묻는 모드**, `"admin"` 등으로 넣으면 **ID+PW 모드**)
* `"record_benign"`: `true` (실서버 정상 52-피처 벡터를 최대 30,000건까지 자동 수집 → 추후 Exp3 미세조정용)
* `"max_ttl"`: 테스트/관찰 기간에는 `120`(2분 자동 해제) 또는 `300`, 완전 실전 운영 시 `null`

---

## 3. 단일 명령어 실행 (방화벽 + 웹 대시보드 동시 구동!)

### 방법 A: 24시간 백그라운드 상시 실행 (`systemd` — 강력 추천!)
*(주의: 이전에 따로 켜둔 `uvicorn`이나 `daemon.py` 터미널이 있다면 먼저 `Ctrl+C`로 끄고 설치하세요.)*

```bash
sudo bash scripts/install_systemd.sh
```

설치 후 관리 명령어:
```bash
sudo systemctl status ai-firewall      # 실행 상태 확인
sudo journalctl -u ai-firewall -f      # 실시간 로그 보기 (Ctrl+C로 빠져나와도 방화벽 계속 실행!)
sudo systemctl restart ai-firewall     # ips_config.json 수정 후 재시작
sudo systemctl stop ai-firewall        # 일시 정지
sudo bash scripts/install_systemd.sh --uninstall   # 서비스 완전 삭제
```

### 방법 B: 포그라운드(직접 켜고 끄기) 한 줄 실행
```bash
sudo bash scripts/start_vps.sh
```
*(방화벽과 `http://127.0.0.1:8000` 대시보드가 한 번에 켜지고, `Ctrl+C`로 한 번에 꺼집니다.)*

---

## 4. 웹 대시보드 보기 (SSH 터널링 — 서버에 별도 명령 불필요!)

`systemd`가 이미 대시보드를 `127.0.0.1:8000`에 띄워둔 상태이므로, **윈도우 PowerShell에서 SSH 터널만 연결**하면 바로 브라우저로 접속됩니다:

```powershell
ssh -i aodd.key -L 8000:127.0.0.1:8000 ubuntu@<VPS_IP>
```
→ 윈도우 브라우저에서 **`http://127.0.0.1:8000`** 접속!

---

## 5. 축적 로그 경로 & 1초 통계 리포트

`systemd`로 며칠간 돌려두면 아래 경로에 자동 축적됩니다 (14일 자동 정리, 정상 벡터 최대 3만 건 제한으로 디스크 안전):
* 일별 전체 JSONL: `firewall_1dcnn/artifacts/logs/ips_events_YYYY-MM-DD.jsonl`
* 경보 전용 로그: `firewall_1dcnn/artifacts/logs/ips_alerts.log`
* 정상 52-피처 벡터: `firewall_1dcnn/artifacts/logs/vps_benign_samples.jsonl`

언제든 아래 1줄로 발표·분석용 요약표 생성:
```bash
.venv/bin/python scripts/analyze_logs.py
```
