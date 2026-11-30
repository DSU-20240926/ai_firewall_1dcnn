# Ubuntu 24.04+ Linux VPS 배포, 로그 분석 및 실전 운영 가이드

최소 사양 **Ubuntu 24.04+ / RAM 1GB / 디스크 10GB** 환경에서 GPU·PyTorch 없이 **1D-CNN ONNX(`0.486 MB`) + Cross-Flow 하이브리드 실시간 방화벽**을 한 줄로 안전하게 구동하고 실측 로그를 축적하는 가이드입니다.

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

# PyTorch 없이 ONNX + 하이브리드(TCP/UDP DNS 반사 포함) + 로거 검증
.venv/bin/python tests/test_pipeline.py
```

---

## 2. 설정 파일 1회 작성 (`ips_config.json`)

```bash
cp ips_config.example.json ips_config.json
nano ips_config.json
```

주요 설정 항목 (`ips_config.json`은 `.gitignore`에 제외되어 Git에 올라가지 않음):
* `"whitelist"`: 절대 차단되면 안 되는 공인 IP (본인 집·타 VPS IP)
* `"ignore_ports"`: 커널 BPF 제외 포트 (기본 `["udp:51820"]` → **WireGuard CPU 부하·오탐 0%**)
* `"dns_udp_pkts"`: DNS 반사/증폭(53/UDP) 차단 임계치 (기본 `50` 패킷 / 5초)
* `"udp_flood_pkts"`: 일반 UDP Flood 차단 임계치 (기본 `200` 패킷 / 5초)
* `"max_ttl"`: 테스트 중 `120` (2분 자동 해제), 실서비스 운영 시 `null` (PortScan 300초 / 고위험 영구차단)
* `"record_benign"`: `true`로 켜면 실제 VPS 정상 52-피처 벡터를 `artifacts/logs/vps_benign_samples.jsonl`에 축적 (추후 Exp3 미세조정에 바로 사용 가능!)

---

## 3. 한 줄 실행 & 로그 축적 경로

```bash
# 실제 iptables 차단 ON (한 줄 실행)
sudo .venv/bin/python src/daemon.py --config ips_config.json --live-iptables
```

### 📂 자동 축적되는 실측 로그 파일 경로 (Git 자동 제외)
* **실시간 SQLite DB (대시보드 연동):** `firewall_1dcnn/artifacts/firewall_events.db`
* **일별 전체 탐지 JSONL (분석·통계용):** `firewall_1dcnn/artifacts/logs/ips_events_YYYY-MM-DD.jsonl`
* **공격 경보 전용 텍스트 로그 (발표·복붙용):** `firewall_1dcnn/artifacts/logs/ips_alerts.log`
* **실서버 정상 52-피처 벡터 (`--record-benign` 시):** `firewall_1dcnn/artifacts/logs/vps_benign_samples.jsonl`

### 📊 축적된 로그 1초 요약 리포트 뽑기
```bash
.venv/bin/python scripts/analyze_logs.py
# -> 콘솔 출력 + artifacts/logs/live_test_summary.md 자동 생성!
```

---

## 4. 웹 관제 대시보드 (SSH 터널링)

```bash
# [내 PC PowerShell] SSH 터널 접속
ssh -L 8000:127.0.0.1:8000 ubuntu@<VPS_IP>

# [열린 VPS 터미널에서 바로 실행]
cd ~/ai_firewall_1dcnn/firewall_1dcnn
sudo IPS_LIVE_IPTABLES=1 .venv/bin/python -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000
# -> 윈도우 브라우저에서 http://127.0.0.1:8000 접속
```

---

## 5. Exp3 다중 데이터셋 확장 학습 (윈도우 GPU PC)

`CIC-IDS2017 + CSE-CIC-IDS2018 + CIC-DDoS2019 (DrDoS_DNS 포함)` + 선택적 `ns3` 실서버 정상 트래픽 통합 학습:

```powershell
cd B:\filebrowser\data\DSU\3학년\2학기\인공지능응용\firewall_1dcnn

# 1) 다중 데이터셋 통합 학습 & 성능 게이트 통과 시 자동 Exp2 백업 후 활성화
.\Python313\python.exe src/train_multidataset.py --activate

# 2) (선택) ns3에서 수집한 vps_benign_samples.jsonl까지 함께 적응 학습
.\Python313\python.exe src/train_multidataset.py --vps-benign-jsonl artifacts/logs/vps_benign_samples.jsonl --activate
```
