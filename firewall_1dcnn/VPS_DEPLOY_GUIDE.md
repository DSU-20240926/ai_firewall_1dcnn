# Ubuntu 24.04 Linux VPS 배포 및 안전 테스트 가이드

최소 사양 **Ubuntu 24.04 / RAM 1GB / 디스크 10GB** 환경에서 GPU·PyTorch 없이 **1D-CNN ONNX(`0.486 MB`) + Cross-Flow 하이브리드 실시간 방화벽**을 한 줄로 안전하게 구동하기 위한 절차입니다.

---

## 1. 최초 설치 (Ubuntu 24.04)

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip iptables libpcap-dev git

git clone <YOUR_REPO_URL>
cd <REPO_DIR>/firewall_1dcnn

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements-vps.txt

# PyTorch 없이 ONNX + 하이브리드 엔진 정상 동작 검증
.venv/bin/python tests/test_pipeline.py
```

---

## 2. 설정 파일 1회 작성 (매번 인자 입력 불필요!)

`ips_config.example.json`을 복사해 `ips_config.json`을 만듭니다 (`ips_config.json`은 `.gitignore`에 제외되어 있어 본인 IP가 Git에 올라가지 않습니다).

```bash
cp ips_config.example.json ips_config.json
nano ips_config.json
```

주요 항목만 본인 서버에 맞게 수정하세요:
* `"whitelist"`: 절대 차단되면 안 되는 공인 IP 목록 (예: `["내_집_IP"]`)
* `"ignore_ports"`: 커널 BPF 레벨에서 아예 스니핑 제외할 포트 (기본 `["udp:51820"]` → **WireGuard CPU 부하·오탐 0%**)
* `"live_iptables"`: `false`(감시 모드) / `true`(실제 `iptables` 차단)
* `"max_ttl"`: `120` (안전 타이머: 실차단 테스트 중 혹시 오탐이 나도 2분 뒤 자동 해제)
* `"cleanup_on_exit"`: `true` (`Ctrl+C`로 종료 시 이번 실행에서 넣은 `iptables` 규칙 전부 원상복구)
* `"docker_user"`: `true`로 두면 Docker `-p` 노출 포트(`DOCKER-USER` 체인)까지 동시 차단

---

## 3. 한 줄 실행 및 실전 차단 검증

### ① 감시 모드 (실차단 OFF)
```bash
sudo .venv/bin/python src/daemon.py --config ips_config.json
```

### ② 실제 `iptables` 자동 차단 테스트 (안전 타이머 120초 + 종료 시 원상복구)
```bash
sudo .venv/bin/python src/daemon.py --config ips_config.json --live-iptables
```

### ③ 별도 테스트 서버(공격자 역할)에서 통제된 공격 발사 & 차단 확인
```bash
# [공격 테스트 서버에서] 1) 포트스캔 -> 즉시 [ALERT][HYBRID] PortScan 탐지 & TEMP_DROP 차단
sudo nmap -sS -T4 -p 1-200 <대상_VPS_IP>

# [대상 VPS에서] 실제 커널 방화벽 차단 규칙 & 드롭 패킷 카운트 확인 (보고서 캡처!)
sudo iptables -L INPUT -n -v

# [공격 테스트 서버에서] 차단 직후 접속 실패(Timeout) 확인
curl -m 3 http://<대상_VPS_IP>
```

### ④ 실시간 SOC 관제 웹 대시보드 (SSH 터널링으로 안전하게 접속)
```bash
# [대상 VPS 터미널 2] 웹 대시보드 실행 (해제 버튼 클릭 시 실제 iptables 삭제 연동)
sudo IPS_LIVE_IPTABLES=1 .venv/bin/python -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000

# [내 PC PowerShell] SSH 포트포워딩 후 브라우저에서 http://127.0.0.1:8000 접속
ssh -L 8000:127.0.0.1:8000 <유저>@<대상_VPS_IP>
```

---

## 4. 비상 복구 명령어 (만약 잘못 차단된 IP가 있을 때)

```bash
sudo iptables -L INPUT -n --line-numbers
sudo iptables -D INPUT -s <잘못_차단된_IP> -j DROP
```
