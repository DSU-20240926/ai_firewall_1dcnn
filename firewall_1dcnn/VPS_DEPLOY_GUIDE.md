# Ubuntu 24.04 Linux VPS 배포 및 안전 테스트 가이드

최소 사양 **Ubuntu 24.04 / RAM 1GB / 디스크 10GB** 환경에서 GPU·PyTorch 없이 초경량 ONNX 1D-CNN 방화벽(`traffic_1dcnn.onnx`, `0.486 MB`)을 안전하게 구동하기 위한 절차입니다.

---

## 0. 배포 전 필수 주의사항 (운영 중인 서비스가 있는 VPS)

> **중요:** `ssh`, `nginx`, `docker`, `smb`, `dns`, `smtp/imap/pop`, `proxy`, `sip` 등이 운영 중인 실서비스 서버에 처음부터 `--live-iptables`를 켜면, 2017년 CIC-IDS2017 기준과 다른 최신 정상 트래픽(DNS/SIP/메일/프록시 등)이 오탐 차단될 수 있습니다.
> **반드시 테스트용 VPS(또는 덜 중요한 VPS)에서 아래 1단계 → 2단계 → 3단계 순서로 검증하세요.**

---

## 1. VPS 설치 (Ubuntu 24.04)

```bash
# 1) 필수 시스템 패키지 설치
sudo apt update
sudo apt install -y python3-venv python3-pip iptables libpcap-dev git

# 2) Git 클론 후 폴더 이동
git clone <YOUR_REPO_URL>
cd <REPO_DIR>/firewall_1dcnn

# 3) 가벼운 가상환경 생성 및 VPS 전용 패키지 설치 (PyTorch 없음, 약 150~200MB)
python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements-vps.txt

# 4) (권장) 기본 유닛테스트로 환경 정상 여부 확인
.venv/bin/python tests/test_pipeline.py
```

---

## 2. 단계별 안전 실행 절차

### 1단계: 감시 전용 모드 (차단 OFF — 실서비스 트래픽 오탐 점검)
실제 `iptables` 차단은 절대 실행하지 않고, 어떤 트래픽이 탐지되는지만 확인합니다.

```bash
sudo .venv/bin/python src/daemon.py \
  --mode live \
  --whitelist <내_집_또는_학교_공인IP> \
  --verbose
```

* 시작 시 콘솔에 **자동 감지된 WAN 인터페이스(`eth0`/`ens3` 등)**와 **자동 보호 화이트리스트(VPS 본인 IP, SSH 접속 IP, 게이트웨이, DNS, Docker `172.16.0.0/12`)**가 출력됩니다.
* 출력된 `Auto-Protected SSH IPs`에 **본인 IP가 제대로 들어있는지 반드시 눈으로 확인**하세요.

### 2단계: 안전 타이머가 걸린 실차단 테스트 (`--max-ttl 120 --cleanup-on-exit`)
혹시 오탐이 발생하더라도 **최대 120초 뒤 자동 해제**되고, `Ctrl+C`로 종료하면 **이번에 추가한 규칙만 전부 깔끔하게 원상복구**되는 가장 안전한 실차단 테스트입니다.

```bash
sudo .venv/bin/python src/daemon.py \
  --mode live \
  --live-iptables \
  --max-ttl 120 \
  --cleanup-on-exit \
  --whitelist <내_집_또는_학교_공인IP>
```

* **Docker 컨테이너 포트(`-p 80:80` 등)까지 차단 테스트하려면** `--docker-user` 옵션을 추가하세요.
* **SMB/내부 사설망(`10.0.0.0/8`, `192.168.0.0/16`)도 보호하려면** `--whitelist-private` 옵션을 추가하세요.

### 3단계: 결과보고서용 실증 공격 테스트 (별도 테스트 IP에서 실행)
본인 관리 IP(화이트리스트)가 아닌 **다른 VPS나 모바일 테더링 등 별도 공인 IP**에서 아래 명령으로 통제된 테스트를 수행합니다.

```bash
# [테스트 공격 측 IP에서] 1) 포트 스캔 (PortScan -> TEMP_DROP)
nmap -sS -p 1-200 <대상_VPS_IP>

# [대상 VPS에서] 실제 커널 방화벽 차단 규칙 & 드롭 패킷 카운트 확인 (보고서 캡처!)
sudo iptables -L INPUT -n -v
```

### 4단계: 실시간 SOC 관제 웹 대시보드 띄우기 (SSH 터널링으로 안전하게 접속)
대시보드는 외부에 직접 열지 않고 `127.0.0.1:8000`으로만 띄운 뒤 SSH 터널로 내 PC 브라우저에서 봅니다.

```bash
# [VPS 터미널 2] 대시보드 실행 (웹 UI에서 [해제] 누르면 실제 iptables도 삭제)
sudo IPS_LIVE_IPTABLES=1 .venv/bin/python -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000

# [내 윈도우 PC PowerShell] SSH 포트포워딩 연결 후 브라우저에서 http://127.0.0.1:8000 접속
ssh -L 8000:127.0.0.1:8000 <유저>@<대상_VPS_IP>
```

---

## 3. 비상 복구 명령어 (만약 잘못 차단된 IP가 있을 때)

```bash
# 현재 INPUT 체인 규칙 및 줄번호 확인
sudo iptables -L INPUT -n --line-numbers

# 특정 IP 차단 규칙만 즉시 삭제
sudo iptables -D INPUT -s <잘못_차단된_IP> -j DROP

# (Docker --docker-user 사용 시) DOCKER-USER 체인 확인 및 삭제
sudo iptables -L DOCKER-USER -n --line-numbers
sudo iptables -D DOCKER-USER -s <잘못_차단된_IP> -j DROP
```
