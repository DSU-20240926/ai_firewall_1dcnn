# 1D-CNN 기반 비정상 트래픽 탐지 및 자동 차단 방화벽 (AI IPS)

> **프로젝트명:** 1D-CNN을 활용한 비정상 트래픽탐지 및 차단 방화벽 개발  
> **데이터셋:** CIC-IDS2017 (공식 8개 파일, 정제 후 2,497,944건, 52개 핵심 수치형 피처, 7개 클래스)  
> **핵심 스택:** PyTorch 1D-CNN, ONNX Runtime, Scapy 양방향 플로우 추출, Linux `iptables` 자동 차단, SQLite, FastAPI 웹 관제 대시보드

## 폴더 구조

```text
firewall_1dcnn/
├── config.py                   # 경로, 7개 클래스 매핑, 하이퍼파라미터, 차등 차단 정책
├── run_all.py                  # 전체 실험 원클릭 실행 (다운로드→전처리→학습→평가→IPS검증→도표생성)
├── src/
│   ├── download_data.py        # CIC-IDS2017 공식 8개 파일 자동 다운로드
│   ├── preprocess.py           # 5단계 전처리 (NaN/Inf·중복 제거 → 52피처 선정 → StandardScaler → 70/15/15)
│   ├── model.py                # Traffic1DCNN (제안 경량 3단계 1D-CNN) & BaselineMLP (비교 모델)
│   ├── train.py                # Exp1(1차) → Exp2(2차 개선) → BaselineMLP 학습 + ONNX 변환·벤치마크
│   ├── evaluate.py             # 100% 동일 데이터셋 7종 모델 비교 + 임계치(0.50~0.99) 민감도 분석
│   ├── flow_extractor.py       # 페이로드 비의존 양방향 5-Tuple 플로우 52-피처 실시간 추출기
│   ├── firewall_controller.py  # 공격 유형별 차등 방화벽 제어 (Linux iptables + Windows 안전 시뮬레이션 + TTL 자동해제)
│   ├── database.py             # SQLite 탐지·차단 이력 DB
│   ├── daemon.py               # 실시간 탐지 데몬 (--mode replay / --mode live)
│   ├── dashboard.py            # FastAPI 실시간 웹 관제 대시보드
│   └── generate_diagrams.py    # 보고서용 고해상도(300 DPI) 그림 12종 + 결과표 + HWP 수정 가이드 생성
├── tests/
│   └── test_pipeline.py        # 모델/플로우 추출/방화벽 정책·TTL/DB 자동화 테스트
└── artifacts/
    ├── models/                 # traffic_1dcnn.pth, traffic_1dcnn.onnx, exp1_initial_1dcnn.pth, baseline_mlp.pth, scaler.joblib
    ├── results/                # dataset_stats.json, training_history.json, evaluation_metrics.json, ips_benchmark.json, report_summary.md, hwp_edit_guide.md
    └── figures/                # fig00 ~ fig10 (보고서 삽입용 300 DPI PNG)
```

## 실행 방법

### 1. 전체 실험 일괄 실행
```powershell
.\.venv\Scripts\python.exe run_all.py
```

### 2. 실시간 웹 관제 대시보드 실행
```powershell
.\.venv\Scripts\python.exe -m uvicorn src.dashboard:app --host 127.0.0.1 --port 8000
```
브라우저에서 `http://127.0.0.1:8000` 접속 → **▶ 실시간 공격 시뮬레이션** 클릭 후 화면 캡처 가능.

### 3. 실제 리눅스 서버 `iptables` 연동 실행 (Linux root 환경)
```bash
sudo python3 src/daemon.py --mode live --iface eth0 --live-iptables
```
