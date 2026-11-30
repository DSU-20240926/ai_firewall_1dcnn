# 한글(HWP) 결과보고서 수정 가이드 (교수님 1차 수정 + 10주차 녹음 피드백 100% 반영)

> 본 문서의 모든 외부 통계는 공식 보고서(Cloudflare, KISA)와 학술 논문(Sharafaldin 2018, Vinayakumar 2019, Halbouni 2022)에서 검증된 수치이며, 모든 실험 결과는 본 프로젝트 코드(`firewall_1dcnn`)로 실제 실행·저장된 실측 데이터입니다.
> **교수님 공통 주의사항:** 모든 표와 그림의 **위/아래에 반드시 해설 문장**을 함께 넣으세요 (표/그림만 단독 배치 금지).

---

## [1장] 개발과제의 필요성 (p.1~2 수정)

### 1)-가. 소규모 서버 및 엣지 네트워크를 겨냥한 자동화 공격의 급증
- **수정 위치:** 기존 3개 불릿 아래 빨간 글씨(`정량적인 데이터를 통해 그래프로 분석하여 서술해야함`)를 삭제하고 아래 그림과 본문을 삽입하세요.
- **삽입 그림:** `artifacts/figures/fig00_attack_trends_2023_2025.png` (캡션: `<그림 1> 최근 3년간(2023~2025) 글로벌 DDoS 완화 공격 건수 및 국내 민간 사이버 침해사고 신고 추이`)
- **복사·붙여넣기 본문:**
  > 글로벌 네트워크 보안 기업 Cloudflare의 연간·분기별 DDoS 위협 보고서(2023~2025)에 따르면, Cloudflare가 자동 완화한 전 세계 DDoS 공격 건수는 2023년 **1,400만 건**에서 2024년 **2,130만 건**(전년 대비 +52.1%)으로 늘어난 데 이어, 2025년에는 **4,710만 건**(전년 대비 +121.1%, 2023년 대비 **+236.4%**)으로 급증하였다. 특히 2025년 전체 공격 중 IoT 봇넷 등이 주도한 네트워크 계층(L3/4) 공격이 3,440만 건에 달했으며, 시간당 평균 5,376건의 공격이 자동 탐지·완화되었다.
  > 국내 역시 한국인터넷진흥원(KISA)의 사이버 위협 동향 보고서 기준 민간 분야 사이버 침해사고 신고 건수가 2023년 **1,277건**에서 2024년 **1,887건**(전년 대비 +47.8%, 정보통신망법 개정 신고 의무화 영향 포함), 2025년 **2,383건**(전년 대비 +26.3%, 2023년 대비 **+86.6%**)으로 지속 증가하고 있다. `<그림 1>`에서 확인되듯 자동화된 대규모 공격이 가파르게 늘어나는 반면, 개인 서버 및 중소규모(SOHO) 환경은 고가의 상용 IPS 장비를 도입하기 어려워 경량 AI 기반 자동화 방어 체계가 필수적이다.

### 1)-다. 기존 연구과제 현황 분석 (빨간 글씨 삭제 → **약 2페이지 분량**으로 작성)
- **교수님 요구사항:** 정성적 서술 + 정량적 서술 포함, 약 2페이지 분량으로 작성해야 다음 장의 차별성·우수성이 설득력을 얻음.
- **복사·붙여넣기 초안 (표 포함):**
  1. **시그니처 및 정적 규칙 기반 기존 방화벽/IDS (Snort, Suricata, iptables, Fail2Ban)**
     - *정성적 분석:* Snort·Suricata는 사전에 등록된 공격 패턴(Signature)과 페이로드 문자열(DPI)을 대조해 탐지하며, Fail2Ban·iptables는 특정 시간 내 로그인 실패 횟수 등 정적 임계치(Static Threshold)에 기반해 IP를 차단한다. 규칙 매칭 속도가 빠르고 알려진 공격에 대한 설명력이 높으나, 공격자가 패킷 주기를 늦추거나(Slowloris 등 저속 공격) TLS/SSL로 페이로드를 암호화하면 탐지가 불가능하며 신규 변종(Zero-day) 공격마다 보안 전문가가 수동으로 룰을 갱신해야 하는 구조적 한계가 있다.
     - *정량적 검증:* 본 과제에서 동일 CIC-IDS2017 테스트셋(374,692건)에 정적 임계치 규칙(Rule-Based)을 적용해 평가한 결과, 전체 정확도는 **65.34%**, 7개 클래스 Macro-F1은 **27.02%**에 그쳐 웹 공격·봇넷·변종 DoS 탐지에 명백한 한계를 보였다.
  2. **전통적 머신러닝 기반 침입탐지 연구 (Sharafaldin et al., 2018 등)**
     - *정성적 분석:* 캐나다 사이버보안 연구소(CIC)의 Sharafaldin 등(ICISSP 2018)은 현대적 공격 시나리오를 반영한 CIC-IDS2017 데이터셋을 구축하고, Random Forest, ID3(결정트리), AdaBoost, KNN, MLP 등 7종의 기계학습 알고리즘으로 플로우 통계 피처 기반 탐지 가능성을 입증하였다.
     - *정량적 분석:* 해당 연구에서 ID3와 Random Forest는 약 98% 수준의 높은 정밀도(Precision)와 F1-Score를 달성하였다. 그러나 트리 앙상블 모델(Random Forest)은 트리 수와 깊이가 커질수록 메모리 점유량과 모델 파일 크기가 급격히 커지고, 단일 플로우 추론 시 다수 트리를 순회해야 하므로 엣지 장비·공유기 등 제한된 자원의 실시간 방화벽(IPS)에 직접 탑재하기에 부담이 크다.
  3. **딥러닝 기반 침입탐지 연구 (Vinayakumar et al., 2019; Halbouni et al., 2022 등)**
     - *정성적 분석:* Vinayakumar 등(IEEE Access 2019)은 심층신경망(DNN) 기반 Scale-Hybrid-IDS-AlertNet(SHIA)을 제안해 CIC-IDS2017 등 다중 데이터셋에서 전통 ML 대비 높은 확장성과 낮은 오탐률을 입증하였다. Halbouni 등(IEEE Access 2022)은 공간적 특징을 추출하는 CNN과 시계열 의존성을 학습하는 LSTM을 결합한 3층 CNN-LSTM 하이브리드 모델을 제안하였다.
     - *정량적 분석:* Halbouni 등(2022)의 CNN-LSTM 모델은 CIC-IDS2017에서 최고 **99.59%**의 높은 정확도를 기록하였다. 그러나 LSTM 순환 계층은 순차적(Sequential) 연산 구조로 인해 추론 지연시간과 연산량이 증가하는 단점이 있으며, 기존 학술 연구 대다수가 오프라인 데이터셋의 **탐지(IDS) 정확도 측정 단계에서 종료**되어 실제 운영체제 커널 방화벽(`iptables`) 연동 및 차등 차단 정책까지 구현·검증한 사례는 드물다.

  **<표 1-1> 기존 비정상 트래픽 탐지 및 방화벽 기술 현황 비교 (정성·정량 요약)**

  | 구분 (대표 기술/연구) | 핵심 탐지 방식 | 암호화 트래픽 대응 | 정량적 특징/성능 | 주요 한계점 |
  |---|---|---|---|---|
  | 정적 규칙·시그니처 (iptables, Fail2Ban, Snort) | 사전 정의 룰·DPI 문자열 매칭 | 불가 (페이로드 암호화 시 무력) | 본 실험 정적 규칙 기준 Acc 65.34%, Macro-F1 27.02% | 저속 공격·변종 공격 미탐지, 수동 룰 관리 필요 |
  | 전통 ML 기반 IDS (Sharafaldin et al., 2018) | 플로우 피처 + Random Forest / ID3 | 가능 (메타데이터 기반) | 원 논문 RF/ID3 약 98% 수준 (본 실험 RF 99.84%, 크기 4.04 MB) | 대용량 트리 모델 크기·실시간 커널 차단 미연동 |
  | DNN/하이브리드 DL IDS (Vinayakumar 2019; Halbouni 2022) | 다층 DNN / 3층 CNN-LSTM | 가능 (메타데이터 기반) | Halbouni CNN-LSTM 최고 99.59% 정확도 (CIC-IDS2017) | 순환 계층 연산 부하, 오프라인 IDS 탐지에 국한 |
  | **본 과제 제안 시스템 (1D-CNN AI IPS)** | **52개 플로우 메타데이터 + 경량 1D-CNN + iptables** | **가능 (페이로드 비의존)** | **Acc 99.84%, Macro-F1 94.86%, ONNX 0.119 ms, 0.49 MB** | **탐지→정책별 커널 자동 차단→웹 관제 일체형** |

---

## [2장] 개발기술의 독창성 및 차별성 (p.3 수정)

### 2)-나. 제안한 방법의 우수성 (빨간 글씨 삭제 후 아래 본문 삽입)
- **복사·붙여넣기 본문:**
  > 본 과제에서 제안하는 1D-CNN 기반 실시간 자동 차단 방화벽은 기존 연구 및 상용 도구 대비 다음과 같은 네 가지 측면에서 정량적·구조적 우수성을 확보하였다.
  > 첫째, **데이터 정제 및 다중공선성 제거를 통한 고효율 피처 설계**이다. CIC-IDS2017 원본 2,830,743건 중 결측치·무한대 값(2,867건)과 중복 레코드(329,896건)를 엄격히 제거해 데이터 누수(Data Leakage)를 차단하였으며, 분산 0 컬럼 8개와 고상관 중복 컬럼 18개를 제거한 **52개 핵심 수치 피처**만으로 암호화된 페이로드 복호화 없이 7종 트래픽을 고정밀 분류한다.
  > 둘째, **경량 3단계 1D-CNN 구조와 보정 클래스 가중치를 통한 탐지 성능·오탐률 동시 최적화**이다. 동일한 학습(1,748,560건)·테스트(374,692건) 데이터셋에서 비교한 결과, 제안 1D-CNN은 정적 규칙(27.02% Macro-F1), 결정트리(85.65%), 랜덤 포레스트(92.66%), 다층 퍼셉트론 MLP(93.72%) 대비 우수한 균형 성능(Accuracy **99.84%**, Macro-F1 **94.86%**, 정상 오탐률 FPR **0.147%**)을 달성하였다.
  > 셋째, **엣지 배포에 최적화된 초경량 모델 크기와 밀리초(ms) 미만 추론 속도**이다. 파라미터 수 **126,503개**, ONNX 모델 크기 **0.49 MB**로 Random Forest(4.04 MB) 대비 약 8.3배 가벼우며, ONNX Runtime CPU 단일 플로우 추론 **0.119 ms**(벤치마크 기준 0.181 ms, 초당 **5,518 flows/sec**)를 달성하여 저사양 소규모 서버 및 엣지 게이트웨이에서 실시간 처리가 가능하다.
  > 넷째, **탐지(IDS)를 넘어 정책 기반 능동 차단(IPS)과 웹 관제까지 통합 구현**하였다. Softmax 확신도 `0.85` 이상 판정 시 `PortScan`은 일시 차단(TTL 300초 자동 해제), `DoS·DDoS·BruteForce·WebAttack·Botnet`은 영구 차단하는 차등 정책을 리눅스 `iptables`와 연동하고, SQLite 및 FastAPI 대시보드로 End-to-End 평균 **5.666 ms** 내에 탐지·차단·시각화를 완료한다.

---

## [3장] 개발과제의 내용 (p.4~6 수정)

1. **3)-1 `[전체 구성도]` 자리 (p.4):**
   - **삽입 그림:** `artifacts/figures/fig01_overall_architecture.png`
   - **설명 문장 추가:** 오프라인 학습 파이프라인(수집→5단계 전처리→1D-CNN 학습→`.pth`/`.onnx` 배포)과 온라인 실시간 IPS 파이프라인(패킷 수집→52피처 추출→ONNX 추론→`iptables` 차등 차단 & SQLite/웹 대시보드)의 연동 흐름 설명.
2. **3)-2-가 `표1. 학습데이터 구성` (p.5):**
   - `report_summary.md`의 **표 1** 수치를 그대로 기입 (필요 시 테스트 데이터 열 1칸 추가).
   - **보조 그림 삽입 권장:** `artifacts/figures/fig04_dataset_distribution.png` (클래스 불균형 분포 및 1차/2차 가중치 비교).
3. **3)-2-나 `1D-CNN 기반 다중 공격 분류 엔진 개발` (p.5 빨간 글씨 대체):**
   - **삽입 그림:** `artifacts/figures/fig02_1dcnn_architecture.png`
   - **설명 문장 추가:** `signed_log1p + StandardScaler` 정규화를 거친 `(N, 1, 52)` 입력 텐서가 3단계 `Conv1d(k=3)+BatchNorm1d+ReLU+MaxPool1d(2)`를 거쳐 `(N, 64, 13)` 특징맵으로 위치 정보를 보존한 뒤, `Flatten(832)→FC(128)→Dropout(0.15)→FC(7)→Softmax`로 7개 클래스를 분류하는 구조 설명.
4. **3)-2-다 `실시간 탐지 데몬 및 자동 차단 방화벽 시스템 개발` (p.6 빨간 글씨 대체):**
   - **삽입 그림:** `artifacts/figures/fig03_ips_firewall_pipeline.png`
   - **설명 문장 추가:** 실시간 5-Tuple 양방향 플로우 추출 → ONNX 추론 → Softmax ≥ 0.85 분기 → PortScan TTL 일시차단 / 고위험 영구차단 + 화이트리스트·IP 인젝션 방지 안전장치 → SQLite DB 및 FastAPI 웹 관제 연동 흐름 설명.

---

## [4장] 개발과제에 대한 실험결과 (p.7 빈 양식 전체 채우기)

기존 양식의 `가 1 / 나 1 / 다 1` 플레이스홀더를 아래 3개 절로 교체하세요:

### 가. 실험 환경 및 데이터셋 전처리 결과
- **실험 환경 표 작성:** OS(Windows 11 / Linux iptables 호환), CPU(Intel Core i7-3770 @ 3.40GHz), RAM(32GB), GPU(NVIDIA GeForce GTX 1050 2GB, CUDA 12.4 / FP32), 소프트웨어(Python 3.13.5, PyTorch 2.6.0+cu124, ONNX Runtime, scikit-learn, Scapy, FastAPI, SQLite).
- **삽입 그림:** `fig04_dataset_distribution.png` + `report_summary.md` **표 1** 요약.

### 나. 1차·2차 반복 개선 실험 및 동일 데이터셋 다중 모델 비교 결과
- **1차 vs 2차 개선 과정 서술 (교수님 핵심 요구사항):**
  - 1차 실험(`α=0.50` 강한 가중치, 정상 대비 봇넷 33배 가중)에서는 정상 트래픽 오탐률(FPR)이 **3.023%**로 높게 나타나고 소수 클래스 정밀도가 하락하여 Macro-F1이 **78.07%**에 머무르는 한계를 발견하였다.
  - 이를 해결하기 위해 2차 개선 실험에서는 ① 왜도가 큰 플로우 통계 피처에 `signed_log1p` 로그 안정화 변환 + `StandardScaler`를 결합하고, ② 과도한 공간 압축(`AdaptiveAvgPool1d`)을 제거해 위치별 피처 정보를 보존하는 ONNX 완전 호환 3단계 1D-CNN(`52→26→13`)으로 구조를 개선했으며, ③ 극소수 클래스(BruteForce `1.2`, WebAttack `1.8`, Botnet `4.5`)만 완만하게 보정한 뒤 OneCycleLR을 적용한 결과, 정확도 **99.84%**, Macro-F1 **94.86%**, 정상 오탐률 FPR **0.1467%**로 대폭 개선되었다.
  - 추가로 IPS 차단 임계치를 `0.50~0.99` 구간에서 민감도 분석한 결과, 기본 임계치 **`0.85`**에서 정상 오탐률(FPR)을 **0.0566%**로 억제하면서도 공격 탐지율 **99.38%**를 유지함을 정량 확인하였다.
- **삽입 그림 & 표:**
  - `fig05_training_curves.png` (학습/검증 곡선 — 과적합 없음 확인)
  - `fig05b_iteration_improvement.png` + `report_summary.md` **표 2** (1차 vs 2차 개선 비교)
  - `fig06_confusion_matrix.png` & `fig07_per_class_metrics.png` + `report_summary.md` **표 3** (7개 클래스별 상세 성능)
  - `fig08_threshold_sensitivity.png` (임계치 0.85 선정 근거)
  - `fig09_model_comparison.png` + `report_summary.md` **표 4** (동일 데이터셋 7종 모델 공정 비교)

### 다. 실시간 IPS 자동 차단 방화벽 및 웹 관제 대시보드 구동 검증
- **삽입 그림 & 표:**
  - `fig10_ips_latency_distribution.png` + `report_summary.md` **표 5**
  - **본인 직접 캡처 추가:** 웹 관제 대시보드(`http://127.0.0.1:8000`)에서 "실시간 공격 시뮬레이션" 실행 후 화면 캡처 1~2장 삽입!

---

## [6장] 참고문헌 (p.9 복사·붙여넣기)

1. Iman Sharafaldin, Arash Habibi Lashkari, and Ali A. Ghorbani, *"Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization"*, Proceedings of the 4th International Conference on Information Systems Security and Privacy (ICISSP), pp. 108–116, Jan. 2018.
2. R. Vinayakumar, Mamoun Alazab, K. P. Soman, Prabaharan Poornachandran, Ameer Al-Nemrat, and Sitalakshmi Venkatraman, *"Deep Learning Approach for Intelligent Intrusion Detection System"*, IEEE Access, vol. 7, pp. 41525–41550, Apr. 2019.
3. Asmaa Halbouni, Teddy Surya Gunawan, Mohamed Hadi Habaebi, Murad Halbouni, Mira Kartiwi, and Robiah Ahmad, *"CNN-LSTM: Hybrid Deep Neural Network for Network Intrusion Detection System"*, IEEE Access, vol. 10, pp. 99837–99849, 2022.
4. Cloudflare, *"Cloudflare DDoS Threat Report (2023–2025 Annual & Quarterly Reports)"*, https://blog.cloudflare.com/, 2023–2025.
5. 한국인터넷진흥원(KISA), *"사이버 위협 동향 보고서 (2023~2025)"*, 보호나라(KrCERT/CC), https://www.boho.or.kr/, 2023–2025.
6. PyTorch Documentation, *"torch.nn.Conv1d & ONNX Export"*, https://pytorch.org/docs/stable/.
7. Netfilter/iptables Project, *"Linux Packet Filtering Framework (iptables)"*, https://www.netfilter.org/.

---

## [7장] 소스코드 (p.10)
- `firewall_1dcnn/src/` 내 핵심 코드(`preprocess.py`, `model.py`, `train.py`, `firewall_controller.py`, `daemon.py`) 중 핵심 함수 발췌하여 수록 (보고서 분량에 맞게 주요 클래스/함수 위주로 정리).
