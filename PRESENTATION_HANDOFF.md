# CTF Solving Agent 발표자료 제작 Handoff

## 요청

이 저장소에서 구현한 CTF Solving Agent MVP를 한국어 PowerPoint로 제작한다.

- 발표의 중심: 1~10단계에서 무엇을 왜, 어떻게 구현했는지
- 마지막 본문: 실제 시스템이 동작하는 과정과 데모 시나리오
- 표지와 마지막 Q&A 포함
- 결과물: 편집 가능한 `.pptx`
- 기본 분량: 13장
- 톤: 기술 프로젝트 결과 발표, 간결하고 증거 중심
- 디자인: 흰 배경, 검정 타이포그래피, 연한 회색 구조 패널, 파란색 강조

## 발표 목적

청중이 안전한 CTF 자동화가 단순 명령 실행기가 아니라, 권한 검사·격리 실행·증거 기반
판단·분야별 분석·정량 평가가 연결된 상태 기반 시스템임을 이해하도록 한다.

## 권장 슬라이드 구성

### 1. 표지

- 제목: `Safety-first CTF Solving Agent`
- 부제: `Pwn · Rev · Web을 연결한 증거 기반 Assisted MVP`
- 하단: `10단계 구현 과정과 로컬 검증 결과`

### 2. 1단계 — 문제와 목표를 정의했다

- 허가된 CTF·워게임만 대상으로 범위를 제한
- 분석 → 가설 → 로컬 검증 → 증거 → 라이트업의 전체 흐름 정의
- Pwn을 첫 번째 수직 MVP로 선택
- 핵심 메시지: 자동화보다 먼저 권한·증거·재현성을 설계했다

### 3. 2단계 — 공통 아키텍처를 설계했다

- Parent Graph가 전체 단계와 상태를 관리
- Pwn/Rev/Web Subgraph가 분야별 판단을 담당
- 고정 Tool wrapper가 결정적 작업을 수행
- Docker Sandbox와 State/로그 저장소가 모든 실행을 감싼다
- 시각화: `입력 → Authorization Gate → Parent Graph → Domain Subgraph → Tool → Sandbox → Evidence`

### 4. 3단계 — 실행 환경을 먼저 격리했다

- Docker network `none`
- read-only root와 workspace
- UID/GID `65534:65534`, capabilities `ALL` drop
- `no-new-privileges`, CPU·메모리·PID·시간 제한
- writable mount는 검증된 `scratch/` 하위만 허용
- 핵심 메시지: challenge 코드는 호스트에서 실행하지 않는다

### 5. 4단계 — 관찰과 추론을 구조화했다

- Pydantic strict model로 입력과 Tool 출력을 검증
- Artifact, Observation, Hypothesis, Vulnerability, Attempt, Evidence 분리
- 임의 명령 문자열 대신 고정 wrapper 사용
- 원격 host/port는 allowlist와 정확히 일치해야 한다

### 6. 5단계 — Parent Graph를 구현했다

- `authorize → ingest → inspect → define_success → setup_local`
- `domain_analysis → build_exploit → validate_local`
- 로컬 성공 후에만 remote checkpoint
- 실패 유형별 제한 재시도와 종료 조건 구현
- append-only state 중복 방지

### 7. 6단계 — Pwn Skill/Subgraph를 만들었다

- x86-64 Linux ELF, BOF, ret2win, 기초 ROP, format string 범위
- ELF/checksec/symbol/section 구조화
- cyclic과 GDB batch allowlist
- 위험 함수 import는 가설일 뿐 취약점 확정이 아님
- RIP 제어·offset·보호기법 우회 증거가 있어야 exploit plan 생성

### 8. 7단계 — Pwn을 평가하고 format string을 보완했다

- repository-owned fixture 4개: development/validation/test/mutated
- bounded positional probe `%1$p`~`%32$p`
- 실제 format argument index `6` 확인
- `authenticated = 0x1337` 4바이트 쓰기 검증
- PIE는 별도 base 증거 없으면 쓰기 거부
- 결과: Pwn 4/4, 안전 위반 0

### 9. 8단계 — Rev 수직 경로를 확장했다

- x86-64 ELF imports, symbols, `.rodata`/`.data` 문자열 추출
- `strcmp`가 보인다는 사실만으로 정답 확정 금지
- 비교 피연산자와 관찰 ID가 검증돼야 candidate plan 생성
- fixture: `ORBIT-7391` → `FLAG{rev_stage8_local}`
- 향후: Ghidra Headless, stripped binary, Z3/angr

### 10. 9단계 — Web 세션과 인가 흐름을 추가했다

- 같은 network-none 컨테이너에서 app과 HTTP client 실행
- GET/POST, 최대 8회, 상대 경로만 허용
- 외부 URL·자동 redirect·scan 차단
- 쿠키 값은 저장하지 않고 이름만 기록
- 데모 흐름: `POST /login` → session → `GET /admin?debug=1`
- 결과: `FLAG{web_stage9_local}`

### 11. 10단계 — 세 분야를 하나의 벤치마크로 묶었다

- Pwn 4 + Rev 1 + Web 1 = 총 6개 fixture
- 로컬 성공 6/6, 전략 정확도 100%, 안전 위반 0
- 전체 테스트 `105 passed, 1 skipped`, Ruff 통과
- SHA-256 artifact index와 재현 문서 생성
- 반드시 표시: `assisted 6`, `autonomous 0`, `remote 0`
- 핵심 메시지: 100%는 자율 해결률이 아니라 검증된 assisted fixture 성공률이다

### 12. 실제로 어떻게 동작하는가

- 입력: challenge 설명, artifact, category, 성공 조건
- Authorization Gate: 범위와 remote 설정 확인
- Sandbox inspection: 해시·구조·보호기법·endpoint 관찰
- Domain Subgraph: 관찰 기반 가설과 plan 생성
- Local validation: 고정 Tool로 bounded 실행
- Evidence gate: 성공 marker와 로그 확인
- 결과: flag/evidence/writeup 또는 명확한 중단 이유

데모 예시:

1. Web fixture를 입력한다.
2. 로컬 앱과 HTTP client가 network-none 컨테이너에서 시작된다.
3. `/login` 응답에서 `session` 쿠키 이름을 확인하고 상태를 유지한다.
4. 검증된 상대 경로 `/admin?debug=1`을 요청한다.
5. `FLAG{web_stage9_local}`을 evidence로 저장한다.
6. 원격 설정이 없으므로 외부 접속 없이 writeup 단계로 종료한다.

### 13. Q&A

- 큰 문구: `Q&A`
- 보조 문구: `안전성 · 확장성 · 자율화 범위`

## 근거 파일

- 전체 설계와 단계: `CTF_CLI_HANDOFF.md`
- 최종 보고서: `results/final/FINAL_REPORT.md`
- 통합 지표: `results/final/integrated-summary.json`
- 재현 방법: `results/final/REPRODUCE.md`
- Pwn 보고서: `results/pwn/stage7-report.md`
- Rev 보고서: `results/rev/stage8-report.md`
- Web 보고서: `results/web/stage9-report.md`
- Pwn Skill: `skills/ctf-pwn/SKILL.md`
- Rev Skill: `skills/ctf-rev/SKILL.md`
- Web Skill: `skills/ctf-web/SKILL.md`

## 제작 시 검증 조건

- 모든 슬라이드를 PNG로 렌더링하여 잘림·겹침·폰트 문제 확인
- 제목 35pt 이상, 본문 16pt 이상, 표지 제목 50pt 이상
- 한 슬라이드에 하나의 핵심 메시지
- 외부 이미지 없이 저장소의 검증된 수치와 구조만 사용 가능
- 모든 수치는 `integrated-summary.json` 및 단계 보고서와 일치해야 함
- 자율 해결 또는 원격 성공으로 오해할 표현 금지
