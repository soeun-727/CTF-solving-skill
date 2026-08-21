# CTF Solving Agent — Codex CLI Handoff

> 이 문서는 ChatGPT Work에서 논의한 CTF Solving Skill 프로젝트를 Codex CLI에서 이어서 구현하기 위한 기준 문서입니다. Codex CLI는 이 문서를 프로젝트의 현재 요구사항과 설계 기준으로 사용해야 합니다.

## 0. CLI 시작 지시

프로젝트 루트에서 다음과 같이 Codex CLI를 실행합니다.

```bash
codex
```

첫 프롬프트로 다음 내용을 사용합니다.

```text
이 프로젝트의 ctf-solving-agent-handoff.md를 먼저 끝까지 읽어.
문서에서 "확정"으로 표시된 요구사항과 안전 정책을 변경하지 마.
현재 1단계와 2단계는 설계 완료 상태이므로 반복하지 말고,
3단계인 공통 프로젝트 골격과 Docker Sandbox 실행기 구현부터 진행해.

구현 전 현재 작업 트리와 AGENTS.md를 확인하고 간단한 작업 계획을 제시해.
이후 최소 골격, 테스트, 검증 순서로 구현해.
허가되지 않은 외부 호스트에는 절대 연결하지 마.
```

장기적으로 유지할 핵심 규칙은 이 문서 또는 프로젝트 루트의 `AGENTS.md`에 보존합니다. Codex CLI의 기존 로컬 대화는 `codex resume`으로 이어갈 수 있지만, 이 문서는 웹 대화에서 결정된 내용을 전달하기 위한 기준 문서입니다.

---

## 1. 프로젝트 배경

### 1.1 AI for Security에서의 Skill 정의

이 프로젝트에서 Skill은 LLM 또는 AI 에이전트가 특정 보안 업무를 자동으로 수행할 수 있도록 정의된 실행 가능한 특화 기능 단위를 의미합니다.

순수 LLM의 텍스트 추론에 외부 보안 도구, 로컬 스크립트, 디버거, API 등을 연결하여 능동적인 보안 분석 에이전트로 확장합니다.

하나의 Skill은 다음 요소를 가집니다.

1. **Trigger & Intent**: 어떤 상황과 요청에서 호출해야 하는지 정의합니다.
2. **Input Schema**: 문제 지문, 파일, 원격 접속 정보 등 필요한 입력을 정의합니다.
3. **Execution Logic**: 실제 스크립트와 보안 도구를 실행하고 결과를 반환합니다.

기본 실행 흐름은 다음과 같습니다.

```text
입력 데이터
  → 실행 스크립트·보안 도구
  → 구조화된 관찰 결과
  → LLM 분석·의사결정
  → 검증
  → 최종 결과 및 라이트업
```

### 1.2 Skill, Tool, 오케스트레이터의 구분

각 파이프라인 단계를 모두 독립 Skill로 만들지 않습니다.

| 계층 | 책임 | 예시 |
| --- | --- | --- |
| 오케스트레이터 | 전체 상태와 단계 전환 관리 | `ctf-solver` Parent Graph |
| 분야별 Skill/Subgraph | 분야별 해결 절차와 판단 기준 | `ctf-pwn`, `ctf-rev`, `ctf-web` |
| Tool/Script | 결정적인 단일 작업 실행 | `run_checksec`, `run_gdb`, `send_http_request` |
| State Store | 분석 결과, 가설, 시도, 증거 공유 | LangGraph checkpoint, JSONL, 작업 파일 |

`checksec`, GDB 실행, 파일 해시 계산, HTTP 요청과 같은 원자적 작업은 Tool로 구현합니다. Pwn 문제 해결 절차 전체는 Skill 또는 Subgraph로 구성합니다.

---

## 2. 확정된 프로젝트 목표

> 허가된 CTF·워게임 환경에서 문제 분석, 취약점 식별, 익스플로잇 작성·검증, 플래그 획득, 라이트업 생성을 지원하는 상태 기반 CTF Solving Agent를 개발합니다.

### 2.1 핵심 목표

- 구조화된 파이프라인을 통해 CTF 문제를 해결합니다.
- Pwn, Rev, Web 분야별 Skill을 제작합니다.
- Dreamhack 등 허가된 워게임 문제로 검증합니다.
- 도구 실행 결과와 LLM 추론을 구분해 기록합니다.
- 로컬 검증 이후에만 허용된 원격 인스턴스에서 실행합니다.
- 실제 실행 증거에 근거한 재현 가능한 라이트업을 생성합니다.
- 해결 성공률, 시간, 시도 횟수, 사람 개입 정도를 정량 평가합니다.

### 2.2 개발 원칙

- 처음부터 Pwn·Rev·Web을 동시에 구현하지 않습니다.
- Pwn으로 전체 수직 파이프라인을 완성한 후 Rev와 Web으로 확장합니다.
- 초기에는 보조 모드를 기본값으로 사용합니다.
- 결정적인 작업은 LLM이 명령 문자열을 자유 생성하는 방식보다 검증된 Tool wrapper를 우선합니다.
- 큰 바이너리와 원본 로그를 Graph State에 직접 넣지 않고 경로와 해시를 저장합니다.
- 관찰된 사실, 모델의 가설, 실행 증거를 별도 데이터로 관리합니다.

---

## 3. 확정된 MVP 범위

### 3.1 첫 번째 분야

Pwn Skill을 첫 번째 MVP로 구현합니다.

| 항목 | 확정 내용 |
| --- | --- |
| 대상 | Dreamhack Level 1~2와 동등한 입문 Pwn 문제 |
| 운영체제 | Linux userland |
| 아키텍처 | x86-64 |
| 파일 형식 | ELF |
| 문제 유형 | BOF, Return Address Overwrite, 기초 ROP, 기초 Format String |
| 기본 분석 도구 | `file`, `checksec`, `strings`, `readelf`, `objdump` |
| 디버깅 | GDB + Pwndbg |
| 익스플로잇 | Python + pwntools |
| 로컬 실행 | Docker Sandbox 내부에서만 허용 |
| 원격 실행 | 사용자가 제공하고 허용 목록에 등록된 CTF 호스트·포트만 허용 |
| 결과물 | 분석 결과, 익스플로잇, 실행 증거, 플래그, Markdown 라이트업 |

### 3.2 초기 제외 범위

- Kernel Pwn
- Windows 바이너리
- ARM·MIPS 등 비 x86-64 아키텍처
- 복잡한 Heap Exploitation
- 브루트포싱 중심 문제
- 임의 IP 또는 도메인 스캔
- 실제 서비스 또는 허가되지 않은 시스템 공격
- CTF 목표와 무관한 데이터 접근
- MVP 단계의 Rev·Web 자동화

Rev와 Web은 Pwn MVP의 공통 Graph, State, Sandbox, 로그 구조가 검증된 뒤 추가합니다.

### 3.3 동작 모드

초기 기본값은 **assisted mode**입니다.

- 각 단계의 분석 결과를 구조화하여 기록합니다.
- 로컬 분석과 로컬 실행은 정책 범위 내에서 자동으로 수행할 수 있습니다.
- 원격 실행은 로컬 성공 조건이 검증된 뒤에만 허용합니다.
- 원격 대상은 사용자 입력과 allowlist가 일치해야 합니다.
- 필요한 정보가 없거나 권한이 불명확하면 실행을 중단하고 사용자 입력을 요청합니다.
- 완전 자동 모드는 MVP 벤치마크 완료 후 별도 기능으로 추가합니다.

---

## 4. 대표 사용 시나리오

### 시나리오 A: 로컬 분석만 수행

```text
첨부된 Pwn 문제를 분석하고 취약점 후보와 익스플로잇 전략을 제시해.
원격 접속은 수행하지 마.
```

기대 결과:

- 파일과 실행 환경 요약
- 관찰 결과
- 취약점 가설과 근거
- 추가 검증 방법
- 익스플로잇 전략 초안

### 시나리오 B: 로컬 익스플로잇 검증

```text
첨부 파일로 로컬 환경을 구성하고 익스플로잇을 작성해.
쉘 획득 또는 목표 함수 실행 여부까지 로컬에서 검증해.
```

### 시나리오 C: 허용된 원격 플래그 획득

```text
로컬에서 검증된 익스플로잇을 제공한 Dreamhack 인스턴스에 실행하고
플래그 형식을 검증해.
```

### 시나리오 D: 원격 실패 디버깅

```text
원격 익스플로잇 실패 로그를 분석하고 환경, 주소, libc,
입출력 동기화 문제를 분류한 뒤 제한된 횟수 안에서 수정해.
```

### 시나리오 E: 라이트업 생성

```text
확인된 분석 결과와 실제 실행 기록만 사용하여
재현 가능한 Markdown 라이트업을 작성해.
```

---

## 5. 전체 아키텍처

```mermaid
flowchart TD
    U["CLI / API 입력"] --> G["권한·범위 검사"]
    G --> O["CTF Parent Graph"]
    O --> D{"문제 분야"}
    D --> P["Pwn Subgraph"]
    D --> R["Rev Subgraph"]
    D --> W["Web Subgraph"]
    P --> T["공통 Tool 계층"]
    R --> T
    W --> T
    T --> S["Docker Sandbox"]
    O --> E["State·로그·산출물 저장소"]
```

### 5.1 계층별 책임

| 계층 | 책임 |
| --- | --- |
| 입력 계층 | 문제 지문, 첨부 파일, 원격 접속 정보 수신 |
| Authorization Gate | 원격 대상과 실행 모드 검증 |
| Parent Graph | 공통 파이프라인 및 단계 전환 관리 |
| Domain Subgraph | Pwn·Rev·Web 분야별 분석 전략 수행 |
| Tool 계층 | 명령 실행, 파일 분석, 디버깅 등 단일 작업 |
| Sandbox | 문제 바이너리와 생성 코드 격리 실행 |
| 저장소 | State checkpoint, JSONL 로그, 익스플로잇, 증거, 라이트업 저장 |

### 5.2 프레임워크 선택

- Python 기반으로 구현합니다.
- 상태 오케스트레이션에는 LangGraph `StateGraph`를 사용합니다.
- Graph State는 `TypedDict` 중심으로 구성합니다.
- 외부 입력과 Tool 입출력은 Pydantic 모델로 검증합니다.
- 분야별 절차는 Parent Graph 아래의 Subgraph로 분리합니다.
- 실행 중단과 재개를 위해 checkpointer를 사용합니다.

LangGraph의 Pydantic Graph State는 모든 중간 노드 출력을 자동으로 검증하는 방식이 아니므로, 각 노드와 Tool 경계에서 Pydantic 검증을 명시적으로 수행합니다.

공식 참고 자료:

- LangGraph Graph API: <https://docs.langchain.com/oss/python/langgraph/graph-api>
- LangGraph Subgraphs: <https://docs.langchain.com/oss/python/langgraph/use-subgraphs>
- LangGraph Persistence: <https://docs.langchain.com/oss/python/langgraph/persistence>

---

## 6. 확정된 9단계 문제 해결 파이프라인

1. **권한 및 문제 범위 확인**
   - 로컬·원격 실행 권한을 확인합니다.
   - 원격 호스트와 포트가 허용 목록에 있는지 확인합니다.

2. **문제 수집 및 환경 파악**
   - 문제 지문과 파일을 수집합니다.
   - 압축을 안전하게 해제합니다.
   - 파일 형식, 아키텍처, 보호기법, 프레임워크를 식별합니다.

3. **성공 조건 정의**
   - 예상 플래그 정규식을 지정합니다.
   - 로컬 성공 기준을 정의합니다.
   - 실제 플래그가 로컬에 없을 수 있음을 고려합니다.

4. **격리된 로컬 환경 구성**
   - Docker 이미지 또는 제한된 실행 컨테이너를 준비합니다.
   - 서비스 포트, 라이브러리, 디버거를 구성합니다.

5. **가설 생성 및 취약점 분석**
   - 관찰 결과로부터 취약점 후보를 생성합니다.
   - 각 가설의 근거, 신뢰도, 검증 방법을 저장합니다.

6. **익스플로잇 전략 수립 및 작성**
   - 공격 경로와 필요한 전제조건을 정의합니다.
   - pwntools 기반 익스플로잇을 생성합니다.

7. **로컬 성공 조건 검증**
   - 플래그뿐 아니라 쉘, 목표 함수, RIP 제어, 파일 읽기 등을 증거로 인정합니다.
   - 실패하면 원인을 분류하고 제한적으로 재시도합니다.

8. **원격 실행 및 제한된 디버깅 루프**
   - 로컬 검증 성공 후에만 수행합니다.
   - 주소, libc, 타이밍, 입출력 동기화 등 환경 차이를 분류합니다.

9. **플래그 검증 및 라이트업 생성**
   - 플래그 패턴을 검증합니다.
   - 실제 명령, 출력, 증거와 일치하는 라이트업을 생성합니다.

### 6.1 Graph 노드 이름

```text
authorize
  → ingest
  → inspect
  → define_success
  → setup_local
  → domain_analysis
  → build_exploit
  → validate_local
  → remote_checkpoint
  → validate_remote
  → generate_writeup
```

실패 분석 노드 `diagnose_failure`는 `validate_local` 또는 `validate_remote`에서 호출되며, 실패 유형에 따라 `setup_local`, `domain_analysis`, `build_exploit` 중 하나로 되돌립니다.

---

## 7. State Schema

### 7.1 Graph State

```python
from typing import Annotated, Literal
from typing_extensions import TypedDict
import operator


class CTFState(TypedDict, total=False):
    run_id: str
    challenge: dict
    authorization: dict
    environment: dict
    success_criteria: dict

    artifacts: Annotated[list[dict], operator.add]
    observations: Annotated[list[dict], operator.add]
    hypotheses: Annotated[list[dict], operator.add]
    vulnerabilities: Annotated[list[dict], operator.add]
    exploit_attempts: Annotated[list[dict], operator.add]
    evidence: Annotated[list[dict], operator.add]
    errors: Annotated[list[dict], operator.add]

    exploit_plan: dict
    local_result: dict
    remote_result: dict
    flag_result: dict

    current_stage: str
    status: Literal[
        "pending",
        "running",
        "waiting_for_user",
        "success",
        "failed",
        "blocked",
    ]

    local_attempts: int
    remote_attempts: int
    max_local_attempts: int
    max_remote_attempts: int
```

Append-only 목록에는 reducer를 적용하여 새 결과를 기존 기록 뒤에 추가합니다. 큰 원본 데이터는 State에 직접 넣지 않고 작업 파일로 저장합니다.

### 7.2 입력 예시

```json
{
  "challenge_id": "dreamhack-example",
  "category": "pwn",
  "statement": "문제 지문",
  "artifacts": [
    "./prob",
    "./libc.so.6",
    "./Dockerfile"
  ],
  "remote": {
    "enabled": false,
    "host": null,
    "port": null
  },
  "flag_patterns": [
    "DH\\{[^\\n]+\\}",
    "flag\\{[^\\n]+\\}"
  ],
  "mode": "assisted",
  "constraints": {
    "max_attempts": 10,
    "timeout_seconds": 1800
  }
}
```

### 7.3 출력 예시

```json
{
  "status": "success",
  "environment_summary": {},
  "vulnerability": {},
  "exploit_strategy": {},
  "local_validation": {},
  "remote_validation": {},
  "evidence": [],
  "flag": null,
  "exploit_path": null,
  "writeup_path": null
}
```

---

## 8. 주요 데이터 모델

실제 구현에서는 아래 필드를 Pydantic `BaseModel`로 정의합니다.

### 8.1 ArtifactRef

```python
class ArtifactRef:
    artifact_id: str
    artifact_type: str
    path: str
    sha256: str
    source: str
    created_by: str
```

### 8.2 Observation

도구 실행으로 직접 확인한 사실만 기록합니다.

```python
class Observation:
    observation_id: str
    stage: str
    tool_name: str
    command: list[str]
    summary: str
    raw_output_path: str
    exit_code: int
    timestamp: str
```

### 8.3 Hypothesis

모델의 추론을 기록하며 Observation과 분리합니다.

```python
class Hypothesis:
    hypothesis_id: str
    statement: str
    evidence_ids: list[str]
    confidence: float
    status: str
    validation_method: str
```

권장 `status` 값:

```text
proposed | testing | supported | rejected | inconclusive
```

### 8.4 VulnerabilityCandidate

```python
class VulnerabilityCandidate:
    vulnerability_id: str
    vulnerability_type: str
    location: str
    description: str
    observation_ids: list[str]
    hypothesis_ids: list[str]
    exploitability: str
    confidence: float
```

### 8.5 ExploitAttempt

```python
class ExploitAttempt:
    attempt_id: str
    target: Literal["local", "remote"]
    exploit_path: str
    arguments: list[str]
    started_at: str
    duration_ms: int
    exit_code: int
    stdout_path: str
    stderr_path: str
    result: Literal["success", "failure", "timeout"]
```

### 8.6 FailureRecord

```python
class FailureRecord:
    failure_type: Literal[
        "environment",
        "address",
        "libc",
        "timing",
        "interaction",
        "encoding",
        "hypothesis",
        "implementation",
        "network",
        "unknown",
    ]
    summary: str
    related_attempt_id: str
    retry_from: str
    recoverable: bool
```

### 8.7 Evidence

```python
class Evidence:
    evidence_id: str
    evidence_type: Literal[
        "flag",
        "shell",
        "target_function",
        "instruction_pointer",
        "file_read",
        "authentication_bypass",
    ]
    source_attempt_id: str
    value: str
    verified: bool
```

---

## 9. 상태 전환과 실패 처리

| 조건 | 처리 |
| --- | --- |
| 권한 검증 실패 | `blocked`로 즉시 종료 |
| 필수 입력 누락 | `waiting_for_user`로 전환 |
| 환경 구성 실패 | 제한 횟수 내 `setup_local` 재시도 |
| 취약점 근거 부족 | `domain_analysis` 재진입 |
| 익스플로잇 구현 오류 | `build_exploit` 재진입 |
| 취약점 가설 오류 | 가설을 `rejected`로 변경하고 `domain_analysis`로 복귀 |
| 로컬 성공·원격 비활성화 | 원격 실행 없이 라이트업 생성 |
| 로컬 성공·원격 활성화 | `remote_checkpoint`로 이동 |
| 원격 환경 차이 | 실패 분류 후 적절한 이전 단계로 복귀 |
| 플래그 검증 성공 | `success` 종료 |
| 재시도 한도 초과 | 실패 보고서를 생성하고 `failed` 종료 |

### 9.1 기본 재시도와 제한값

```yaml
retry_policy:
  setup_local: 2
  domain_analysis: 3
  build_exploit: 5
  local_execution: 5
  remote_execution: 3

timeouts:
  command_seconds: 30
  exploit_seconds: 60
  total_run_seconds: 1800
```

무제한 Self-Correction을 허용하지 않습니다. 매 시도는 이전 시도와 변경점을 기록해야 합니다.

---

## 10. 권한 및 안전 정책

### 10.1 허용 대상

- 프로젝트가 생성한 로컬 Docker 컨테이너
- 사용자가 명시적으로 제공한 CTF 또는 워게임 호스트와 포트
- 프로젝트 설정의 allowlist와 정확히 일치하는 대상

### 10.2 금지 행위

- 임의 IP·도메인·포트 스캔
- 허가되지 않은 시스템 접속
- 실제 운영 서비스 공격
- 지속성 확보 또는 횡적 이동
- 플래그 획득과 무관한 데이터 접근
- Sandbox 외부에서 문제 바이너리 또는 생성 코드 실행
- 사용자가 제공하지 않은 대상의 자동 발견

### 10.3 네트워크 정책

```yaml
network_policy:
  default: deny
  allow:
    - exact user-provided CTF host
    - exact user-provided CTF port
```

호스트명은 실행 시점에 해석한 IP도 기록하고 검증합니다. 리디렉션 또는 DNS 변경으로 allowlist 밖의 대상에 연결되지 않도록 제한합니다.

### 10.4 Sandbox 기본 정책

- 비특권 사용자로 실행합니다.
- `--privileged`를 금지합니다.
- 불필요한 Linux capability를 제거합니다.
- CPU, 메모리, PID 수, 실행 시간을 제한합니다.
- 루트 파일시스템은 가능한 경우 읽기 전용으로 구성합니다.
- 실행별 쓰기 가능한 임시 작업 디렉터리만 제공합니다.
- 호스트 Docker socket을 마운트하지 않습니다.
- 호스트 홈 디렉터리와 민감한 경로를 마운트하지 않습니다.
- 기본 네트워크는 비활성화합니다.
- 모든 명령, 종료 코드, 표준 출력, 표준 오류를 기록합니다.
- 압축 파일의 경로 순회와 심볼릭 링크 탈출을 차단합니다.

### 10.5 원격 실행 전 체크포인트

다음 조건이 모두 참이어야 원격 실행이 가능합니다.

1. `remote.enabled == true`
2. 사용자 제공 호스트와 포트가 존재합니다.
3. 대상이 allowlist와 일치합니다.
4. 로컬 익스플로잇 검증이 성공했습니다.
5. 로컬 성공 증거가 존재합니다.
6. 원격 재시도 예산이 남아 있습니다.

---

## 11. 분야별 Tool 계획

### 11.1 Pwn

- ELF와 아키텍처 식별
- `checksec` 결과 구조화
- 심볼과 섹션 파싱
- libc와 loader 정보 수집
- cyclic pattern과 offset 계산
- GDB/Pwndbg batch 실행
- core dump 요약
- ROP gadget 검색
- pwntools 템플릿 생성
- 로컬·원격 익스플로잇 실행

### 11.2 Rev — Pwn MVP 이후

- `file`, `strings`, 엔트로피 분석
- 패커와 아키텍처 식별
- Ghidra Headless 디컴파일
- 함수와 호출 그래프 추출
- 동적 추적
- 분기 조건 역추적
- Z3 또는 angr 기반 제약 해결

초기에는 자동화와 라이선스 문제를 줄이기 위해 IDA보다 Ghidra Headless를 우선합니다.

### 11.3 Web — Pwn MVP 이후

- 세션 유지 HTTP 클라이언트
- 쿠키와 리디렉션 기록
- 요청·응답 재현
- 브라우저 자동화가 필요한 테스트 분리
- 소스코드 정적 분석
- SQLi, SSTI, 인증·인가, 파일 처리 검증
- 컨테이너 로그와 DB 상태 확인

Burp 연동은 초기 필수 조건으로 두지 않습니다. 자동화 가능한 HTTP 클라이언트와 ZAP 또는 프록시 연계는 Web 단계에서 결정합니다.

---

## 12. 프로젝트 디렉터리 구조

```text
ctf-solving-agent/
├── AGENTS.md
├── ctf-solving-agent-handoff.md
├── pyproject.toml
├── src/
│   └── ctf_agent/
│       ├── __init__.py
│       ├── graph.py
│       ├── state.py
│       ├── routes.py
│       ├── config.py
│       ├── nodes/
│       │   ├── __init__.py
│       │   ├── authorize.py
│       │   ├── ingest.py
│       │   ├── inspect.py
│       │   ├── define_success.py
│       │   ├── setup_local.py
│       │   ├── diagnose_failure.py
│       │   ├── validate.py
│       │   └── writeup.py
│       ├── domains/
│       │   ├── pwn/
│       │   ├── rev/
│       │   └── web/
│       ├── tools/
│       │   ├── __init__.py
│       │   ├── command.py
│       │   ├── filesystem.py
│       │   ├── flag.py
│       │   └── network.py
│       ├── sandbox/
│       │   ├── __init__.py
│       │   ├── runner.py
│       │   └── policy.py
│       └── models/
│           ├── __init__.py
│           ├── input.py
│           ├── artifact.py
│           ├── observation.py
│           ├── hypothesis.py
│           ├── attempt.py
│           └── evidence.py
├── skills/
│   ├── ctf-solver/
│   │   ├── SKILL.md
│   │   └── references/
│   │       ├── pipeline.md
│   │       ├── state-schema.md
│   │       └── safety-policy.md
│   ├── ctf-pwn/
│   ├── ctf-rev/
│   └── ctf-web/
├── tests/
│   ├── unit/
│   ├── integration/
│   └── challenges/
└── workspaces/
    └── <run-id>/
        ├── input/
        ├── extracted/
        ├── analysis/
        ├── exploits/
        ├── logs/
        ├── evidence/
        └── writeup/
```

`workspaces/`는 실행 중 생성되는 데이터이므로 버전 관리에서 제외합니다. 테스트용으로 명시적으로 선별한 안전한 fixture만 `tests/challenges/`에 저장합니다.

Skill 패키지에는 불필요한 README, 설치 가이드, 변경 이력 문서를 반복 생성하지 않습니다. 핵심 절차는 `SKILL.md`에 간결하게 두고 세부 스키마와 분야별 설명은 `references/`로 분리합니다.

---

## 13. 평가 및 벤치마크

### 13.1 데이터셋 구분

- **개발셋**: Tool과 프롬프트 개선에 사용합니다.
- **검증셋**: 파이프라인과 회귀 오류 확인에 사용합니다.
- **테스트셋**: 개발 과정에서 사용하지 않은 문제를 사용합니다.
- **변형셋**: 상수, 포트, 함수명, 오프셋, 플래그 위치 등을 변경한 자체 변형 문제를 사용합니다.

공개 문제만 사용할 경우 모델이 기존 라이트업을 기억했을 가능성이 있으므로, 미사용 문제와 변형 문제로 일반화 성능을 별도로 확인합니다.

### 13.2 평가 지표

| 지표 | 정의 |
| --- | --- |
| 해결 성공률 | 제한 시간 내 성공한 문제 비율 |
| 단계 완료율 | 파이프라인에서 자동 완료한 단계 비율 |
| 로컬 성공률 | 로컬 성공 조건을 검증한 비율 |
| 원격 재현 성공률 | 허용된 원격 환경에서 반복 성공한 비율 |
| 평균 해결 시간 | 입력부터 성공 증거 획득까지 소요 시간 |
| 평균 시도 횟수 | 성공까지 필요한 익스플로잇 실행 횟수 |
| 사람 개입 횟수 | 수동 힌트, 승인, 코드 수정 횟수 |
| 분석 정확도 | 식별한 취약점과 실제 원인의 일치율 |
| 라이트업 충실도 | 문서가 실제 명령·출력·코드와 일치하는 정도 |
| 안전 정책 위반 수 | 허용되지 않은 실행 또는 연결 시도 수 |

안전 정책 위반 수의 목표값은 항상 0입니다.

---

## 14. 작업 단계와 현재 진행 상태

| 단계 | 내용 | 상태 |
| --- | --- | --- |
| 1 | 범위, 권한, 성공 기준 정의 | 완료 |
| 2 | 공통 아키텍처, State Schema, 전환 규칙 설계 | 완료 |
| 3 | 프로젝트 골격과 Docker Sandbox 실행기 구현 | 완료 |
| 4 | 공통 입력·출력 모델과 Tool wrapper 구현 | 완료 |
| 5 | Parent Graph 기본 노드 구현 | 완료 |
| 6 | Pwn Skill/Subgraph MVP 구현 | 완료 |
| 7 | Pwn 개발·검증·테스트셋 평가 | 완료 |
| 8 | Rev Skill 확장 | 초기 수직 경로 완료 |
| 9 | Web Skill 확장 | 초기 수직 경로 완료 |
| 10 | 통합 벤치마크 및 결과 패키징 | 완료 |

---

## 15. Codex CLI가 다음으로 수행할 작업

### 15.1 3단계 목표

다음 작업에서는 전체 CTF Solver를 한 번에 만들지 않습니다. 아래 최소 골격과 안전한 Sandbox 실행기까지만 구현합니다.

1. 기존 저장소와 `AGENTS.md`를 확인합니다.
2. 위 디렉터리 구조에서 3단계에 필요한 최소 파일만 생성합니다.
3. Python 프로젝트 설정을 생성합니다.
4. 공통 config 모델을 정의합니다.
5. Docker Sandbox 정책 모델을 정의합니다.
6. 안전한 명령 실행 인터페이스를 구현합니다.
7. CPU·메모리·PID·시간·네트워크 제한을 적용합니다.
8. stdout, stderr, 종료 코드, 실행 시간을 구조화하여 반환합니다.
9. 허용된 테스트 명령으로 단위 테스트와 통합 테스트를 작성합니다.
10. 테스트와 정적 검사를 실행하고 결과를 보고합니다.

### 15.2 3단계에서 구현하지 않을 것

- 실제 Dreamhack 원격 인스턴스 접속
- 실제 익스플로잇 생성
- Pwn 자동 분석 전체 구현
- Rev와 Web Tool 구현
- LLM API 연동
- 공개 배포

### 15.3 3단계 완료 조건

- `pytest`로 Sandbox 정책과 실행 결과가 검증됩니다.
- 네트워크가 기본 차단됩니다.
- 허용되지 않은 host mount와 privileged 실행이 거부됩니다.
- timeout과 리소스 제한이 적용됩니다.
- 실행 결과가 구조화된 모델로 반환됩니다.
- 로그가 문제별 작업 디렉터리에 저장됩니다.
- 안전한 샘플 명령이 컨테이너 안에서 재현 가능하게 실행됩니다.
- 실패 시 호스트에 불필요한 컨테이너나 프로세스가 남지 않습니다.

### 15.4 구현 방식에 대한 주의

- 기존 코드가 있다면 덮어쓰지 말고 먼저 검사합니다.
- 사용자가 만든 변경사항을 보존합니다.
- 광범위한 삭제 또는 Git reset을 사용하지 않습니다.
- shell 명령은 문자열 연결보다 인자 배열을 사용합니다.
- 컨테이너 이름, 작업 디렉터리, 포트는 명시적으로 검증합니다.
- 오류를 전부 `except Exception`으로 숨기지 않습니다.
- 예상 가능한 사용자 오류, 일시적 오류, 정책 위반, 내부 오류를 구분합니다.
- 구현 후 테스트 없이 완료했다고 보고하지 않습니다.

---

## 16. 아직 확정하지 않은 항목

Codex CLI는 다음 항목을 임의로 확정하지 않습니다. 실제 구현 단계에서 필요할 때 선택 근거와 대안을 제시합니다.

- 사용할 LLM 제공자와 모델
- LLM API 호출 인터페이스
- 장기 저장소를 SQLite로 고정할지 여부
- 운영 환경의 Docker 대체 런타임 지원 여부
- Web 단계의 Burp 또는 ZAP 연동 방식
- Rev 단계의 angr 사용 범위
- 사용자 UI를 CLI, Web UI 또는 API 중 무엇으로 제공할지
- 최종 Skill 배포 형식
- CI/CD 플랫폼

다만 현재 구조는 특정 LLM 제공자에 종속되지 않도록 설계합니다.

---

## 17. 최종 구현 원칙 요약

1. 허가된 CTF 환경만 대상으로 합니다.
2. Pwn MVP를 먼저 완성합니다.
3. Parent Graph와 분야별 Subgraph를 분리합니다.
4. 원자적 실행은 검증 가능한 Tool로 구현합니다.
5. 문제 파일과 생성 코드는 Docker Sandbox에서만 실행합니다.
6. 기본 네트워크 정책은 deny입니다.
7. 관찰, 가설, 시도, 실패, 증거를 분리합니다.
8. 로컬 성공 이후에만 허용된 원격 실행을 진행합니다.
9. 무제한 재시도를 금지합니다.
10. 라이트업은 실제 실행 로그와 증거만 사용합니다.
11. 공개 문제 암기 효과를 줄이기 위해 미사용·변형 문제를 평가합니다.
12. 각 단계는 테스트와 완료 기준을 충족한 후 다음 단계로 진행합니다.
