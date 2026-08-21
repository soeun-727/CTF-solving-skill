# Safety-first CTF Solving Agent

허가된 CTF·워게임 환경에서 Pwn, Rev, Web 문제를 분석하고 로컬에서 검증하는
상태 기반 Assisted CTF Solver MVP입니다.

## 핵심 특징

- LangGraph Parent Graph와 분야별 Subgraph 분리
- 관찰, 가설, 취약점 후보, 실행 시도, 증거의 구조화
- 임의 명령 대신 검증된 Tool wrapper 사용
- Docker network `none`, read-only filesystem, non-root 실행
- 로컬 성공과 검증된 증거 이후에만 원격 checkpoint 허용
- Pwn·Rev·Web 통합 fixture benchmark와 재현 가능한 결과 기록

## 지원 범위

- **Pwn:** x86-64 Linux ELF, ret2win, 기초 ROP 후보, format string
- **Rev:** x86-64 ELF의 직접 비교와 단순 분기 분석
- **Web:** 로컬 세션 기반 인증·인가 흐름 검증

Kernel Pwn, 악성코드 실행, 무단 원격 대상, 포트 스캔, 무제한 brute force는 지원하지
않습니다.

## 프로젝트 구조

```text
src/ctf_agent/      Parent Graph, 모델, Sandbox, 분야별 Subgraph
docker/             Pwn·Rev·Web 전용 Sandbox 이미지와 고정 도구
skills/             ctf-pwn, ctf-rev, ctf-web Skill
tests/              단위 테스트와 repository-owned challenge fixture
results/            단계별 및 통합 benchmark 결과
scripts/            평가 summary 재생성 CLI
```

## 검증 결과

- 통합 fixture: 6/6 로컬 성공
- 테스트: 105 passed, 1 skipped
- Ruff: 통과
- 안전 정책 위반: 0

모든 benchmark 결과는 **assisted**입니다. Autonomous solve 또는 원격 재현 결과로
해석하면 안 됩니다.

자세한 내용은 [최종 보고서](results/final/FINAL_REPORT.md)와
[재현 절차](results/final/REPRODUCE.md)를 참고하세요.

## 발표 자료

- [PowerPoint](Safety-first_CTF_Solving_Agent.pptx)
- [PDF](CTF_Solving_Agent.pdf)
