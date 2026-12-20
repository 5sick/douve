# CLAUDE.md

Douve: 개인 서버 관리 도구. Hub(Go, 2026-10-30 C++에서 전환 — docs/hub-go.md, C++ 소스는 11-05 삭제) + Agent(Go). 설계는 docs/ 참고.
진행 상황은 docs/progress.md 맨 위 "현재 상태", 방향은 docs/roadmap.md "지금 방향".
클라우드(GitHub) 세션은 docs/handoff.md(된 것·할 것·지침)를 먼저 읽는다.

## 저장소 구조
- Go 모듈 하나(저장소 루트 go.mod, `github.com/5sick/douve`): `cmd/douve-hub`, `cmd/douve-agent`, `cmd/douve-sign`,
  Hub 전용 `internal/hub/…`, Agent 전용 `internal/agent/…`, Hub·Agent 공통 `internal/vault`·`internal/sign`·`internal/actions`·`internal/termauth`(터미널 신뢰 목록·서명 문장)·`internal/webauthn`·`internal/proto`(Hub⇄Agent 메시지 형식, 지금은 파일·터미널만)·`internal/release`(릴리스 받기·서명 확인, 설치기와 `douve-hub update`).

## 명령
- `make test` — 전체 단위 테스트 (변경 후 반드시 실행), `make e2e` — E2E
- `make hub` / `make agent` — 빌드, `make package` — 배포용 바이너리 + .deb
- `make fmt` — gofmt
- CI: 개발 저장소는 수동 실행만(무료 한도). 평소 확인은 로컬 `make test`·`make e2e`.

## 규칙
- 문서·주석·사용자 메시지는 한국어.
- 보안 관련 코드(인증, 세션, WebAuthn, 에이전트 인증)는 테스트 없이 머지하지 않는다.
- 설치 스크립트는 Ubuntu 26.04(sudo-rs, uutils coreutils)와 Rocky 9 양쪽에서 동작해야 한다.
  예: `install /dev/stdin` 금지, sudoers에 `requiretty` 금지.
- Hub·Agent 모두 CGO 없이 정적 빌드 (1GB x86 노드와 ARM 노드 모두 지원).

