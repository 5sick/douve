# Hub를 Go로 옮기기 — 설계

상태: **완료** — 2026-10-24 제안, 2026-10-30 운영 전환 (아래 "전환 기록").
11-04 DB 스키마 v23(앱·서버 데이터 백업)부터 아래 "바꾸지 않는 것"의 DB 항목은 끝났다 — C++ Hub(`hub/`)는 v22까지만 열므로
바이너리만 바꿔 되돌릴 수 없다. **11-05 `hub/`(C++ 소스)·C++ 빌드·호환 시험 삭제** — 필요하면 git 기록(20bc0ae 이전)에서 꺼낸다.
아래는 당시 설계 기록이다.

## 목표

1. **한 언어·한 모듈**: Hub와 Agent가 같은 Go 모듈에서 보안 코드(패스키 확인, 서명 문장, 보관함 암호)를 함께 쓴다.
   지금은 같은 검증을 C++과 Go로 두 번 구현하고 고정 값 시험으로 맞추고 있다.
2. **메모리 안전**: 가장 신뢰받는 Hub의 외부 입력 파서(WebAuthn CBOR/COSE, JWT, Agent 메시지)를 Go로.
3. **의존성 줄이기**: Drogon·trantor·jsoncpp·curl·OpenSSL → Go 표준 라이브러리. `govulncheck` 하나로 전부 점검.
4. **정적 빌드 유지·단순화**: `CGO_ENABLED=0` 교차 빌드 (Docker·Alpine 빌드 없음). 바이너리는 CPU별 2개
   (amd64·arm64), 배포판을 가리지 않는다 (glibc·musl을 쓰지 않음).
5. **바꿔 끼우기 전환·되돌리기**: DB·통신·쿠키 형식을 그대로 → 바이너리만 바꿔 전환, 문제가 있으면 C++로 되돌림.

## 바꾸지 않는 것 (호환 계약)

전환이 끝나고 C++ Hub를 버릴 때까지 아래는 그대로다. 바꾸면 되돌릴 수 없게 된다.

| 항목 | 내용 |
|---|---|
| DB | SQLite, 스키마 v22 그대로 (새 마이그레이션 금지). 같은 파일을 C++·Go가 번갈아 열 수 있어야 한다 |
| 설정 | `/etc/douve/hub.json` 키·의미, systemd 자격증명 전달 방식 |
| 세션 | 쿠키 이름·속성, 토큰 해시(SHA-256), 기기 쿠키, 재확인 5분 |
| 패스키 | 저장된 COSE 공개키·sign count, rpId, 챌린지 만드는 법, 서명 문장(`douve-terminal-open:v1`, `douve-server-action:v1` …) |
| 감사 로그 | 해시 체인 공식, 웹훅 내보내기 형식·서명 |
| Agent 통신 | WebSocket 메시지 이름·필드, 인증 문장(`douve-agent-auth:v1`), 업데이트·서명 확인 |
| 입구·터널 | 라우팅 표 JSON, 터널(yamux) 경로 |
| 백업 | `douve-hub backup` 파일 형식 (C++ ↔ Go 서로 복원 가능) |
| 웹 화면 | `web/` 그대로 (빌드 없는 JS, 바이너리에 내장) |
| CLI | `douve-hub` 명령·옵션 (설치기가 부른다) |

## 바꾸는 것 (구조 검토 결과)

| 지금 | 바꿀 것 | 이유 |
|---|---|---|
| 모듈 둘: `agent/`(Go), `hub/`(C++) | 저장소 루트에 Go 모듈 하나 (`github.com/5sick/douve`), `cmd/douve-hub`, `cmd/douve-agent`, `internal/…` | 공통 코드를 import로 공유 |
| 패스키 확인을 Hub(C++)·Agent(Go) 각각 | `internal/webauthn` 하나 (Agent의 `termauth` 확인 코드를 일반화) | 같은 검증 한 벌, 퍼징도 한 곳 |
| 서명 문장·작업 이름을 양쪽 문자열로 | `internal/actions` 상수·함수 하나 | 고정 값 시험으로 맞출 필요가 없어짐 |
| Hub↔Agent 메시지를 문자열 키 JSON으로 각자 파싱 | `internal/proto`에 메시지 타입 (양쪽이 같은 struct) + 프로토콜 버전 | 필드 이름이 어긋나는 일 방지, 확장. 12-13 파일 전송·웹 터미널, 12-16 앱·백업·되돌리기·원격 화면·douve ssh·점검·터널·공유기 포트·연결 진단·신뢰 목록까지 옮김(선 위 모양 고정 시험 `proto_test.go`). 접속·상태(challenge·welcome·metrics·inventory·config 등)와 입구 경로표·`expose_req/res`는 아직 map. 프로토콜 버전은 없음 — 새 필드는 없으면 예전처럼 동작하게 더한다 |
| API 권한을 경로 목록(`apiNeed`)으로 핸들러와 따로 | 라우트를 등록할 때 필요한 역할을 함께 선언 (`route(GET, "/api/nodes", Operator, h)`) | 새 API의 권한 누락·불일치 방지 |
| 상태를 바꾸는 요청마다 출처·세션·재확인 검사를 손으로 | 미들웨어 (선언: `SameOrigin`, `Reauth`) | 빠뜨리기 어렵게 |
| CBOR 직접 파싱 | `fxamacker/cbor/v2` (널리 쓰이고 퍼징된 라이브러리) + 크기·깊이 제한 | 직접 짠 파서 제거 |
| 외부 HTTPS를 libcurl로 | `net/http` | Drogon 평문 사고 같은 빌드 구성 문제가 없어짐 |
| 메모리 상태(고치기·앱 작업 rid 등)를 맵마다 따로 | 공통 "대기 작업" 저장소 (만료·사용자 확인 포함) | 같은 코드 반복 제거 |
| Hub는 손으로 교체 | Agent처럼 서명 확인 후 업데이트 (`douve-hub update`, 나중에 자동) | 유지보수 |
| 릴리스: Docker로 Hub 정적 빌드 4분 | `go build` 교차 빌드 + `govulncheck` 매일 (CI), 취약점 나오면 릴리스 | 정적 빌드의 약점(다시 빌드해야 패치)을 자동화로 |

## 검토했지만 바꾸지 않는 것

| 안 | 결론 |
|---|---|
| 동적 빌드 (OS 라이브러리 사용) | ✗ Go는 TLS·암호가 표준 라이브러리라 OS 패치의 이점이 없고, 배포판별 빌드·시험만 늘어난다 |
| SQLite → PostgreSQL/MariaDB | ✗ 개인·소규모에 DB 서버를 하나 더 두는 부담. 파일 하나 백업·이전이 장점 |
| SQLite 드라이버 cgo(mattn) | ✗ 정적 빌드가 깨진다 → `modernc.org/sqlite` (순수 Go) |
| HTTP 프레임워크 (gin, echo, chi) | ✗ Go 1.22+ `net/http` 패턴(메서드·경로 변수)으로 충분 |
| 프런트엔드 프레임워크 (React 등) | ✗ 빌드 단계·의존성이 생긴다. 지금 화면으로 충분 |
| 통신을 protobuf/gRPC로 | ✗ 기존 Agent와 호환이 깨진다. JSON + 공통 타입이면 충분 |
| Hub·Agent를 바이너리 하나로 | ✗ 1GB 서버의 Agent에 Hub 코드까지 싣게 되고, 업데이트 단위가 커진다. 모듈만 하나로 |
| Google 로그인에 go-oidc | 보류 — 표준 라이브러리로 RS256 확인 (C++ 구현과 같은 범위, 시험 이식). 의존성 하나 아끼기 |

## 저장소 모양

```
go.mod                      module github.com/5sick/douve
cmd/douve-hub/              Hub main (CLI 포함)
cmd/douve-agent/            Agent main (지금 agent/cmd/douve-agent)
cmd/douve-sign/
internal/agent/...          Agent 전용 (지금 agent/internal/* — 경로만 옮김)
internal/hub/...            Hub 전용: server, auth, store, cluster(gateway, terminal, files, alerts …)
internal/proto/             Hub↔Agent 메시지 타입, 프로토콜 버전
internal/webauthn/          패스키 확인 (Hub·Agent 공통), CBOR/COSE
internal/actions/           서명 문장·작업 이름
internal/vault/             보관함 암호 (지금 agent/internal/vault)
internal/sign/              릴리스 서명 (지금 agent/internal/sign)
web/                        그대로 (go:embed)
hub/                        C++ Hub — 전환 끝날 때까지 보험 (11-05 삭제)
tests/e2e/                  그대로 — Hub 바이너리 경로를 받으므로 C++·Go 둘 다에 돌린다
```

Agent 코드는 경로만 옮기고 동작은 바꾸지 않는다 (import 경로 변경 커밋을 따로).

## 진행 순서 (단계마다 E2E가 정답지)

| 단계 | 내용 | 통과해야 할 E2E |
|---|---|---|
| 0 ✅ | 모듈 정리 (Agent 이동), `internal/actions` 공통화 (`webauthn`·`proto`는 Hub가 필요할 때 1·2단계에서) | Agent 시험 전부 |
| 1 ✅ | 뼈대: 설정, DB(v22 열기만), HTTP·정적 화면, 세션, Google·패스키 로그인, 초대, 복구 코드, 역할 | google 11·passkey 14·invite 12 (recovery·rbac는 알림 채널·서버가 필요해 2·5단계에서) |
| 2 ✅ | Agent 게이트웨이: 등록·인증·메트릭·인벤토리·알림(끄기 포함)·업데이트 배포 | agent, settings (알림 채널·감사 기록 내보내기 포함) |
| 3 ✅ | 입구·서비스·내부 길·터널·공유기 포트 | edge, devnet, tailscale |
| 4 ✅ | 웹 터미널·신뢰 목록·녹화·파일 | terminal |
| 5 ✅ | 보안 감시·점검표·연결 진단·알림 채널·감사 체인·백업/복원 CLI | security, checkup, reach |
| 6 ✅ | 앱·보관함 | compose |
| 7 ✅ | 운영 DB 사본 리허설 → 전환. C++ 바이너리 보관, 문제 있으면 되돌림 | 전부 + 운영 확인 |

C++ 단위 시험 127개는 Go 시험으로 옮긴다. 파서(CBOR, JWT, 설정, Agent 메시지)는 Go 퍼징을 단다.

## 정적 빌드와 배포판

`CGO_ENABLED=0` 바이너리는 C 라이브러리를 쓰지 않고 커널 시스템 콜만 쓴다 → Ubuntu·Debian·Rocky·Alpine 등 어디서나
같은 파일. 필요한 것: CPU 종류(amd64·arm64), 커널 3.2 이상. 차이: DNS·사용자 조회를 Go 구현으로 한다
(LDAP·sssd 계정은 `os/user`로 보이지 않음 — Douve는 /etc/passwd 계정만 쓴다).

## 위험과 대응

| 위험 | 대응 |
|---|---|
| 기능 누락 | API 119개·CLI 11개 목록을 체크리스트로, E2E 13개 + 브라우저 시험 |
| 호환 깨짐 (DB·쿠키·체인) | 위 "바꾸지 않는 것" 각 항목에 C++이 만든 데이터를 Go가 읽는 시험, 반대도 |
| 전환 중 새 기능 | 전환이 끝날 때까지 Hub 새 기능은 Go 쪽에만 (C++은 보안 수정만) |
| 되돌리기 | 스키마를 바꾸지 않으므로 바이너리만 바꿔 되돌림. 전환 후 일정 기간 C++ 바이너리 보관 |

## 전환 기록 (2026-10-30)

- 리허설(10-29): 운영 백업을 Go·C++ Hub에 각각 복원해 API 28개 응답 비교 — 차이 0. 신뢰 목록 v1 유지(승인 대기 없음),
  알림 판단 같음, Go가 쓴 DB를 C++로 다시 열어도 정상(감사 체인 정상).
- 운영 유닛과 같은 샌드박스(systemd-run, SystemCallFilter 포함)에서 Go Hub 서버 기동 확인.
- 15:13 UTC node2 전환 `v0.3.1-20-gf16087b`. 백업 `/var/lib/douve/backups/pre-go-20261030151301.db`,
  이전 바이너리 `/usr/local/bin/douve-hub.12096f6`(C++), 이전 Agent 배포 파일 `/usr/local/share/douve/agent.ff77343`.
  Agent 3대 1초 안에 재접속 → 자동 업데이트 → 새 버전으로 재접속. 입구 라우팅 표·내부 길·터널·메트릭 정상.
- 되돌리기: `sudo install -m 755 /usr/local/bin/douve-hub.12096f6 /usr/local/bin/douve-hub && sudo systemctl restart douve-hub`
  (DB 형식 같음, 백업 복원 불필요. 새 Agent는 C++ Hub와도 맞음).
  **11-04 이후 해당 없음**: DB가 v23이 되어 C++ Hub는 열지 못한다. C++로 돌아가려면 `pre-go-20261030151301.db`로
  복원해야 하고 그 뒤의 변경(보관함·백업 설정 등)을 잃는다 — 사실상 되돌리기 경로는 없다.
