# `douve ssh` 설계

상태: 구현 (2026-11-15, S0~S4). root Agent 경로는 Ubuntu에서 확인. SELinux 강제 모드 서버(Rocky 등)는 127.0.0.1 임시 포트 방식으로 구현 (12-13, 아래 "S5 구현") — **node3 실기 확인 전**.
사용자 결정: 브라우저로 승인, 필요할 때만 여는 일회성 터널.

## 쓰는 법

```sh
douve login https://douve.example.com   # 한 번: 브라우저에서 코드를 확인하고 연결
douve ssh ubuntu@node2                  # 접속마다: 브라우저에서 키 지문을 확인하고 패스키로 승인
douve ssh ubuntu@node2 -- uptime        # ssh 인자는 그대로 넘어간다
douve ssh --keep 10m ubuntu@node2       # 승인한 연결을 마지막 사용 뒤 10분 두고, 그 안의 다음 douve ssh는 다시 승인 없이 쓴다
douve ssh --close ubuntu@node2          # 둔 연결을 바로 끊는다 (douve logout도 모두 끊는다)
```

`--keep`(최대 1시간, `DOUVE_SSH_KEEP=10m`로 기본값)은 명령줄 도구만의 기능이다. OpenSSH 연결 다시 쓰기(ControlMaster)로
승인한 연결 하나 위에 세션을 더 연다. Agent·Hub는 그대로 "승인 한 번에 연결 하나"이고, 출입 기록에는 그 연결 하나
(열림·닫힘·전체 시간·전송량)만 남는다. 그 시간 동안 **이 컴퓨터의 같은 계정 프로그램은 승인 없이** 그 서버에 들어갈 수 있다
(제어 소켓은 설정 폴더 `mux/`, 0700). 윈도우 OpenSSH는 지원하지 않아 `--keep` 없이 접속한다.

`douve`는 내 컴퓨터용 실행 파일 하나다(리눅스·맥·윈도우, `make cli`). OpenSSH 클라이언트(`ssh`)가 있어야 한다.
`douve login`으로 받는 토큰은 접속 **요청**만 만들 수 있다. 접속은 매번 패스키 승인이 필요하고, 토큰은 계정 화면에서 끊을 수 있다.

## 목표

내 PC의 터미널에서 `douve ssh node2`로 서버에 접속한다. 22번이나 새 포트를 열지 않고, NAT 뒤 서버에도 닿는다.
접속마다 패스키로 승인하고, 접속이 끝나면 통로와 임시 키가 함께 사라진다.

## 흐름

```
douve CLI ── 임시 키 생성 ──┐
   │                        │ 승인 요청(서버·계정·공개키 지문)
   │                        ▼
   │                   브라우저 승인 화면 ── 패스키 서명 ──▶ Hub
   │
ssh ─ ProxyCommand ─ WSS(443) ─▶ Hub ◀─ WSS(Agent가 이 접속용으로 새로 연다) ─ Agent ─ sshd -i
```

1. CLI가 메모리에서 임시 ed25519 키를 만든다. 개인키는 PC를 떠나지 않는다.
2. CLI가 Hub에 승인 요청을 보내고 주소를 띄운다. 사용자는 로그인된 브라우저에서 서버·계정·지문을 보고 패스키를 터치한다.
3. 서명 문장은 기존 `douve-server-action:v1` 형식을 쓴다. 작업 이름은 `ssh-key:<계정>:<공개키 SHA-256>`
   (`internal/actions`). 서버 id·시각·1회용 값이 함께 묶인다.
4. Hub가 서명을 Agent에 넘긴다. Agent는 터미널과 같은 신뢰 목록(`internal/termauth`)으로 **직접** 검증한다.
5. Agent가 Hub로 이 접속 전용 WebSocket을 새로 열고, Hub는 CLI 쪽 WebSocket과 바이트만 잇는다.
6. Agent가 이 스트림에 `sshd -i`를 띄운다. 스트림이 끝나면 임시 키 파일과 설정을 지운다.

승인 한 번에 접속 한 번이다. `scp`·`rsync`를 여러 번 돌리면 그만큼 터치한다.
"서명 없이 일정 시간 다시 열기"를 하지 않는다는 터미널 쪽 결정과 같다.

## 왜 이렇게 하나

| 결정 | 이유 | 대안과 버린 이유 |
|---|---|---|
| Hub 중계 터널 (443) | 포트를 열지 않고 NAT 뒤에서도 동작, 접속할 때만 존재 | 기기 WireGuard: UDP 51821과 기기 등록이 필요. 내부 길이 켜진 기기의 직접 연결은 나중에 추가 |
| 접속별 WebSocket | 메트릭·제어가 흐르는 Agent 연결과 분리, 흐름 제어가 단순 | 기존 Agent 연결에 섞기: 큰 전송이 제어 메시지를 막을 수 있음 |
| SSH CA 없음, 공개키에 패스키 서명 | Hub에 CA 키가 있으면 장악된 Hub가 인증서를 찍어 낸다 | 짧은 수명 CA 인증서: 위와 같은 이유로 버림 (로드맵의 옛 계획) |
| 접속마다 `sshd -i` (S0에서 확인) | 기존 sshd 설정·`authorized_keys`를 건드리지 않음, sshd가 포트를 듣지 않아도 됨 | Agent 내장 SSH 서버: PTY·SFTP를 새로 구현해야 함. loopback sshd + `expiry-time` 임시 키: S0 실패 시 대안 |
| OpenSSH 클라이언트 그대로 사용 | 설정·도구(`scp`, `rsync`, 에디터 원격)가 그대로 동작 | 자체 클라이언트: 이득 없음 |

`sshd -i` 설정은 임시 파일로 준다: 임시 키만 허용, 비밀번호 인증 끔, `AllowTcpForwarding no`.
포트 전달은 처음에는 막는다(서버의 127.0.0.1 전용 포트로 가는 길이 되기 때문).

## 호스트 키

Hub가 알려 주는 호스트 키는 믿지 않는다. CLI는 Douve 전용 known_hosts에 저장하고
`StrictHostKeyChecking=accept-new`, `HostKeyAlias=douve-<서버 id>`로 접속한다.
처음 접속에서 고정하고, 이후 바뀌면 OpenSSH가 접속을 거부한다.

## 막는 것과 못 막는 것

Hub가 장악된 경우를 기준으로 쓴다.

**막는 것**
- 승인된 SSH 세션의 내용 읽기와 입력 끼워 넣기 (호스트 키를 고정한 뒤의 접속. 웹 터미널과 다른 점)
- 사용자 터치 없이 서버에 접속 (Agent가 패스키 서명을 직접 검증)
- 서명 재사용 (1회용 값, 시각 범위)

**못 막는 것**
- **승인 화면 속이기.** 승인 화면을 Hub가 내주므로, 장악된 Hub는 화면에는 내 지문을 보여 주고 공격자의 키에 서명받을 수 있다.
  터치 한 번에 서버 하나, 접속 한 번이지만 그 서버의 해당 계정으로 들어온다. 이때 사용자 자신의 접속은 실패하므로 흔적은 남는다.
  이 틈은 CLI가 Hub 코드 없이 직접 서명(FIDO2)해야 닫힌다. FIDO2는 나중 과제다.
- **첫 접속의 중간자.** 호스트 키가 아직 고정되지 않은 첫 접속은 TOFU다.
- **Hub 중단.** Hub가 멈추면 이 길은 쓸 수 없다. 비상 출입구는 별도로 유지한다.
- **장악된 서버 자체.** 그 서버의 root는 세션을 볼 수 있다.
- **`--keep`으로 둔 연결.** 그 시간 동안 내 컴퓨터의 같은 계정 프로그램은 터치 없이 그 서버에 들어간다. 쓰지 않으면(기본) 해당 없음.

## 잃는 것

Hub가 내용을 보지 못하므로 웹 터미널 같은 **세션 녹화가 없다.** 감사 기록에는 누가·언제·어느 서버·어느 계정·지문·끝난 시각·전송량만 남는다.
모든 트래픽이 Hub를 거치므로 큰 파일 전송은 Hub 회선과 CPU의 영향을 받는다.

## 구현 순서

- [x] S0. 실기 확인 (11-15, node2 Ubuntu 26.04): 일회용 systemd 유닛(`RuntimeDirectory`)에서 임시 설정으로 `sshd -i` — 명령 실행·sftp 됨,
      다른 키·다른 계정·만료된 키 거부, 포트 전달 막힘, 끝나면 설정이 저절로 지워짐. 실제 코드 경로(`sshgate.Start`: systemd 유닛 + 소켓 쌍)도
      같은 서버에서 root로 확인 (`TestRootUnit`, 평소에는 건너뜀). Rocky는 S5.
- [x] S1. Agent: `internal/agent/sshgate` — 서명 검증, root는 systemd 유닛으로(`UnitArgs`), root가 아니면 직접(`Prepare`, 개발·시험),
      Hub가 준 통로에 `sshd -i`를 잇기 (`ssh_open`)
- [x] S2. Hub: `douve login`(코드 확인 + 패스키 재확인 → 토큰, DB에는 해시만, 스키마 v24), 접속 요청·승인 화면(`/ssh-approve`),
      승인될 때까지 기다렸다가 통로 잇기(`/api/ssh/stream`), 서버당 8개, 감사 기록(`ssh_approved`·`ssh_opened`·`ssh_closed`)
- [x] S3. `douve` CLI (`cmd/douve`, CGO 없음): `login`·`ssh`·`logout`. 접속마다 임시 ed25519 키, 호스트 키는 CLI 전용 known_hosts에 고정.
      릴리스에 포함(11-15: `release.yml`, 서명된 SHA256SUMS). 자기 Hub에서도 받을 수 있다 — `make upgrade`가 `dist/cli`를 넣고
      계정 화면 "내 컴퓨터에 설치하기"에 링크와 SHA-256이 나온다 (Hub가 주는 파일은 Hub를 믿는 만큼만 믿을 수 있다)
- [x] S4. E2E `tests/e2e/ssh_flow.sh`(실제 ssh·sshd·브라우저 패스키: 로그인, 접속, 종료 코드, 호스트 키가 바뀌면 거부, 연결 끊기),
      Hub 단위 시험(남의 요청은 못 봄·못 엶, 승인 전에는 Agent에 아무것도 안 감), security.md

- [ ] S5. SELinux 강제 모드 (12-11 node3 Rocky 9.8 실기). 12-13 구현 (아래 "S5 구현"), node3 실기 확인 남음.
      12-11 판까지는 Agent가 분명한 오류로 거절했다 (전에는 이유 없는 EOF).
      알아낸 것:
      - 셸을 거쳐 `exec sshd`하면 sshd_t → 사전 인증 자식(sshd_net_t)이 통로에 쓰지 못해 키 교환에서 끊긴다.
        그래서 sshd를 유닛의 주 명령으로 바로 띄우고 설정·키는 `ExecStartPre`로 쓰도록 바꿨다 (Ubuntu에서도 그대로 동작 확인).
      - sshd_t는 ExecStartPre가 만든 파일(initrc_var_run_t)을 못 읽는다 → 폴더를 `sshd_var_run_t`로 바꾼다
        (`etc_t`로 하면 systemd가 유닛 끝에 지우지 못해 남는다).
      - 남은 벽: Agent(unconfined_service_t)가 만든 소켓 쌍을 sshd_t가 쓰지 못한다 (표준 오류도 못 씀, dontaudit라 AVC 기록 없음).
        유닛을 Agent와 같은 영역으로 띄우면 인증까지는 되지만 로그인 세션으로 영역을 옮기지 못해 끊긴다.
        일회용 socket 유닛의 `Accept=yes`는 systemd-run으로 만들 수 없다 (템플릿이 필요).
      - 되는 방법 (손으로 확인): sshd를 `127.0.0.1:<임의 포트>`에서 데몬으로 띄우고 Agent가 TCP로 붙기 —
        키 로그인·`unconfined_t` 세션까지 정상. 다만 접속을 기다리는 잠깐 동안 그 서버의 다른 계정·호스트 네트워크 컨테이너도
        그 포트에 붙을 수 있다 (임시 키가 없으면 인증은 못 함). 다른 길은 작은 SELinux 정책 모듈을 설치하는 것.
      → 12-13 사용자 결정: (가) 127.0.0.1 임시 포트로 한다.

## 남은 것
- SELinux 강제 모드 지원(S5)의 node3 실기 확인. 맥·윈도우에서 CLI 실제 실행(빌드만 확인). `scp`·`rsync`는 `-o ProxyCommand`를 직접 써야 한다(감싸는 명령 없음).
- 승인 화면 속이기를 닫으려면 CLI가 직접 서명(FIDO2)해야 한다 — 아래 "못 막는 것".

## S5 구현: 127.0.0.1 임시 포트 + nftables (12-13)

사용자 결정 (가). 코드는 `internal/agent/sshgate/tcp.go`. SELinux가 강제 모드인 서버에서만 이 길을 쓰고, 다른 서버는 위의 `sshd -i` 그대로다.

1. 패스키 서명 확인은 같다.
2. Agent가 `127.0.0.1:6010~6019` 중 빈 포트를 고른다. SELinux 정책에서 sshd_t가 열 수 있는 포트는 ssh(22)·X11(6000~6020)·VNC뿐이라
   X11 전달이 쓰는 범위를 쓴다.
3. 일회용 유닛(`douve-ssh-<id>`, `Type=notify`)으로 sshd를 데몬(`-D`)으로 띄운다. 설정은 `-i`와 같고 `ListenAddress 127.0.0.1:<포트>`,
   `MaxStartups 1`이 더해진다. sshd보다 먼저 `ExecStartPre`가 nftables 표 `inet douve_sshgate_<id>`를 건다:
   ```
   output: ip daddr 127.0.0.1 tcp dport <포트> socket cgroupv2 level 2 "system.slice/douve-agent.service" accept
           ip daddr 127.0.0.1 tcp dport <포트> reject with tcp reset
   input:  tcp dport <포트> iif != "lo" drop
   ```
   경로는 Agent의 `/proc/self/cgroup`에서 읽는다. 표는 유닛이 끝나면 `ExecStopPost`가 지운다.
4. `Type=notify`라 systemd-run은 sshd가 포트를 연 뒤에 돌아온다. 그때 Agent가 TCP로 붙어 Hub 통로에 잇는다.
   포트를 다른 프로세스가 먼저 잡고 있었으면 sshd가 실패하므로 남의 포트에 붙지 않는다(sshd는 SO_REUSEPORT를 쓰지 않는다).
   실패하면 다른 포트로 모두 3번까지 해 본다.
5. 접속이 끝나면 Agent가 유닛을 멈춘다. Agent가 죽어도 `RuntimeMaxSec`(임시 키 2분 + 인증 대기 30초) 뒤 유닛이 끝나고 표도 지워진다.
   로그인한 세션은 `KillMode=process`라 리스너가 끝나도 이어진다 (배포판 sshd.service와 같은 방식).

**제한을 못 걸면 열지 않는다** (12-13 사용자 결정). nft가 없거나, cgroup v2가 아니거나, Agent cgroup 경로가 이상하거나, 규칙이 걸리지
않으면 sshd를 띄우지 않고 이유를 밝혀 거절한다 (nft가 없으면 nftables를 설치하라고 안내).

**막는 것**: 리스너가 떠 있는 동안 그 포트에 붙는 다른 계정의 프로세스, 호스트 네트워크 컨테이너(rootful 포함), Agent 밖의 root 프로세스.
**못 막는 것**: 그 서버의 root(규칙을 지울 수 있다), Agent 자신과 Agent cgroup 안의 자식 프로세스. 앞의 "막는 것과 못 막는 것"(Hub 장악)은 그대로다.

확인한 것: 단위 시험(규칙·유닛 인자·실패 시 거절·포트 다시 고르기·통로 잇기). 규칙 자체는 클라우드 개발 환경의 커널 6.18·nftables 1.0.9에서
네트워크·cgroup 이름 공간을 따로 만들어 걸어 봄 — 지정한 cgroup의 연결은 통과, 다른 cgroup·최상위의 연결은 거절, 표를 지우면 다시 붙음.
확인 안 한 것: Rocky 9 커널(5.14)·SELinux에서 실제 접속, sshd_t가 6010~6019를 열 수 있는지, Rocky sshd의 systemd 알림 — 아래 절차.

### node3 확인 절차 (사용자)
```sh
# 1. 이 판의 Agent로 올린 뒤 (설정 → 켜는 기능에서 douve ssh 켬)
getenforce                      # Enforcing
nft --version; rpm -q nftables  # 없으면 dnf install nftables
cat /proc/$(systemctl show -p MainPID --value douve-agent)/cgroup   # 0::/system.slice/douve-agent.service

# 2. 내 PC에서
douve ssh <계정>@node3 -- 'id; echo ok'

# 3. 접속해 있는 동안 node3에서 (리스너는 접속 뒤 최대 2분 30초 동안 떠 있다)
douve ssh <계정>@node3          # 셸을 하나 열어 둔 채로
sudo ss -ltnp | grep 127.0.0.1:601
sudo nft list tables | grep douve_sshgate
sudo -u nobody bash -c 'exec 3<>/dev/tcp/127.0.0.1/<포트>' ; echo $?   # 거절되어야 함 (Connection refused)

# 4. 끝난 뒤
sudo nft list tables | grep douve_sshgate   # 없어야 함
systemctl list-units 'douve-ssh-*'          # 없어야 함
sudo ausearch -m avc -ts recent | grep -i ssh   # 거부 기록이 있으면 알려 주기
# 안 되면: journalctl -u 'douve-ssh-*' --since '10 min ago'
```
또는 node3에서 root 시험: `sudo DOUVE_SSHGATE_ROOT_TEST=<계정> /tmp/sshgate.test -test.run RootUnit -test.v`
(빌드: `go test -c -o /tmp/sshgate.test ./internal/agent/sshgate`). Ubuntu에서 포트 방식만 보려면 `DOUVE_SSHGATE_TCP=1`을 더한다.

## 정할 것 (구현 전)

- ~~파일 전송이 터치 한 번에 끝나야 할 만큼 잦다면 승인 범위(짧은 시간 동안 여러 접속)를 다시 논의한다~~ → 12-17 사용자 결정(추천안):
  Agent 규칙은 그대로(승인 한 번 = 연결 하나). 승인 한 번으로 시간을 열어 두면 개인 키를 디스크에 남겨야 하고 "승인 화면 속이기"의
  피해가 커지기 때문이다. 대신 명령줄 도구 `douve ssh --keep`이 승인한 연결을 정한 시간 동안 다시 쓴다(위 "쓰는 법").
  시험은 `cmd/douve/main_test.go`(인자·소켓 경로·폴더 권한·가짜 ssh). 실제 OpenSSH로는 이 환경에 ssh가 없어 못 돌림 — 사용자 PC에서 확인.
- ~~포트 전달을 켤 수 있게 할지~~ → 12-13 하지 않기로.
- ~~운영자 역할에 `douve ssh`를 허용할지~~ → 12-13 사용자 결정: 허용, 터미널과 같은 서버별 권한. S0~S4 구현 때부터 이미 그렇게
  동작한다(Hub는 `Access.Node`·허락된 로그인 계정으로 고르고, Agent는 그 서버가 허락된 운영자 키를 믿는다. 시험:
  `TestSSHRequestBelongsToItsUser`의 운영자 토큰, termauth 운영자 키 시험).
