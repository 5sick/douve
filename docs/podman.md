# Podman 지원

상태: root Podman 구현, rootless 1·2·3단계(목록·앱·백업) 구현 (2026-11-30). 실제 컨테이너가 도는 Podman 서버에서는 아직 확인하지 않았다.
사용자 결정 (11-30): Podman을 주력으로 검토, **Podman은 rootless로 간다.** Docker 지원은 그대로 둔다.

## 무엇이 되나

Docker로 하던 일을 Podman 컨테이너에도 한다. 한 서버에 둘 다 있으면 양쪽을 모두 본다.

| 기능 | Podman에서 |
|---|---|
| 서버 화면의 컨테이너 목록·상태·포트 | 된다 (컨테이너마다 엔진 표시) |
| 앱 찾기·보관함으로 옮기기·다시 배포 | `podman compose`로 한다. **compose 공급자가 docker-compose여야 한다** (아래) |
| 앱·볼륨 백업, 되돌리기 | `podman exec·cp·inspect·stop·start`로 한다 |
| 값이 안 채워진 채 실행 중인 컨테이너 알림 | 된다 |

## 어떻게 보나

- 목록: Podman의 Docker 호환 API 소켓 `/run/podman/podman.sock` (root, 시스템). Docker의 `/var/run/docker.sock`과 같은 코드로 읽는다.
  이 소켓은 `podman.socket` 유닛이 만든다: `sudo systemctl enable --now podman.socket`.
  소켓이 꺼져 있고 `podman` 명령만 있으면 서버 화면에 켜는 명령을 안내한다.
- 작업: 컨테이너가 나온 엔진의 명령(`docker`·`podman`)을 그대로 부른다. 쓰는 하위 명령과 출력이 같다.
- compose 라벨: `podman compose`(docker-compose 공급자)와 요즘 podman-compose는 `com.docker.compose.*` 라벨을 단다.
  예전 podman-compose의 `io.podman.compose.*`만 있으면 그것으로 채운다.

## rootless (계정별 Podman)

### 확인한 것 (node2, 11-30)
- Agent 샌드박스(ProtectHome=read-only, ProtectSystem=strict) 안의 root가 `/run/user/<uid>/podman/podman.sock`에 붙어 목록을 읽는다.
- root가 `systemd-run --machine=<계정>@ --user --pipe --wait`로 그 계정의 systemd 안에서 podman을 돌린다
  (rootless, cgroup은 systemd). 표준 입력·출력·종료 코드가 그대로 넘어온다.

### 1단계: 목록 (구현)
- `/run/user/<uid>`가 있는 계정(로그인 중이거나 linger) 중 podman 소켓이 있으면 그 소켓으로 컨테이너를 읽어 계정 이름을 붙인다.
- 소켓은 없거나 응답하지 않는데 컨테이너 저장소(`~/.local/share/containers/storage`)가 있는 계정은 서버 화면에 켜는 명령을 안내한다:
  `sudo loginctl enable-linger <계정>`, `sudo systemctl --machine=<계정>@ --user enable --now podman.socket`
- 계정 컨테이너는 **백업에서 뺀다.** 3단계 전에는 root로 건드리지 않는다.

### 2단계: 앱(찾기·옮기기·다시 배포) — 구현 (11-30)
시험: 단위(이름 접두어·파일·덮어쓰기·남의 이름 거부·systemd-run 인자), Hub(서명에 계정, 다른 이름 저장 거부),
E2E `tests/e2e/podman_user_flow.sh` 19개(root가 아닌 Agent = 자기 계정), root 경로는 `TestRootOwnerFileOps`
(평소 건너뜀, node2에서 ubuntu 계정으로 통과: 주인·권한 유지, /etc/shadow 링크 거부, 덮어쓰기 /run/user/1001/douve 600).
아직: 실제 rootless 컨테이너가 도는 앱으로 찾기·옮기기·배포 (podman compose + docker-compose 공급자).
`sudo douve-agent deploy <앱>`(서버에서 직접)은 root 앱만 한다.
앱 페이지의 다시 시작·최근 로그(12-13)도 계정 앱은 그 계정으로 실행한다(compose restart·logs, `systemctl --user restart`).
계정 Quadlet 앱의 로그만 root가 journal에서 `_UID=<uid>`와 그 유닛으로 골라 읽는다(계정 journal은 설정에 따라 그 계정이 못 읽을 수 있어서).
E2E `podman_user_flow.sh`에 포함.

계정 앱은 그 계정이 바꿀 수 있는 파일과 명령이므로, root로 하면 안 되는 것들이 있다.
- **명령은 그 계정으로.** `podman compose ...`를 `systemd-run --machine=<계정>@ --user`로.
- **파일 읽기·쓰기도 그 계정으로.** 지금은 도우미(root)가 compose·env 파일을 고쳐 쓴다(임시 파일 → 이름 바꾸기).
  계정 앱에서 root가 하면 계정이 심어 둔 심볼릭 링크로 시스템 파일을 덮을 수 있다. 계정 권한의 명령으로 읽고 쓴다.
- **덮어쓰기 파일(배포할 때 값이 든 파일)** 은 그 계정의 `/run/user/<uid>/` 아래, 그 계정 소유 0600으로. 배포 후 지운다.
- **보관함 이름 범위:** 계정 앱은 `<계정>.`으로 시작하는 이름의 값만 쓸 수 있다. 옮기기는 이름에 이 접두어를 붙이고,
  배포는 다른 이름을 참조하면 거부한다 (Agent가 확인). 계정이 자기 compose 파일에 남의 값 이름을 적어 빼 가지 못하게.
- **서명 문장에 계정을 넣는다:** `app-import:<앱>`·`app-deploy:<앱>` → 계정 앱은 `app-import:<계정>/<앱>` 등.
  root 앱에 받은 서명을 같은 이름의 계정 앱에 쓰지 못하게.
- Hub: 앱 식별을 (서버, 계정, 앱 이름)으로. 화면에 계정 표시.

### 3단계: 백업·되돌리기 — 구현 (11-30)
- 작업(Job)·계획(Plan)에 계정. 컨테이너를 고를 때 계정까지 맞춘다 (다른 계정·root의 같은 이름 컨테이너에 넣지 않는다).
  사본 안의 계획에 계정이 기록되고, 사본은 보관함 키로 확인되므로 Hub가 계정을 바꿔치기할 수 없다.
- 컨테이너는 `계정/이름`으로 가리킨다. `podman exec·cp·inspect`는 그 계정의 systemd 안에서.
- **멈추기·시작·재시작은 Podman API 소켓으로** (root·계정 모두). `podman start`를 임시 유닛 안에서 부르면 컨테이너를 지키는
  conmon이 그 유닛에 남아 유닛이 끝나지 않는다 — node2에서 확인: 컨테이너는 뜨지만 systemd-run이 90초 뒤 실패.
- **계정 앱 백업에는 서버 경로를 넣을 수 없다** (Hub·Agent 모두 거부). 계정 폴더에 root로 되돌려 쓰면 그 계정이 심어 둔
  링크로 시스템 파일을 덮을 수 있다. 데이터는 컨테이너 안 경로(볼륨)로 가져온다.
- 시험: 단위(계정 맞추기·서버 경로 거부·되돌리기가 다른 계정에 안 들어감), Hub 검사, E2E podman_user_flow(백업 실행 포함 22개),
  root 경로 `TestRootOwnerCLI`(평소 건너뜀, node2 ubuntu 계정의 시험 컨테이너로 exec·cp·cp -a·inspect·stop·start 통과).
  계정 앱 되돌리기는 단위 시험만 (E2E에서는 백업까지).

## Quadlet 앱 (구현 11-30)

Podman에서 서비스를 띄우는 표준은 Quadlet이다: `.container` 파일 → systemd 생성기가 `<이름>.service`를 만든다.
compose 라벨이 없고 `PODMAN_SYSTEMD_UNIT` 라벨이 있는 컨테이너를 Quadlet 앱으로 다룬다 (앱 이름 = 파일 이름, 서비스 = 컨테이너 하나).

- **원본 파일:** `systemctl [--user] show -p SourcePath --value <유닛>` (생성기가 기록한 `.container` 경로). 계정 앱은 그 계정으로.
- **찾기:** `[Container]`의 `Environment=`(따옴표·여러 쌍), `EnvironmentFile=`의 평문 값. `Secret=douve-<보관함 이름>,type=env,target=<변수>`는 보관함 값.
- **보관함 값 → Podman secret:** compose 앱처럼 덮어쓰기 파일로 넣지 않고, Podman secret(`podman secret create --replace douve-<이름> -`)으로
  넣는다. 컨테이너 설정(`podman inspect`)에 값이 남지 않는다.
- **옮기기:** 값 보관 → Podman secret 만들기 → 파일의 평문을 `Secret=` 줄로 바꾸기(그 계정 권한, 주인·권한 유지) → `daemon-reload`.
  유닛은 다시 시작하지 않는다 (다음 배포 때).
- **배포:** 보관함 값으로 secret을 갱신하고 `daemon-reload`, `systemctl [--user] restart <유닛>`.
- **URL 안 비밀번호**(`mysql://u:비번@db`)는 Quadlet에서 일부만 바꿀 수 없어 옮기지 않는다 (화면에 이유).
- **못 막는 것:** Podman secret은 기본(file 드라이버)으로 그 계정의 저장소에 평문에 가깝게 저장된다 (그 계정·root는 읽을 수 있다).
  원래 그 앱에 들어갈 값이다. 환경변수로 들어가므로 컨테이너 안의 프로그램은 값을 본다.
- **백업:** Quadlet 앱도 앱 이름·서비스로 고를 수 있다 (컨테이너 안 경로).
- **멈춘 앱 (12-12):** Quadlet 컨테이너는 보통 `--rm`이라 유닛이 멈추면 컨테이너가 없어진다. 그래서 컨테이너뿐 아니라
  systemd 생성기 폴더(`/run/systemd/generator/`, 계정은 `/run/user/<uid>/systemd/generator/`)의 유닛 파일도 본다.
  `SourcePath=`가 `.container`인 유닛은 컨테이너가 없어도 앱으로 남고 화면에 "멈춰 있음"으로 보인다. "배포해서 시작"이 유닛을 다시 띄운다.
  계정 폴더는 그 계정이 쓸 수 있으므로 거기서 얻은 경로는 그 계정 권한으로만 읽고 쓴다 (다른 계정 앱과 같은 길).
- **앱 페이지 (12-12):** 앱마다 상태(컨테이너)·서비스·비밀값·백업과, 그 서버 터미널에서 칠 로그·다시 시작 명령을 한 화면에 모은다.
  Hub는 로그를 가져오지 않는다 (로그에 비밀값이 섞일 수 있어 Hub에 새 권한을 만들지 않았다). 컨테이너와 서비스는 인벤토리의
  `project`(compose)·`unit`(Quadlet)과 호스트 포트로 묶는다.
- 시험: 단위(Environment 따옴표·역슬래시, 옮기기·배포, URL 거부, 계정 규칙), E2E podman_user_flow(Quadlet 포함 32개),
  root 경로 `TestRootQuadlet`(평소 건너뜀) — node2 ubuntu 계정의 실제 Quadlet 유닛(alpine)으로 원본 찾기 → 옮기기 →
  다시 시작까지 통과, 컨테이너 안에 값이 들어가고 `podman inspect`에는 값이 없음을 확인.

## 제한

- **계정별(rootless) 컨테이너는 아직 보기만 한다** (위 1단계). 앱 작업·백업은 2·3단계.
- **compose 공급자:** `podman compose`는 docker-compose가 있으면 그것을, 없으면 podman-compose를 부른다.
  podman-compose는 합친 설정을 JSON으로 내주지 않아(`config --format json` 없음) 앱 찾기·옮기기·다시 배포가 실패한다.
  화면에 그 이유를 보인다. docker-compose 바이너리만 설치하면 된다 (Docker 엔진은 필요 없다).
- **소켓 활성화:** `podman.socket`은 요청이 올 때 `podman system service`를 띄운다. Agent가 1분마다 목록을 읽으므로
  그때마다 잠깐 뜬다 (몇 초 뒤 내려감). 1GB 서버에서도 문제 되는 크기는 아니라고 보지만 실측은 아직 없다.
- 같은 이름의 compose 프로젝트가 Docker와 Podman 양쪽에 있으면 먼저 찾은 쪽만 앱으로 다룬다.

## 보안

Docker와 같다: 소켓은 root만 열 수 있고, Agent는 목록만 읽으며, 바꾸는 작업(옮기기·배포·되돌리기)은 패스키 서명을
서버가 직접 확인한 뒤 샌드박스 밖 도우미가 한다. Podman 소켓도 Docker 소켓처럼 사실상 root 권한이다.

## 확인할 것

- [ ] Rocky 9 서버에 `dnf install podman` + `podman.socket` + docker-compose로 실제 앱 하나: 목록, 찾기, 옮기기, 배포, 백업, 되돌리기
- [ ] `podman cp`의 tar 입출력(`-`), `podman inspect -f '{{json .Mounts}}'` 필드가 Docker와 같은지 실기로
- [ ] 소켓 활성화의 CPU·메모리 (1GB 서버)
