# 앱·서버 데이터 백업

Hub DB 자동 백업(`douve-hub backup`, recovery.md)과는 따로, 각 서버의 앱 데이터와 서버 경로를 다른 노드에
맡겨 두는 기능이다. 무엇을·얼마마다·어디에 맡길지는 관리자가 **백업** 화면에서 정한다.

## 정하는 것 (백업 하나)

| 항목 | 내용 |
| --- | --- |
| 서버 | 백업할 서버 (만든 뒤 바꿀 수 없다 — 암호화 용도가 서버별) |
| 앱 서비스 | docker compose 앱의 서비스를 고르고, 서비스마다 **라벨대로** 여부와 가져갈 볼륨·컨테이너 안 경로 |
| 서버 경로 | `/etc/nginx` 같은 서버의 폴더·파일 (한 줄에 하나, 20개까지) |
| 맡길 노드 | 사본을 보관할 노드 (같은 서버도 고를 수 있지만 화면이 경고한다) |
| 주기 | 15분 ~ 7일. 실패하면 주기와 1시간 중 짧은 쪽 뒤에 다시 |
| 이름 | 영문 소문자·숫자·`_-` (만든 뒤 바꿀 수 없다 — 맡은 노드의 폴더 이름·암호화 용도) |

앱은 compose 라벨로 "일관된 사본을 만드는 법"을 알려 줄 수 있다 (선택). 화면은 이것을 기본값으로 쓴다.

```yaml
services:
  app:
    labels:
      douve.backup.exec: "/app backup /data/.douve/backup.db"   # 컨테이너 안에서 실행 (셸 없이 공백으로 나눔)
      douve.backup.paths: "/data/.douve/backup.db"                 # exec 결과물 (쉼표로 여러 개)
      douve.backup.every: "30m"                                    # 권장 주기 (화면에서 처음 고를 때)
      douve.backup.pre: "php occ maintenance:mode --on"            # 앞뒤 명령 (선택, post는 실패해도 실행)
      douve.backup.post: "php occ maintenance:mode --off"
      douve.backup.restore: "/app restore /data/.douve/backup.db"  # 되돌릴 때: exec 결과물을 넣은 뒤 실행 (선택)
```

exec 결과물은 실행 전후에 지운다 (호스트의 볼륨 경로에서, 보통 파일만). 그래서 볼륨 안에 있어야 한다.
실행 중인 DB 파일을 그냥 복사하면 깨진 사본이 될 수 있으니, DB는 라벨(exec)로 사본을 만들게 한다.

## 흐름

```
Hub (1분마다 일정 확인, "지금 백업")
 └ backup_make {작업 내용} → 앱 서버 Agent
      도우미(샌드박스 밖, root, nice·idle IO): 컨테이너·라벨로 풀기 → pre → exec → docker cp / 서버 경로 읽기
      → tar(douve-backup.json + app/<서비스>/<경로> + host/<경로>) → gzip → 스트림 암호화 → 임시 파일
   ← backup_made {크기, SHA-256}
   ← backup_data 256KB 조각 (확인 없이 8개까지) → Hub → backup_store → 맡는 노드 Agent
   → backup_ack                                ← Hub ← backup_ack
                                               ← backup_stored {이름} (크기·SHA-256 확인 뒤 확정, 보존 정리)
```

- 맡는 노드: `/var/lib/douve-agent/backups/<서버 id>/<백업 이름>/<UTC 시각>.dbk` (0600). 디스크 여유가
  1GB 아래면 받지 않고, 사본 하나는 50GB까지. 보존은 스스로: 최근 24시간은 시간마다, 7일은 하루마다,
  4주는 주마다 하나 (가장 최근 것은 항상).
- 앱 서버도 임시 파일을 만드는 동안 디스크 여유가 1GB 아래로 내려가면 그만둔다.
- 10분 동안 오가는 것이 없거나(만든 뒤), 어느 쪽이든 연결이 끊기면 Hub가 실패로 끝내고 양쪽에 알린다.
- 켜진 백업의 마지막 성공이 `주기×2 + 1시간`보다 오래되면 앱 서버에 알림 `backup:<이름>`.

## 안전

- 사본은 **그 서버의 보관함 키**(같은 서버에서 되돌리기)와 **백업 복구 키**(서버를 잃었을 때)로만 암호화한다
  (`internal/vault/stream.go`). Hub와 맡는 노드는 풀 수 없다. 암호화 용도에 서버 id·백업 이름이 들어가
  다른 백업의 사본으로 바꿔치기할 수 없다.
- 복구 키: 화면에서 브라우저가 X25519 키를 만들고 개인키는 한 번만 보여 준다 (`DOUVE-BACKUP-KEY-1:…`).
  Hub에는 공개키만 가고, 공개키는 **신뢰 목록**에 들어가 관리자 패스키로 승인해야 Agent가 쓴다 —
  장악된 Hub가 복구 키를 자기 것으로 바꿔치기할 수 없다.
- 컨테이너 안 명령(exec·pre·post)은 Agent가 compose 라벨에서만 가져온다. Hub는 "라벨대로" 여부만 고른다.
  경로는 복사만 한다. 서버 경로 중 `/proc` `/sys` `/dev` `/run` `/var/lib/douve-agent`는 담지 않는다
  (Hub·Agent 양쪽에서 확인, `/`를 골라도 건너뜀). 링크는 따라가지 않고 링크로 담는다.
- 사본 표시: 앱 서버는 사본마다 보관함 개인키에서 나온 키로 HMAC(서버 id·이름·SHA-256·만든 시각)을 달고,
  맡는 노드가 `<시각>.dbk.json`에 보관한다 (`backup.CopyMAC`). 보관함 공개키만 있으면 가짜 사본을 암호화할 수는
  있어도 이 표시는 그 서버만 만들 수 있다.
- 장악된 Hub가 할 수 있는 것: 백업을 멈추거나, 고른 경로를 바꿔 (암호화된) 사본을 만들게 하거나, 맡는
  노드 디스크를 (여유 1GB까지) 채우는 것, 되돌리기를 막는 것. 내용을 읽거나, 컨테이너에서 임의 명령을
  실행하거나, 사람이 서명하지 않은 사본·범위로 되돌릴 수는 없다.

## 되돌리기 (화면)

백업 화면 → **사본·되돌리기** → 사본 하나 → 되돌릴 것(서비스·서버 경로)을 고르고 패스키로 서명한다.

```
Hub ─ (기본) 먼저 지금 상태 백업 — 실패하면 되돌리지 않음
 └ backup_restore {이름, 만든 시각, SHA-256, 되돌릴 것, 서명} → 앱 서버: 서명을 먼저 확인
   ← backup_restore_ready
 └ backup_fetch {사본 파일} → 맡는 노드 → backup_fetch_data 조각 (+ 마지막에 표시) → Hub → 앱 서버 backup_restore_data
   앱 서버: 크기·SHA-256·만든 시각이 서명한 값과 같은지, 사본 표시가 맞는지 확인 → 도우미(샌드박스 밖, root)
     → 고른 서비스: 그대로 복사한 경로가 있으면 컨테이너 멈춤 → docker cp -a → 시작
        라벨 사본(exec 결과물)은 멈추지 않고 넣은 뒤 지금 라벨의 douve.backup.restore 실행 → 결과물 지움
     → 서버 경로: 사본에 든 것을 제자리에 (주인·권한·시각, 링크는 링크로)
   ← backup_restored {결과, 알릴 것}
```

- 서명 문장의 작업: `backup-restore:<이름>:<만든 시각>:<SHA-256>:<되돌릴 것 지문>` — Hub가 다른(옛) 사본이나
  더 많은 서비스·경로로 바꾸면 서버가 거부한다.
- 무슨 일이 있어도 멈췄던 컨테이너는 다시 시작한다. 사본에 없는 지금 파일은 지우지 않는다.
  서버 경로는 백업한 경로 안·막힌 경로 밖에만 쓰고, 지금 서버에서 링크로 바뀐 폴더를 거쳐 쓰지 않는다.
- 라벨 사본에 `douve.backup.restore`가 없으면 사본 파일만 넣고 결과에 알린다 (앱에서 직접 되돌린다).
- 되돌리기 전 백업과 되돌린 사본은 맡는 노드가 7일 동안 보존 규칙에서 뺀다 (`keep_until`, 표시 파일).
- 표시가 없는 사본(이 기능 전에 만든 것)은 화면에서 되돌릴 수 없다 — 아래처럼 손으로.

## 되돌리기 (손으로)

```bash
# 맡은 노드에서 사본을 가져와, 복구 키 파일로 (어느 컴퓨터에서나 douve-agent 바이너리만 있으면)
douve-agent backup-open --key douve-backup-recovery-key.txt 20261104T031500Z.dbk | tar -xz -C restore/
# 앱 서버에서 그 서버 보관함 키로 (root)
sudo douve-agent backup-open --node 2 --name myapp /path/20261104T031500Z.dbk | tar -xz -C restore/
```

서버 id·백업 이름은 경로(`…/<서버 id>/<이름>/<시각>.dbk`)에서 읽고, 다른 곳에 옮겼으면 `--node`·`--name`으로
준다. 푼 내용: `douve-backup.json`(무엇을 어떻게 만들었는지), `app/<서비스>/<컨테이너 안 경로>`,
`host/<서버 경로>`. 파일 주인(uid/gid)·권한은 그대로 들어 있다 (`tar --same-owner`로 root가 풀면 유지).

## 운영 메모

- DB 스키마 v23(`backup_jobs`·`backup_runs`·`backup_reports`)부터 C++ Hub는 이 DB를 열지 못한다
  (C++ Hub는 v22까지, 11-05 소스 삭제).
- Agent는 6시간마다, Hub의 "다시 찾기"(`backup_scan`) 때, 사본을 받은 뒤 앱·맡은 사본 목록을 보고한다.
