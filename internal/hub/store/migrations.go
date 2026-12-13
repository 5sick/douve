// DB 마이그레이션. v1~v22는 C++ Hub에서 글자 그대로 옮긴 것이라 고치지 않는다 (이미 만들어진 DB가 있다).
// 새 스키마는 끝에 추가한다 (v23부터 Go Hub만).

package store

// migrations[i]는 스키마 v(i+1)로 올리는 SQL이다.
var migrations = []string{
	// v1
	`
    CREATE TABLE users (
        id            INTEGER PRIMARY KEY,
        email         TEXT NOT NULL UNIQUE,
        created_at    INTEGER NOT NULL,
        last_login_at INTEGER
    );
    CREATE TABLE passkeys (
        id              INTEGER PRIMARY KEY,
        user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        credential_id   BLOB NOT NULL UNIQUE,
        public_key_cose BLOB NOT NULL,
        sign_count      INTEGER NOT NULL DEFAULT 0,
        name            TEXT NOT NULL,
        transports      TEXT NOT NULL DEFAULT '',
        created_at      INTEGER NOT NULL,
        last_used_at    INTEGER
    );
    CREATE INDEX passkeys_user ON passkeys(user_id);
    CREATE TABLE sessions (
        token_hash          BLOB PRIMARY KEY,
        user_id             INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        auth_method         TEXT NOT NULL,
        created_at          INTEGER NOT NULL,
        last_seen_at        INTEGER NOT NULL,
        idle_expires_at     INTEGER NOT NULL,
        absolute_expires_at INTEGER NOT NULL,
        reauth_at           INTEGER NOT NULL,
        ip                  TEXT NOT NULL DEFAULT '',
        user_agent          TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX sessions_user ON sessions(user_id);
    -- WebAuthn 챌린지·OIDC 상태처럼 짧게 쓰고 버리는 1회용 값
    CREATE TABLE pending (
        id         TEXT PRIMARY KEY,
        kind       TEXT NOT NULL,
        payload    TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE TABLE audit_log (
        id      INTEGER PRIMARY KEY,
        ts      INTEGER NOT NULL,
        user_id INTEGER,
        event   TEXT NOT NULL,
        ip      TEXT NOT NULL DEFAULT '',
        detail  TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX audit_ts ON audit_log(ts);
    `,
	// v2
	`
    CREATE TABLE nodes (
        id            INTEGER PRIMARY KEY,
        name          TEXT NOT NULL UNIQUE,
        pubkey        BLOB NOT NULL UNIQUE,          -- Agent Ed25519 공개키 (32바이트)
        hostname      TEXT NOT NULL DEFAULT '',
        os            TEXT NOT NULL DEFAULT '',
        arch          TEXT NOT NULL DEFAULT '',
        agent_version TEXT NOT NULL DEFAULT '',
        created_at    INTEGER NOT NULL,
        last_seen_at  INTEGER,
        last_ip       TEXT NOT NULL DEFAULT '',
        inventory     TEXT NOT NULL DEFAULT '{}'     -- 마지막 인벤토리(JSON)
    );
    CREATE TABLE join_tokens (
        token_hash BLOB PRIMARY KEY,
        name       TEXT NOT NULL DEFAULT '',          -- 미리 정한 노드 이름 (비면 hostname)
        created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at    INTEGER,
        node_id    INTEGER REFERENCES nodes(id) ON DELETE SET NULL
    );
    -- 1분 평균. 30일 보관.
    CREATE TABLE metrics (
        node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        ts         INTEGER NOT NULL,
        cpu        REAL NOT NULL,     -- %
        mem_used   INTEGER NOT NULL,  -- 바이트
        mem_total  INTEGER NOT NULL,
        swap_used  INTEGER NOT NULL,
        swap_total INTEGER NOT NULL,
        disk_used  INTEGER NOT NULL,  -- 루트 파일시스템
        disk_total INTEGER NOT NULL,
        net_rx     REAL NOT NULL,     -- 바이트/초
        net_tx     REAL NOT NULL,
        load1      REAL NOT NULL,
        PRIMARY KEY (node_id, ts)
    ) WITHOUT ROWID;
    CREATE TABLE alerts (
        id          INTEGER PRIMARY KEY,
        node_id     INTEGER REFERENCES nodes(id) ON DELETE CASCADE,
        rule        TEXT NOT NULL,    -- 예: offline, disk:/, unit:nginx.service
        message     TEXT NOT NULL,
        started_at  INTEGER NOT NULL,
        resolved_at INTEGER
    );
    CREATE INDEX alerts_open ON alerts(node_id, rule) WHERE resolved_at IS NULL;
    `,
	// v3
	`
    ALTER TABLE nodes ADD COLUMN edge INTEGER NOT NULL DEFAULT 0;      -- 입구 역할 (공개 HTTPS 프록시)
    ALTER TABLE nodes ADD COLUMN mesh_address TEXT NOT NULL DEFAULT ''; -- WireGuard 주소 (업스트림 기본값)
    CREATE TABLE services (
        id           INTEGER PRIMARY KEY,
        name         TEXT NOT NULL UNIQUE,
        host         TEXT NOT NULL UNIQUE,              -- 공개 도메인
        node_id      INTEGER REFERENCES nodes(id) ON DELETE SET NULL, -- 서비스가 도는 노드 (상태 확인·알림용)
        upstream     TEXT NOT NULL,                     -- host:port (메시 주소)
        auth         TEXT NOT NULL DEFAULT 'douve',      -- douve(로그인 필요) | public
        public_paths TEXT NOT NULL DEFAULT '[]',        -- 로그인 없이 허용할 경로 접두사(JSON 배열)
        created_at   INTEGER NOT NULL,
        updated_at   INTEGER NOT NULL
    );
    `,
	// v4
	`
    ALTER TABLE users ADD COLUMN allowed INTEGER NOT NULL DEFAULT 0; -- 초대로 허용된 사용자
    CREATE TABLE invites (
        token_hash BLOB PRIMARY KEY,
        email      TEXT NOT NULL,
        created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at    INTEGER
    );
    -- 웹에서 바꾸는 설정 (텔레그램, Google 등). 설정 파일 값보다 우선.
    CREATE TABLE settings (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );
    `,
	// v5
	`
    CREATE TABLE security_events (
        id          INTEGER PRIMARY KEY,
        node_id     INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        ts          INTEGER NOT NULL,
        kind        TEXT NOT NULL,
        severity    TEXT NOT NULL,              -- info | warn | crit
        fingerprint TEXT NOT NULL,
        summary     TEXT NOT NULL,
        fields      TEXT NOT NULL DEFAULT '{}',
        via         TEXT NOT NULL DEFAULT '',   -- Douve 터미널 사용자(이메일) 등 출처
        status      TEXT NOT NULL               -- open | ignored | auto | info
    );
    CREATE INDEX security_events_ts ON security_events(ts);
    CREATE TABLE security_issues (
        fingerprint TEXT PRIMARY KEY,
        node_id     INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        kind        TEXT NOT NULL,
        severity    TEXT NOT NULL,
        summary     TEXT NOT NULL,
        first_seen  INTEGER NOT NULL,
        last_seen   INTEGER NOT NULL,
        count       INTEGER NOT NULL DEFAULT 1,
        status      TEXT NOT NULL,              -- open | acked(확인함, 다시 생기면 알림) | ignored(문제 없음, 앞으로 무시)
        acked_by    INTEGER REFERENCES users(id) ON DELETE SET NULL,
        acked_at    INTEGER,
        notified_at INTEGER
    );
    `,
	// v6
	`
    ALTER TABLE services ADD COLUMN grp TEXT NOT NULL DEFAULT '';
    ALTER TABLE services ADD COLUMN description TEXT NOT NULL DEFAULT '';
    ALTER TABLE services ADD COLUMN icon TEXT NOT NULL DEFAULT '';   -- 비우면 자동 (dashboard-icons 이름 추정 → favicon)
    ALTER TABLE services ADD COLUMN on_home INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE services ADD COLUMN position INTEGER NOT NULL DEFAULT 0;
    CREATE TABLE links (
        id          INTEGER PRIMARY KEY,
        name        TEXT NOT NULL,
        url         TEXT NOT NULL,
        grp         TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        icon        TEXT NOT NULL DEFAULT '',
        position    INTEGER NOT NULL DEFAULT 0,
        created_at  INTEGER NOT NULL
    );
    `,
	// v7
	`
    CREATE TABLE services_new (
        id           INTEGER PRIMARY KEY,
        name         TEXT NOT NULL UNIQUE,
        host         TEXT NOT NULL,
        path_prefix  TEXT NOT NULL DEFAULT '/',
        strip_prefix INTEGER NOT NULL DEFAULT 0,
        kind         TEXT NOT NULL DEFAULT 'proxy',   -- proxy | redirect
        redirect_to  TEXT NOT NULL DEFAULT '',
        node_id      INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
        upstream     TEXT NOT NULL DEFAULT '',
        upstream_tls INTEGER NOT NULL DEFAULT 0,      -- 0 http, 1 https, 2 https(인증서 검증 안 함)
        host_header  TEXT NOT NULL DEFAULT '',        -- 비우면 원래 도메인 유지
        timeout      INTEGER NOT NULL DEFAULT 0,      -- 첫 응답까지 초 (0 = 제한 없음)
        auth         TEXT NOT NULL DEFAULT 'douve',
        public_paths TEXT NOT NULL DEFAULT '[]',
        created_at   INTEGER NOT NULL,
        updated_at   INTEGER NOT NULL,
        grp          TEXT NOT NULL DEFAULT '',
        description  TEXT NOT NULL DEFAULT '',
        icon         TEXT NOT NULL DEFAULT '',
        on_home      INTEGER NOT NULL DEFAULT 1,
        position     INTEGER NOT NULL DEFAULT 0,
        UNIQUE (host, path_prefix)
    );
    INSERT INTO services_new (id, name, host, node_id, upstream, auth, public_paths, created_at,
                              updated_at, grp, description, icon, on_home, position)
        SELECT id, name, host, node_id, upstream, auth, public_paths, created_at, updated_at, grp,
               description, icon, on_home, position FROM services;
    DROP TABLE services;
    ALTER TABLE services_new RENAME TO services;
    `,
	// v8
	`
    ALTER TABLE services ADD COLUMN origin TEXT NOT NULL DEFAULT 'web';
    `,
	// v9
	`
    ALTER TABLE nodes ADD COLUMN connect_mode TEXT NOT NULL DEFAULT 'auto';
    `,
	// v10
	`
    CREATE TABLE recovery_codes (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash BLOB NOT NULL UNIQUE,
        created_at INTEGER NOT NULL,
        used_at INTEGER
    );
    CREATE INDEX recovery_codes_user ON recovery_codes(user_id);
    `,
	// v11
	`
    ALTER TABLE sessions ADD COLUMN device_hash TEXT NOT NULL DEFAULT '';
    `,
	// v12
	`
    ALTER TABLE nodes ADD COLUMN port_forward INTEGER NOT NULL DEFAULT 0;
    `,
	// v13
	`
    CREATE TABLE notify_channels (
        id         INTEGER PRIMARY KEY,
        kind       TEXT NOT NULL,
        name       TEXT NOT NULL,
        config     TEXT NOT NULL DEFAULT '{}',
        enabled    INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL
    );
    `,
	// v14
	`
    UPDATE services SET auth = 'douve' WHERE auth = 'moat';
    `,
	// v15
	`
    ALTER TABLE audit_log ADD COLUMN hash BLOB;
    `,
	// v16
	`
    ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'app';
    UPDATE users SET role = 'admin';
    ALTER TABLE invites ADD COLUMN role TEXT NOT NULL DEFAULT 'admin';
    ALTER TABLE invites ADD COLUMN grants TEXT NOT NULL DEFAULT '{}';
    CREATE TABLE user_grants (
        user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        kind      TEXT NOT NULL,      -- node | service
        target_id INTEGER NOT NULL,
        PRIMARY KEY (user_id, kind, target_id)
    );
    `,
	// v17
	`
    CREATE TABLE term_trust (
        version     INTEGER PRIMARY KEY,
        snapshot    TEXT NOT NULL,
        sig         TEXT NOT NULL DEFAULT '',
        signer_id   INTEGER,
        created_at  INTEGER NOT NULL
    );
    `,
	// v18
	`
    ALTER TABLE services ADD COLUMN internal INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE services ADD COLUMN external INTEGER NOT NULL DEFAULT 1;
    CREATE TABLE devices (
        id         INTEGER PRIMARY KEY,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        pubkey     TEXT NOT NULL UNIQUE,
        ip         TEXT NOT NULL UNIQUE,
        created_at INTEGER NOT NULL
    );
    `,
	// v19
	`
    CREATE TABLE checkups (
        node_id    INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
        results    TEXT NOT NULL,
        checked_at INTEGER NOT NULL
    );
    `,
	// v20
	`
    CREATE TABLE reach (
        node_id     INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
        report      TEXT NOT NULL DEFAULT '{}',
        at          INTEGER NOT NULL DEFAULT 0,
        verify      TEXT NOT NULL DEFAULT '{}',
        verified_at INTEGER NOT NULL DEFAULT 0
    );
    `,
	// v21
	`
    CREATE TABLE app_reports (
        node_id      INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
        apps         TEXT NOT NULL DEFAULT '[]',
        vault_pubkey TEXT NOT NULL DEFAULT '',
        error        TEXT NOT NULL DEFAULT '',
        at           INTEGER NOT NULL
    );
    CREATE TABLE secrets (
        id         INTEGER PRIMARY KEY,
        node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        box        TEXT NOT NULL,
        pubkey     TEXT NOT NULL,
        note       TEXT NOT NULL DEFAULT '',
        source     TEXT NOT NULL DEFAULT 'manual',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        UNIQUE (node_id, name)
    );
    `,
	// v22
	`
    CREATE TABLE alert_mutes (
        node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        rule       TEXT NOT NULL,
        mode       TEXT NOT NULL,
        until      INTEGER,
        message    TEXT NOT NULL DEFAULT '',
        created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (node_id, rule)
    );
    `,
	// v23 앱·서버 데이터 백업 (관리자가 정한 작업, 실행 기록, Agent 보고)
	`
    CREATE TABLE backup_jobs (
        id         INTEGER PRIMARY KEY,
        node_id    INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        target_id  INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        spec       TEXT NOT NULL,
        every      INTEGER NOT NULL,
        enabled    INTEGER NOT NULL DEFAULT 1,
        created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        UNIQUE (node_id, name)
    );
    CREATE TABLE backup_runs (
        id           INTEGER PRIMARY KEY,
        job_id       INTEGER NOT NULL REFERENCES backup_jobs(id) ON DELETE CASCADE,
        trigger      TEXT NOT NULL,
        target_id    INTEGER NOT NULL,
        started_at   INTEGER NOT NULL,
        finished_at  INTEGER,
        ok           INTEGER,
        size         INTEGER NOT NULL DEFAULT 0,
        files        INTEGER NOT NULL DEFAULT 0,
        bytes        INTEGER NOT NULL DEFAULT 0,
        recovery_key INTEGER NOT NULL DEFAULT 0,
        stored_name  TEXT NOT NULL DEFAULT '',
        error        TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX backup_runs_job ON backup_runs(job_id, started_at);
    CREATE TABLE backup_reports (
        node_id          INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
        apps             TEXT NOT NULL DEFAULT '[]',
        stored           TEXT NOT NULL DEFAULT '[]',
        has_recovery_key INTEGER NOT NULL DEFAULT 0,
        at               INTEGER NOT NULL
    );
    `,
	// v24 명령줄 도구(douve) 토큰. 원문은 저장하지 않는다. 이 토큰만으로는 서버에 들어갈 수 없다 (접속마다 패스키 승인)
	`
    CREATE TABLE cli_tokens (
        id           INTEGER PRIMARY KEY,
        user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash   BLOB NOT NULL UNIQUE,
        name         TEXT NOT NULL DEFAULT '',
        created_at   INTEGER NOT NULL,
        last_used_at INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX cli_tokens_user ON cli_tokens(user_id);
    `,
	// v25 일반 사용자의 서버 계정: 그 서버에 그 계정으로만 들어간다 (터미널·원격 화면·douve ssh). 역할 app에만 쓴다
	`
    CREATE TABLE user_logins (
        user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
        account TEXT NOT NULL,
        PRIMARY KEY (user_id, node_id)
    );
    `,
}
