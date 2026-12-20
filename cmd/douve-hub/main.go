// douve-hub: Douve Hub (Go). 명령·옵션은 C++ Hub와 같다 (설치기가 부른다).
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/hub/config"
	"github.com/5sick/douve/internal/hub/i18n"
	"github.com/5sick/douve/internal/hub/server"
	"github.com/5sick/douve/internal/hub/store"
	"github.com/5sick/douve/internal/version"
)

var T = i18n.T

func usage() string {
	return T("사용법: douve-hub [--config 파일] [--listen host:port] [--version] [--help]\n" +
		"       douve-hub init --help   (설정 파일 만들기)\n" +
		"       douve-hub join-token --help   (서버 추가 명령 만들기)\n" +
		"       douve-hub service-add --help  (서비스 등록)\n" +
		"       douve-hub invite --help       (초대 링크: 패스키로 사용자 추가)\n" +
		"       douve-hub recovery-codes --help  (비상용 일회용 복구 코드)\n" +
		"       douve-hub backup --help / restore --help  (DB·설정 백업과 복원)\n" +
		"       douve-hub audit-verify  (감사 기록 해시 체인 확인)\n" +
		"       douve-hub update --help  (릴리스로 Hub 갱신)\n" +
		"  --config   설정 파일 (예: /etc/douve/hub.json)\n" +
		"  --listen   수신 주소 (설정 파일 값보다 우선, 기본 127.0.0.1:8700)\n")
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		cmds := map[string]func([]string) int{
			"invite": runInvite, "join-token": runJoinToken, "recovery-codes": runRecoveryCodes, "audit-verify": runAuditVerify,
			"init": runInit, "install-service": runInstallService, "configure": runConfigure, "node-set": runNodeSet,
			"service-add": runServiceAdd, "backup": runBackup, "restore": runRestore, "update": runUpdate,
		}
		if f, ok := cmds[args[0]]; ok {
			os.Exit(f(args[1:]))
		}
	}
	os.Exit(runServer(args))
}

// "host:port" (IPv6는 "[::1]:8700")
func parseListen(v string) (string, int, bool) {
	i := strings.LastIndexByte(v, ':')
	if i <= 0 || i+1 == len(v) {
		return "", 0, false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(v[:i], "["), "]")
	port, err := strconv.Atoi(v[i+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}

func runServer(args []string) int {
	var cfgPath, listenHost string
	listenPort := 0
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "--version", "-v":
			fmt.Println("douve-hub " + version.Version)
			return 0
		case "--help", "-h":
			fmt.Print(usage())
			return 0
		case "--config":
			if i+1 >= len(args) {
				fmt.Fprint(os.Stderr, T("--config 에 파일 경로가 필요합니다")+"\n"+usage())
				return 2
			}
			i++
			cfgPath = args[i]
		case "--listen":
			ok := i+1 < len(args)
			if ok {
				i++
				listenHost, listenPort, ok = parseListen(args[i])
			}
			if !ok {
				fmt.Fprint(os.Stderr, T("--listen 값은 host:port 형식이어야 합니다")+"\n"+usage())
				return 2
			}
		default:
			fmt.Fprint(os.Stderr, T("알 수 없는 인자: ")+a+"\n"+usage())
			return 2
		}
	}
	if cfgPath == "" {
		fmt.Fprint(os.Stderr, T("--config 가 필요합니다\n")+usage())
		return 2
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if listenPort != 0 {
		cfg.ListenAddress, cfg.ListenPort = listenHost, listenPort
	}
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	db, err := store.Open(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("초기화 실패: ")+err.Error())
		return 1
	}
	defer db.Close()
	srv, err := server.New(cfg, db, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("초기화 실패: ")+err.Error())
		return 1
	}
	addr := net.JoinHostPort(cfg.ListenAddress, strconv.Itoa(cfg.ListenPort))
	hs := &http.Server{Addr: addr, Handler: srv, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second,
		MaxHeaderBytes: 64 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// 주소를 잡은 뒤에 백그라운드 작업을 시작한다. 기다리는 동안 알림 판단이 돌면 Agent가 접속하지 못한 상태를 끊김으로 알린다.
	ln, err := listenWhenReady(ctx, addr, defaultBindRetry, func() (net.Listener, error) { return net.Listen("tcp", addr) }, log)
	if errors.Is(err, context.Canceled) {
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	go srv.RunBackground(ctx)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Info("douve-hub "+version.Version+" listening", "addr", addr, "public", cfg.PublicURL)
	if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// bindRetry는 수신 주소가 아직 이 서버에 없을 때 기다리는 방식이다.
type bindRetry struct {
	wait, interval, logEvery time.Duration
}

var defaultBindRetry = bindRetry{wait: 45 * time.Second, interval: time.Second, logEvery: 10 * time.Second}

// listenWhenReady는 수신 소켓을 연다. WireGuard 주소처럼 부팅 때 Hub보다 늦게 생기는 주소를 위해,
// 주소가 아직 없을 때(EADDRNOTAVAIL)만 r.wait까지 다시 시도한다. 포트 사용 중 같은 다른 오류는 바로 돌려준다.
// ctx가 끝나면 기다리지 않고 ctx.Err()를 돌려준다.
func listenWhenReady(ctx context.Context, addr string, r bindRetry, listen func() (net.Listener, error), log *slog.Logger) (net.Listener, error) {
	ln, err := listen()
	if err == nil || !errors.Is(err, syscall.EADDRNOTAVAIL) {
		return ln, err
	}
	start := time.Now()
	lastLog := start
	log.Info("수신 주소가 이 서버에 아직 없어 네트워크 인터페이스(WireGuard 등)가 올라오기를 기다립니다", "addr", addr, "limit", r.wait)
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
		ln, err = listen()
		waited := time.Since(start)
		if err == nil {
			log.Info("수신 주소가 준비되었습니다", "addr", addr, "waited", waited.Round(time.Millisecond))
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) {
			return nil, err
		}
		if waited >= r.wait {
			return nil, fmt.Errorf("수신 주소 %s가 %s 안에 준비되지 않았습니다: %w", addr, r.wait, err)
		}
		if time.Since(lastLog) >= r.logEvery {
			lastLog = time.Now()
			log.Info("수신 주소를 계속 기다립니다", "addr", addr, "waited", waited.Round(time.Second), "limit", r.wait)
		}
	}
}

// ---------- 명령 ----------

// parseArgs는 "--key value" 옵션과 위치 인자다. --help면 사용법을 찍고 ok=false.
func parseArgs(args []string, flags map[string]bool, use string) (opts map[string]string, pos []string, ok bool) {
	opts = map[string]string{}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--help" || a == "-h" {
			fmt.Print(T(use))
			return nil, nil, false
		}
		if !strings.HasPrefix(a, "--") {
			pos = append(pos, a)
			continue
		}
		if flags[a] {
			opts[a] = "1"
			continue
		}
		if i+1 >= len(args) {
			fmt.Fprint(os.Stderr, a+T(" 값이 필요합니다\n")+T(use))
			return nil, nil, false
		}
		i++
		opts[a] = args[i]
	}
	return opts, pos, true
}

func configPath(o map[string]string) string {
	if p := o["--config"]; p != "" {
		return p
	}
	return "/etc/douve/hub.json"
}

// matchOwner는 root가 만든 WAL 파일을 Hub(DynamicUser)가 계속 쓸 수 있게 DB 파일 소유자에 맞춘다.
func matchOwner(dbPath string) {
	st, err := os.Stat(dbPath)
	if err != nil {
		return
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	for _, sfx := range []string{"-wal", "-shm"} {
		if s2, err := os.Stat(dbPath + sfx); err == nil {
			if x, ok := s2.Sys().(*syscall.Stat_t); ok && (x.Uid != sys.Uid || x.Gid != sys.Gid) {
				_ = os.Chown(dbPath+sfx, int(sys.Uid), int(sys.Gid))
			}
		}
	}
}

func openDB(cfgPath string) (*config.Config, *store.DB, int) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return nil, nil, 2
	}
	db, err := store.Open(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return nil, nil, 1
	}
	return cfg, db, 0
}

func runInvite(args []string) int {
	use := "사용: douve-hub invite --email 주소 [--hours 24] [--config /etc/douve/hub.json]\n"
	o, _, ok := parseArgs(args, nil, use)
	if !ok {
		return map[bool]int{true: 0, false: 2}[len(args) > 0 && (args[0] == "--help" || args[0] == "-h")]
	}
	email := o["--email"]
	hours := 24
	if v, has := o["--hours"]; has {
		hours, _ = strconv.Atoi(v)
	}
	if !strings.Contains(email, "@") || len(email) > 254 || hours < 1 || hours > 24*7 {
		fmt.Fprint(os.Stderr, T("--email(주소)과 --hours(1~168)를 확인하세요\n")+T(use))
		return 2
	}
	cfg, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	now := time.Now().Unix()
	inv, err := store.CreateInvite(db, email, nil, hours*3600, now, store.InviteAccess{Role: store.RoleAdmin})
	if err == nil {
		err = db.Audit(nil, "invite_created", "cli", inv.Email, now)
	}
	db.Close()
	matchOwner(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("초대 생성 실패: ")+err.Error())
		return 1
	}
	// 토큰은 # 뒤(프래그먼트)에 두어 서버·프록시 로그와 Referer에 남지 않게
	fmt.Println(cfg.PublicURL + "/invite#" + inv.Token)
	fmt.Fprintf(os.Stderr, "(%s, %d%s", inv.Email, hours, T("시간 동안 한 번만 사용 가능)\n"))
	return 0
}

func runRecoveryCodes(args []string) int {
	use := "사용: douve-hub recovery-codes --email 주소 [--config /etc/douve/hub.json]\n" +
		"  패스키·기기를 잃었을 때 로그인하는 일회용 복구 코드 10개를 새로 만듭니다.\n" +
		"  (이전 코드는 모두 무효)\n"
	o, _, ok := parseArgs(args, nil, use)
	if !ok {
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	email := strings.ToLower(o["--email"])
	if !strings.Contains(email, "@") {
		fmt.Fprint(os.Stderr, T("--email 이 필요합니다\n")+T(use))
		return 2
	}
	cfg, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	now := time.Now().Unix()
	// 아직 로그인한 적 없는 첫 관리자도 만들 수 있게 (허용 목록에 있어야 로그인 가능)
	u, err := store.FindOrCreateUser(db, email, now)
	var codes []string
	if err == nil {
		codes, err = db.GenerateRecoveryCodes(u.ID, now)
	}
	if err == nil {
		id := u.ID
		err = db.Audit(&id, "recovery_codes_created", "cli", email, now)
	}
	db.Close()
	matchOwner(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("복구 코드 생성 실패: ")+err.Error())
		return 1
	}
	for _, c := range codes {
		fmt.Println(c)
	}
	fmt.Fprint(os.Stderr, "("+email+T(" — 한 번씩만 쓸 수 있습니다. 서버 밖 안전한 곳에 적어 두세요. ")+
		T("로그인 화면의 '복구 코드로 로그인')\n"))
	return 0
}

func runAuditVerify(args []string) int {
	use := "사용: douve-hub audit-verify [--config /etc/douve/hub.json]\n"
	o, _, ok := parseArgs(args, nil, use)
	if !ok {
		return 0
	}
	_, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	defer db.Close()
	c, err := store.VerifyAuditChain(db)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("감사 기록을 읽을 수 없습니다: ")+err.Error())
		return 1
	}
	if !c.OK {
		fmt.Println(T("✗ 해시 체인이 끊겼습니다: #" + strconv.FormatInt(c.BrokenAt, 10) + " — 이 기록이 바뀌었거나 바로 앞 기록이 지워졌습니다"))
		return 1
	}
	fmt.Println(T("✓ 감사 기록 " + strconv.FormatInt(c.Rows, 10) + "건, 해시 체인 정상"))
	fmt.Println(T("마지막 해시:") + " " + hex.EncodeToString(c.Head))
	fmt.Println(T("(마지막 기록 몇 개를 지운 것은 체인만으로 알 수 없습니다 — 웹훅으로 내보낸 사본과 비교하세요)"))
	return 0
}

func runJoinToken(args []string) int {
	use := "사용: douve-hub join-token [--config /etc/douve/hub.json] [--name 이름] " +
		"[--ttl-minutes 15] [--connect-url URL]\n" +
		"  --connect-url  Agent가 접속할 주소를 바꿀 때 (예: WireGuard 내부 " +
		"http://10.200.0.2:8700)\n"
	for _, a := range args {
		if a == "--help" || a == "-h" {
			fmt.Print(T(use))
			return 0
		}
	}
	o, pos, ok := parseArgs(args, nil, use)
	if !ok {
		return 2
	}
	for k := range o {
		if k != "--config" && k != "--name" && k != "--ttl-minutes" && k != "--connect-url" {
			fmt.Fprint(os.Stderr, T("알 수 없는 옵션: ")+k+"\n"+T(use))
			return 2
		}
	}
	if len(pos) > 0 {
		fmt.Fprint(os.Stderr, T("알 수 없는 옵션: ")+pos[0]+"\n"+T(use))
		return 2
	}
	ttl := 15
	if v, has := o["--ttl-minutes"]; has {
		var err error
		if ttl, err = strconv.Atoi(v); err != nil {
			fmt.Fprint(os.Stderr, err.Error()+"\n"+T(use))
			return 2
		}
	}
	if ttl < 1 || ttl > 24*60 {
		fmt.Fprint(os.Stderr, T("--ttl-minutes는 1~1440\n"))
		return 2
	}
	cfg, db, rc := openDB(configPath(o))
	if rc != 0 {
		return rc
	}
	now := time.Now().Unix()
	tok, err := store.CreateJoinToken(db, nil, o["--name"], ttl*60, now)
	if err == nil {
		err = db.Audit(nil, "join_token_created", "cli", store.SanitizeNodeName(o["--name"]), now)
	}
	db.Close()
	matchOwner(cfg.DatabasePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, T("토큰 생성 실패: ")+err.Error())
		return 1
	}
	env := ""
	if u := o["--connect-url"]; u != "" {
		env = "DOUVE_CONNECT_URL=" + u + " "
	}
	fmt.Println("curl -fsSL " + cfg.PublicURL + "/join.sh | sudo " + env + "sh -s -- " + tok.Token)
	fmt.Fprintf(os.Stderr, "(%d%s", ttl, T("분 동안 한 번만 사용 가능)\n"))
	return 0
}
