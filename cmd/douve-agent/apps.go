package main

// 앱(docker compose)·비밀값 보관함. 찾기는 접속할 때·6시간마다·Hub가 요청할 때, 가져오기·배포·값 보기는
// 사람의 패스키 서명을 이 서버가 확인한 뒤에만. 파일을 쓰고 컨테이너를 바꾸는 일은 Agent 샌드박스 밖
// (systemd-run)의 `douve-agent app <작업>`이 root로 한다.

import (
	"context"
	"crypto/ecdh"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/actions"
	"github.com/5sick/douve/internal/agent/apps"
	"github.com/5sick/douve/internal/agent/backup"
	"github.com/5sick/douve/internal/agent/collect"
	"github.com/5sick/douve/internal/agent/config"
	"github.com/5sick/douve/internal/agent/ctl"
	"github.com/5sick/douve/internal/agent/i18n"
	"github.com/5sick/douve/internal/agent/sockexec"
	"github.com/5sick/douve/internal/agent/update"
	"github.com/5sick/douve/internal/proto"
	"github.com/5sick/douve/internal/termauth"
	"github.com/5sick/douve/internal/vault"
)

// 서명 문장에 들어가는 작업 이름 (internal/actions — Hub와 같은 패키지)
var (
	importAction = actions.Import
	deployAction = actions.Deploy
	revealAction = actions.Reveal
)

const uninstallAction = actions.Uninstall

func vaultKeyPath() string { return filepath.Join(update.StateDir(), vault.KeyFile) }

// appHelperInput은 Agent가 도우미에 표준 입력으로 주는 값이다 (Hub가 아니라 Agent가 만든다).
type appHelperInput struct {
	NodeID  int64             `json:"node_id"`
	Project string            `json:"project"`
	Owner   string            `json:"owner,omitempty"` // 계정(rootless Podman) 앱
	Keys    []string          `json:"keys"`
	Boxes   map[string]string `json:"boxes"`
	// 백업 만들기 (backups.go)
	Job        *backup.Job `json:"job,omitempty"`
	Recipients []string    `json:"recipients,omitempty"`
	Out        string      `json:"out,omitempty"`
	// 백업 되돌리기 (restore.go)
	Restore *restoreHelperInput `json:"restore,omitempty"`
}

type appRuntime struct {
	nodeID int64
	key    *ecdh.PrivateKey // nil이면 보관함을 쓸 수 없음 (root가 아님 등)
	send   func(v any) error
	log    *slog.Logger
	mu     sync.Mutex // 앱 작업은 한 번에 하나
}

func newAppRuntime(nodeID int64, send func(v any) error, log *slog.Logger) *appRuntime {
	a := &appRuntime{nodeID: nodeID, send: send, log: log}
	if os.Geteuid() != 0 && os.Getenv("DOUVE_TEST_APPS") == "" {
		return a
	}
	k, err := vault.LoadOrCreate(vaultKeyPath())
	if err != nil {
		log.Warn("보관함 키를 읽을 수 없음 — 앱·비밀값 기능을 쓰지 않습니다", "err", err)
		return a
	}
	a.key = k
	return a
}

// scan은 앱을 찾아 Hub에 보고한다 (값은 보내지 않는다).
func (a *appRuntime) scan(ctx context.Context) {
	if a.key == nil {
		return
	}
	a.mu.Lock()
	out, err := a.helper(ctx, "scan", appHelperInput{NodeID: a.nodeID})
	a.mu.Unlock()
	msg := proto.AppReport{Type: proto.AppsReport, VaultPubkey: vault.PublicKey(a.key), At: time.Now().Unix()}
	if err != nil {
		msg.Error = err.Error()
	} else {
		msg.Apps = out
	}
	_ = a.send(msg)
}

// handle은 Hub의 앱 메시지를 처리한다. 처리했으면 true.
func (a *appRuntime) handle(ctx context.Context, typ string, raw []byte, trust *termauth.Store) bool {
	var m proto.App
	switch typ {
	case proto.AppsScan, proto.AppImport, proto.AppDeploy, proto.AppRestart, proto.AppLogs, proto.SecretReveal, proto.SecretCopy:
	default:
		return false
	}
	if json.Unmarshal(raw, &m) != nil {
		return true
	}
	if typ == proto.AppsScan {
		go a.scan(ctx)
		return true
	}
	go func() {
		reply := proto.AppDone{Type: proto.AppDoneMsg, RID: m.RID, Op: typ, Project: m.Project, Owner: m.Owner, Name: m.Name}
		if a.key != nil {
			reply.VaultPubkey = vault.PublicKey(a.key) // 앱 보고보다 먼저 도착해도 Hub가 기록할 수 있게
		}
		var res json.RawMessage
		err := a.run(ctx, typ, &m.Project, m.Owner, m.Keys, m.Boxes, m.Name, m.Box, m.EPK, m.Pairs, m.Auth, trust, &res)
		reply.OK = err == nil
		if err != nil {
			reply.Error = err.Error()
		} else {
			reply.Result = res
		}
		_ = a.send(reply)
		if typ != "secret_reveal" && typ != "app_logs" {
			a.scan(ctx) // 바뀐 상태를 바로 보고
		}
	}()
	return true
}

func (a *appRuntime) run(ctx context.Context, typ string, project *string, owner string, keys []string, boxes map[string]string,
	name, box, epk string, pairs [][2]string, auth *termauth.OpenAuth, trust *termauth.Store, res *json.RawMessage) error {
	if a.key == nil {
		return errors.New("이 서버에서는 앱·비밀값 기능을 쓸 수 없습니다 (root가 아님)")
	}
	if owner != "" && !apps.ValidOwner(owner) {
		return errors.New("잘못된 계정 이름")
	}
	var action string
	switch typ {
	case "app_import":
		action = importAction(actions.AppTarget(owner, *project))
	case "app_deploy":
		action = deployAction(actions.AppTarget(owner, *project))
	case "app_restart":
		action = actions.Restart(actions.AppTarget(owner, *project))
	case "app_logs":
		action = actions.Logs(actions.AppTarget(owner, *project))
	case "secret_reveal":
		if !apps.ValidName(name) {
			return errors.New("잘못된 이름")
		}
		action = revealAction(name, epk)
	case "secret_copy":
		if len(pairs) == 0 || len(pairs) > 30 {
			return errors.New("복사할 값이 없거나 너무 많습니다")
		}
		for _, p := range pairs {
			if !apps.ValidName(p[0]) || !apps.ValidName(p[1]) || p[0] == p[1] {
				return errors.New("잘못된 이름")
			}
		}
		action = actions.SecretCopyMany(pairs)
	}
	who, err := trust.CheckAction(a.nodeID, action, auth)
	if err != nil {
		a.log.Warn("앱 작업 거부 (패스키 서명 확인 실패)", "op", typ, "project", *project, "name", name, "err", err)
		return err
	}
	a.log.Info("앱 작업", "op", typ, "project", *project, "owner", owner, "name", name, "by", who)
	if typ == "secret_reveal" {
		return a.reveal(name, box, epk, res)
	}
	if typ == "secret_copy" {
		return a.copySecrets(pairs, boxes, res)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	op := strings.TrimPrefix(typ, "app_")
	out, err := a.helper(ctx, op, appHelperInput{NodeID: a.nodeID, Project: *project, Owner: owner, Keys: keys, Boxes: boxes})
	if err != nil {
		return err
	}
	*res = out
	return nil
}

// copySecrets는 보관함 값을 풀어 새 이름으로 다시 봉인한다 (AAD에 이름이 들어가므로 이름만 바꿀 수는 없다).
// boxes는 옛 이름 → 암호문 (Hub가 보낸 것, 이 서버 보관함 키로만 풀린다). 결과는 새 이름 → 암호문.
func (a *appRuntime) copySecrets(pairs [][2]string, boxes map[string]string, res *json.RawMessage) error {
	out := map[string]string{}
	for _, p := range pairs {
		box, err := vault.Decode(boxes[p[0]])
		if err != nil {
			return fmt.Errorf("%s: %v", p[0], err)
		}
		pt, err := vault.Open(a.key, box, vault.SecretAAD(a.nodeID, p[0]))
		if err != nil {
			return fmt.Errorf("%s: %v", p[0], err)
		}
		sealed, err := vault.Seal(a.key.PublicKey(), pt, vault.SecretAAD(a.nodeID, p[1]))
		if err != nil {
			return err
		}
		out[p[1]] = vault.Encode(sealed)
	}
	b, _ := json.Marshal(map[string]any{"boxes": out})
	*res = b
	return nil
}

// reveal은 보관함 값을 풀어 브라우저의 임시 공개키로 다시 암호화한다 (Hub는 평문을 보지 못한다).
func (a *appRuntime) reveal(name, enc, epk string, res *json.RawMessage) error {
	to, err := vault.ParsePublicKey(epk)
	if err != nil {
		return err
	}
	box, err := vault.Decode(enc)
	if err != nil {
		return err
	}
	pt, err := vault.Open(a.key, box, vault.SecretAAD(a.nodeID, name))
	if err != nil {
		return err
	}
	out, err := vault.Seal(to, pt, vault.RevealAAD(a.nodeID, name))
	if err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]string{"box": vault.Encode(out)})
	*res = b
	return nil
}

// helper는 `douve-agent app <op>`을 샌드박스 밖에서 실행하고 결과(JSON)를 돌려준다.
func (a *appRuntime) helper(ctx context.Context, op string, in appHelperInput) (json.RawMessage, error) {
	input, _ := json.Marshal(in)
	if os.Getenv("DOUVE_TEST_APPS") != "" { // 시험: 같은 프로세스에서
		return appOp(ctx, op, input)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if p, err := filepath.EvalSymlinks(exe); err == nil {
		exe = p
	}
	unit := fmt.Sprintf("douve-app-%s-%d", op, time.Now().UnixNano())
	args := []string{"--wait", "--pipe", "--quiet", "--collect", "--unit=" + unit, "-p", "TimeoutStartSec=15min", "-E", "HOME=/root"}
	switch op {
	case "backup-make": // 오래 걸릴 수 있다 — 다른 일을 방해하지 않게
		args = append(args, "-p", "Nice=10", "-p", "IOSchedulingClass=idle", "-p", "RuntimeMaxSec=6h")
	case "backup-restore": // 앱이 멈춰 있을 수 있다 — 낮추지 않는다
		args = append(args, "-p", "RuntimeMaxSec=6h")
	}
	out, runErr := sockexec.OutputInput(ctx, nil, input, "systemd-run", append(args, "--", exe, "app", op)...)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var r struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  string          `json:"error"`
	}
	if json.Unmarshal([]byte(lines[len(lines)-1]), &r) != nil {
		if runErr != nil {
			return nil, fmt.Errorf("systemd-run: %v", runErr)
		}
		return nil, errors.New("앱 작업 결과를 읽을 수 없습니다")
	}
	if !r.OK {
		return nil, errors.New(r.Error)
	}
	return r.Result, nil
}

// runAppCommand: douve-agent app <scan|import|deploy|restart|logs> (root, 샌드박스 밖). 입력은 표준 입력 JSON,
// 결과는 JSON 한 줄.
func runAppCommand(args []string) error {
	if len(args) != 1 {
		return errors.New("사용: douve-agent app <scan|import|deploy|restart|logs>  (Agent가 내부적으로 부릅니다)")
	}
	input, err := readLimited(os.Stdin, 4<<20)
	out := map[string]any{}
	var res json.RawMessage
	if err == nil {
		res, err = appOp(context.Background(), args[0], input)
	}
	out["ok"] = err == nil
	if err != nil {
		out["error"] = err.Error()
	} else {
		out["result"] = res
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return nil
}

func readLimited(f *os.File, n int64) ([]byte, error) {
	b := make([]byte, 0, 4096)
	buf := make([]byte, 32<<10)
	for {
		k, err := f.Read(buf)
		b = append(b, buf[:k]...)
		if int64(len(b)) > n {
			return nil, errors.New("입력이 너무 큽니다")
		}
		if err != nil {
			return b, nil
		}
	}
}

func execRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = strings.NewReader(string(stdin))
	}
	return cmd.CombinedOutput()
}

// appContainers는 앱 작업·백업용: root 컨테이너와 계정(rootless) Podman 컨테이너.
// 계정 컨테이너의 명령·파일은 그 계정 권한으로 다룬다 (apps·backup 패키지, docs/podman.md).
func appContainers(ctx context.Context) ([]collect.Container, error) {
	cs, _, err := collect.AllContainers(ctx, collect.Engines())
	return cs, err
}

// appOp은 도우미의 실제 작업이다. 프로젝트는 Hub가 보낸 경로가 아니라 이 서버의 컨테이너 라벨에서 찾는다.
func appOp(ctx context.Context, op string, input []byte) (json.RawMessage, error) {
	var in appHelperInput
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, errors.New("입력 형식 오류")
	}
	switch op {
	case "backup-make":
		return makeBackupFile(ctx, in)
	case "backup-restore":
		return restoreBackupFile(ctx, in)
	}
	cs, err := appContainers(ctx)
	if err != nil {
		if op == "scan" {
			return json.Marshal([]any{}) // docker·podman이 없는 서버
		}
		return nil, fmt.Errorf("docker·podman에 접속할 수 없습니다: %v", err)
	}
	labels := make([]apps.ContainerLabels, 0, len(cs))
	for _, c := range cs {
		labels = append(labels, apps.ContainerLabels{Name: c.Name, State: c.State, Labels: c.Labels, Engine: c.Engine, Owner: c.Owner})
	}
	projects := apps.Projects(labels)
	// Quadlet(.container)으로 띄운 Podman 앱 (원본 파일은 systemctl show — 계정 앱은 그 계정으로)
	projects = append(projects, apps.QuadletProjects(ctx, execRunner, labels, projects)...)
	switch op {
	case "scan":
		type app struct {
			apps.Project
			Findings []apps.Finding `json:"findings"`
			Error    string         `json:"error,omitempty"`
		}
		out := []app{}
		for _, p := range projects {
			a := app{Project: p, Findings: []apps.Finding{}}
			if env, err := apps.Config(ctx, execRunner, p); err != nil {
				a.Error = err.Error()
			} else {
				a.Findings, _ = apps.Scan(p, env)
			}
			out = append(out, a)
		}
		return json.Marshal(out)
	case "import":
		p, err := apps.Find(projects, in.Project, in.Owner)
		if err != nil {
			return nil, err
		}
		k, err := vault.LoadOrCreate(vaultKeyPath())
		if err != nil {
			return nil, err
		}
		res, err := apps.Import(ctx, execRunner, p, in.NodeID, k.PublicKey(), in.Keys)
		if err != nil {
			return nil, err
		}
		return json.Marshal(res)
	case "restart":
		p, err := apps.Find(projects, in.Project, in.Owner)
		if err != nil {
			return nil, err
		}
		res, err := apps.Restart(ctx, execRunner, p)
		if err != nil {
			return nil, err
		}
		return json.Marshal(res)
	case "logs":
		p, err := apps.Find(projects, in.Project, in.Owner)
		if err != nil {
			return nil, err
		}
		res, err := apps.Logs(ctx, execRunner, p)
		if err != nil {
			return nil, err
		}
		return json.Marshal(res)
	case "deploy":
		p, err := apps.Find(projects, in.Project, in.Owner)
		if err != nil {
			return nil, err
		}
		k, err := vault.LoadOrCreate(vaultKeyPath())
		if err != nil {
			return nil, err
		}
		runtime := apps.RuntimeDir
		if os.Getenv("DOUVE_TEST_APPS") != "" {
			runtime = filepath.Join(update.StateDir(), "run") // 시험: /run 대신
		}
		res, err := apps.Deploy(ctx, execRunner, p, in.NodeID, k, in.Boxes, runtime)
		if err != nil {
			return nil, err
		}
		return json.Marshal(res)
	}
	return nil, fmt.Errorf("알 수 없는 작업: %s", op)
}

// runDeployCLI: sudo douve-agent deploy <앱> — 서버 터미널에서 보관함 값을 채워 docker compose up -d.
// 이 서버의 root는 보관함 키를 읽을 수 있으므로 패스키 확인을 따로 하지 않는다 (새로 열리는 권한 없음).
// 암호문은 데몬을 거쳐 Hub에서 받는다 (Hub 감사 기록에 남는다).
func runDeployCLI(paths config.Paths, args []string) error {
	if len(args) != 1 || !apps.ValidProject(args[0]) {
		return errors.New(i18n.T("사용: douve-agent deploy <앱>"))
	}
	cfg, err := paths.Load()
	if err != nil {
		return err
	}
	resp, err := ctl.Call(update.StateDir(), ctl.Request{Op: "vault", Name: args[0], Lang: i18n.Lang()})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf(i18n.T("보관함 값을 받을 수 없습니다: %s"), resp.Error)
	}
	if resp.Boxes == nil {
		resp.Boxes = map[string]string{}
	}
	input, _ := json.Marshal(appHelperInput{NodeID: cfg.NodeID, Project: args[0], Boxes: resp.Boxes})
	out, err := appOp(context.Background(), "deploy", input)
	if err != nil {
		return err
	}
	var res apps.DeployResult
	_ = json.Unmarshal(out, &res)
	fmt.Print(res.Output)
	fmt.Printf(i18n.T("배포했습니다: %s (보관함 값 %d개)")+"\n", args[0], len(res.Secrets))
	return nil
}
