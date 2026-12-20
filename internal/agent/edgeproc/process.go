package edgeproc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/agent/collect"
	"github.com/5sick/douve/internal/agent/devnet"
	"github.com/5sick/douve/internal/agent/edge"
	"github.com/5sick/douve/internal/version"
)

// ErrRestart: 포트·인증서 발급 설정이 바뀌었다. 입구 프로세스를 끝내 systemd가 새 설정으로 다시 띄우게 한다.
var ErrRestart = errors.New("입구 설정이 바뀌어 다시 시작")

// maxSeed는 넘겨받는 상태 파일 전체 크기 상한이다 (ACME 인증서 수십 개 + 계정 키 + 경로표).
const maxSeed = 16 << 20

// Options는 입구 프로세스 설정이다.
type Options struct {
	State  string // 상태 디렉터리 (systemd StateDirectory)
	Socket string // 제어 소켓 경로
	Log    *slog.Logger
}

// Process는 따로 도는 입구다.
type Process struct {
	opt Options
	log *slog.Logger

	mu       sync.Mutex
	cfg      *edge.Config
	fallback []edge.CertPEM
	mgr      *edge.Manager
	gw       *devnet.Gateway
	devGen   atomic.Int64
	restart  chan struct{}
}

// Run은 입구 프로세스를 돌린다. 저장된 경로표가 있으면 Agent를 기다리지 않고 바로 서비스한다.
func Run(ctx context.Context, opt Options) error {
	p := &Process{opt: opt, log: opt.Log, restart: make(chan struct{}, 1)}
	if err := os.MkdirAll(opt.State, 0o700); err != nil {
		return err
	}
	p.loadConfig()
	if _, err := os.Stat(filepath.Join(opt.State, "routes.json")); err == nil {
		p.mu.Lock()
		p.buildLocked()
		p.mu.Unlock()
	}
	defer p.close()

	ln, err := listenControl(opt.Socket)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: p.mux(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	p.log.Info("입구 제어 소켓 수신", "socket", opt.Socket, "rev", edge.Rev)

	select {
	case <-ctx.Done():
		return nil
	case <-p.restart:
		time.Sleep(200 * time.Millisecond) // 답이 Agent에 닿도록
		return ErrRestart
	}
}

// listenControl은 제어 소켓을 연다. root(Agent)와 입구 자신의 계정만 붙을 수 있다 (상대 프로세스 계정을 확인).
func listenControl(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return &peerListener{Listener: ln, self: os.Getuid()}, nil
}

type peerListener struct {
	net.Listener
	self int
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if uid, ok := peerUID(c); ok && (uid == 0 || uid == l.self) {
			return c, nil
		}
		c.Close()
	}
}

func peerUID(c net.Conn) (int, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *syscall.Ucred
	var cerr error
	if err := raw.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || cerr != nil {
		return 0, false
	}
	return int(cred.Uid), true
}

type savedConfig struct {
	Config   edge.Config    `json:"config"`
	Fallback []edge.CertPEM `json:"fallback"`
}

func (p *Process) loadConfig() {
	b, err := os.ReadFile(filepath.Join(p.opt.State, configFile))
	if err != nil {
		return
	}
	var s savedConfig
	if json.Unmarshal(b, &s) != nil {
		p.log.Warn("저장된 입구 설정을 읽을 수 없음")
		return
	}
	cfg := s.Config.Listen()
	p.cfg, p.fallback = &cfg, s.Fallback
}

func (p *Process) saveConfigLocked() error {
	b, err := json.Marshal(savedConfig{Config: p.cfg.Listen(), Fallback: p.fallback})
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(p.opt.State, configFile), b)
}

func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// fresh는 상태 디렉터리에 입구 상태(경로표·기기 키·인증서)가 하나도 없는지다.
func (p *Process) fresh() bool {
	for _, name := range []string{"routes.json", devnet.KeyFile} {
		if _, err := os.Stat(filepath.Join(p.opt.State, name)); err == nil {
			return false
		}
	}
	ents, _ := os.ReadDir(filepath.Join(p.opt.State, "acme"))
	return len(ents) == 0
}

// buildLocked는 입구를 띄운다 (저장된 경로표가 있으면 바로 서비스).
func (p *Process) buildLocked() {
	if p.mgr != nil {
		return
	}
	cfg := p.cfg
	if cfg == nil {
		cfg = &edge.Config{HTTPAddr: ":80", HTTPSAddr: ":443"}
	}
	c := cfg.Listen()
	c.FallbackPEM = p.fallback
	mgr := edge.NewManager(&c, p.opt.State, p.log)
	gw, err := devnet.New(p.opt.State, mgr.Handler(), mgr.GetCertificate, p.log.With("part", "devnet"))
	if err != nil {
		p.log.Warn("내부 길을 쓸 수 없음 (상태 디렉터리)", "err", err)
	} else {
		mgr.OnDevnet(gw.Apply)
		gw.OnChange = func() { p.devGen.Add(1) }
		p.gw = gw
	}
	p.mgr = mgr
	mgr.Start()
}

func (p *Process) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mgr != nil {
		p.mgr.Close()
	}
	if p.gw != nil {
		p.gw.Close()
	}
}

func (p *Process) status() *Status {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := &Status{Rev: edge.Rev, Version: version.Version, PID: os.Getpid(), Built: p.mgr != nil, Fresh: p.mgr == nil && p.fresh(),
		DevnetGen: p.devGen.Load(), Self: collect.SelfStats("/proc")}
	if p.mgr != nil {
		t := p.mgr.Handler().Table()
		s.Active = t != nil && !t.Disabled
		s.Listening = p.mgr.Listening()
		s.Conns, s.Upgraded = p.mgr.Conns(), p.mgr.Upgraded()
		if s.Active {
			s.Tunnels = p.mgr.Handler().Tunnels().ConnectedNodes()
		}
	}
	if p.gw != nil {
		s.Devnet = &DevnetStatus{PubKey: p.gw.PublicKey(), Running: p.gw.Running(), Peers: p.gw.Status()}
	}
	return s
}

func (p *Process) mux() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, p.status())
	})
	m.HandleFunc("PUT /config", func(w http.ResponseWriter, r *http.Request) {
		var msg ConfigMsg
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&msg); err != nil {
			http.Error(w, "형식 오류", http.StatusBadRequest)
			return
		}
		writeJSON(w, p.setConfig(&msg))
	})
	m.HandleFunc("PUT /seed", func(w http.ResponseWriter, r *http.Request) {
		var msg SeedMsg
		if err := json.NewDecoder(io.LimitReader(r.Body, maxSeed*2)).Decode(&msg); err != nil {
			http.Error(w, "형식 오류", http.StatusBadRequest)
			return
		}
		if err := p.seed(&msg); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	m.HandleFunc("PUT /table", func(w http.ResponseWriter, r *http.Request) {
		var t edge.Table
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&t); err != nil {
			http.Error(w, "형식 오류", http.StatusBadRequest)
			return
		}
		p.mu.Lock()
		p.buildLocked()
		err := p.mgr.Apply(&t)
		p.mu.Unlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	return m
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Process) setConfig(msg *ConfigMsg) ConfigReply {
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := msg.Config.Listen()
	changed := p.cfg == nil || !edge.SameListen(p.cfg, &cfg)
	p.cfg, p.fallback = &cfg, msg.Fallback
	if err := p.saveConfigLocked(); err != nil {
		p.log.Warn("입구 설정 저장 실패", "err", err)
	}
	if p.mgr == nil {
		return ConfigReply{}
	}
	if changed {
		p.log.Info("포트·인증서 발급 설정이 바뀌어 입구를 다시 시작합니다")
		select {
		case p.restart <- struct{}{}:
		default:
		}
		return ConfigReply{Restart: true}
	}
	p.mgr.SetFallbackPEM(p.fallback)
	return ConfigReply{}
}

// seedName은 넘겨받을 수 있는 파일 이름인지 본다.
func seedName(name string) bool {
	if name == "routes.json" || name == devnet.KeyFile {
		return true
	}
	base, ok := strings.CutPrefix(name, "acme/")
	return ok && base != "" && base != "." && base != ".." && !strings.ContainsAny(base, "/\\\x00")
}

// seed는 예전에 Agent 안에서 돌던 입구의 상태 파일을 받는다. 입구가 비어 있고 아직 돌지 않을 때만.
func (p *Process) seed(msg *SeedMsg) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.mgr != nil || !p.fresh() {
		return errors.New("입구에 이미 상태가 있습니다")
	}
	total := 0
	for name, b := range msg.Files {
		if !seedName(name) {
			return fmt.Errorf("받을 수 없는 파일: %q", name)
		}
		total += len(b)
	}
	if total > maxSeed {
		return errors.New("넘겨받을 파일이 너무 큽니다")
	}
	if err := os.MkdirAll(filepath.Join(p.opt.State, "acme"), 0o700); err != nil {
		return err
	}
	// 경로표는 마지막에: 중간에 실패하면 다시 받을 수 있게 (경로표가 있으면 fresh가 아니다)
	var routes []byte
	for name, b := range msg.Files {
		if name == "routes.json" {
			routes = b
			continue
		}
		if err := writeFile(filepath.Join(p.opt.State, filepath.FromSlash(name)), b); err != nil {
			return err
		}
	}
	if routes != nil {
		if err := writeFile(filepath.Join(p.opt.State, "routes.json"), routes); err != nil {
			return err
		}
	}
	p.log.Info("예전 입구 상태를 넘겨받음", "files", len(msg.Files))
	return nil
}
