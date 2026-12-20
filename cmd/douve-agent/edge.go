package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/5sick/douve/internal/agent/edge"
	"github.com/5sick/douve/internal/agent/edgeproc"
	"github.com/5sick/douve/internal/agent/service"
	"github.com/5sick/douve/internal/agent/update"
)

// newEdgeRole은 입구를 어디서 돌릴지 정한다 (edgeproc.Mode). 따로 돌리면 Agent는 경로표·설정을 넘기고 지켜보기만 한다.
func newEdgeRole(ctx context.Context, cfg *edge.Config, log *slog.Logger) edgeproc.Role {
	state := update.StateDir()
	inline := func(reason string) *edgeproc.Inline {
		in := edgeproc.NewInline(cfg, state, log)
		in.SetReason(reason)
		return in
	}
	mode := edgeproc.Mode(cfg)
	if mode == "agent" {
		// 따로 돌던 입구가 있으면 멈춘다 (edge.json에서 예전 방식으로 되돌린 경우). Agent 안 입구는 포트가 비면 잡는다.
		if os.Geteuid() == 0 {
			go func() {
				sys := &edgeproc.SystemdUnit{Name: service.EdgeUnitName}
				if sys.Active(ctx) {
					log.Info("edge.json이 Agent 안 입구라 따로 돌던 입구 유닛을 멈춤")
					if err := sys.Disable(ctx); err != nil {
						log.Warn("입구 유닛을 멈추지 못함", "err", err)
					}
				}
			}()
		}
		return inline("")
	}
	exe, err := currentExecutable()
	if err != nil {
		log.Warn("실행 파일 경로 확인 실패 — 입구를 Agent 안에서 돌립니다", "err", err)
		return inline("")
	}
	o := edgeproc.RemoteOptions{
		Socket: edgeproc.DefaultSocket, AgentState: state, Exe: exe, EdgeBin: service.EdgeBinary(exe),
		EdgeUnitPath: service.EdgeUnitPath, PendingFile: service.EdgePendingFile, BadFile: service.EdgeBadFile,
		Cfg: cfg, Log: log.With("part", "edge"), NewInline: inline,
	}
	if mode == "external" { // 시험: 입구 프로세스는 시험 스크립트가 띄운다
		o.Socket = os.Getenv("DOUVE_TEST_EDGE_SOCKET")
		if d, err := time.ParseDuration(os.Getenv("DOUVE_TEST_EDGE_INTERVAL")); err == nil && d > 0 {
			o.Interval = d
		}
	} else {
		o.Sys = &edgeproc.SystemdUnit{Exe: exe, Name: service.EdgeUnitName}
	}
	r := edgeproc.NewRemote(o)
	go r.Run(ctx)
	log.Info("입구는 따로 도는 프로세스가 맡음", "mode", mode, "socket", o.Socket)
	return r
}

// runEdge는 입구 프로세스다 (douve-edge 유닛이 `douve-edge edge`로 띄운다).
func runEdge(args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("edge", flag.ExitOnError)
	stateDef := edgeproc.DefaultState
	if d := os.Getenv("STATE_DIRECTORY"); d != "" {
		stateDef = d
	}
	sockDef := edgeproc.DefaultSocket
	if d := os.Getenv("RUNTIME_DIRECTORY"); d != "" {
		sockDef = filepath.Join(d, "control.sock")
	}
	state := fs.String("state", stateDef, "상태 디렉터리")
	sock := fs.String("socket", sockDef, "제어 소켓")
	_ = fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	err := edgeproc.Run(ctx, edgeproc.Options{State: *state, Socket: *sock, Log: log.With("part", "edge")})
	if errors.Is(err, edgeproc.ErrRestart) {
		os.Exit(0) // systemd가 새 설정으로 다시 띄운다 (Restart=always)
	}
	return err
}
