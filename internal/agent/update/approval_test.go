package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/5sick/douve/internal/sign"
	"github.com/5sick/douve/internal/termauth"
)

// 서명 없이 관리자 패스키 승인만 있는 판
func TestApplyWithPasskeyApproval(t *testing.T) {
	body := []byte("#!/bin/sh\necho approved\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(body) }))
	defer srv.Close()
	sk, _, _ := sign.Generate()
	base := signedRelease(t, sk, body, "v0.3.0")
	base.Sig = ""
	wantSums := sha256.Sum256([]byte(base.Sums))
	approval := &termauth.ReleaseApproval{Nodes: []int64{1}}

	setup := func(t *testing.T) (exe, state string, unchanged func() bool) {
		dir := t.TempDir()
		exe = filepath.Join(dir, "douve-agent")
		if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
			t.Fatal(err)
		}
		return exe, filepath.Join(dir, "state"), func() bool { b, _ := os.ReadFile(exe); return string(b) == "old" }
	}
	ok := func(version, sums string, a *termauth.ReleaseApproval) (string, error) {
		if version != "v0.3.0" || sums != hex.EncodeToString(wantSums[:]) || a != approval {
			t.Errorf("확인 요청이 다름: %s %s", version, sums)
		}
		return "admin@x", nil
	}

	t.Run("승인으로 받음", func(t *testing.T) {
		exe, state, unchanged := setup(t)
		r := base
		r.Approval, r.Approve = approval, ok
		if err := Apply(context.Background(), srv.URL, r, nil, "amd64", "v0.2.0", exe, state); err != nil || unchanged() {
			t.Fatal(err)
		}
	})
	t.Run("승인 거부", func(t *testing.T) {
		exe, state, unchanged := setup(t)
		r := base
		r.Approval = approval
		r.Approve = func(string, string, *termauth.ReleaseApproval) (string, error) {
			return "", errors.New("서명이 맞지 않습니다")
		}
		if err := Apply(context.Background(), srv.URL, r, nil, "amd64", "v0.2.0", exe, state); err == nil || !unchanged() {
			t.Fatal("거부된 승인으로 교체")
		}
	})
	t.Run("확인 함수 없음", func(t *testing.T) {
		exe, state, unchanged := setup(t)
		r := base
		r.Approval = approval
		if err := Apply(context.Background(), srv.URL, r, nil, "amd64", "v0.2.0", exe, state); err == nil || !unchanged() {
			t.Fatal("확인하지 않은 승인으로 교체")
		}
	})
	t.Run("승인이 있어도 이전 판으로는 안 내림", func(t *testing.T) {
		exe, state, unchanged := setup(t)
		r := base
		r.Approval, r.Approve = approval, ok
		if err := Apply(context.Background(), srv.URL, r, nil, "amd64", "v0.4.0", exe, state); err == nil || !unchanged() {
			t.Fatal("이전 판으로 내림")
		}
	})
	t.Run("Hub가 알려 준 체크섬이 다르면 거부", func(t *testing.T) {
		exe, state, unchanged := setup(t)
		r := base
		r.Approval, r.Approve = approval, ok
		r.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
		if err := Apply(context.Background(), srv.URL, r, nil, "amd64", "v0.2.0", exe, state); err == nil || !unchanged() {
			t.Fatal("체크섬이 다른데 교체")
		}
	})
	t.Run("믿지 않는 키의 서명이어도 승인이 있으면 받음", func(t *testing.T) {
		exe, state, unchanged := setup(t)
		r := signedRelease(t, sk, body, "v0.3.0") // 이 키는 keys에 없다
		r.Approval, r.Approve = approval, ok
		if err := Apply(context.Background(), srv.URL, r, nil, "amd64", "v0.2.0", exe, state); err != nil || unchanged() {
			t.Fatal(err)
		}
	})
}
