package main

import (
	"bufio"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/5sick/douve/internal/agent/backup"
	"github.com/5sick/douve/internal/agent/i18n"
	"github.com/5sick/douve/internal/agent/update"
	"github.com/5sick/douve/internal/vault"
)

// 백업 복구 키 파일 형식 (Hub 백업 화면에서 만든다)
const recoveryKeyPrefix = "DOUVE-BACKUP-KEY-1:"

// runBackupOpen: douve-agent backup-open [--key 파일] [--node id] [--name 이름] <사본.dbk> > 사본.tar.gz
// 키를 주지 않으면 이 서버 보관함 키 (root, 이 서버가 만든 사본만).
func runBackupOpen(args []string) error {
	fs := flag.NewFlagSet("backup-open", flag.ExitOnError)
	keyFile := fs.String("key", "", i18n.T("백업 복구 키 파일 (없으면 이 서버 보관함 키)"))
	node := fs.Int64("node", 0, i18n.T("사본을 만든 서버 id (없으면 경로에서)"))
	name := fs.String("name", "", i18n.T("백업 이름 (없으면 경로에서)"))
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New(i18n.T("사용: douve-agent backup-open [--key 복구키파일] <사본.dbk> | tar xz"))
	}
	file := fs.Arg(0)
	// 맡은 노드의 경로: …/<서버 id>/<백업 이름>/<시각>.dbk
	if *node == 0 || *name == "" {
		dir := filepath.Dir(file)
		if *name == "" {
			*name = filepath.Base(dir)
		}
		if *node == 0 {
			*node, _ = strconv.ParseInt(filepath.Base(filepath.Dir(dir)), 10, 64)
		}
	}
	if *node <= 0 || !backup.ValidName(*name) {
		return errors.New(i18n.T("서버 id·백업 이름을 알 수 없습니다. --node·--name을 주세요"))
	}
	var key *ecdh.PrivateKey
	var err error
	if *keyFile != "" {
		key, err = readRecoveryKey(*keyFile)
	} else {
		p := filepath.Join(update.StateDir(), vault.KeyFile)
		var b []byte
		if b, err = os.ReadFile(p); err == nil {
			key, err = vault.Load(p, b)
		}
	}
	if err != nil {
		return err
	}
	if st, err := os.Stdout.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
		return errors.New(i18n.T("출력은 파일이나 tar로 보내세요 (예: … > 사본.tar.gz 또는 … | tar xz)"))
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	r, err := vault.NewStreamReader(f, key, backup.Context(*node, *name))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(os.Stdout)
	if _, err := io.Copy(w, r); err != nil {
		return err
	}
	return w.Flush()
}

func readRecoveryKey(p string) (*ecdh.PrivateKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, recoveryKeyPrefix))
	if !strings.HasPrefix(s, recoveryKeyPrefix) || err != nil || len(raw) != 32 {
		return nil, fmt.Errorf(i18n.T("복구 키 파일 형식 오류: %s"), p)
	}
	return ecdh.X25519().NewPrivateKey(raw)
}
