package proto

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/5sick/douve/internal/termauth"
)

// 선 위 모양 고정: 예전 Hub·Agent가 map으로 보내던 것과 같은 이름이어야 섞여도 동작한다.
// 여기 문자열을 바꾸는 것은 프로토콜을 바꾸는 것이다 — 옛 판과의 호환을 먼저 확인할 것.
func TestWireFormat(t *testing.T) {
	auth := &termauth.OpenAuth{}
	cases := []struct {
		v    any
		want string
	}{
		{File{Type: FilePut, SID: "s", User: "u", Path: "/p", Size: 3, SHA256: "ab", AckEvery: 131072, Auth: auth},
			`{"type":"file_put","sid":"s","user":"u","path":"/p","size":3,"sha256":"ab","ack_every":131072,"auth":{}}`},
		{File{Type: FileGet, SID: "s", User: "u", Path: "/p", Window: 524288, Auth: auth},
			`{"type":"file_get","sid":"s","user":"u","path":"/p","window":524288,"auth":{}}`},
		{File{Type: FileChunk, SID: "s", Data: "QQ=="}, `{"type":"file_chunk","sid":"s","data":"QQ=="}`},
		{File{Type: FileEnd, SID: "s"}, `{"type":"file_end","sid":"s"}`},
		{File{Type: FileCancel, SID: "s"}, `{"type":"file_cancel","sid":"s"}`},
		{File{Type: FileWindow, SID: "s", Bytes: 7}, `{"type":"file_window","sid":"s","bytes":7}`},
		{File{Type: FileReady, SID: "s", AckEvery: 65536}, `{"type":"file_ready","sid":"s","ack_every":65536}`},
		{File{Type: FileAck, SID: "s", Bytes: 9}, `{"type":"file_ack","sid":"s","bytes":9}`},
		{File{Type: FileData, SID: "s", Data: "QQ=="}, `{"type":"file_data","sid":"s","data":"QQ=="}`},
		{File{Type: FileDone, SID: "s", Size: 1, SHA256: "ab"}, `{"type":"file_done","sid":"s","size":1,"sha256":"ab"}`},
		{File{Type: FileError, SID: "s", Error: "x"}, `{"type":"file_error","sid":"s","error":"x"}`},
		{Term{Type: TermOpen, SID: "s", User: "u", Cols: 80, Rows: 24, Auth: auth},
			`{"type":"term_open","sid":"s","user":"u","cols":80,"rows":24,"auth":{}}`},
		{Term{Type: TermIn, SID: "s", Data: "ls\r"}, `{"type":"term_in","sid":"s","data":"ls\r"}`},
		{Term{Type: TermResize, SID: "s", Cols: 100, Rows: 30}, `{"type":"term_resize","sid":"s","cols":100,"rows":30}`},
		{Term{Type: TermClose, SID: "s"}, `{"type":"term_close","sid":"s"}`},
		{Term{Type: TermPause, SID: "s"}, `{"type":"term_pause","sid":"s"}`},
		{Term{Type: TermResume, SID: "s"}, `{"type":"term_resume","sid":"s"}`},
		{Term{Type: TermCwd, SID: "s", Path: "/root"}, `{"type":"term_cwd","sid":"s","path":"/root"}`},
		{Term{Type: TermOpened, SID: "s"}, `{"type":"term_opened","sid":"s"}`},
		{Term{Type: TermOut, SID: "s", Data: "QQ=="}, `{"type":"term_out","sid":"s","data":"QQ=="}`},
		{Term{Type: TermExit, SID: "s", Code: -1, Error: "x"}, `{"type":"term_exit","sid":"s","code":-1,"error":"x"}`},
	}
	ab, _ := json.Marshal(auth) // 서명 내용은 termauth가 정한다 — 여기서는 "auth" 자리만 본다
	for _, c := range cases {
		c.want = strings.Replace(c.want, `"auth":{}`, `"auth":`+string(ab), 1)
		b, err := json.Marshal(c.v)
		if err != nil || string(b) != c.want {
			t.Errorf("%s\n  얻음 %s\n  기대 %s", c.want[:30], b, c.want)
		}
	}
}

// 예전 판이 보내던 모양(0인 값도 그대로 들어 있음, 모르는 필드 섞임)을 읽어도 같은 값이 나와야 한다.
func TestReadsOldShape(t *testing.T) {
	var f File
	if err := json.Unmarshal([]byte(`{"type":"file_put","sid":"s","user":"u","path":"/p","size":0,"sha256":"ab","window":4194304,"auth":null,"x":1}`), &f); err != nil {
		t.Fatal(err)
	}
	if want := (File{Type: FilePut, SID: "s", User: "u", Path: "/p", SHA256: "ab", Window: 4194304}); !reflect.DeepEqual(f, want) {
		t.Fatalf("%+v", f)
	}
	var m Term
	if err := json.Unmarshal([]byte(`{"type":"term_exit","sid":"s","code":0}`), &m); err != nil || m != (Term{Type: TermExit, SID: "s"}) {
		t.Fatalf("%+v %v", m, err)
	}
}

// 앱·백업·원격 화면·점검·연결 진단·신뢰 목록. 특히 "있고 없음"이 뜻을 가르는 자리를 고정한다:
// ok(예전 Hub는 backup_sent에 ok가 없으면 성공으로 본다), mappings(빈 목록 = 모두 닫기),
// tunnels(없음 = 입구 아님, 빈 목록 = 터널 없음), results(있으면 시험함, error만 있으면 거절).
func TestWireFormatRest(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{App{Type: AppsScan}, `{"type":"apps_scan"}`},
		{App{Type: AppImport, RID: "r", Project: "blog", Owner: "u", Keys: []string{"A"}},
			`{"type":"app_import","rid":"r","project":"blog","owner":"u","keys":["A"]}`},
		{App{Type: SecretCopy, RID: "r", Pairs: [][2]string{{"A", "B"}}}, `{"type":"secret_copy","rid":"r","pairs":[["A","B"]]}`},
		{AppDone{Type: AppDoneMsg, RID: "r", Op: AppDeploy, Error: "x"}, `{"type":"app_done","rid":"r","op":"app_deploy","ok":false,"error":"x"}`},
		{AppDone{Type: AppDoneMsg, RID: "r", Op: Uninstall, OK: true}, `{"type":"app_done","rid":"r","op":"agent_uninstall","ok":true}`},
		{AppReport{Type: AppsReport, VaultPubkey: "k", At: 5, Apps: []int{}}, `{"type":"apps_report","vault_pubkey":"k","at":5,"apps":[]}`},
		{Backup{Type: BackupMake, RID: "r", Job: json.RawMessage(`{"name":"a"}`)}, `{"type":"backup_make","rid":"r","job":{"name":"a"}}`},
		{Backup{Type: BackupStore, RID: "r", SrcNode: 3, Name: "a", Seq: 1, Data: "QQ==", Last: true, Size: 2, SHA256: "ab",
			Created: 9, MAC: "m", Reason: "pre-restore", Pin: "f", KeepUntil: 10},
			`{"type":"backup_store","rid":"r","src_node":3,"name":"a","seq":1,"data":"QQ==","last":true,"size":2,"sha256":"ab","created":9,"mac":"m","reason":"pre-restore","pin":"f","keep_until":10}`},
		{Backup{Type: BackupRestore, RID: "r", Name: "a", Selection: &RestoreSel{Services: []string{"web"}}},
			`{"type":"backup_restore","rid":"r","name":"a","selection":{"services":["web"]}}`},
		{BackupResult{Type: BackupSent, RID: "r", Error: "x"}, `{"type":"backup_sent","rid":"r","ok":false,"error":"x"}`},
		{BackupResult{Type: BackupStored, RID: "r", OK: true, Name: "n", Size: 2, Pruned: 1},
			`{"type":"backup_stored","rid":"r","ok":true,"name":"n","size":2,"pruned":1}`},
		{BackupReportMsg{Type: BackupReport, Apps: []int{}, Stored: []int{}}, `{"type":"backup_report","apps":[],"has_recovery_key":false,"stored":[]}`},
		{Desk{Type: DeskPrepare, SID: "s", User: "u", Geometry: "80x24"}, `{"type":"desk_prepare","sid":"s","user":"u","geometry":"80x24"}`},
		{Desk{Type: DeskReady, SID: "s", Warning: "w"}, `{"type":"desk_ready","sid":"s","warning":"w"}`},
		{SSH{Type: SSHOpen, SID: "s", User: "u", Key: "k", Stream: "t"}, `{"type":"ssh_open","sid":"s","user":"u","key":"k","stream":"t"}`},
		{Checkup{Type: CheckupFix, RID: "r", Check: "ssh_root"}, `{"type":"checkup_fix","rid":"r","check":"ssh_root"}`},
		{CheckupFixReply{Type: CheckupFixed, RID: "r", Check: "c", Error: "x"}, `{"type":"checkup_fixed","rid":"r","check":"c","ok":false,"error":"x"}`},
		{TunnelConfig{Type: Tunnel}, `{"type":"tunnel"}`},
		{TunnelConfig{Type: Tunnel, URL: "wss://h", Allow: []string{"127.0.0.1:80"}, Checks: []HealthCheck{{Upstream: "127.0.0.1:80", Path: "/"}}},
			`{"type":"tunnel","url":"wss://h","allow":["127.0.0.1:80"],"checks":[{"upstream":"127.0.0.1:80","tls":0,"path":"/"}]}`},
		{PortmapConfig{Type: Portmap, Mappings: []PortMapping{}}, `{"type":"portmap","mappings":[]}`},
		{PortmapConfig{Type: Portmap, Mappings: []PortMapping{{Proto: "tcp", Port: 80}}}, `{"type":"portmap","mappings":[{"proto":"tcp","port":80}]}`},
		{ReachReport{Type: Reach, OutboundIP: "1.2.3.4", At: 1}, `{"type":"reach","outbound_ip":"1.2.3.4","at":1}`},
		{ReachReport{Type: Reach, Tunnels: []int64{}}, `{"type":"reach","tunnels":[]}`},
		{Probe{Type: ReachProbe, RID: "r", Host: "1.2.3.4", Ports: []int{22, 80, 443}}, `{"type":"reach_probe","rid":"r","host":"1.2.3.4","ports":[22,80,443]}`},
		{Probe{Type: ReachProbeResult, RID: "r", Error: "x"}, `{"type":"reach_probe_result","rid":"r","error":"x"}`},
		{Probe{Type: ReachProbeResult, RID: "r", Results: []int{}}, `{"type":"reach_probe_result","rid":"r","results":[]}`},
		{TrustRecords{Type: TermTrust, Records: []termauth.Record{}}, `{"type":"term_trust","records":[]}`},
		{TrustState{Type: TrustStatus, Version: 3}, `{"type":"trust_status","version":3}`},
		{SecurityEvents{Type: Security, Events: []int{}}, `{"type":"security","events":[]}`},
	}
	for _, c := range cases {
		b, err := json.Marshal(c.v)
		if err != nil || string(b) != c.want {
			t.Errorf("얻음 %s\n  기대 %s", b, c.want)
		}
	}
}

// 예전 Agent가 보내던 백업 답(0·false가 그대로 있고 모르는 필드가 섞임)과 예전 Hub가 보내던 백업 시작.
func TestReadsOldShapeRest(t *testing.T) {
	var r BackupResult
	if err := json.Unmarshal([]byte(`{"type":"backup_made","rid":"r","ok":true,"size":10,"sha256":"ab","files":2,"bytes":30,"recovery_key":true,"created":0,"mac":"m","x":1}`), &r); err != nil {
		t.Fatal(err)
	}
	if want := (BackupResult{Type: BackupMade, RID: "r", OK: true, Size: 10, SHA256: "ab", Files: 2, Bytes: 30, RecoveryKey: true, MAC: "m"}); !reflect.DeepEqual(r, want) {
		t.Fatalf("%+v", r)
	}
	var b Backup
	if err := json.Unmarshal([]byte(`{"type":"backup_restore","rid":"r","name":"a","selection":{"services":null,"host":true},"auth":null}`), &b); err != nil ||
		b.Selection == nil || !b.Selection.Host || b.Auth != nil {
		t.Fatalf("%+v %v", b, err)
	}
	var a App
	if err := json.Unmarshal([]byte(`{"type":"app_import","rid":"r","project":"p","keys":[],"to":"x"}`), &a); err != nil || a.Project != "p" || a.Keys == nil {
		t.Fatalf("%+v %v", a, err)
	}
}
