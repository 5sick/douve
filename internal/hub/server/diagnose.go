package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/5sick/douve/internal/hub/cluster"
	"github.com/5sick/douve/internal/hub/store"
)

// 서비스 길 점검 (POST /api/services/diagnose): 인터넷(또는 내 기기)에서 그 앱까지 단계마다 되는지,
// 안 되면 이유와 할 일. Hub가 직접 DNS를 찾아보고 입구의 공인 주소로 HTTPS 인증서를 받아 본다.
// 포트(80·443)는 연결 진단(reach.go)의 밖에서 시험한 결과를, 앱 응답은 서비스 확인(healthBook)을 쓴다.
// Hub가 접속하는 곳은 입구 서버의 공인 주소뿐이다 (서비스에 적힌 도메인이 아무 곳이나 가리켜도 거기로 가지 않는다).

type diagStep struct {
	Key   string `json:"key"`   // edge | dns | ports | tls | app | devnet | access
	State string `json:"state"` // ok | warn | fail | skip | info
	Text  string `json:"text"`
	Fix   string `json:"fix,omitempty"` // 할 일 (안 될 때)
}

type diagResult struct {
	State string     `json:"state"` // 가장 나쁜 단계: ok | warn | fail
	Steps []diagStep `json:"steps"`
	At    int64      `json:"at"`
}

type diagBook struct {
	mu   sync.Mutex
	last map[int64]diagResult
	// 시험에서 바꾼다
	lookup  func(ctx context.Context, host string) ([]string, error)
	certFor func(ctx context.Context, ip, host string) (*x509.Certificate, error)
}

func (d *diagBook) get(id int64) any {
	d.mu.Lock()
	defer d.mu.Unlock()
	if r, ok := d.last[id]; ok {
		return r
	}
	return nil
}

func (d *diagBook) put(id int64, r diagResult) {
	d.mu.Lock()
	if d.last == nil {
		d.last = map[int64]diagResult{}
	}
	d.last[id] = r
	d.mu.Unlock()
}

func (d *diagBook) forget(id int64) {
	d.mu.Lock()
	delete(d.last, id)
	d.mu.Unlock()
}

func defaultLookup(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}

// defaultCertFor는 ip:443에 host 이름(SNI)으로 접속해 시스템 신뢰 저장소로 확인한 인증서를 돌려준다.
func defaultCertFor(ctx context.Context, ip, host string) (*x509.Certificate, error) {
	d := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("인증서 없음")
	}
	return certs[0], nil
}

// certError는 인증서 확인 실패를 사람이 읽을 말로.
func certError(err error) (text, fix string) {
	var host x509.HostnameError
	var unk x509.UnknownAuthorityError
	var inv x509.CertificateInvalidError
	switch {
	case errors.As(err, &host):
		return "입구가 이 도메인의 인증서가 아닌 다른 인증서를 냅니다", "입구가 아직 이 도메인 인증서를 받지 못했습니다. 도메인(DNS)과 80·443이 맞으면 몇 분 뒤 다시 점검하세요"
	case errors.As(err, &unk):
		return "믿을 수 없는 인증서입니다 (자체 서명이거나 발급 중)", "인증서 발급(Let's Encrypt)이 끝나지 않았습니다. 도메인(DNS)과 443이 맞는지 보세요"
	case errors.As(err, &inv):
		if inv.Reason == x509.Expired {
			return "인증서가 만료되었습니다", "입구가 인증서를 새로 받지 못하고 있습니다. 입구 서버 로그에서 '인증서 발급 실패'를 찾아보세요"
		}
		return "인증서가 올바르지 않습니다", ""
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "입구의 443에 접속했지만 답이 없습니다", "입구 서버의 Douve 입구(douve-edge)가 돌고 있는지 보세요"
	}
	if strings.Contains(err.Error(), "refused") {
		return "입구의 443에 접속할 수 없습니다 (연결 거부)", "입구 서버의 Douve 입구(douve-edge)가 돌고 있는지 보세요"
	}
	return "HTTPS 접속 실패: " + store.Clip(err.Error(), 120), ""
}

func worst(steps []diagStep) string {
	rank := map[string]int{"ok": 0, "info": 0, "skip": 0, "warn": 1, "fail": 2}
	w := "ok"
	for _, s := range steps {
		if rank[s.State] > rank[w] {
			w = s.State
		}
	}
	return w
}

// edgePorts는 입구의 밖에서 시험한 80·443 결과 (시험 안 했으면 tested=false).
func (s *Server) edgePorts(edgeID int64) (tested bool, open map[int]bool, why string) {
	_, ver, _, _, ok := s.loadReach(edgeID)
	if !ok || ver == nil || ver["tested"] != true {
		reason := ""
		if ver != nil {
			reason, _ = ver["reason"].(string)
		}
		return false, nil, reason
	}
	open = map[int]bool{}
	for _, p := range cluster.A(ver["ports"]) {
		pm := cluster.M(p)
		open[cluster.I(pm["port"])] = cluster.B(pm["open"])
	}
	return true, open, ""
}

func (s *Server) diagnoseService(ctx context.Context, sv store.Service) diagResult {
	var steps []diagStep
	add := func(key, state, text, fix string) { steps = append(steps, diagStep{key, state, text, fix}) }
	nodes, _ := store.ListNodes(s.db)
	var edges, live []store.Node
	for _, n := range nodes {
		if n.Edge {
			edges = append(edges, n)
			if s.connected(n.ID) {
				live = append(live, n)
			}
		}
	}
	// 1 입구
	switch {
	case len(edges) == 0:
		add("edge", "fail", "입구 서버가 없습니다", "공인 IP가 있는 서버의 상세 화면에서 \"입구로 지정\"을 누르세요")
	case len(live) == 0:
		add("edge", "fail", "입구 서버가 Douve에 접속해 있지 않습니다: "+names(edges), "입구 서버가 켜져 있는지, Douve Agent가 돌고 있는지 보세요")
	default:
		add("edge", "ok", "입구 서버 접속 중: "+names(live), "")
	}
	edgeIPs := map[string]string{} // 공인 IP → 입구 이름
	var firstEdge *store.Node
	for i := range live {
		if ip := s.nodePublicIP(live[i]); ip != "" {
			edgeIPs[ip] = live[i].Name
			if firstEdge == nil {
				firstEdge = &live[i]
			}
		}
	}

	if sv.External {
		// 2 도메인(DNS)
		lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		addrs, err := s.diag.lookup(lctx, sv.Host)
		cancel()
		var hit string
		for _, a := range addrs {
			if edgeIPs[a] != "" {
				hit = a
			}
		}
		var edgeList []string
		for ip := range edgeIPs {
			edgeList = append(edgeList, ip)
		}
		slices.Sort(edgeList)
		want := strings.Join(edgeList, ", ")
		switch {
		case err != nil || len(addrs) == 0:
			fix := "DNS에 A 레코드를 추가하세요"
			if want != "" {
				fix = "DNS에 A 레코드를 추가하세요: " + sv.Host + " → " + want
			}
			add("dns", "fail", "도메인 "+sv.Host+"이(가) 아직 어디도 가리키지 않습니다", fix)
		case hit != "":
			add("dns", "ok", sv.Host+" → "+hit+" (입구 "+edgeIPs[hit]+")", "")
		case want == "":
			add("dns", "warn", sv.Host+" → "+strings.Join(addrs, ", ")+" (입구의 공인 IP를 몰라 맞는지 모릅니다)", "입구 서버의 연결 진단을 다시 돌려 보세요")
		default:
			add("dns", "fail", sv.Host+"이(가) "+strings.Join(addrs, ", ")+"을(를) 가리키는데 입구는 "+want+"입니다",
				"DNS의 A 레코드를 "+want+"로 바꾸세요 (Cloudflare를 쓰면 프록시를 끈 회색 구름으로)")
		}
		// 3 포트 (입구의 밖에서 시험한 결과)
		portsOK := true
		if firstEdge == nil {
			add("ports", "skip", "입구의 공인 IP를 몰라 시험하지 못했습니다", "")
			portsOK = false
		} else if tested, open, why := s.edgePorts(firstEdge.ID); !tested {
			text := "밖에서 80·443을 아직 시험하지 않았습니다"
			if why == "no_tester" {
				text = "밖에서 시험해 줄 다른 공인 서버가 없어 80·443을 시험하지 못했습니다"
			}
			add("ports", "skip", text, "")
		} else if !open[443] {
			add("ports", "fail", "인터넷에서 입구("+firstEdge.Name+")의 443에 닿지 않습니다",
				"클라우드의 보안 목록·방화벽(firewalld·ufw)에서 TCP 443(과 80)을 여세요")
			portsOK = false
		} else if !open[80] {
			add("ports", "warn", "443은 열려 있지만 80이 닫혀 있습니다 (http:// 주소가 https로 넘어가지 않습니다)", "TCP 80도 여세요")
		} else {
			add("ports", "ok", "인터넷에서 입구의 80·443에 닿습니다", "")
		}
		// 4 인증서: 입구의 공인 주소에 이 도메인 이름으로 HTTPS 접속
		if firstEdge == nil || !portsOK {
			add("tls", "skip", "입구에 닿지 않아 인증서를 확인하지 못했습니다", "")
		} else {
			ip := s.nodePublicIP(*firstEdge)
			cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			cert, err := s.diag.certFor(cctx, ip, sv.Host)
			cancel()
			if err != nil {
				text, fix := certError(err)
				add("tls", "fail", text, fix)
			} else {
				days := int(time.Until(cert.NotAfter).Hours() / 24)
				issuer := cert.Issuer.Organization
				by := ""
				if len(issuer) > 0 {
					by = ", " + issuer[0]
				}
				if days < 14 {
					add("tls", "warn", "인증서가 "+strconv.Itoa(days)+"일 뒤 만료됩니다"+by,
						"보통 30일 전에 저절로 바뀝니다. 바뀌지 않으면 입구 서버 로그에서 '인증서 발급 실패'를 찾아보세요")
				} else {
					add("tls", "ok", "인증서 유효 ("+strconv.Itoa(days)+"일 남음"+by+")", "")
				}
			}
		}
	}
	if sv.Internal {
		if store.LoadDevnet(s.db).Enabled {
			add("devnet", "ok", "내부 길이 켜져 있습니다 (등록한 내 기기에서만)", "")
		} else {
			add("devnet", "fail", "내부 길이 꺼져 있어 내 기기에서 이 주소로 갈 수 없습니다", "설정에서 내부 길을 켜거나, 외부 공개로 바꾸세요")
		}
	}
	// 5 앱 응답
	if sv.Kind == "redirect" {
		add("app", "info", "리다이렉트: "+sv.RedirectTo+"로 보냅니다", "")
	} else if h, ok := s.health.get(sv.ID); !ok || h.checkedAt == 0 {
		add("app", "skip", "앱 응답을 아직 확인하지 않았습니다 (설정의 '서비스 확인'이 꺼져 있으면 확인하지 않습니다)", "")
	} else if h.fails > 0 {
		add("app", "fail", "앱이 응답하지 않습니다: "+h.err,
			"서버에서 앱이 돌고 있는지, 업스트림 주소·포트("+sv.Upstream+")가 맞는지 보세요")
	} else {
		add("app", "ok", "앱이 응답합니다 ("+strconv.Itoa(int(h.latencyMs))+"ms)", "")
	}
	// 6 누가 들어오나
	switch {
	case sv.External && sv.Auth == "public":
		add("access", "info", "인터넷에서 누구나 들어옵니다 (로그인 없음)", "")
	case sv.External:
		t := "인터넷에서 Douve 로그인한 사람만 들어옵니다"
		if len(sv.PublicPaths) > 0 {
			t += " (로그인 없이 열어 둔 경로 " + strconv.Itoa(len(sv.PublicPaths)) + "개: " + store.Clip(strings.Join(sv.PublicPaths, ", "), 120) + ")"
		}
		add("access", "info", t, "")
	default:
		add("access", "info", "등록한 내 기기(WireGuard)에서만 들어옵니다", "")
	}
	return diagResult{State: worst(steps), Steps: steps, At: s.now()}
}

func names(ns []store.Node) string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.Name
	}
	return strings.Join(out, ", ")
}

func (s *Server) diagnoseRoutes() {
	s.diag.lookup, s.diag.certFor = defaultLookup, defaultCertFor
	// 점검: 볼 수 있는 서비스면 누구나 (바꾸는 것이 없다). 한 서비스는 5초에 한 번만.
	s.route("POST /api/services/diagnose", Operator, sameOriginCheck, func(w http.ResponseWriter, r *req) {
		sv, err := store.FindService(s.db, body(r).int("id"))
		if err != nil || !r.Access.Service(sv.ID, sv.NodeID) {
			writeError(w, 404, "서비스를 찾을 수 없습니다")
			return
		}
		if prev, ok := s.diag.get(sv.ID).(diagResult); ok && r.Now-prev.At < 5 {
			writeJSON(w, 200, prev)
			return
		}
		res := s.diagnoseService(r.Context(), sv)
		s.diag.put(sv.ID, res)
		writeJSON(w, 200, res)
	})
}
