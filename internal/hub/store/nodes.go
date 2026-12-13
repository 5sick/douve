package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Node는 등록된 서버(Agent)다.
type Node struct {
	ID                               int64
	Name                             string
	Pubkey                           []byte
	Hostname, OS, Arch, AgentVersion string
	CreatedAt                        int64
	LastSeenAt                       *int64
	LastIP                           string
	Inventory                        string // JSON
	Edge                             bool
	MeshAddress                      string
	ConnectMode                      string // auto | direct | tunnel
	PortForward                      bool   // 공유기 포트 자동 열기
}

const nodeCols = "id, name, pubkey, hostname, os, arch, agent_version, created_at, " +
	"last_seen_at, last_ip, inventory, edge, mesh_address, connect_mode, port_forward"

func scanNode(sc interface{ Scan(...any) error }) (Node, error) {
	var n Node
	var edge, pf int64
	err := sc.Scan(&n.ID, &n.Name, &n.Pubkey, &n.Hostname, &n.OS, &n.Arch, &n.AgentVersion, &n.CreatedAt,
		&n.LastSeenAt, &n.LastIP, &n.Inventory, &edge, &n.MeshAddress, &n.ConnectMode, &pf)
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrNotFound
	}
	n.Edge, n.PortForward = edge != 0, pf != 0
	return n, err
}

// Clip은 바이트 길이 제한이다 (UTF-8 글자 중간에서 자르지 않는다).
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// SanitizeNodeName: 영문 소문자·숫자·하이픈, 최대 32자 (C++ sanitizeNodeName과 같다).
func SanitizeNodeName(raw string) string {
	var b []byte
	for i := 0; i < len(raw) && len(b) < 32; i++ {
		c := raw[i]
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			b = append(b, c)
		case c >= 'A' && c <= 'Z':
			b = append(b, c+32)
		case (c == '-' || c == '_' || c == '.' || c == ' ') && len(b) > 0 && b[len(b)-1] != '-':
			b = append(b, '-')
		}
	}
	return strings.TrimRight(string(b), "-")
}

// JoinToken은 발급한 일회용 토큰이다 (평문은 발급 순간에만, DB에는 해시).
type JoinToken struct {
	Token     string
	ExpiresAt int64
}

func CreateJoinToken(q Q, userID *int64, name string, ttl int, now int64) (JoinToken, error) {
	t := JoinToken{Token: RandomToken(32), ExpiresAt: now + int64(ttl)}
	_, err := q.ExecContext(bg, "INSERT INTO join_tokens (token_hash, name, created_by, created_at, expires_at) "+
		"VALUES (?, ?, ?, ?, ?)", SHA256(t.Token), SanitizeNodeName(name), nullInt(userID), now, t.ExpiresAt)
	return t, err
}

// EnrollRequest는 Agent 등록 요청이다.
type EnrollRequest struct {
	Token                                string
	Pubkey                               []byte
	Hostname, OS, Arch, AgentVersion, IP string
}

// UserError는 사용자에게 그대로 보여 줄 실패 이유다.
type UserError string

func (e UserError) Error() string { return string(e) }

// EnrollNode는 토큰을 소모하고 노드를 만든다. 이름은 토큰에 정한 이름 → hostname 순, 겹치면 "-2"…
func (db *DB) EnrollNode(r EnrollRequest, now int64) (Node, error) {
	if len(r.Pubkey) != 32 {
		return Node{}, UserError("공개키 형식 오류")
	}
	var id int64
	err := db.Tx(func(tx *sql.Tx) error {
		var base string
		err := tx.QueryRow("SELECT name FROM join_tokens WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
			SHA256(r.Token), now).Scan(&base)
		if errors.Is(err, sql.ErrNoRows) {
			return UserError("토큰이 없거나 만료되었거나 이미 사용되었습니다")
		} else if err != nil {
			return err
		}
		if base == "" {
			base = SanitizeNodeName(r.Hostname)
		}
		if base == "" {
			base = "node"
		}
		var one int
		if tx.QueryRow("SELECT 1 FROM nodes WHERE pubkey = ?", r.Pubkey).Scan(&one) == nil {
			return UserError("이미 등록된 공개키입니다")
		}
		name := base
		for i := 2; nameTaken(tx, name); i++ {
			name = Clip(base, 28) + "-" + strconv.Itoa(i)
		}
		res, err := tx.Exec("INSERT INTO nodes (name, pubkey, hostname, os, arch, agent_version, created_at, last_ip) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?)", name, r.Pubkey, Clip(r.Hostname, 64), Clip(r.OS, 64), Clip(r.Arch, 16),
			Clip(r.AgentVersion, 32), now, r.IP)
		if err != nil {
			return err
		}
		id, _ = res.LastInsertId()
		_, err = tx.Exec("UPDATE join_tokens SET used_at = ?, node_id = ? WHERE token_hash = ?", now, id, SHA256(r.Token))
		return err
	})
	if err != nil {
		return Node{}, err
	}
	return FindNode(db, id)
}

func nameTaken(q Q, name string) bool {
	var one int
	return q.QueryRowContext(bg, "SELECT 1 FROM nodes WHERE name = ?", name).Scan(&one) == nil
}

func ListNodes(q Q) ([]Node, error) {
	rows, err := q.QueryContext(bg, "SELECT "+nodeCols+" FROM nodes ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func FindNode(q Q, id int64) (Node, error) {
	return scanNode(q.QueryRowContext(bg, "SELECT "+nodeCols+" FROM nodes WHERE id = ?", id))
}

func changed(r sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, _ := r.RowsAffected()
	return n > 0, nil
}

func DeleteNode(q Q, id int64) (bool, error) {
	return changed(q.ExecContext(bg, "DELETE FROM nodes WHERE id = ?", id))
}

func RenameNode(q Q, id int64, name string) (bool, error) {
	clean := SanitizeNodeName(name)
	if clean == "" || nameTaken(q, clean) {
		return false, nil
	}
	return changed(q.ExecContext(bg, "UPDATE nodes SET name = ? WHERE id = ?", clean, id))
}

// TouchNode는 접속 기록이다. agentVersion이 비어 있으면 버전은 그대로.
func TouchNode(q Q, id int64, ip, agentVersion string, now int64) error {
	_, err := q.ExecContext(bg, "UPDATE nodes SET last_seen_at = ?, last_ip = ?, agent_version = "+
		"CASE WHEN ? = '' THEN agent_version ELSE ? END WHERE id = ?", now, ip, agentVersion, Clip(agentVersion, 32), id)
	return err
}

func SaveInventory(q Q, id int64, js string) error {
	_, err := q.ExecContext(bg, "UPDATE nodes SET inventory = ? WHERE id = ?", js, id)
	return err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func SetNodeEdge(q Q, id int64, edge bool) (bool, error) {
	return changed(q.ExecContext(bg, "UPDATE nodes SET edge = ? WHERE id = ?", b2i(edge), id))
}

func SetNodeConnectMode(q Q, id int64, mode string) (bool, error) {
	if mode != "auto" && mode != "direct" && mode != "tunnel" {
		return false, nil
	}
	return changed(q.ExecContext(bg, "UPDATE nodes SET connect_mode = ? WHERE id = ?", mode, id))
}

func SetNodePortForward(q Q, id int64, on bool) (bool, error) {
	return changed(q.ExecContext(bg, "UPDATE nodes SET port_forward = ? WHERE id = ?", b2i(on), id))
}

// SetMeshAddress는 바뀌었을 때만 쓴다. 바뀌었으면 true.
func SetMeshAddress(q Q, id int64, addr string) (bool, error) {
	return changed(q.ExecContext(bg, "UPDATE nodes SET mesh_address = ? WHERE id = ? AND mesh_address != ?", addr, id, addr))
}

// PickMeshAddress는 인벤토리의 인터페이스 주소에서 메시 주소를 고른다:
// wg* 인터페이스의 IPv4 → 없으면 tailscale* → 첫 사설 IPv4.
func PickMeshAddress(inventoryJSON []byte) string {
	var inv struct {
		System struct {
			Addresses []struct {
				Interface any `json:"interface"`
				CIDR      any `json:"cidr"`
			} `json:"addresses"`
		} `json:"system"`
	}
	if json.Unmarshal(inventoryJSON, &inv) != nil {
		return ""
	}
	var fallback, tailscale string
	for _, a := range inv.System.Addresses {
		iface, _ := a.Interface.(string)
		cidr, _ := a.CIDR.(string)
		ip, _, _ := strings.Cut(cidr, "/")
		if ip == "" || strings.Contains(ip, ":") {
			continue // IPv4만
		}
		priv := strings.HasPrefix(ip, "10.") || strings.HasPrefix(ip, "192.168.")
		if strings.HasPrefix(ip, "172.") {
			rest, _, _ := strings.Cut(ip[4:], ".")
			b, _ := strconv.Atoi(rest)
			priv = b >= 16 && b <= 31
		}
		if strings.HasPrefix(iface, "wg") {
			return ip
		}
		if strings.HasPrefix(iface, "tailscale") && tailscale == "" {
			tailscale = ip
		}
		if priv && fallback == "" {
			fallback = ip
		}
	}
	if tailscale != "" {
		return tailscale
	}
	return fallback
}

// ---- 메트릭 (1분 평균) ----

type MetricRow struct {
	TS                                     int64
	CPU                                    float64
	MemUsed, MemTotal, SwapUsed, SwapTotal int64
	DiskUsed, DiskTotal                    int64
	NetRx, NetTx, Load1                    float64
}

func InsertMetric(q Q, nodeID int64, m MetricRow) error {
	_, err := q.ExecContext(bg, "INSERT OR REPLACE INTO metrics (node_id, ts, cpu, mem_used, mem_total, "+
		"swap_used, swap_total, disk_used, disk_total, net_rx, net_tx, load1) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		nodeID, m.TS, m.CPU, m.MemUsed, m.MemTotal, m.SwapUsed, m.SwapTotal, m.DiskUsed, m.DiskTotal, m.NetRx, m.NetTx, m.Load1)
	return err
}

func QueryMetrics(q Q, nodeID, since, bucket int64) ([]MetricRow, error) {
	if bucket < 60 {
		bucket = 60
	}
	rows, err := q.QueryContext(bg, "SELECT (ts / ?1) * ?1 AS b, avg(cpu), avg(mem_used), max(mem_total), "+
		"avg(swap_used), max(swap_total), avg(disk_used), max(disk_total), avg(net_rx), avg(net_tx), avg(load1) "+
		"FROM metrics WHERE node_id = ?2 AND ts >= ?3 GROUP BY b ORDER BY b", bucket, nodeID, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MetricRow
	for rows.Next() {
		var m MetricRow
		var mu, su, du float64
		if err := rows.Scan(&m.TS, &m.CPU, &mu, &m.MemTotal, &su, &m.SwapTotal, &du, &m.DiskTotal,
			&m.NetRx, &m.NetTx, &m.Load1); err != nil {
			return nil, err
		}
		m.MemUsed, m.SwapUsed, m.DiskUsed = int64(mu), int64(su), int64(du)
		out = append(out, m)
	}
	return out, rows.Err()
}

func PurgeMetrics(q Q, before int64) error {
	_, err := q.ExecContext(bg, "DELETE FROM metrics WHERE ts < ?", before)
	return err
}

// ---- 알림 ----

// OpenAlert는 열려 있는(해소 안 된) 알림이다.
type OpenAlert struct {
	ID        int64
	NodeID    *int64
	Rule      string
	Message   string
	StartedAt int64
}

func OpenAlerts(q Q) ([]OpenAlert, error) {
	rows, err := q.QueryContext(bg, "SELECT id, node_id, rule, message, started_at FROM alerts "+
		"WHERE resolved_at IS NULL ORDER BY started_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OpenAlert
	for rows.Next() {
		var a OpenAlert
		if err := rows.Scan(&a.ID, &a.NodeID, &a.Rule, &a.Message, &a.StartedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func InsertAlert(q Q, nodeID *int64, rule, message string, now int64) (int64, error) {
	r, err := q.ExecContext(bg, "INSERT INTO alerts (node_id, rule, message, started_at) VALUES (?, ?, ?, ?)",
		nullInt(nodeID), rule, message, now)
	if err != nil {
		return 0, err
	}
	return r.LastInsertId()
}

func ResolveAlert(q Q, id, now int64) error {
	_, err := q.ExecContext(bg, "UPDATE alerts SET resolved_at = ? WHERE id = ?", now, id)
	return err
}

// AlertMute는 꺼 둔 알림이다. Mode "paused" = 일부러 꺼 둠(조건이 사라지면 저절로 풀림),
// "muted" = Until까지 (nil이면 다시 켤 때까지).
type AlertMute struct {
	NodeID    int64
	Rule      string
	Mode      string
	Message   string
	Until     *int64
	CreatedAt int64
}

// ListAlertMutes는 기한이 지난 것을 지우고 나머지를 돌려준다.
func ListAlertMutes(q Q, now int64) ([]AlertMute, error) {
	if _, err := q.ExecContext(bg, "DELETE FROM alert_mutes WHERE until IS NOT NULL AND until <= ?", now); err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(bg, "SELECT node_id, rule, mode, until, message, created_at FROM alert_mutes ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertMute
	for rows.Next() {
		var m AlertMute
		if err := rows.Scan(&m.NodeID, &m.Rule, &m.Mode, &m.Until, &m.Message, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func PutAlertMute(q Q, m AlertMute, userID *int64) error {
	_, err := q.ExecContext(bg, "INSERT INTO alert_mutes (node_id, rule, mode, until, message, created_by, "+
		"created_at) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(node_id, rule) DO UPDATE "+
		"SET mode = excluded.mode, until = excluded.until, message = excluded.message, "+
		"created_by = excluded.created_by, created_at = excluded.created_at",
		m.NodeID, m.Rule, m.Mode, nullInt(m.Until), Clip(m.Message, 300), nullInt(userID), m.CreatedAt)
	return err
}

func DeleteAlertMute(q Q, nodeID int64, rule string) (bool, error) {
	return changed(q.ExecContext(bg, "DELETE FROM alert_mutes WHERE node_id = ? AND rule = ?", nodeID, rule))
}
