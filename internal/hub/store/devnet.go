package store

import (
	"crypto/ecdh"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
)

// 내부 길: Douve가 관리하는 기기용 WireGuard 망. 입구 Agent(package devnet)가 WireGuard·DNS·HTTPS를
// 맡고, Hub는 기기 등록(키·주소), 설정, 서비스별 권한을 만들어 라우팅 표에 실어 보낸다.
//
// 입구 내부 주소 10.201.0.1, 기기 10.201.0.2~254 (/32). 기기 설정의 DNS는 입구 주소라, 연결된 동안
// 내부 길에 있는 서비스 도메인은 입구로, 나머지는 원래대로 풀린다.

const (
	DevnetAddress = "10.201.0.1"
	DevnetSubnet  = "10.201.0.0/24"
)

// DevnetSettings는 settings 'devnet'에 JSON으로 저장한다 (키 순서는 C++ jsoncpp 출력과 같다).
type DevnetSettings struct {
	Enabled     bool   `json:"enabled"`
	Endpoint    string `json:"endpoint"`     // 기기가 접속할 주소 (비우면 Hub 공개 주소의 호스트)
	GatewayKey  string `json:"gateway_key"`  // 입구 Agent가 알려 준 WireGuard 공개키 (base64)
	GatewayNode int64  `json:"gateway_node"` // 내부 길을 맡은 입구
	Port        int    `json:"port"`         // UDP (클라우드 방화벽에서 열어야 함)
}

func LoadDevnet(q Q) DevnetSettings {
	s := DevnetSettings{Port: 51821}
	if raw, ok := GetSetting(q, "devnet"); ok {
		var m map[string]any
		if json.Unmarshal([]byte(raw), &m) == nil && m != nil {
			s.Enabled, _ = m["enabled"].(bool)
			if p, ok := m["port"].(float64); ok {
				s.Port = int(p)
			}
			s.Endpoint, _ = m["endpoint"].(string)
			s.GatewayKey, _ = m["gateway_key"].(string)
			if g, ok := m["gateway_node"].(float64); ok {
				s.GatewayNode = int64(g)
			}
		}
	}
	return s
}

func SaveDevnet(q Q, s DevnetSettings, now int64) error {
	b, _ := json.Marshal(s)
	return PutSetting(q, "devnet", string(b), now)
}

// ValidateDevnet은 포트·주소 형식 검사다 (문제가 있으면 이유).
func ValidateDevnet(s DevnetSettings) string {
	if s.Port < 1024 || s.Port > 65535 {
		return "UDP 포트는 1024~65535"
	}
	if len(s.Endpoint) > 253 {
		return "접속 주소가 너무 깁니다"
	}
	for i := 0; i < len(s.Endpoint); i++ {
		c := s.Endpoint[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(".-:[]", c) >= 0) {
			return "접속 주소는 도메인이나 IP만 (포트 없이)"
		}
	}
	return ""
}

type Device struct {
	ID        int64
	UserID    int64
	Name      string
	Pubkey    string // WireGuard 공개키 (base64)
	IP        string
	CreatedAt int64
}

const deviceCols = "id, user_id, name, pubkey, ip, created_at"

func listDevices(q Q, where string, args ...any) ([]Device, error) {
	rows, err := q.QueryContext(bg, "SELECT "+deviceCols+" FROM devices"+where+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.UserID, &d.Name, &d.Pubkey, &d.IP, &d.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func ListDevices(q Q) ([]Device, error) { return listDevices(q, "") }
func ListDevicesOf(q Q, userID int64) ([]Device, error) {
	return listDevices(q, " WHERE user_id = ?", userID)
}

func FindDevice(q Q, id int64) (Device, error) {
	l, err := listDevices(q, " WHERE id = ?", id)
	if err == nil && len(l) == 0 {
		err = ErrNotFound
	}
	if err != nil {
		return Device{}, err
	}
	return l[0], nil
}

// cleanDeviceName: 앞뒤 공백 제거, 제어 문자·<> 없이 1~40바이트
func cleanDeviceName(raw string) string {
	s := strings.Trim(raw, " \t")
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c == 0x7f || c == '<' || c == '>' {
			return ""
		}
	}
	if len(s) > 40 {
		return ""
	}
	return s
}

// CreateDevice는 빈 주소를 골라 저장한다. 실패 이유는 UserError.
func (db *DB) CreateDevice(userID int64, name, pubkey string, now int64) (Device, error) {
	d := Device{UserID: userID, Name: cleanDeviceName(name), Pubkey: pubkey, CreatedAt: now}
	if d.Name == "" {
		return d, UserError("기기 이름이 필요합니다 (40바이트까지)")
	}
	if !ValidWgKey(pubkey) {
		return d, UserError("잘못된 키")
	}
	err := db.Tx(func(tx *sql.Tx) error {
		used := map[string]bool{}
		rows, err := tx.Query("SELECT ip FROM devices")
		if err != nil {
			return err
		}
		for rows.Next() {
			var ip string
			rows.Scan(&ip)
			used[ip] = true
		}
		rows.Close()
		for i := 2; i <= 254 && d.IP == ""; i++ {
			if ip := "10.201.0." + strconv.Itoa(i); !used[ip] {
				d.IP = ip
			}
		}
		if d.IP == "" {
			return UserError("기기 주소가 모두 찼습니다 (253대)")
		}
		var one int
		if tx.QueryRow("SELECT 1 FROM devices WHERE pubkey = ?", pubkey).Scan(&one) == nil {
			return UserError("이미 등록된 키입니다")
		}
		r, err := tx.Exec("INSERT INTO devices (user_id, name, pubkey, ip, created_at) VALUES (?, ?, ?, ?, ?)",
			userID, d.Name, pubkey, d.IP, now)
		if err != nil {
			return err
		}
		d.ID, _ = r.LastInsertId()
		return nil
	})
	return d, err
}

func DeleteDevice(q Q, id int64) (bool, error) {
	return changed(q.ExecContext(bg, "DELETE FROM devices WHERE id = ?", id))
}

// ValidWgKey: WireGuard 키는 표준 base64(패딩 포함) 44자, 32바이트.
func ValidWgKey(s string) bool {
	if len(s) != 44 || !strings.HasSuffix(s, "=") {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

type WgKeyPair struct{ PrivateKey, PublicKey string }

func GenerateWgKeyPair() WgKeyPair {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	return WgKeyPair{base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())}
}

// DeviceConfig는 기기에 넣을 WireGuard 설정이다 (wg-quick 형식, QR로도 보여 준다).
func DeviceConfig(s DevnetSettings, endpointHost, privateKey, ip string) string {
	host := s.Endpoint
	if host == "" {
		host = endpointHost
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]" // IPv6
	}
	return "[Interface]\nPrivateKey = " + privateKey + "\nAddress = " + ip + "/32\nDNS = " + DevnetAddress +
		"\n\n[Peer]\nPublicKey = " + s.GatewayKey + "\nEndpoint = " + host + ":" + strconv.Itoa(s.Port) +
		"\nAllowedIPs = " + DevnetSubnet + "\nPersistentKeepalive = 25\n"
}
