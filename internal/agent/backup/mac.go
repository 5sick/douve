package backup

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// CopyMAC은 사본 표시다: 이 서버가 만든 사본임을 이 서버만 확인할 수 있게, 보관함 개인키에서 나온 키로
// (서버 id·백업 이름·사본 SHA-256·만든 시각)에 HMAC을 단다. 맡은 노드·Hub는 보관함 키로 암호화된 가짜
// 사본은 만들 수 있어도(공개키만 있으면 되므로) 이 표시는 만들 수 없다 → 되돌릴 때 가짜·다른 서버 사본을 막는다.
func CopyMAC(key *ecdh.PrivateKey, nodeID int64, name, sha256hex string, created int64) string {
	k, err := hkdf.Key(sha256.New, key.Bytes(), nil, "douve-backup:v1:copy-mac", 32)
	if err != nil {
		return ""
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("douve-backup-copy:v1\n" + strconv.FormatInt(nodeID, 10) + "\n" + name + "\n" + sha256hex + "\n" +
		strconv.FormatInt(created, 10)))
	return hex.EncodeToString(m.Sum(nil))
}

// CheckCopyMAC은 사본 표시가 맞는지다.
func CheckCopyMAC(key *ecdh.PrivateKey, nodeID int64, name, sha256hex string, created int64, mac string) bool {
	want := CopyMAC(key, nodeID, name, sha256hex, created)
	return want != "" && hmac.Equal([]byte(want), []byte(mac))
}
