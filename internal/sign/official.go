package sign

// OfficialReleaseKeys는 공식 릴리스 서명 공개키다 (minisign 형식, github.com/5sick/douve 릴리스의 SHA256SUMS.minisig).
// Agent는 이 키의 서명이 있는 판을 받고, Hub는 이 키로 서명된 판을 관리자 승인 없이 올린다.
// 키를 바꿀 때는 새 키를 먼저 추가한 릴리스를 낸 뒤 옛 키를 뺀다.
var OfficialReleaseKeys = []string{
	"RWSAXEv+Y7MKiWfICcWzr0WkYGW6Tt92A6+Zxc5hPK1WlzaRvSgAb1ec", // 890AB363FE4B5C80 (2026-10-12)
}

// OfficialKeys는 OfficialReleaseKeys를 읽은 것이다.
func OfficialKeys() []PublicKey {
	var out []PublicKey
	for _, k := range OfficialReleaseKeys {
		if p, err := ParsePublicKey(k); err == nil {
			out = append(out, p)
		}
	}
	return out
}
