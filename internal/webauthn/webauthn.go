// Package webauthn은 패스키(WebAuthn Level 2) 등록·인증 검증이다 (§7.1, §7.2). Hub와 Agent가 함께 쓴다.
//
// 증명(attestation)은 신뢰하지 않는다("none" 정책): 공개키만 받아 저장하고 attStmt는 검증하지 않는다.
// 지원 알고리즘: ES256(-7), EdDSA(-8, Ed25519), RS256(-257, 2048비트 이상).
// CBOR는 fxamacker/cbor로 읽고 깊이·크기·무한 길이·중복 키를 제한한다.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/fxamacker/cbor/v2"
)

// 알고리즘 (COSE)
const (
	AlgES256 = -7
	AlgEdDSA = -8
	AlgRS256 = -257
)

// authenticatorData 플래그
const (
	FlagUP = 0x01 // 사용자 존재 (터치)
	FlagUV = 0x04 // 사용자 검증 (지문·PIN 등)
	FlagBE = 0x08 // 백업 가능 (동기화 패스키)
	FlagBS = 0x10 // 백업됨
	FlagAT = 0x40 // 인증 정보 포함
	FlagED = 0x80 // 확장 데이터 포함
)

var b64 = base64.RawURLEncoding

var decMode = func() cbor.DecMode {
	m, err := cbor.DecOptions{
		MaxNestedLevels:  16,
		MaxArrayElements: 1024,
		MaxMapPairs:      64,
		IndefLength:      cbor.IndefLengthForbidden,
		DupMapKey:        cbor.DupMapKeyEnforcedAPF,
		TagsMd:           cbor.TagsForbidden,
	}.DecMode()
	if err != nil {
		panic(err)
	}
	return m
}()

// Key는 COSE 공개키다 (EC2 P-256: X·Y / RSA: N·E / OKP Ed25519: X).
type Key struct {
	Alg        int
	X, Y, N, E []byte
}

// ParseKey는 CBOR COSE_Key를 읽는다. consumed: 읽은 바이트 수 (authData 뒤 확장 데이터 구분용).
func ParseKey(data []byte) (Key, int, error) {
	var m map[int]cbor.RawMessage
	dec := decMode.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&m); err != nil {
		return Key{}, 0, errors.New("COSE 키 CBOR 오류")
	}
	consumed := dec.NumBytesRead()
	asInt := func(k int) (int64, bool) {
		raw, ok := m[k]
		if !ok {
			return 0, false
		}
		var v int64
		if decMode.Unmarshal(raw, &v) != nil {
			return 0, false
		}
		return v, true
	}
	asBytes := func(k int) ([]byte, bool) {
		raw, ok := m[k]
		if !ok {
			return nil, false
		}
		var v []byte
		if decMode.Unmarshal(raw, &v) != nil {
			return nil, false
		}
		return v, true
	}
	kty, _ := asInt(1)
	alg, _ := asInt(3)
	crv, crvOK := asInt(-1)
	m1, m1OK := asBytes(-1)
	m2, m2OK := asBytes(-2)
	m3, m3OK := asBytes(-3)
	switch {
	case kty == 2 && alg == AlgES256 && crvOK && crv == 1 && m2OK && m3OK && len(m2) == 32 && len(m3) == 32:
		return Key{Alg: AlgES256, X: m2, Y: m3}, consumed, nil
	case kty == 3 && alg == AlgRS256 && m1OK && m2OK && len(m1) >= 256:
		return Key{Alg: AlgRS256, N: m1, E: m2}, consumed, nil
	case kty == 1 && alg == AlgEdDSA && crvOK && crv == 6 && m2OK && len(m2) == 32:
		return Key{Alg: AlgEdDSA, X: m2}, consumed, nil
	}
	return Key{}, 0, errors.New("지원하지 않는 공개키 형식")
}

// PublicKey는 Go 공개키다 (P-256 점이 곡선 위에 있는지, RSA 크기·지수까지 확인).
func (k Key) PublicKey() (crypto.PublicKey, error) {
	switch k.Alg {
	case AlgES256:
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, k.X...), k.Y...))
	case AlgEdDSA:
		if len(k.X) != ed25519.PublicKeySize {
			return nil, errors.New("잘못된 Ed25519 키")
		}
		return ed25519.PublicKey(k.X), nil
	case AlgRS256:
		if len(k.N) < 256 || len(k.N) > 1024 || len(k.E) == 0 || len(k.E) > 4 {
			return nil, errors.New("잘못된 RSA 키")
		}
		e := 0
		for _, c := range k.E {
			e = e<<8 | int(c)
		}
		if e < 3 || e%2 == 0 {
			return nil, errors.New("잘못된 RSA 지수")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(k.N), E: e}, nil
	}
	return nil, fmt.Errorf("지원하지 않는 알고리즘 %d", k.Alg)
}

// VerifySignature는 msg에 대한 서명을 확인한다 (ES256은 DER 인코딩 ECDSA).
func VerifySignature(pub crypto.PublicKey, msg, sig []byte) bool {
	digest := sha256.Sum256(msg)
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(p, digest[:], sig)
	case ed25519.PublicKey:
		return ed25519.Verify(p, msg, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(p, crypto.SHA256, digest[:], sig) == nil
	}
	return false
}

// AuthData는 authenticatorData다.
type AuthData struct {
	RPIDHash     []byte
	Flags        byte
	SignCount    uint32
	AAGUID       []byte
	CredentialID []byte
	KeyBytes     []byte // COSE 키 원문 (DB에 그대로 저장)
	Key          *Key
}

// ParseAuthData는 authenticatorData를 읽는다.
func ParseAuthData(raw []byte) (*AuthData, error) {
	if len(raw) < 37 {
		return nil, errors.New("authenticatorData가 너무 짧습니다")
	}
	ad := &AuthData{RPIDHash: raw[:32], Flags: raw[32], SignCount: binary.BigEndian.Uint32(raw[33:37])}
	pos := 37
	if ad.Flags&FlagAT != 0 {
		if len(raw) < pos+18 {
			return nil, errors.New("attestedCredentialData가 잘렸습니다")
		}
		ad.AAGUID = raw[pos : pos+16]
		pos += 16
		idLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if idLen == 0 || idLen > 1023 || len(raw) < pos+idLen {
			return nil, errors.New("credentialId 길이 오류")
		}
		ad.CredentialID = raw[pos : pos+idLen]
		pos += idLen
		k, used, err := ParseKey(raw[pos:])
		if err != nil {
			return nil, err
		}
		ad.Key = &k
		ad.KeyBytes = raw[pos : pos+used]
		pos += used
	}
	if ad.Flags&FlagED != 0 {
		var ext map[string]cbor.RawMessage
		dec := decMode.NewDecoder(bytes.NewReader(raw[pos:]))
		if err := dec.Decode(&ext); err != nil {
			return nil, errors.New("확장 데이터 CBOR 오류")
		}
		pos += dec.NumBytesRead()
	}
	if pos != len(raw) {
		return nil, errors.New("authenticatorData 뒤에 남는 데이터")
	}
	return ad, nil
}

// 검증 실패 종류. 호출자는 errors.Is로 구분해 자기 문구로 보여 줄 수 있다 (Agent termauth).
var (
	ErrFormat    = errors.New("clientDataJSON 형식 오류")
	ErrType      = errors.New("clientData type 불일치")
	ErrChallenge = errors.New("challenge 불일치")
	ErrOrigin    = errors.New("origin 불일치")
	ErrRPID      = errors.New("rpIdHash 불일치")
	ErrUP        = errors.New("사용자 존재(UP) 플래그 없음")
	ErrUV        = errors.New("사용자 검증(UV) 플래그 없음")
	ErrSignature = errors.New("서명 검증 실패")
)

// Expectations는 확인할 값이다.
type Expectations struct {
	Challenge []byte
	Origin    string // 예: https://douve.example.com
	RPID      string // 예: example.com
	RequireUV bool
}

// clientDataJSON 검증 (§7.1 단계 7~10, §7.2 단계 11~14)
func checkClientData(raw []byte, typ string, exp Expectations) error {
	var cd map[string]json.RawMessage
	if len(raw) > 4096 || json.Unmarshal(raw, &cd) != nil {
		return ErrFormat
	}
	str := func(k string) string {
		var s string
		_ = json.Unmarshal(cd[k], &s)
		return s
	}
	if str("type") != typ {
		return ErrType
	}
	ch, err := b64.DecodeString(str("challenge"))
	if err != nil || len(exp.Challenge) == 0 || subtle.ConstantTimeCompare(ch, exp.Challenge) != 1 {
		return ErrChallenge
	}
	if o := str("origin"); o != exp.Origin {
		return fmt.Errorf("%w: %s", ErrOrigin, o)
	}
	// 있으면 false여야 한다 (불리언이 아닌 값은 거부)
	if raw, ok := cd["crossOrigin"]; ok && string(bytes.TrimSpace(raw)) != "false" {
		return fmt.Errorf("%w: crossOrigin", ErrOrigin)
	}
	return nil
}

func checkFlagsAndRP(ad *AuthData, exp Expectations) error {
	rp := sha256.Sum256([]byte(exp.RPID))
	if subtle.ConstantTimeCompare(ad.RPIDHash, rp[:]) != 1 {
		return ErrRPID
	}
	if ad.Flags&FlagUP == 0 {
		return ErrUP
	}
	if exp.RequireUV && ad.Flags&FlagUV == 0 {
		return ErrUV
	}
	// BS(백업됨)는 BE(백업 가능) 없이 설정될 수 없다
	if ad.Flags&FlagBS != 0 && ad.Flags&FlagBE == 0 {
		return errors.New("잘못된 백업 플래그")
	}
	return nil
}

// NewCredential은 등록 결과다.
type NewCredential struct {
	CredentialID   []byte
	KeyBytes       []byte // DB에 그대로 저장
	Alg            int
	SignCount      uint32
	BackupEligible bool
}

// VerifyRegistration은 등록 응답(§7.1)을 확인한다.
func VerifyRegistration(clientDataJSON, attestationObject []byte, exp Expectations) (*NewCredential, error) {
	if err := checkClientData(clientDataJSON, "webauthn.create", exp); err != nil {
		return nil, err
	}
	var att map[string]cbor.RawMessage
	if decMode.Unmarshal(attestationObject, &att) != nil {
		return nil, errors.New("attestationObject CBOR 오류")
	}
	var raw []byte
	if r, ok := att["authData"]; !ok || decMode.Unmarshal(r, &raw) != nil {
		return nil, errors.New("authData 없음")
	}
	ad, err := ParseAuthData(raw)
	if err != nil {
		return nil, err
	}
	if err := checkFlagsAndRP(ad, exp); err != nil {
		return nil, err
	}
	if ad.Flags&FlagAT == 0 || ad.Key == nil {
		return nil, errors.New("등록 응답에 공개키가 없습니다")
	}
	if _, err := ad.Key.PublicKey(); err != nil {
		return nil, err
	}
	return &NewCredential{CredentialID: ad.CredentialID, KeyBytes: ad.KeyBytes, Alg: ad.Key.Alg,
		SignCount: ad.SignCount, BackupEligible: ad.Flags&FlagBE != 0}, nil
}

// VerifyAssertion은 인증 응답(§7.2)을 저장된 COSE 키로 확인하고 새 서명 카운터를 돌려준다.
// 둘 다 0이 아닌데 카운터가 증가하지 않았으면 복제된 인증기로 보고 거부한다.
func VerifyAssertion(clientDataJSON, authenticatorData, sig, storedKey []byte, storedCount uint32, exp Expectations) (uint32, error) {
	k, _, err := ParseKey(storedKey)
	if err != nil {
		return 0, err
	}
	pub, err := k.PublicKey()
	if err != nil {
		return 0, err
	}
	ad, err := VerifyAssertionKey(clientDataJSON, authenticatorData, sig, pub, exp)
	if err != nil {
		return 0, err
	}
	if (ad.SignCount != 0 || storedCount != 0) && ad.SignCount <= storedCount {
		return 0, errors.New("서명 카운터가 증가하지 않음 (복제된 인증기 의심)")
	}
	return ad.SignCount, nil
}

// VerifyAssertionKey는 인증 응답을 공개키로 확인한다 (카운터는 확인하지 않는다 — 호출자 몫).
func VerifyAssertionKey(clientDataJSON, authenticatorData, sig []byte, pub crypto.PublicKey, exp Expectations) (*AuthData, error) {
	if err := checkClientData(clientDataJSON, "webauthn.get", exp); err != nil {
		return nil, err
	}
	ad, err := ParseAuthData(authenticatorData)
	if err != nil {
		return nil, err
	}
	if err := checkFlagsAndRP(ad, exp); err != nil {
		return nil, err
	}
	if ad.Flags&FlagAT != 0 {
		return nil, errors.New("인증 응답에 예상치 않은 공개키")
	}
	cdHash := sha256.Sum256(clientDataJSON)
	msg := append(append([]byte{}, authenticatorData...), cdHash[:]...)
	if len(sig) > 1024 || !VerifySignature(pub, msg, sig) {
		return nil, ErrSignature
	}
	return ad, nil
}
