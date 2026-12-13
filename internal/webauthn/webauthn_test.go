package webauthn

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// soft는 시험용 인증기다.
type soft struct {
	alg    int
	priv   crypto.Signer
	credID []byte
	count  uint32
}

func newSoft(t *testing.T, alg int) *soft {
	s := &soft{alg: alg, credID: []byte("cred-" + strings.Repeat("x", 11))}
	var err error
	switch alg {
	case AlgES256:
		s.priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case AlgEdDSA:
		_, s.priv, err = ed25519.GenerateKey(rand.Reader)
	case AlgRS256:
		s.priv, err = rsa.GenerateKey(rand.Reader, 2048)
	}
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *soft) coseKey() []byte {
	var m map[int]any
	switch p := s.priv.Public().(type) {
	case *ecdsa.PublicKey:
		x, y := make([]byte, 32), make([]byte, 32)
		p.X.FillBytes(x)
		p.Y.FillBytes(y)
		m = map[int]any{1: 2, 3: AlgES256, -1: 1, -2: x, -3: y}
	case ed25519.PublicKey:
		m = map[int]any{1: 1, 3: AlgEdDSA, -1: 6, -2: []byte(p)}
	case *rsa.PublicKey:
		m = map[int]any{1: 3, 3: AlgRS256, -1: p.N.Bytes(), -2: big.NewInt(int64(p.E)).Bytes()}
	}
	b, _ := cbor.Marshal(m)
	return b
}

func authData(rpID string, flags byte, count uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append([]byte{}, h[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, count)
	return append(out, attested...)
}

func clientData(typ string, ch []byte, origin string, extra string) []byte {
	return []byte(`{"type":"` + typ + `","challenge":"` + b64.EncodeToString(ch) + `","origin":"` + origin + `"` + extra + `}`)
}

func (s *soft) register(rpID string, flags byte, ch []byte, origin string) (cd, att []byte) {
	attested := make([]byte, 16) // AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(s.credID)))
	attested = append(attested, s.credID...)
	attested = append(attested, s.coseKey()...)
	ad := authData(rpID, flags|FlagAT, 0, attested)
	att, _ = cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	return clientData("webauthn.create", ch, origin, ""), att
}

func (s *soft) assert(rpID string, flags byte, ch []byte, origin, extra string) (cd, ad, sig []byte) {
	s.count++
	cd = clientData("webauthn.get", ch, origin, extra)
	ad = authData(rpID, flags, s.count, nil)
	h := sha256.Sum256(cd)
	msg := append(append([]byte{}, ad...), h[:]...)
	var err error
	if s.alg == AlgEdDSA {
		sig, err = s.priv.Sign(rand.Reader, msg, crypto.Hash(0))
	} else {
		d := sha256.Sum256(msg)
		sig, err = s.priv.Sign(rand.Reader, d[:], crypto.SHA256)
	}
	if err != nil {
		panic(err)
	}
	return cd, ad, sig
}

func TestRegisterAndAssertAllAlgs(t *testing.T) {
	exp := Expectations{Challenge: []byte("challenge-0123456789"), Origin: "https://douve.example.com", RPID: "example.com", RequireUV: true}
	for _, alg := range []int{AlgES256, AlgEdDSA, AlgRS256} {
		s := newSoft(t, alg)
		cd, att := s.register(exp.RPID, FlagUP|FlagUV|FlagBE, exp.Challenge, exp.Origin)
		cred, err := VerifyRegistration(cd, att, exp)
		if err != nil {
			t.Fatalf("alg %d 등록: %v", alg, err)
		}
		if cred.Alg != alg || string(cred.CredentialID) != string(s.credID) || !cred.BackupEligible {
			t.Fatalf("%+v", cred)
		}
		cd, ad, sig := s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin, "")
		n, err := VerifyAssertion(cd, ad, sig, cred.KeyBytes, 0, exp)
		if err != nil || n != 1 {
			t.Fatalf("alg %d 인증: %d %v", alg, n, err)
		}
		// 카운터가 늘지 않은 응답 (복제·재생)
		if _, err := VerifyAssertion(cd, ad, sig, cred.KeyBytes, 1, exp); err == nil {
			t.Fatalf("alg %d: 카운터 재사용", alg)
		}
	}
}

func TestAssertionRejects(t *testing.T) {
	exp := Expectations{Challenge: []byte("challenge-0123456789"), Origin: "https://douve.example.com", RPID: "example.com", RequireUV: true}
	s := newSoft(t, AlgES256)
	cd, att := s.register(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin)
	cred, err := VerifyRegistration(cd, att, exp)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func() ([]byte, []byte, []byte){
		"다른 origin": func() ([]byte, []byte, []byte) {
			return s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, "https://evil.example", "")
		},
		"다른 challenge": func() ([]byte, []byte, []byte) {
			return s.assert(exp.RPID, FlagUP|FlagUV, []byte("other"), exp.Origin, "")
		},
		"다른 rpId": func() ([]byte, []byte, []byte) {
			return s.assert("evil.com", FlagUP|FlagUV, exp.Challenge, exp.Origin, "")
		},
		"UV 없음": func() ([]byte, []byte, []byte) { return s.assert(exp.RPID, FlagUP, exp.Challenge, exp.Origin, "") },
		"UP 없음": func() ([]byte, []byte, []byte) { return s.assert(exp.RPID, FlagUV, exp.Challenge, exp.Origin, "") },
		"crossOrigin": func() ([]byte, []byte, []byte) {
			return s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin, `,"crossOrigin":true`)
		},
		"crossOrigin 문자": func() ([]byte, []byte, []byte) {
			return s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin, `,"crossOrigin":"no"`)
		},
		"BS 없이 BE": func() ([]byte, []byte, []byte) {
			return s.assert(exp.RPID, FlagUP|FlagUV|FlagBS, exp.Challenge, exp.Origin, "")
		},
		"서명 변조": func() ([]byte, []byte, []byte) {
			cd, ad, sig := s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin, "")
			sig[len(sig)-1] ^= 1
			return cd, ad, sig
		},
		"뒤에 남는 데이터": func() ([]byte, []byte, []byte) {
			cd, ad, sig := s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin, "")
			return cd, append(ad, 0), sig
		},
	}
	for name, f := range cases {
		cd, ad, sig := f()
		if _, err := VerifyAssertion(cd, ad, sig, cred.KeyBytes, 0, exp); err == nil {
			t.Errorf("%s: 통과하면 안 됨", name)
		}
	}
	// crossOrigin:false는 허용
	cd2, ad2, sig2 := s.assert(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin, `,"crossOrigin":false`)
	if _, err := VerifyAssertion(cd2, ad2, sig2, cred.KeyBytes, 0, exp); err != nil {
		t.Fatal(err)
	}
}

func TestRegistrationRejects(t *testing.T) {
	exp := Expectations{Challenge: []byte("c"), Origin: "https://a.example.com", RPID: "example.com", RequireUV: true}
	s := newSoft(t, AlgES256)
	cd, att := s.register(exp.RPID, FlagUP|FlagUV, exp.Challenge, exp.Origin)
	// webauthn.get 문서로 등록
	if _, err := VerifyRegistration([]byte(strings.Replace(string(cd), "webauthn.create", "webauthn.get", 1)), att, exp); err == nil {
		t.Fatal("type")
	}
	// 지원하지 않는 키 (P-384)
	k, _ := cbor.Marshal(map[int]any{1: 2, 3: -35, -1: 2, -2: make([]byte, 48), -3: make([]byte, 48)})
	if _, _, err := ParseKey(k); err == nil {
		t.Fatal("P-384")
	}
	// 곡선 위에 없는 점
	bad, _ := cbor.Marshal(map[int]any{1: 2, 3: AlgES256, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)})
	kk, _, err := ParseKey(bad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kk.PublicKey(); err == nil {
		t.Fatal("곡선 밖 점")
	}
	// 짧은 RSA
	short, _ := cbor.Marshal(map[int]any{1: 3, 3: AlgRS256, -1: make([]byte, 128), -2: []byte{1, 0, 1}})
	if _, _, err := ParseKey(short); err == nil {
		t.Fatal("1024비트 RSA")
	}
	// 깊은 중첩·무한 길이 CBOR
	if _, err := ParseAuthData(append(authData("x", FlagUP|FlagED, 0, nil), 0xbf, 0xff)); err == nil {
		t.Fatal("무한 길이 맵")
	}
}

func FuzzParseAuthData(f *testing.F) {
	s := &soft{alg: AlgEdDSA}
	_, s.priv, _ = ed25519.GenerateKey(rand.Reader)
	s.credID = []byte("id")
	_, att := s.register("example.com", FlagUP|FlagUV, []byte("c"), "o")
	var m map[string]cbor.RawMessage
	cbor.Unmarshal(att, &m)
	var ad []byte
	cbor.Unmarshal(m["authData"], &ad)
	f.Add(ad)
	f.Add(att)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseAuthData(b)
		_, _ = VerifyRegistration([]byte(`{}`), b, Expectations{})
		_, _, _ = ParseKey(b)
		var x json.RawMessage
		_ = x
	})
}
